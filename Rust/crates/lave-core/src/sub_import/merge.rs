//! Refreshing the nodes of an existing profile from a node-only subscription.
//!
//! - Nodes are replaced in place by name; nodes no longer in the subscription are removed, new
//!   ones are appended after the existing nodes.
//! - Group order and membership stay as they were. Only groups that contained *every* previous
//!   subscription node ("all nodes" groups such as `Proxy` / `Auto`) receive the new nodes,
//!   inserted after their last node so `DIRECT` and sub-groups keep their positions. Region,
//!   reject and empty-fallback groups are left alone apart from losing vanished nodes.
//! - Landing exits (nodes with a `dialer-proxy`, typically a residential SOCKS5 behind an
//!   airport node) are kept while their front proxy still exists.
//! - Rules pointing at a vanished node are removed (the final `MATCH` is pointed at the main
//!   group instead); `zhidu` metadata of a 织渡 base is kept.
//!
//! Everything is linear in the size of the profile (hash sets, no per-group rescans).

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

use super::{ImportReport, MAX_LISTED_OMISSIONS, Notes};
use crate::profile::CompiledRoutingProfile;
use crate::rule_mixer::region_tag;
use crate::zhidu::ZhiduOmittedNode;

/// The region shared by every name in `names`, when there is exactly one.
fn single_region(names: &HashSet<&str>) -> Option<&'static str> {
    let mut tag = None;
    for name in names {
        let t = region_tag(name)?;
        if tag.is_some_and(|prev| prev != t) {
            return None;
        }
        tag = Some(t);
    }
    tag
}

/// A valid profile with at least one subscription node, parsed for merging.
#[derive(Debug)]
pub(super) struct BaseProfile {
    doc: Map<String, Value>,
}

fn name_of(v: &Value) -> Option<&str> {
    v.get("name").and_then(Value::as_str)
}

fn is_landing(node: &Value) -> bool {
    node.get("dialer-proxy")
        .and_then(Value::as_str)
        .is_some_and(|d| !d.is_empty())
}

impl BaseProfile {
    /// `None` (with a warning) when `bytes` cannot serve as a merge base.
    pub(super) fn parse(bytes: &[u8], notes: &mut Notes) -> Option<Self> {
        if let Err(reason) = CompiledRoutingProfile::from_json_bytes_explained(bytes) {
            notes.warn(format!(
                "当前配置无法解析（{reason}），已按订阅生成默认配置"
            ));
            return None;
        }
        let Ok(Value::Object(doc)) = serde_json::from_slice::<Value>(bytes) else {
            return None;
        };
        let has_nodes = doc
            .get("nodes")
            .and_then(Value::as_array)
            .is_some_and(|nodes| nodes.iter().any(|n| !is_landing(n)));
        if !has_nodes {
            notes.warn("当前配置没有机场节点，已按订阅生成默认配置");
            return None;
        }
        Some(Self { doc })
    }

    pub(super) fn group_names(&self) -> HashSet<String> {
        self.doc
            .get("groups")
            .and_then(Value::as_array)
            .map(|groups| {
                groups
                    .iter()
                    .filter_map(name_of)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Merges `new_nodes` (already uniquely named, not clashing with group names) into `base`.
#[allow(clippy::too_many_lines, clippy::similar_names)] // `nodes` / `notes`
pub(super) fn merge_into_base(
    base: BaseProfile,
    new_nodes: Vec<Map<String, Value>>,
    sha: &str,
    notes: &mut Notes,
) -> Result<(Vec<u8>, ImportReport), String> {
    let mut doc = base.doc;
    let base_nodes: Vec<Value> = match doc.remove("nodes") {
        Some(Value::Array(nodes)) => nodes,
        _ => Vec::new(),
    };
    let groups_in = doc
        .get("groups")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let rules_in = doc
        .get("rules")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let group_names: HashSet<String> = doc
        .get("groups")
        .and_then(Value::as_array)
        .map(|g| g.iter().filter_map(name_of).map(str::to_owned).collect())
        .unwrap_or_default();

    let new_index: HashMap<String, usize> = new_nodes
        .iter()
        .enumerate()
        .filter_map(|(i, n)| {
            n.get("name")
                .and_then(Value::as_str)
                .map(|s| (s.to_owned(), i))
        })
        .collect();
    // Previous subscription nodes (landing exits are the user's own chained exits).
    let old_subscription: HashSet<String> = base_nodes
        .iter()
        .filter(|n| !is_landing(n))
        .filter_map(name_of)
        .map(str::to_owned)
        .collect();

    // Landing exits kept while their dialer still resolves (to a node, a group or another kept
    // landing exit).
    let mut resolvable: HashSet<String> = new_index.keys().cloned().collect();
    resolvable.extend(group_names.iter().cloned());
    let mut landing: Vec<(&str, &str)> = base_nodes
        .iter()
        .filter(|n| is_landing(n))
        .filter_map(|n| {
            let name = name_of(n)?;
            (!new_index.contains_key(name)).then(|| {
                (
                    name,
                    n.get("dialer-proxy").and_then(Value::as_str).unwrap_or(""),
                )
            })
        })
        .collect();
    let mut kept_landing: HashSet<String> = HashSet::new();
    loop {
        let before = landing.len();
        landing.retain(|(name, dialer)| {
            if resolvable.contains(*dialer) {
                resolvable.insert((*name).to_owned());
                kept_landing.insert((*name).to_owned());
                false
            } else {
                true
            }
        });
        if landing.len() == before {
            break;
        }
    }
    for (name, dialer) in &landing {
        notes.omit(
            name,
            "socks5",
            format!("落地节点的前置代理「{dialer}」已不在订阅中"),
        );
    }

    // Nodes: in place by name, then the subscription's new nodes in its order.
    let mut used = vec![false; new_nodes.len()];
    let mut nodes: Vec<Value> = Vec::with_capacity(base_nodes.len().max(new_nodes.len()));
    let mut removed: HashSet<String> = HashSet::new();
    for old in base_nodes {
        let Some(name) = name_of(&old).map(str::to_owned) else {
            continue;
        };
        if let Some(&i) = new_index.get(&name) {
            used[i] = true;
            nodes.push(Value::Object(new_nodes[i].clone()));
        } else if kept_landing.contains(&name) {
            nodes.push(old);
        } else {
            removed.insert(name);
        }
    }
    let mut added: Vec<String> = Vec::new();
    for (i, node) in new_nodes.into_iter().enumerate() {
        if !used[i] {
            if let Some(name) = node.get("name").and_then(Value::as_str) {
                added.push(name.to_owned());
            }
            nodes.push(Value::Object(node));
        }
    }
    let final_nodes: HashSet<&str> = nodes.iter().filter_map(name_of).collect();

    // Groups.
    let added_regions: HashMap<&str, Option<&'static str>> =
        added.iter().map(|n| (n.as_str(), region_tag(n))).collect();
    let mut refilled: Vec<String> = Vec::new();
    let mut all_nodes_groups: Vec<String> = Vec::new();
    let mut emptied: Vec<String> = Vec::new();
    let mut first_group: Option<String> = None;
    if let Some(Value::Array(groups)) = doc.get_mut("groups") {
        for group in groups.iter_mut() {
            let Some(g) = group.as_object_mut() else {
                continue;
            };
            let gname = g
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if first_group.is_none() {
                first_group = Some(gname.clone());
            }
            let members: Vec<String> = g
                .get("proxies")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let mut seen_old = HashSet::new();
            for m in &members {
                if old_subscription.contains(m) {
                    seen_old.insert(m.as_str());
                }
            }
            let holds_all =
                !old_subscription.is_empty() && seen_old.len() == old_subscription.len();

            let mut kept: Vec<String> = Vec::with_capacity(members.len() + added.len());
            let mut after_last_node: Option<usize> = None;
            let mut first_removed_at: Option<usize> = None;
            let mut present: HashSet<&str> = HashSet::with_capacity(members.len());
            for m in &members {
                if removed.contains(m) {
                    first_removed_at.get_or_insert(kept.len());
                    continue;
                }
                if final_nodes.contains(m.as_str()) {
                    after_last_node = Some(kept.len() + 1);
                }
                present.insert(m.as_str());
                kept.push(m.clone());
            }
            if holds_all && !added.is_empty() {
                let at = after_last_node
                    .or(first_removed_at)
                    .unwrap_or(kept.len())
                    .min(kept.len());
                let insert: Vec<String> = added
                    .iter()
                    .filter(|n| !present.contains(n.as_str()))
                    .cloned()
                    .collect();
                kept.splice(at..at, insert);
                all_nodes_groups.push(gname.clone());
            } else if after_last_node.is_none()
                && let Some(at) = first_removed_at
                && let Some(tag) = single_region(&seen_old)
            {
                // Every node of a one-region group vanished (typically renamed by the airport):
                // refill it with the new nodes of that region rather than leaving it empty.
                let insert: Vec<String> = added
                    .iter()
                    .filter(|n| added_regions.get(n.as_str()).copied().flatten() == Some(tag))
                    .cloned()
                    .collect();
                if !insert.is_empty() {
                    refilled.push(gname.clone());
                    kept.splice(at..at, insert);
                }
            }
            if g.get("empty-fallback")
                .and_then(Value::as_str)
                .is_some_and(|fb| removed.contains(fb))
            {
                g.remove("empty-fallback");
            }
            if kept.is_empty() && !g.contains_key("empty-fallback") {
                emptied.push(gname.clone());
                g.insert("type".into(), "select".into());
                kept.push("REJECT".to_owned());
            }
            g.insert(
                "proxies".into(),
                Value::Array(kept.into_iter().map(Value::String).collect()),
            );
        }
    }

    // Rules: drop those whose target vanished; the final MATCH points at the main group.
    let mut dropped_rules = 0usize;
    let mut retargeted_final = None;
    if let Some(Value::Array(rules)) = doc.get_mut("rules") {
        let last = rules.len().saturating_sub(1);
        let fallback_target = all_nodes_groups
            .first()
            .cloned()
            .or_else(|| first_group.clone())
            .or_else(|| added.first().cloned())
            .unwrap_or_else(|| "DIRECT".to_owned());
        let mut out = Vec::with_capacity(rules.len());
        for (i, mut rule) in std::mem::take(rules).into_iter().enumerate() {
            let gone = rule
                .get("target")
                .and_then(Value::as_str)
                .is_some_and(|t| removed.contains(t));
            if !gone {
                out.push(rule);
            } else if i == last {
                retargeted_final = rule
                    .get("target")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                if let Some(obj) = rule.as_object_mut() {
                    obj.insert("target".into(), fallback_target.clone().into());
                }
                out.push(rule);
            } else {
                dropped_rules += 1;
            }
        }
        *rules = out;
    }

    // Report and metadata.
    if !removed.is_empty() {
        notes.warn(format!(
            "{} 个旧节点已不在订阅中，已从策略组移除",
            removed.len()
        ));
    }
    if !added.is_empty() {
        if all_nodes_groups.is_empty() {
            notes.warn(format!(
                "新增 {} 个节点；没有包含全部旧节点的策略组，新节点未自动加入任何策略组",
                added.len()
            ));
        } else {
            notes.warn(format!(
                "新增 {} 个节点，已加入包含全部节点的策略组：{}",
                added.len(),
                all_nodes_groups.join("、")
            ));
        }
    }
    if !refilled.is_empty() {
        notes.warn(format!(
            "{} 个地区策略组的旧节点已全部更名，已按地区补入新节点：{}",
            refilled.len(),
            refilled.join("、")
        ));
    }
    if !emptied.is_empty() {
        notes.warn(format!(
            "{} 个策略组的节点全部下线，已改为 REJECT（如「{}」）",
            emptied.len(),
            emptied[0]
        ));
    }
    if dropped_rules > 0 {
        for _ in 0..dropped_rules {
            notes.drop_rule("目标节点已下线");
        }
        notes.warn(format!("{dropped_rules} 条规则指向已下线的节点，已移除"));
    }
    if let Some(old) = retargeted_final {
        notes.warn(format!(
            "兜底规则原指向已下线的「{old}」，已改为指向主策略组"
        ));
    }
    doc.insert("nodes".into(), Value::Array(nodes));
    doc.insert("sourceSHA256".into(), sha.into());
    if let Some(Value::Object(zhidu)) = doc.get_mut("zhidu") {
        // Nodes now come from this subscription: list its omissions instead of 织渡's.
        let omitted: Vec<Value> = notes
            .omitted
            .iter()
            .take(MAX_LISTED_OMISSIONS)
            .filter_map(|o| {
                serde_json::to_value(ZhiduOmittedNode {
                    name: o.name.clone(),
                    kind: o.kind.clone(),
                    reason: Some(o.reason.clone()),
                })
                .ok()
            })
            .collect();
        if omitted.is_empty() {
            zhidu.remove("omittedNodes");
        } else {
            zhidu.insert("omittedNodes".into(), Value::Array(omitted));
        }
    }

    let bytes = serde_json::to_vec(&doc).map_err(|e| e.to_string())?;
    let report = ImportReport {
        mode: "merged".to_owned(),
        groups_in,
        rules_in,
        ..ImportReport::default()
    };
    Ok((bytes, report))
}
