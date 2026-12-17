//! Xray routing rules only. Outbound tags are Lave policy names.
//! Reuse the JSON emitter for indexing large destination lists, but keep
//! domain and address groups separate because Xray requires both to hold.
use serde_json::{Map, Value};

use super::{JsonMap, JsonRuleSink, convert_port_list, or_group, singbox_rule_expr};

pub(super) fn skip_dns(routing: &Value) -> Result<bool, &'static str> {
    if routing.get("script").is_some_and(|v| v != "") {
        return Err("xray:script");
    }
    match routing.get("domainStrategy") {
        None => Ok(true),
        Some(v) if v == "AsIs" => Ok(true),
        Some(v) if v == "IPOnDemand" => Ok(false),
        _ => Err("xray:domainStrategy"),
    }
}

pub(super) fn predicate(obj: &JsonMap, sink: &mut JsonRuleSink<'_, '_>) -> Result<String, String> {
    let mut groups = Vec::new();
    if obj.contains_key("source") && obj.contains_key("sourceIP") {
        return Err("sourceIP".into());
    }
    for (key, value) in obj {
        match key.as_str() {
            "type" if value == "field" => {}
            "outboundTag" | "ruleTag" => {}
            "domain" => {
                let mut fields = Map::new();
                for raw in value.as_array().filter(|v| !v.is_empty()).ok_or(key)? {
                    let raw = raw.as_str().ok_or(key)?;
                    let (field, name) = match raw.split_once(':') {
                        Some(("domain", name)) if !name.starts_with('.') => ("domain_suffix", name),
                        Some(("full", name)) => ("domain", name),
                        Some(("keyword", name)) => ("domain_keyword", name),
                        None => ("domain_keyword", raw),
                        _ => return Err("xray-domain".into()),
                    };
                    if name.is_empty() {
                        return Err(key.clone());
                    }
                    if let Value::Array(items) = fields
                        .entry(field)
                        .or_insert_with(|| Value::Array(Vec::new()))
                    {
                        items.push(Value::String(name.into()));
                    }
                }
                groups.push(singbox_rule_expr(&fields, sink)?);
            }
            "ip" | "source" | "sourceIP" => {
                let field = if key == "ip" {
                    "ip_cidr"
                } else {
                    "source_ip_cidr"
                };
                let mut fields = Map::new();
                fields.insert(field.into(), value.clone());
                groups.push(singbox_rule_expr(&fields, sink)?);
            }
            "port" | "sourcePort" => {
                let name = if key == "port" { "port" } else { "src_port" };
                let list = match value {
                    Value::Number(n) => n.to_string(),
                    Value::String(s) => s.replace(',', "/"),
                    _ => return Err(key.clone()),
                };
                groups.push(convert_port_list(&list, name).ok_or(key)?);
            }
            "network" => {
                let nets: Result<Vec<_>, _> = value
                    .as_str()
                    .ok_or(key)?
                    .split(',')
                    .map(|s| match s.trim() {
                        "tcp" => Ok("tcp".to_owned()),
                        "udp" => Ok("udp".to_owned()),
                        _ => Err(key.clone()),
                    })
                    .collect();
                groups.push(or_group(nets?).ok_or(key)?);
            }
            _ => return Err(format!("xray:{key}")),
        }
    }
    if groups.is_empty() {
        return Err("empty-rule".into());
    }
    Ok(groups.join(" && "))
}
