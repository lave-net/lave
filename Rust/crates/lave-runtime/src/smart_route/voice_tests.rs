//! Routing affinity should follow the conversation, not a shared relay provider.
use super::*;
use crate::waterfall::DownlinkSampler;

const VOICE: &str = "chatgpt.livekit.cloud";

#[test]
fn only_dedicated_livekit_names_are_ai_traffic() {
    for (host, expected) in [
        (VOICE, true),
        ("Relay.ChatGPT.LiveKit.Cloud.", true),
        ("  us-east.turn.chatgpt.livekit.cloud  ", true),
        ("mychatgpt.livekit.cloud", false),
        ("turn..chatgpt.livekit.cloud", false),
        ("chatgpt.livekit.cloud..", false),
        ("chatgpt.livekit.cloud.example", false),
        ("livekit.cloud", false),
        ("turn.livekit.cloud", false),
        ("test-chatgpt.livekit.cloud", false),
        ("host.livekit.cloud", false),
        ("openai.livekit.cloud", false),
    ] {
        let site = site_key(host);
        assert_eq!(is_ai_domain(host, &site), expected, "{host}");
        assert_eq!(
            classify_dest(host, &site) == DestClass::Ai,
            expected,
            "{host}"
        );
        assert_eq!(
            DownlinkSampler::for_host(host).is_some(),
            expected,
            "{host}"
        );
    }
    assert_eq!(extract_etld_plus_1(VOICE), "livekit.cloud");
}

struct Fixture {
    start: Instant,
    engine: SmartRouteEngine,
    nodes: Vec<String>,
}

impl Fixture {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            engine: SmartRouteEngine::new_with_seed(27),
            nodes: vec!["first".into(), "second".into()],
        }
    }

    fn pick(&self, group: &str, host: &str, client: u8, elapsed: u64) -> SmartDecision {
        self.engine
            .select_node_at(
                group,
                &self.nodes,
                &HashMap::new(),
                Some(IpAddr::from([192, 0, 2, client])),
                host,
                false,
                self.start + Duration::from_secs(elapsed),
                1000 + elapsed,
                8,
            )
            .unwrap()
    }

    fn prefer(&self, winner: &str, success: bool) {
        for _ in 0..12 {
            for name in &self.nodes {
                let better = name == winner;
                self.engine.observe_flow_at(
                    name,
                    Some(if better { 18.0 } else { 380.0 }),
                    512,
                    0.1,
                    better || success,
                    1000,
                    8,
                );
            }
        }
    }
}

#[test]
fn media_and_dialog_pin_together_in_either_order_without_extending_expiry() {
    for (initial, next) in [
        ("ws.chatgpt.com", "us.chatgpt.livekit.cloud"),
        (VOICE, "chatgpt.com"),
    ] {
        let f = Fixture::new();
        f.prefer("first", true);
        let start = f.pick("Auto", initial, 1, 0);
        assert_eq!(start.node, "first");
        assert!(!start.explored && !start.offloaded && start.sticky_pin);
        f.prefer("second", true);
        let other = f.pick("Auto", next, 2, 2);
        assert_eq!(other.node, "second");
        let last = f.pick("Auto", next, 1, 599);
        assert_eq!(last.node, "first");
        assert_eq!(last.reason, "sticky_no_explore");
        assert_eq!(f.pick("Auto", initial, 1, 600).node, "second");
    }
}

#[test]
fn shared_provider_and_other_policy_groups_do_not_replace_a_chat_pin() {
    let f = Fixture::new();
    f.prefer("first", true);
    assert_eq!(f.pick("Auto", "chatgpt.com", 1, 0).node, "first");
    f.prefer("second", true);
    let other = f.pick("Work", "chatgpt.com", 1, 2);
    assert_eq!(other.node, "second");
    // Force a normal sticky decision on the unrelated relay. An exploratory
    // choice would not create a pin and would leave this collision untested.
    let shared = f
        .engine
        .select_node_at(
            "Auto",
            &f.nodes,
            &HashMap::new(),
            Some(IpAddr::from([192, 0, 2, 1])),
            "turn.livekit.cloud",
            true,
            f.start + Duration::from_secs(3),
            1003,
            8,
        )
        .unwrap();
    assert_eq!(shared.node, "second");
    assert_eq!(shared.reason, "no_explore_incumbent");
    let next = f.pick("Auto", "ws.chatgpt.com", 1, 4);
    assert_eq!(next.node, "first");
    assert_eq!(f.pick("Work", VOICE, 1, 5).node, "second");
    let relay = f.pick("Auto", VOICE, 1, 6);
    assert_eq!(relay.node, "first");
    assert_eq!(relay.reason, "sticky_no_explore");
    assert_eq!(f.engine.snapshot(true, &f.nodes).sticky_entries, 3);
}

#[test]
fn voice_does_not_revive_an_unhealthy_or_removed_dialog_exit() {
    for removed in [false, true] {
        let mut f = Fixture::new();
        f.prefer("first", true);
        assert_eq!(f.pick("Auto", "chatgpt.com", 1, 0).node, "first");
        if removed {
            f.nodes.remove(0);
        } else {
            f.prefer("second", false);
        }
        let next = f.pick("Auto", VOICE, 1, 1);
        assert_eq!(next.node, "second");
        assert!(!next.explored && !next.offloaded && next.sticky_pin);
        assert_eq!(next.reason, "no_explore_incumbent");
    }
}

#[test]
fn chatgpt_app_and_openai_family_domains_share_single_pin_without_touching_claude() {
    let f = Fixture::new();
    f.prefer("first", true);
    let initial = f.pick("Auto", "chatgpt.com", 1, 0);
    assert_eq!(initial.node, "first");

    // Flip group preference while client 1's pin is active.
    f.prefer("second", true);
    for host in [
        "ws.chatgpt.com",
        "ios.chat.openai.com",
        "api.openai.com",
        "auth.openai.com",
        "sentinel.openai.com",
        "files.oaiusercontent.com",
        "cdn.oaistatic.com",
        "us-east.chatgpt.livekit.cloud",
    ] {
        let decision = f.pick("Auto", host, 1, 30);
        assert_eq!(
            decision.node, "first",
            "{host} must stay pinned to client 1's active ChatGPT exit"
        );
        assert_eq!(decision.reason, "sticky_no_explore", "{host}");
    }

    // Other AI providers and other LiveKit tenants remain completely independent.
    assert_eq!(f.pick("Auto", "claude.ai", 1, 31).node, "second");
    assert_eq!(f.pick("Auto", "turn.livekit.cloud", 1, 32).node, "second");
    // Another LAN client gets the new healthy incumbent without overriding client 1.
    assert_eq!(f.pick("Auto", "ios.chat.openai.com", 2, 33).node, "second");
    assert_eq!(
        f.pick("Auto", "files.oaiusercontent.com", 1, 34).node,
        "first"
    );
}
