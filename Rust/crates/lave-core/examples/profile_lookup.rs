//! Synthetic routing.json lookup benchmark. No DNS, sockets or result caching.
use std::collections::HashMap;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use lave_core::profile::{CompiledRoutingProfile, NetworkKind};
use serde_json::json;

fn main() {
    println!("cidrs\tcompile_us\tcase\tns_per_lookup\tchecksum");
    for n in [0usize, 64, 4096, 16384] {
        let mut rules: Vec<_> = (0..n)
            .map(|i| {
                let value = format!("10.{}.{}.0/24", i / 256, i % 256);
                json!({"target": "REJECT", "atoms": [{"kind":"IP-CIDR","value":value,"noResolve":true}]})
            })
            .collect();
        rules.push(json!({"target":"DIRECT","atoms":[]}));
        let input = serde_json::to_vec(&json!({
            "version":1, "sourceSHA256":"0".repeat(64), "providers":{}, "geo":{},
            "nodes":[], "groups":[], "rules":rules
        }))
        .unwrap();
        let start = Instant::now();
        let profile = CompiledRoutingProfile::from_json_bytes(&input).unwrap();
        let build = start.elapsed().as_micros();
        let empty = HashMap::new();
        let latencies = HashMap::new();
        for case in ["ip-miss", "ip-hit", "name"] {
            if case == "ip-hit" && n == 0 {
                continue;
            }
            let mut sum = 0usize;
            let rounds = 4096;
            let start = Instant::now();
            for i in 0..rounds {
                let route = if case == "name" {
                    profile.decide(
                        black_box("bench.example"),
                        443,
                        NetworkKind::Tcp,
                        None,
                        None,
                        None,
                        &empty,
                        &latencies,
                    )
                } else {
                    let ip = if case == "ip-hit" {
                        Ipv4Addr::from(0x0a00_0001 + u32::try_from((i * 137 % n) * 256).unwrap())
                    } else {
                        Ipv4Addr::from(0xc000_0200 + u32::try_from(i % 256).unwrap())
                    };
                    profile.decide_literal_ip(
                        IpAddr::V4(black_box(ip)),
                        443,
                        NetworkKind::Tcp,
                        &empty,
                    )
                }
                .unwrap();
                let idx = route.rule_index.unwrap();
                assert_eq!(idx, if case == "ip-hit" { i * 137 % n } else { n });
                sum += black_box(idx);
            }
            let nanos = start.elapsed().as_nanos() / rounds as u128;
            println!("{n}\t{build}\t{case}\t{nanos}\t{sum}");
        }
    }
}
