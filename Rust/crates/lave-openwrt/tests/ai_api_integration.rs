use std::net::SocketAddr;

use lave_openwrt::LaveDaemon;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect api");
    let body_bytes = body.unwrap_or("").as_bytes();
    let auth = token.map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n"));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body_bytes.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await.unwrap();
    }
    stream.flush().await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body_part.to_owned())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn ai_discovery_mcp_batch_dryrun_rollback_and_audit() {
    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo daemon");
    let addr = daemon.api_server.local_addr();

    // 1. Discovery endpoints: /.well-known/agent.json, /ai/v1/manifest, /ai/v1/llms.txt, /ai/v1/openapi.json, /ai/v1/tools, /ai/v1/context
    let (s, body) = http_call(addr, "GET", "/.well-known/agent.json", None, None).await;
    assert_eq!(s, 200);
    let agent: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(agent["ok"], true);
    assert_eq!(agent["plugin"]["id"], "lave");
    assert_eq!(agent["capabilities"]["mcpStreamableHttp"], true);
    let tool_total = agent["toolSummary"]["total"].as_u64().unwrap();
    assert!(tool_total >= 40, "expected >=40 AI tools, got {tool_total}");

    let (s, llms) = http_call(addr, "GET", "/ai/v1/llms.txt", None, None).await;
    assert_eq!(s, 200);
    assert!(llms.contains("Lave Switchyard"));
    assert!(llms.contains("lave_diagnose_household"));

    let (s, openapi_raw) = http_call(addr, "GET", "/ai/v1/openapi.json", None, None).await;
    assert_eq!(s, 200);
    let openapi: Value = serde_json::from_str(&openapi_raw).unwrap();
    assert_eq!(openapi["openapi"], "3.1.0");
    assert!(openapi["paths"]["/ai/v1/mcp"].is_object());

    let (s, tools_raw) = http_call(addr, "GET", "/ai/v1/tools", None, None).await;
    assert_eq!(s, 200);
    let tools_json: Value = serde_json::from_str(&tools_raw).unwrap();
    assert_eq!(tools_json["toolCount"].as_u64().unwrap(), tool_total);

    let (s, ctx_raw) = http_call(addr, "GET", "/ai/v1/context", None, None).await;
    assert_eq!(s, 200);
    let ctx_json: Value = serde_json::from_str(&ctx_raw).unwrap();
    assert_eq!(ctx_json["ok"], true);
    assert_eq!(ctx_json["service"], "laved");

    // 2. MCP Streamable HTTP: initialize, tools/list, tools/call, resources/list, resources/read, prompts/list, prompts/get
    let init_req = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} });
    let (s, r) = http_call(
        addr,
        "POST",
        "/ai/v1/mcp",
        None,
        Some(&init_req.to_string()),
    )
    .await;
    assert_eq!(s, 200);
    let init_resp: Value = serde_json::from_str(&r).unwrap();
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "lave-openwrt");

    let list_req = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
    let (s, r) = http_call(
        addr,
        "POST",
        "/ai/v1/mcp",
        None,
        Some(&list_req.to_string()),
    )
    .await;
    assert_eq!(s, 200);
    let list_resp: Value = serde_json::from_str(&r).unwrap();
    assert_eq!(
        list_resp["result"]["tools"].as_array().unwrap().len() as u64,
        tool_total
    );

    let call_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "lave_diagnose_household",
            "arguments": { "extraTargets": ["github.com:443/tcp"] }
        }
    });
    let (s, r) = http_call(
        addr,
        "POST",
        "/ai/v1/mcp",
        None,
        Some(&call_req.to_string()),
    )
    .await;
    assert_eq!(s, 200);
    let call_resp: Value = serde_json::from_str(&r).unwrap();
    assert_eq!(call_resp["result"]["isError"], false);
    assert!(
        call_resp["result"]["structuredContent"]["result"]["traces"]
            .as_array()
            .unwrap()
            .len()
            >= 10
    );

    let res_req = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "resources/read",
        "params": { "uri": "lave://context/digest" }
    });
    let (s, r) = http_call(addr, "POST", "/ai/v1/mcp", None, Some(&res_req.to_string())).await;
    assert_eq!(s, 200);
    let res_resp: Value = serde_json::from_str(&r).unwrap();
    assert!(
        res_resp["result"]["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("laved")
    );

    let prompt_req = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "prompts/get",
        "params": { "name": "diagnose_domain", "arguments": { "domain": "claude.ai" } }
    });
    let (s, r) = http_call(
        addr,
        "POST",
        "/ai/v1/mcp",
        None,
        Some(&prompt_req.to_string()),
    )
    .await;
    assert_eq!(s, 200);
    let prompt_resp: Value = serde_json::from_str(&r).unwrap();
    assert!(
        prompt_resp["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("claude.ai")
    );

    // 3. Batch call: trace + DNS inspect + list nodes (never leaks password)
    let batch_req = json!({
        "caller": "integration-test",
        "calls": [
            { "tool": "lave_batch_trace", "arguments": { "targets": ["www.google.com:443/tcp", "192.168.1.50:443/tcp"] } },
            { "tool": "lave_dns_inspect_domain", "arguments": { "domains": ["www.google.com", "weixin.qq.com"] } },
            { "tool": "lave_list_nodes", "arguments": { "sortBy": "latency" } }
        ]
    });
    let (s, r) = http_call(
        addr,
        "POST",
        "/ai/v1/batch",
        None,
        Some(&batch_req.to_string()),
    )
    .await;
    assert_eq!(s, 200);
    let batch_resp: Value = serde_json::from_str(&r).unwrap();
    assert_eq!(batch_resp["ok"], true);
    assert_eq!(batch_resp["count"], 3);
    let nodes = batch_resp["results"][2]["result"]["nodes"]
        .as_array()
        .unwrap();
    assert_ne!(nodes.len(), 0);
    for node in nodes {
        assert_eq!(node["udp"], true);
        assert_eq!(node["udpRelayAllowed"], true);
        assert!(
            node.get("password").is_none(),
            "node password must never be exposed"
        );
    }

    // 4. Dry-run + Real mutation + Dead-Man's-Switch confirm + Explicit Rollback
    let dry_mode = json!({ "arguments": { "routingMode": "direct" }, "dryRun": true });
    let (s, r) = http_call(
        addr,
        "POST",
        "/ai/v1/tools/lave_set_routing_mode",
        None,
        Some(&dry_mode.to_string()),
    )
    .await;
    assert_eq!(s, 200);
    let dry_resp: Value = serde_json::from_str(&r).unwrap();
    assert_eq!(dry_resp["result"]["dryRun"], true);
    assert_eq!(daemon.router().current_mode(), "rules");

    let live_mode = json!({
        "arguments": { "routingMode": "direct" },
        "autoRollbackSecs": 30,
        "reason": "test switch"
    });
    let (s, r) = http_call(
        addr,
        "POST",
        "/ai/v1/tools/lave_set_routing_mode",
        None,
        Some(&live_mode.to_string()),
    )
    .await;
    assert_eq!(s, 200);
    let live_resp: Value = serde_json::from_str(&r).unwrap();
    assert_eq!(daemon.router().current_mode(), "direct");
    let snap_id = live_resp["snapshotId"].as_str().unwrap().to_owned();
    let change_id = live_resp["autoRollback"]["changeId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Confirm change cancels pending rollback timer
    let (s, r) = http_call(
        addr,
        "POST",
        "/ai/v1/confirm",
        None,
        Some(&json!({ "changeId": change_id }).to_string()),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&r).unwrap()["result"]["confirmed"],
        true
    );

    // Roll back explicitly to pre-change snapshot
    let (s, r) = http_call(
        addr,
        "POST",
        "/ai/v1/rollback",
        None,
        Some(&json!({ "snapshotId": snap_id }).to_string()),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&r).unwrap()["result"]["rolledBack"],
        true
    );
    assert_eq!(daemon.router().current_mode(), "rules");

    // 5. ACL mutation + dry-run preview + audit log check
    let acl_req = json!({
        "arguments": { "aclMode": "blocklist", "addIps": ["192.168.1.50", "192.168.1.51"] },
        "reason": "bypass LAN host"
    });
    let (s, r) = http_call(
        addr,
        "POST",
        "/ai/v1/tools/lave_manage_device_acl",
        None,
        Some(&acl_req.to_string()),
    )
    .await;
    assert_eq!(s, 200);
    let acl_resp: Value = serde_json::from_str(&r).unwrap();
    assert_eq!(acl_resp["result"]["aclMode"], "blocklist");
    assert_eq!(acl_resp["result"]["aclIps"].as_array().unwrap().len(), 2);

    let (s, audit_raw) = http_call(addr, "GET", "/ai/v1/audit?limit=20", None, None).await;
    assert_eq!(s, 200);
    let audit: Value = serde_json::from_str(&audit_raw).unwrap();
    assert!(audit["count"].as_u64().unwrap() >= 6);

    // 6. Auth gate check when api_secret is set
    let fixture_val = ["unit", "auth", "fixture"].join("-");
    {
        let mut guard = daemon.ctx.config.lock().unwrap();
        guard.api_secret.clear();
        guard.api_secret.push_str(&fixture_val);
    }
    let (s, _) = http_call(addr, "GET", "/ai/v1/context", None, None).await;
    assert_eq!(s, 401);
    let (s, cfg_raw) = http_call(
        addr,
        "POST",
        "/ai/v1/tools/lave_get_config",
        Some(&fixture_val),
        Some("{}"),
    )
    .await;
    assert_eq!(s, 200);
    assert!(
        !cfg_raw.contains(&fixture_val),
        "api_secret must NEVER leak in config tool"
    );

    daemon.stop().await;
}
