//! HTTP framing and scratch retention on a single persistent `DoH` connection.
use super::*;
use crate::tls::test_tls_endpoints;
use tokio::net::TcpListener;

#[test]
fn doh_requests_replace_the_previous_body_and_format_ipv6_authority() {
    let req = DnsRequest::build_query("query.example", 1, 500).unwrap();
    let mut buf = Vec::new();
    encode_doh_request(&mut buf, &req, "2001:db8::1", 443, "/q", false).unwrap();
    assert!(buf.starts_with(b"POST /q HTTP/1.1\r\nHost: [2001:db8::1]\r\n"));
    let (head, body) = buf.split_at(buf.len() - req.raw.len());
    assert_eq!(body, req.raw);
    assert!(
        std::str::from_utf8(head)
            .unwrap()
            .contains(&format!("Content-Length: {}\r\n", req.raw.len()))
    );
    for (host, authority, path, sep) in [
        ("[::1]", "[::1]:444", "/q", '?'),
        ("2001:db8::2", "[2001:db8::2]:444", "/q?p=1", '&'),
        ("loop.test", "loop.test:444", "/q", '?'),
    ] {
        encode_doh_request(&mut buf, &req, host, 444, path, true).unwrap();
        let line = format!(
            "GET {path}{sep}dns={} HTTP/1.1\r\nHost: {authority}\r\n",
            base64url_nopad(&req.raw)
        );
        let request = std::str::from_utf8(&buf).unwrap();
        assert!(request.starts_with(&line));
        assert!(request.ends_with("\r\n\r\n"));
        assert!(!request.contains("Content-Length:"));
    }
}

#[test]
fn doh_only_reuses_a_complete_response_with_no_close_token() {
    for (connection, reuse) in [
        ("keep-alive", true),
        ("Keep-Alive, ClOsE", false),
        ("disclosed", true),
    ] {
        let packet = format!(
            "HTTP/1.1 200 OK\r\nCoNtent-Type:   Application/DNS-Message ; charset=binary\r\nContent-Length: 3\r\nConnection: {connection}\r\n\r\nabc"
        );
        for end in 0..packet.len() {
            assert!(
                decode_doh_http_body(&packet.as_bytes()[..end], false)
                    .unwrap()
                    .is_none()
            );
        }
        let (body, keep) = decode_doh_http_body(packet.as_bytes(), false)
            .unwrap()
            .unwrap();
        assert_eq!(body, b"abc");
        assert_eq!(keep, reuse);
    }
}

#[tokio::test]
async fn doh_large_and_small_replies_reuse_one_tls_stream_without_retaining_large_buffers() {
    const HOST: &str = "loop.test";
    let (tls, acceptor) = test_tls_endpoints();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let counts = [1_u16, 256, 3, 1];
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        socket.set_nodelay(true).unwrap();
        let mut stream = acceptor.accept(socket).await.unwrap();
        for count in counts {
            let head = encrypted_tests::http_head(&mut stream).await;
            let len: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .unwrap()
                .parse()
                .unwrap();
            let mut raw = vec![0; len];
            stream.read_exact(&mut raw).await.unwrap();
            let req = DnsRequest::parse_wire(&raw).unwrap();
            let body = req.build_address_response(
                (0..count).map(|j| IpAddr::V4(Ipv4Addr::new(192, 0, 2, j as u8))),
                120,
            );
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            for chunk in body.chunks(347) {
                stream.write_all(chunk).await.unwrap();
                stream.flush().await.unwrap();
            }
        }
    });
    let mut stream = connect_doh(&tls, HOST, address.port(), address.ip())
        .await
        .unwrap();
    for (id, count) in counts.into_iter().enumerate() {
        let req = DnsRequest::build_query(&format!("q{id}.example"), 1, id as u16).unwrap();
        let (body, next) = exchange_doh_http(
            stream,
            &req,
            HOST,
            address.port(),
            "/dns-query",
            false,
            DNS_IO_TIMEOUT,
        )
        .await
        .unwrap();
        assert_eq!(
            req.parse_address_answer(&body).unwrap().addresses.len(),
            usize::from(count)
        );
        stream = next.expect("a complete message stays reusable");
        assert_eq!(stream.buffer.len(), 0);
        assert!(stream.buffer.capacity() <= 2048);
    }
    server.await.unwrap();
}
