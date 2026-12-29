use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;

use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use hiss_adapters::{CompositeLogSource, DockerAdapter, LocalFileAdapter};
use hiss_domain::{AppConfig, ContainerRuntime, LogSource, LogSourceId};
use hiss_engine::HissService;
use hiss_mcp::transport::{ensure_loopback_bind, serve_http_on_listener};

fn build_test_service(dir: &std::path::Path) -> Arc<HissService> {
    let cfg = AppConfig::default();
    let docker: Arc<dyn ContainerRuntime> =
        Arc::new(DockerAdapter::from_config(&cfg.docker).unwrap());
    let files = Arc::new(LocalFileAdapter::from_config(dir.to_path_buf(), &cfg.files).unwrap());
    let composite: Arc<dyn LogSource> = Arc::new(CompositeLogSource::new(vec![docker], files));
    Arc::new(HissService::with_defaults_in_dir(composite, cfg, dir.to_path_buf()).unwrap())
}

async fn send_http_request(
    addr: SocketAddr,
    host_header: Option<&str>,
    origin_header: Option<&str>,
    body: &str,
) -> (StatusCode, String) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(host) = host_header {
        builder = builder.header(header::HOST, host);
    }
    if let Some(origin) = origin_header {
        builder = builder.header(header::ORIGIN, origin);
    }

    let req = builder
        .body(Full::new(Bytes::from(body.to_owned())))
        .unwrap();
    let res = sender.send_request(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[test]
fn rejects_non_loopback_bind_addresses() {
    let wild: SocketAddr = "0.0.0.0:8787".parse().unwrap();
    let err = ensure_loopback_bind(wild).unwrap_err();
    assert!(
        err.to_string().contains("loopback-only"),
        "unexpected error: {err}"
    );

    let lan: SocketAddr = "10.0.0.5:8787".parse().unwrap();
    assert!(ensure_loopback_bind(lan).is_err());
}

#[tokio::test]
async fn streamable_http_enforces_host_origin_serves_mcp_and_cleans_up_watches_on_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("app.log"),
        "2026-12-28T10:00:00Z ERROR checkout failed trace_id=tr-http-1\n",
    )
    .unwrap();

    let service = build_test_service(dir.path());
    let watched_src = LogSourceId::file("app.log").unwrap();
    let watch_status = service.watch_source(watched_src).await.unwrap();
    assert!(watch_status.active);
    assert_eq!(service.active_watches().len(), 1);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();

    let server_service = service.clone();
    let server_task = tokio::spawn(async move {
        serve_http_on_listener(server_service, listener, async move {
            let _ = rx.await;
        })
        .await
    });

    let init_payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "hiss-http-test", "version": "1.0.0" }
        }
    })
    .to_string();

    let loopback_host = format!("127.0.0.1:{}", addr.port());

    // 1. Non-loopback Host header rejected (DNS-rebinding defense).
    let (status, _) =
        send_http_request(addr, Some("attacker.example:8787"), None, &init_payload).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 2. Cross-origin browser request rejected.
    let (status, _) = send_http_request(
        addr,
        Some(&loopback_host),
        Some("https://evil.example"),
        &init_payload,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 3. `Origin: null` rejected.
    let (status, _) =
        send_http_request(addr, Some(&loopback_host), Some("null"), &init_payload).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 4. Absent Origin (CLI/native MCP client) succeeds on /mcp.
    let (status, body) = send_http_request(addr, Some(&loopback_host), None, &init_payload).await;
    assert_eq!(status, StatusCode::OK, "unexpected response body: {body}");
    assert!(
        body.contains("hiss-mcp") && body.contains("protocolVersion"),
        "expected MCP initialize payload, got: {body}"
    );

    // 5. Loopback Origin (e.g. MCP Inspector on localhost) succeeds on /mcp.
    let (status, body) = send_http_request(
        addr,
        Some(&loopback_host),
        Some("http://localhost:5173"),
        &init_payload,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "unexpected response body: {body}");
    assert!(body.contains("hiss-mcp"));

    // 6. Graceful shutdown stops server cleanly and tears down active watch subscriptions.
    let _ = tx.send(());
    server_task.await.unwrap().unwrap();
    assert_eq!(
        service.active_watches().len(),
        0,
        "graceful shutdown must stop all active watches"
    );
}
