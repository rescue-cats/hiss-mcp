use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

use hiss_adapters::DockerAdapter;
use hiss_domain::{
    DockerScopeConfig, DomainError, LogSource, LogSourceId, QueryWindow, RawLineSink, RawLogLine,
    StreamKind,
};

struct RecordingSink {
    lines: Mutex<Vec<RawLogLine>>,
}

impl RecordingSink {
    fn new() -> Self {
        Self {
            lines: Mutex::new(Vec::new()),
        }
    }

    fn snapshot(&self) -> Vec<RawLogLine> {
        self.lines.lock().unwrap().clone()
    }
}

impl RawLineSink for RecordingSink {
    fn push(&self, line: RawLogLine) {
        self.lines.lock().unwrap().push(line);
    }
}

fn docker_frame(stream_code: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&[stream_code, 0, 0, 0]);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn spawn_mock_docker_daemon(socket_path: &Path) -> tokio::task::JoinHandle<()> {
    let listener = UnixListener::bind(socket_path).expect("bind mock docker unix socket");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");

                if path == "/_ping" {
                    let _ = write_http_response(&mut stream, "200 OK", "text/plain", b"OK").await;
                } else if path.starts_with("/containers/json") {
                    let body = serde_json::json!([
                        {
                            "Id": "aaa111222333",
                            "Names": ["/shop-api"],
                            "State": "running",
                            "Status": "Up 10 minutes",
                            "Labels": {
                                "com.docker.compose.project": "shop",
                                "com.docker.compose.service": "api"
                            }
                        },
                        {
                            "Id": "bbb444555666",
                            "Names": ["/shop-worker"],
                            "State": "restarting",
                            "Status": "Restarting (137) 4 seconds ago (OOM)",
                            "Labels": {
                                "com.docker.compose.project": "shop",
                                "com.docker.compose.service": "worker"
                            }
                        },
                        {
                            "Id": "ccc777888999",
                            "Names": ["/vault-secrets"],
                            "State": "running",
                            "Status": "Up 2 hours",
                            "Labels": {}
                        }
                    ])
                    .to_string();
                    let _ = write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        body.as_bytes(),
                    )
                    .await;
                } else if path == "/containers/shop-api/json"
                    || path == "/containers/aaa111222333/json"
                {
                    let body = serde_json::json!({
                        "Id": "aaa111222333",
                        "Name": "/shop-api",
                        "RestartCount": 0,
                        "State": { "Status": "running", "OOMKilled": false, "ExitCode": 0, "Error": "" },
                        "Config": {
                            "Tty": false,
                            "Labels": { "com.docker.compose.project": "shop" }
                        }
                    })
                    .to_string();
                    let _ = write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        body.as_bytes(),
                    )
                    .await;
                } else if path == "/containers/shop-worker/json"
                    || path == "/containers/bbb444555666/json"
                {
                    let body = serde_json::json!({
                        "Id": "bbb444555666",
                        "Name": "/shop-worker",
                        "RestartCount": 3,
                        "State": { "Status": "exited", "OOMKilled": true, "ExitCode": 137, "Error": "out of memory" },
                        "Config": {
                            "Tty": false,
                            "Labels": { "com.docker.compose.project": "shop" }
                        }
                    })
                    .to_string();
                    let _ = write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        body.as_bytes(),
                    )
                    .await;
                } else if path == "/containers/vault-secrets/json" {
                    let body = serde_json::json!({
                        "Id": "ccc777888999",
                        "Name": "/vault-secrets",
                        "RestartCount": 0,
                        "State": { "Status": "running", "OOMKilled": false, "ExitCode": 0, "Error": "" },
                        "Config": { "Tty": false, "Labels": {} }
                    })
                    .to_string();
                    let _ = write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        body.as_bytes(),
                    )
                    .await;
                } else if path.starts_with("/containers/aaa111222333/logs")
                    && path.contains("follow=1")
                {
                    let header = "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.raw-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                    if stream.write_all(header.as_bytes()).await.is_err() {
                        return;
                    }
                    for line in [
                        "2026-12-27T12:00:01Z INFO live event 1\n",
                        "2026-12-27T12:00:02Z ERROR live event 2\n",
                    ] {
                        let frame = docker_frame(1, line.as_bytes());
                        let chunk_hdr = format!("{:x}\r\n", frame.len());
                        if stream.write_all(chunk_hdr.as_bytes()).await.is_err()
                            || stream.write_all(&frame).await.is_err()
                            || stream.write_all(b"\r\n").await.is_err()
                        {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    // Keep stream open briefly until watch_source cancels.
                    tokio::time::sleep(Duration::from_secs(2)).await;
                } else if path.starts_with("/containers/aaa111222333/logs") {
                    let mut payload = Vec::new();
                    payload.extend(docker_frame(
                        1,
                        b"2026-12-27T12:00:00Z INFO request started trace_id=tr-shop-42\n",
                    ));
                    payload.extend(docker_frame(
                        2,
                        b"2026-12-27T12:00:01Z WARN upstream slow trace_id=tr-shop-42\n",
                    ));
                    let _ = write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/vnd.docker.raw-stream",
                        &payload,
                    )
                    .await;
                } else if path.starts_with("/containers/bbb444555666/logs")
                    && path.contains("follow=1")
                {
                    let header = "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.raw-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                    if stream.write_all(header.as_bytes()).await.is_err() {
                        return;
                    }
                    let line = "2026-12-27T12:00:03Z WARN live worker event\n";
                    let frame = docker_frame(2, line.as_bytes());
                    let chunk_hdr = format!("{:x}\r\n", frame.len());
                    if stream.write_all(chunk_hdr.as_bytes()).await.is_err()
                        || stream.write_all(&frame).await.is_err()
                        || stream.write_all(b"\r\n").await.is_err()
                    {
                        return;
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                } else if path.starts_with("/containers/bbb444555666/logs") {
                    let mut payload = Vec::new();
                    payload.extend(docker_frame(
                        2,
                        b"2026-12-27T12:00:02Z ERROR worker killed by OOM trace_id=tr-shop-42\n",
                    ));
                    let _ = write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/vnd.docker.raw-stream",
                        &payload,
                    )
                    .await;
                } else {
                    let _ = write_http_response(
                        &mut stream,
                        "404 Not Found",
                        "application/json",
                        br#"{"message":"not found"}"#,
                    )
                    .await;
                }
            });
        }
    })
}

async fn write_http_response(
    stream: &mut tokio::net::UnixStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

#[tokio::test]
async fn docker_lists_compose_groups_enforces_denylist_and_pings() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    let server = spawn_mock_docker_daemon(&sock);

    let adapter = DockerAdapter::from_config(&DockerScopeConfig {
        socket_path: Some(sock.display().to_string()),
        deny_containers: vec!["vault-*".to_owned()],
        ..DockerScopeConfig::default()
    })
    .unwrap();

    let ping = adapter.health_check().await.unwrap();
    assert!(ping.contains("ping=OK"));

    let sources = adapter.list_sources().await.unwrap();
    let ids: Vec<String> = sources.iter().map(|s| s.id.to_string()).collect();
    assert!(ids.contains(&"docker:shop-api".to_owned()));
    assert!(ids.contains(&"docker:shop-worker".to_owned()));
    assert!(ids.contains(&"compose:shop".to_owned()));
    assert!(!ids.contains(&"docker:vault-secrets".to_owned()));

    // Direct fetch against denied container must return AccessDenied.
    let denied = adapter
        .fetch(
            &LogSourceId::docker("vault-secrets").unwrap(),
            &QueryWindow::default(),
        )
        .await;
    assert!(matches!(denied, Err(DomainError::AccessDenied { .. })));

    server.abort();
}

#[tokio::test]
async fn docker_fetches_compose_group_decodes_multiplexed_streams_and_lifecycle_health() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    let server = spawn_mock_docker_daemon(&sock);

    let adapter = DockerAdapter::from_config(&DockerScopeConfig {
        socket_path: Some(sock.display().to_string()),
        ..DockerScopeConfig::default()
    })
    .unwrap();

    let fetched = adapter
        .fetch(
            &LogSourceId::compose("shop").unwrap(),
            &QueryWindow::default(),
        )
        .await
        .unwrap();

    assert_eq!(fetched.len(), 2);
    let by_source: BTreeMap<String, _> = fetched
        .into_iter()
        .map(|f| (f.source.to_string(), f))
        .collect();

    let api = &by_source["docker:shop-api"];
    assert_eq!(api.lines.len(), 2);
    assert_eq!(api.lines[0].stream, StreamKind::Stdout);
    assert_eq!(api.lines[1].stream, StreamKind::Stderr);
    assert!(!api.health.as_ref().unwrap().has_lifecycle_fault());

    let worker = &by_source["docker:shop-worker"];
    assert_eq!(worker.lines.len(), 1);
    let health = worker.health.as_ref().unwrap();
    assert!(health.oom_killed);
    assert_eq!(health.restart_count, 3);
    assert_eq!(health.exit_code, Some(137));
    assert!(health.has_lifecycle_fault());

    server.abort();
}

#[tokio::test]
async fn docker_watch_source_streams_live_frames_and_stops_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    let server = spawn_mock_docker_daemon(&sock);

    let adapter = DockerAdapter::from_config(&DockerScopeConfig {
        socket_path: Some(sock.display().to_string()),
        ..DockerScopeConfig::default()
    })
    .unwrap();

    let sink = Arc::new(RecordingSink::new());
    let guard = adapter
        .start_watch(&LogSourceId::docker("shop-api").unwrap(), sink.clone())
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(120)).await;
    let captured = sink.snapshot();
    assert_eq!(captured.len(), 2);
    assert!(captured[0].raw.contains("live event 1"));
    assert!(captured[1].raw.contains("live event 2"));

    guard.stop();
    server.abort();
}

#[tokio::test]
async fn docker_watch_compose_fans_out_to_all_members_with_per_container_attribution() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    let server = spawn_mock_docker_daemon(&sock);

    let adapter = DockerAdapter::from_config(&DockerScopeConfig {
        socket_path: Some(sock.display().to_string()),
        ..DockerScopeConfig::default()
    })
    .unwrap();

    let sink = Arc::new(RecordingSink::new());
    let guard = adapter
        .start_watch(&LogSourceId::compose("shop").unwrap(), sink.clone())
        .await
        .unwrap();
    assert_eq!(guard.active_streams(), 2);

    tokio::time::sleep(Duration::from_millis(140)).await;
    let captured = sink.snapshot();
    assert!(
        captured
            .iter()
            .any(|l| l.source.to_string() == "docker:shop-api" && l.raw.contains("live event 1"))
    );
    assert!(captured.iter().any(
        |l| l.source.to_string() == "docker:shop-worker" && l.raw.contains("live worker event")
    ));

    guard.stop();
    assert_eq!(guard.active_streams(), 0);
    server.abort();
}
