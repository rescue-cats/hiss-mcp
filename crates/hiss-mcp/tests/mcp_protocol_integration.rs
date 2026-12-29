use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, TimeDelta, Utc};
use rmcp::ServiceExt;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use hiss_domain::{
    AppConfig, BoxFuture, DomainError, FetchResult, LogSource, LogSourceId, QueryWindow,
    RawLineSink, RawLogLine, SourceDescriptor, SourceHealth, StreamKind, WatchGuard,
};
use hiss_engine::HissService;
use hiss_mcp::server::HissMcpServer;

struct FlagGuard(Arc<AtomicBool>);

impl WatchGuard for FlagGuard {
    fn stop(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

struct FixtureLogSource {
    descriptors: Vec<SourceDescriptor>,
    fetches: BTreeMap<LogSourceId, FetchResult>,
    watch_sinks: Mutex<BTreeMap<LogSourceId, Arc<dyn RawLineSink>>>,
    watch_stopped: Arc<AtomicBool>,
}

impl FixtureLogSource {
    fn build_incident_fixture() -> Arc<Self> {
        let t0 = DateTime::parse_from_rfc3339("2026-12-27T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let api = LogSourceId::docker("api").unwrap();
        let worker = LogSourceId::docker("worker").unwrap();
        let db = LogSourceId::file("tmp/db.log").unwrap();

        let descriptors = vec![
            SourceDescriptor {
                id: api.clone(),
                display_name: "api".to_owned(),
                group: Some("shop".to_owned()),
                labels: BTreeMap::new(),
                health: SourceHealth {
                    status: "running".to_owned(),
                    ..SourceHealth::default()
                },
            },
            SourceDescriptor {
                id: worker.clone(),
                display_name: "worker".to_owned(),
                group: Some("shop".to_owned()),
                labels: BTreeMap::new(),
                health: SourceHealth {
                    status: "exited".to_owned(),
                    restart_count: 2,
                    oom_killed: true,
                    exit_code: Some(137),
                    fault_summary: Some("container was OOMKilled".to_owned()),
                },
            },
            SourceDescriptor {
                id: db.clone(),
                display_name: "tmp/db.log".to_owned(),
                group: Some("local_files".to_owned()),
                labels: BTreeMap::new(),
                health: SourceHealth {
                    status: "file".to_owned(),
                    ..SourceHealth::default()
                },
            },
        ];

        // Build quiet baseline + sudden error burst + 3 identical Rust panics + cross-source trace + secrets + noise.
        let mut api_lines = Vec::new();
        for bucket in 0..6 {
            let ts = t0 + TimeDelta::seconds(bucket * 10);
            api_lines.push(RawLogLine {
                source: api.clone(),
                stream: StreamKind::Stdout,
                timestamp: Some(ts),
                raw: "GET /healthz 200 OK".to_owned(),
                metadata: BTreeMap::new(),
            });
            api_lines.push(RawLogLine {
                source: api.clone(),
                stream: StreamKind::Stdout,
                timestamp: Some(ts + TimeDelta::seconds(1)),
                raw: format!(
                    r#"{{"level":"INFO","message":"served catalog page","region":"us-east","request_n":{bucket}}}"#
                ),
                metadata: BTreeMap::new(),
            });
        }

        // Cross-source trace hop 1 (api)
        api_lines.push(RawLogLine {
            source: api.clone(),
            stream: StreamKind::Stdout,
            timestamp: Some(t0 + TimeDelta::seconds(60)),
            raw: r#"{"level":"INFO","message":"checkout initiated","trace_id":"tr-checkout-777","tenant":"acme","password":"supersecretpassword"}"#.to_owned(),
            metadata: BTreeMap::new(),
        });

        // Sudden burst of 5 errors in bucket 6 (triggers RateBurst anomaly)
        for burst_i in 0..5 {
            api_lines.push(RawLogLine {
                source: api.clone(),
                stream: StreamKind::Stderr,
                timestamp: Some(t0 + TimeDelta::seconds(61 + burst_i)),
                raw: format!(
                    r#"{{"level":"ERROR","message":"upstream timeout for order {burst_i} auth=Bearer secretbearer99887766","tenant":"tenant-{burst_i}"}}"#
                ),
                metadata: BTreeMap::new(),
            });
        }

        // Worker: 3 identical Rust panics with different tenant IDs & secret URL + hop 2 of trace
        let mut worker_lines = vec![RawLogLine {
            source: worker.clone(),
            stream: StreamKind::Stdout,
            timestamp: Some(t0 + TimeDelta::seconds(60) + TimeDelta::milliseconds(150)),
            raw: r#"level=warn msg="retrying payment gateway" trace_id=tr-checkout-777 gateway=stripe"#.to_owned(),
            metadata: BTreeMap::new(),
        }];
        for n in 0..3 {
            let ts = t0 + TimeDelta::seconds(62 + n);
            let mut meta = BTreeMap::new();
            meta.insert("tenant".to_owned(), format!("t-{n}"));
            meta.insert("trace_id".to_owned(), "tr-checkout-777".to_owned());
            for line in [
                format!("thread 'worker-{n}' panicked at crates/checkout/src/pay.rs:77:12:"),
                "failed db connect postgres://svc:hunter2pass@db:5432/shop jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig1234567890".to_owned(),
                "stack backtrace:".to_owned(),
                "   0: rust_begin_unwind".to_owned(),
                "             at /rustc/abcdef/library/std/src/panicking.rs:665:5".to_owned(),
                "   1: checkout::pay::charge_card".to_owned(),
                "             at ./crates/checkout/src/pay.rs:77:12".to_owned(),
            ] {
                worker_lines.push(RawLogLine {
                    source: worker.clone(),
                    stream: StreamKind::Stderr,
                    timestamp: Some(ts),
                    raw: line,
                    metadata: meta.clone(),
                });
            }
        }

        // Project-scoped DB log file: hop 3 of trace
        let db_lines = vec![RawLogLine {
            source: db.clone(),
            stream: StreamKind::File,
            timestamp: Some(t0 + TimeDelta::seconds(60) + TimeDelta::milliseconds(400)),
            raw: "ERROR deadlock detected on orders table trace_id=tr-checkout-777".to_owned(),
            metadata: BTreeMap::new(),
        }];

        let mut fetches = BTreeMap::new();
        fetches.insert(
            api.clone(),
            FetchResult {
                source: api,
                lines: api_lines,
                truncated_lines: false,
                truncated_bytes: false,
                health: Some(descriptors[0].health.clone()),
            },
        );
        fetches.insert(
            worker.clone(),
            FetchResult {
                source: worker,
                lines: worker_lines,
                truncated_lines: false,
                truncated_bytes: false,
                health: Some(descriptors[1].health.clone()),
            },
        );
        fetches.insert(
            db.clone(),
            FetchResult {
                source: db,
                lines: db_lines,
                truncated_lines: false,
                truncated_bytes: false,
                health: Some(descriptors[2].health.clone()),
            },
        );

        Arc::new(Self {
            descriptors,
            fetches,
            watch_sinks: Mutex::new(BTreeMap::new()),
            watch_stopped: Arc::new(AtomicBool::new(false)),
        })
    }

    fn push_live_line(&self, source: &LogSourceId, raw: &str) {
        let sinks = self.watch_sinks.lock().unwrap();
        if let Some(sink) = sinks.get(source) {
            sink.push(RawLogLine {
                source: source.clone(),
                stream: StreamKind::Stdout,
                timestamp: Some(Utc::now()),
                raw: raw.to_owned(),
                metadata: BTreeMap::new(),
            });
        }
    }
}

impl LogSource for FixtureLogSource {
    fn list_sources(&self) -> BoxFuture<'_, Result<Vec<SourceDescriptor>, DomainError>> {
        let list = self.descriptors.clone();
        Box::pin(async move { Ok(list) })
    }

    fn fetch(
        &self,
        source: &LogSourceId,
        _window: &QueryWindow,
    ) -> BoxFuture<'_, Result<Vec<FetchResult>, DomainError>> {
        let found = self.fetches.get(source).cloned();
        let src_str = source.to_string();
        Box::pin(async move {
            found
                .map(|r| vec![r])
                .ok_or(DomainError::SourceNotFound(src_str))
        })
    }

    fn start_watch(
        &self,
        source: &LogSourceId,
        sink: Arc<dyn RawLineSink>,
    ) -> BoxFuture<'_, Result<Box<dyn WatchGuard>, DomainError>> {
        self.watch_sinks
            .lock()
            .unwrap()
            .insert(source.clone(), sink);
        let flag = self.watch_stopped.clone();
        Box::pin(async move { Ok(Box::new(FlagGuard(flag)) as Box<dyn WatchGuard>) })
    }
}

struct McpTestClient {
    writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    reader: BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
    next_id: u64,
    _server_task: tokio::task::JoinHandle<()>,
}

impl McpTestClient {
    async fn spawn(source: Arc<dyn LogSource>) -> Self {
        let service = Arc::new(HissService::with_defaults(source, AppConfig::default()).unwrap());
        let server = HissMcpServer::new(service);

        let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
        let (server_read, server_write) = tokio::io::split(server_stream);
        let (client_read, client_write) = tokio::io::split(client_stream);

        let server_task = tokio::spawn(async move {
            if let Ok(running) = server.serve((server_read, server_write)).await {
                let _ = running.waiting().await;
            }
        });

        let mut client = Self {
            writer: client_write,
            reader: BufReader::new(client_read),
            next_id: 1,
            _server_task: server_task,
        };

        let init = client
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "protocol-test", "version": "0.1.0" }
                }),
            )
            .await;
        assert_eq!(init["result"]["serverInfo"]["name"], "hiss-mcp");
        assert!(init["result"]["capabilities"]["tools"].is_object());
        assert!(init["result"]["capabilities"]["prompts"].is_object());

        client.notify("notifications/initialized", None).await;
        client
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        let mut line = serde_json::to_string(&payload).unwrap();
        line.push('\n');
        self.writer.write_all(line.as_bytes()).await.unwrap();
        self.writer.flush().await.unwrap();

        loop {
            let mut resp_line = String::new();
            let n = self.reader.read_line(&mut resp_line).await.unwrap();
            assert!(n > 0, "MCP server closed stream unexpectedly");
            let msg: Value = serde_json::from_str(&resp_line).unwrap();
            if msg.get("id").and_then(Value::as_u64) == Some(id) {
                return msg;
            }
        }
    }

    async fn notify(&mut self, method: &str, params: Option<Value>) {
        let payload = match params {
            Some(p) => json!({ "jsonrpc": "2.0", "method": method, "params": p }),
            None => json!({ "jsonrpc": "2.0", "method": method }),
        };
        let mut line = serde_json::to_string(&payload).unwrap();
        line.push('\n');
        self.writer.write_all(line.as_bytes()).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    async fn call_tool_text(&mut self, name: &str, arguments: Value) -> String {
        let resp = self
            .request(
                "tools/call",
                json!({ "name": name, "arguments": arguments }),
            )
            .await;
        assert!(
            resp.get("error").is_none(),
            "unexpected MCP error calling `{name}`: {resp}"
        );
        resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content block")
            .to_owned()
    }
}

#[tokio::test]
async fn mcp_protocol_exercises_all_tools_prompts_redaction_watch_and_token_budget() {
    let fixture = FixtureLogSource::build_incident_fixture();
    let mut client = McpTestClient::spawn(fixture.clone()).await;

    // 1. Verify all 8 tools are exposed.
    let tools_resp = client.request("tools/list", json!({})).await;
    let tool_names: Vec<&str> = tools_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for expected in [
        "list_sources",
        "triage_logs",
        "inspect_cluster",
        "slice_by_trace",
        "slice_anomaly",
        "search_logs",
        "watch_source",
        "unwatch_source",
    ] {
        assert!(
            tool_names.contains(&expected),
            "missing expected tool `{expected}` in {tool_names:?}"
        );
    }

    // 2. Verify both prompts (`triage-incident` and `trace-request`).
    let prompts_resp = client.request("prompts/list", json!({})).await;
    let prompt_names: Vec<&str> = prompts_resp["result"]["prompts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert!(prompt_names.contains(&"triage-incident"));
    assert!(prompt_names.contains(&"trace-request"));

    let prompt_msg = client
        .request(
            "prompts/get",
            json!({
                "name": "trace-request",
                "arguments": { "trace_id": "tr-checkout-777", "sources": "docker:api,docker:worker" }
            }),
        )
        .await;
    let prompt_text = prompt_msg["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap();
    assert!(prompt_text.contains("tr-checkout-777"));
    assert!(prompt_text.contains("slice_by_trace"));

    // 3. `list_sources` in text and json formats.
    let sources_text = client.call_tool_text("list_sources", json!({})).await;
    assert!(sources_text.contains("docker:api"));
    assert!(sources_text.contains("docker:worker"));
    assert!(sources_text.contains("OOMKilled"));
    assert!(sources_text.contains("file:tmp/db.log"));

    let sources_json = client
        .call_tool_text("list_sources", json!({ "format": "json" }))
        .await;
    let parsed_sources: Value = serde_json::from_str(&sources_json).unwrap();
    assert_eq!(parsed_sources.as_array().unwrap().len(), 3);

    // 4. `triage_logs` across all 3 sources (JSON + text verification).
    let triage_json_str = client
        .call_tool_text(
            "triage_logs",
            json!({
                "sources": ["docker:api", "docker:worker", "file:tmp/db.log"],
                "detail": "balanced",
                "format": "json"
            }),
        )
        .await;
    let triage: Value = serde_json::from_str(&triage_json_str).unwrap();
    let snapshot_id = triage["snapshot_id"].as_str().unwrap().to_owned();
    assert_eq!(triage["suppressed_noise_lines"].as_u64(), Some(6));
    assert_eq!(triage["trace_clusters"].as_array().unwrap().len(), 1);
    assert_eq!(triage["trace_clusters"][0]["count"].as_u64(), Some(3));
    assert_ne!(triage["anomalies"].as_array().unwrap().len(), 0);

    // Secrets must NEVER appear anywhere in triage output.
    assert!(!triage_json_str.contains("hunter2pass"));
    assert!(!triage_json_str.contains("secretbearer99887766"));
    assert!(!triage_json_str.contains("supersecretpassword"));
    assert!(!triage_json_str.contains("sig1234567890"));

    let cluster_id = triage["trace_clusters"][0]["cluster_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let anomaly_id = triage["anomalies"][0]["anomaly_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 5. `inspect_cluster` hits cached snapshot, reveals full frames + variable diffs + redaction.
    let inspected = client
        .call_tool_text(
            "inspect_cluster",
            json!({
                "snapshot_id": snapshot_id,
                "cluster_id": cluster_id,
                "context_lines": 2,
                "detail": "verbose"
            }),
        )
        .await;
    assert!(inspected.contains("checkout::pay::charge_card"));
    assert!(inspected.contains("rust_begin_unwind"));
    assert!(inspected.contains("variable_diffs:"));
    assert!(inspected.contains("[REDACTED:url_password]"));
    assert!(inspected.contains("[REDACTED:jwt]"));
    assert!(!inspected.contains("hunter2pass"));

    // 6. `slice_by_trace` stitches all 3 services chronologically from the cached snapshot.
    let timeline_json_str = client
        .call_tool_text(
            "slice_by_trace",
            json!({
                "trace_id": "tr-checkout-777",
                "snapshot_id": snapshot_id,
                "context_secs": 2,
                "max_tokens": 8000,
                "format": "json"
            }),
        )
        .await;
    let timeline: Value = serde_json::from_str(&timeline_json_str).unwrap();
    let matched = timeline["matched_events"].as_array().unwrap();
    assert!(matched.len() >= 3);
    assert_eq!(matched[0]["source"]["target"], "api");
    assert_eq!(matched[1]["source"]["target"], "worker");
    assert_eq!(matched[2]["source"]["target"], "tmp/db.log");
    assert!(!timeline_json_str.contains("supersecretpassword"));

    // 7. `slice_anomaly` by `anomaly_id` AND by explicit RFC3339 `timestamp`.
    let anom_slice = client
        .call_tool_text(
            "slice_anomaly",
            json!({
                "snapshot_id": snapshot_id,
                "anomaly_id": anomaly_id,
                "window_secs": 15
            }),
        )
        .await;
    assert!(anom_slice.contains(&anomaly_id));
    assert!(anom_slice.contains("upstream timeout"));

    let ts_slice = client
        .call_tool_text(
            "slice_anomaly",
            json!({
                "snapshot_id": snapshot_id,
                "timestamp": "2026-12-27T10:01:02Z",
                "window_secs": 15
            }),
        )
        .await;
    assert!(ts_slice.contains("Custom Window"));
    assert!(ts_slice.contains("checkout::pay::charge_card"));

    // 8. `search_logs` with regex + min_severity + structured field match.
    let search_out = client
        .call_tool_text(
            "search_logs",
            json!({
                "snapshot_id": snapshot_id,
                "query": "upstream timeout.*order [0-9]",
                "is_regex": true,
                "min_severity": "error",
                "field_key": "tenant",
                "field_value": "tenant-2"
            }),
        )
        .await;
    assert!(search_out.contains("matches: 1"));
    assert!(search_out.contains("[REDACTED:bearer]"));

    // 9. `watch_source` -> live push -> `triage_logs` reads ring buffer -> duplicate fails -> `unwatch_source`.
    let watch_out = client
        .call_tool_text("watch_source", json!({ "source": "docker:api" }))
        .await;
    assert!(watch_out.contains("active=true"));

    fixture.push_live_line(
        &LogSourceId::docker("api").unwrap(),
        r#"{"level":"ERROR","message":"live watched error burst"}"#,
    );

    let live_triage = client
        .call_tool_text(
            "triage_logs",
            json!({ "sources": ["docker:api"], "detail": "balanced" }),
        )
        .await;
    assert!(live_triage.contains("live watched error burst"));

    let dup_watch = client
        .request(
            "tools/call",
            json!({ "name": "watch_source", "arguments": { "source": "docker:api" } }),
        )
        .await;
    assert!(dup_watch.get("error").is_some());

    let unwatch_out = client
        .call_tool_text("unwatch_source", json!({ "source": "docker:api" }))
        .await;
    assert!(unwatch_out.contains("active=false"));
    assert!(fixture.watch_stopped.load(Ordering::SeqCst));

    // 10. Token budget truncation in BOTH text and JSON formats (`max_tokens: 128`).
    let tight_budget = client
        .call_tool_text(
            "triage_logs",
            json!({
                "sources": ["docker:api", "docker:worker", "file:tmp/db.log"],
                "detail": "compact",
                "max_tokens": 128
            }),
        )
        .await;
    assert!(
        tight_budget.contains("budget ~128 tokens") || tight_budget.contains("truncated to ~128"),
        "expected explicit truncation notice under tight 128-token budget, got:\n{tight_budget}"
    );

    let tight_json_str = client
        .call_tool_text(
            "triage_logs",
            json!({
                "sources": ["docker:api", "docker:worker", "file:tmp/db.log"],
                "detail": "compact",
                "max_tokens": 128,
                "format": "json"
            }),
        )
        .await;
    let tight_json: Value = serde_json::from_str(&tight_json_str).unwrap();
    assert_eq!(tight_json["truncated"].as_bool(), Some(true));

    // 11. Auto-discovery (`triage_logs({})` with omitted sources) + temporal badge + representative trace IDs.
    let auto_triage = client.call_tool_text("triage_logs", json!({})).await;
    assert!(auto_triage.contains("docker:api"));
    assert!(auto_triage.contains("[NOVEL]"));
    assert!(auto_triage.contains("traces: tr-checkout-777"));

    // 12. Invalid params & missing cluster return clean JSON-RPC errors.
    let bad_src = client
        .request(
            "tools/call",
            json!({ "name": "triage_logs", "arguments": { "sources": ["invalid-prefix"] } }),
        )
        .await;
    assert_eq!(bad_src["error"]["code"].as_i64(), Some(-32602));

    let missing_cluster = client
        .request(
            "tools/call",
            json!({ "name": "inspect_cluster", "arguments": { "cluster_id": "tc-doesnotexist" } }),
        )
        .await;
    assert!(missing_cluster.get("error").is_some());
}
