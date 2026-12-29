use std::str::FromStr;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use rmcp::handler::server::router::prompt::PromptRouter;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResult, ContentBlock, Implementation, PromptMessage, Role, ServerCapabilities,
    ServerConfig,
};
use rmcp::{
    ErrorData as McpError, ServerHandler, prompt, prompt_handler, prompt_router, tool,
    tool_handler, tool_router,
};
use schemars::JsonSchema;
use serde::Deserialize;

use hiss_domain::{
    AnomalyId, ClusterId, DetailLevel, DomainError, LogSourceId, OutputFormat, QueryWindow,
    Severity, SnapshotId,
};
use hiss_engine::format::{
    render_anomaly_slice, render_cluster_inspection, render_search_report, render_sources,
    render_trace_timeline, render_triage, render_watch_status,
};
use hiss_engine::{
    HissService, InspectClusterParams, SearchLogsParams, SliceAnomalyParams, SliceTraceParams,
    TriageParams,
};

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ListSourcesInput {
    /// Detail level (`compact`, `balanced`, `verbose`). Defaults to `compact`.
    #[serde(default)]
    pub detail: Option<String>,
    /// Output format (`text` or `json`). Defaults to `text`.
    #[serde(default)]
    pub format: Option<String>,
    /// Optional token cap override.
    #[serde(default)]
    pub max_tokens: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct TriageLogsInput {
    /// Optional source IDs (`docker:<name>`, `compose:<project>`, `file:<path|glob>`). Omit or pass `[]` to auto-discover all available sources.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Relative lookback window in seconds (default: 900 = 15m). Ignored when `since` is set.
    #[serde(default)]
    pub last_secs: Option<u64>,
    /// Optional RFC3339 start timestamp.
    #[serde(default)]
    pub since: Option<String>,
    /// Optional RFC3339 end timestamp.
    #[serde(default)]
    pub until: Option<String>,
    /// Maximum raw lines fetched per source.
    #[serde(default)]
    pub max_lines: Option<usize>,
    /// Detail level (`compact`, `balanced`, `verbose`). Defaults to `compact`.
    #[serde(default)]
    pub detail: Option<String>,
    /// Output format (`text` or `json`). Defaults to `text`.
    #[serde(default)]
    pub format: Option<String>,
    /// Optional token budget override.
    #[serde(default)]
    pub max_tokens: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct InspectClusterInput {
    /// Cluster ID returned by `triage_logs` (e.g. `tc-...` or `tpl-...`).
    pub cluster_id: String,
    /// Optional snapshot ID returned by `triage_logs` (auto-resolved if omitted).
    #[serde(default)]
    pub snapshot_id: Option<String>,
    /// Number of surrounding context lines before/after the first sample event (default: 3).
    #[serde(default)]
    pub context_lines: Option<usize>,
    /// Detail level (`compact`, `balanced`, `verbose`). Defaults to `balanced`.
    #[serde(default)]
    pub detail: Option<String>,
    /// Output format (`text` or `json`). Defaults to `text`.
    #[serde(default)]
    pub format: Option<String>,
    /// Optional token budget override.
    #[serde(default)]
    pub max_tokens: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct SliceByTraceInput {
    /// Correlation ID (`trace_id`, `request_id`, `correlation_id`, or `OTel` trace ID).
    pub trace_id: String,
    /// Optional sources to query directly; omit to search a cached snapshot.
    #[serde(default)]
    pub sources: Option<Vec<String>>,
    /// Optional cached snapshot ID (falls back to latest snapshot when `sources` is omitted).
    #[serde(default)]
    pub snapshot_id: Option<String>,
    /// Relative lookback in seconds when querying sources directly.
    #[serde(default)]
    pub last_secs: Option<u64>,
    /// Optional ±seconds of surrounding non-matching context from the same sources (default: 0).
    #[serde(default)]
    pub context_secs: Option<u64>,
    /// Detail level (`compact`, `balanced`, `verbose`). Defaults to `balanced`.
    #[serde(default)]
    pub detail: Option<String>,
    /// Output format (`text` or `json`). Defaults to `text`.
    #[serde(default)]
    pub format: Option<String>,
    /// Optional token budget override.
    #[serde(default)]
    pub max_tokens: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct SliceAnomalyInput {
    /// Anomaly ID from `triage_logs` (e.g. `anom-001`). Provide this OR `timestamp`.
    #[serde(default)]
    pub anomaly_id: Option<String>,
    /// Optional snapshot ID containing the anomaly.
    #[serde(default)]
    pub snapshot_id: Option<String>,
    /// Explicit RFC3339 center timestamp when slicing without an `anomaly_id`.
    #[serde(default)]
    pub timestamp: Option<String>,
    /// Padding in seconds around the anomaly or timestamp (default: 30).
    #[serde(default)]
    pub window_secs: Option<u64>,
    /// Sources to query when slicing an explicit `timestamp` without a `snapshot_id`.
    #[serde(default)]
    pub sources: Option<Vec<String>>,
    /// Detail level (`compact`, `balanced`, `verbose`). Defaults to `balanced`.
    #[serde(default)]
    pub detail: Option<String>,
    /// Output format (`text` or `json`). Defaults to `text`.
    #[serde(default)]
    pub format: Option<String>,
    /// Optional token budget override.
    #[serde(default)]
    pub max_tokens: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct SearchLogsInput {
    /// Substring or regex pattern to match against log messages and raw lines.
    #[serde(default)]
    pub query: String,
    /// Treat `query` as a Rust regex (default: false = case-insensitive substring).
    #[serde(default)]
    pub is_regex: Option<bool>,
    /// Minimum severity filter (`trace`, `debug`, `info`, `warn`, `error`, `fatal`).
    #[serde(default)]
    pub min_severity: Option<String>,
    /// Optional structured field name filter.
    #[serde(default)]
    pub field_key: Option<String>,
    /// Optional structured field value filter (paired with `field_key`).
    #[serde(default)]
    pub field_value: Option<String>,
    /// Sources to search directly; omit to search a cached snapshot.
    #[serde(default)]
    pub sources: Option<Vec<String>>,
    /// Optional cached snapshot ID.
    #[serde(default)]
    pub snapshot_id: Option<String>,
    /// Relative lookback window in seconds when querying sources directly.
    #[serde(default)]
    pub last_secs: Option<u64>,
    /// Detail level (`compact`, `balanced`, `verbose`). Defaults to `balanced`.
    #[serde(default)]
    pub detail: Option<String>,
    /// Output format (`text` or `json`). Defaults to `text`.
    #[serde(default)]
    pub format: Option<String>,
    /// Optional token budget override.
    #[serde(default)]
    pub max_tokens: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct WatchSourceInput {
    /// Single source ID to watch (`docker:<name>`, `compose:<project>`, or `file:<path|glob>`).
    pub source: String,
    /// Output format (`text` or `json`). Defaults to `text`.
    #[serde(default)]
    pub format: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct TriageIncidentPromptArgs {
    /// Optional source selector (e.g. `compose:my-app`, `docker:api`, `file:tmp/app.log`).
    #[serde(default)]
    pub source: Option<String>,
    /// Short description of the symptom being investigated.
    #[serde(default)]
    pub symptom: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct TraceRequestPromptArgs {
    /// Trace / request / correlation ID to stitch across services.
    pub trace_id: String,
    /// Optional comma-separated list of sources to search.
    #[serde(default)]
    pub sources: Option<String>,
}

/// Inbound MCP adapter wrapping `HissService` (ADR-0001, ADR-0005).
#[derive(Clone)]
pub struct HissMcpServer {
    service: Arc<HissService>,
    tool_router: ToolRouter<Self>,
    prompt_router: PromptRouter<Self>,
}

impl HissMcpServer {
    pub fn new(service: Arc<HissService>) -> Self {
        Self {
            service,
            tool_router: Self::tool_router(),
            prompt_router: Self::prompt_router(),
        }
    }
}

#[tool_router]
impl HissMcpServer {
    #[tool(
        name = "list_sources",
        description = "Discover available log sources: container runtime containers (Docker), Compose project groups, and project-scoped local log files, with lifecycle health alerts.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn list_sources(
        &self,
        Parameters(input): Parameters<ListSourcesInput>,
    ) -> Result<CallToolResult, McpError> {
        let detail = parse_detail(input.detail.as_deref())?;
        let format = parse_format(input.format.as_deref())?;
        let budget = self
            .service
            .resolve_budget(detail, input.max_tokens, format);
        let sources = self.service.list_sources().await.map_err(domain_to_mcp)?;
        Ok(CallToolResult::success(vec![ContentBlock::text(
            render_sources(&sources, budget),
        )]))
    }

    #[tool(
        name = "triage_logs",
        description = "Primary one-shot entry point. Omit `sources` to auto-discover all local sources. Redacts secrets, collapses stack traces (app-only frames in compact/balanced), tags clusters [NOVEL]/[SPIKE]/[STEADY], detects anomaly windows with precursor triggers & cross-service traces, and caches a session snapshot.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn triage_logs(
        &self,
        Parameters(input): Parameters<TriageLogsInput>,
    ) -> Result<CallToolResult, McpError> {
        let sources = parse_source_ids(&input.sources)?;
        let detail = parse_detail(input.detail.as_deref())?;
        let format = parse_format(input.format.as_deref())?;
        let window = build_window(
            self.service.default_window(),
            input.since.as_deref(),
            input.until.as_deref(),
            input.last_secs,
            input.max_lines,
        )?;
        let budget = self
            .service
            .resolve_budget(detail, input.max_tokens, format);
        let report = self
            .service
            .triage_logs(TriageParams {
                sources,
                window,
                detail,
                max_tokens: input.max_tokens,
                format,
            })
            .await
            .map_err(domain_to_mcp)?;
        Ok(CallToolResult::success(vec![ContentBlock::text(
            render_triage(&report, budget),
        )]))
    }

    #[tool(
        name = "inspect_cluster",
        description = "Expand a collapsed stack-trace or template cluster ID from a cached snapshot to see full unpruned frames, variable diffs across occurrences, and surrounding log context.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn inspect_cluster(
        &self,
        Parameters(input): Parameters<InspectClusterInput>,
    ) -> Result<CallToolResult, McpError> {
        let detail = parse_detail(input.detail.as_deref())?;
        let format = parse_format(input.format.as_deref())?;
        let budget = self
            .service
            .resolve_budget(detail, input.max_tokens, format);
        let inspection = self
            .service
            .inspect_cluster(&InspectClusterParams {
                snapshot_id: input.snapshot_id.map(SnapshotId),
                cluster_id: ClusterId(input.cluster_id),
                context_lines: input.context_lines.unwrap_or(3).min(20),
                detail,
                max_tokens: input.max_tokens,
                format,
            })
            .map_err(domain_to_mcp)?;
        Ok(CallToolResult::success(vec![ContentBlock::text(
            render_cluster_inspection(&inspection, budget),
        )]))
    }

    #[tool(
        name = "slice_by_trace",
        description = "Stitch all redacted log events matching a trace_id, request_id, correlation_id, or OTel traceparent chronologically across one or more sources (or a cached snapshot).",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn slice_by_trace(
        &self,
        Parameters(input): Parameters<SliceByTraceInput>,
    ) -> Result<CallToolResult, McpError> {
        let sources = match &input.sources {
            Some(list) => parse_source_ids(list)?,
            None => Vec::new(),
        };
        let detail = parse_detail(input.detail.as_deref())?;
        let format = parse_format(input.format.as_deref())?;
        let window = build_window(
            self.service.default_window(),
            None,
            None,
            input.last_secs,
            None,
        )?;
        let budget = self
            .service
            .resolve_budget(detail, input.max_tokens, format);
        let timeline = self
            .service
            .slice_by_trace(SliceTraceParams {
                trace_id: input.trace_id,
                sources,
                snapshot_id: input.snapshot_id.map(SnapshotId),
                window,
                context_secs: input.context_secs.unwrap_or(0).min(120),
                detail,
                max_tokens: input.max_tokens,
                format,
            })
            .await
            .map_err(domain_to_mcp)?;
        Ok(CallToolResult::success(vec![ContentBlock::text(
            render_trace_timeline(&timeline, budget),
        )]))
    }

    #[tool(
        name = "slice_anomaly",
        description = "Zoom into a detected anomaly window (by anomaly_id) or around an explicit RFC3339 timestamp ± window_secs with noise stripped and stack traces collapsed.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn slice_anomaly(
        &self,
        Parameters(input): Parameters<SliceAnomalyInput>,
    ) -> Result<CallToolResult, McpError> {
        let sources = match &input.sources {
            Some(list) => parse_source_ids(list)?,
            None => Vec::new(),
        };
        let timestamp = match input.timestamp.as_deref() {
            Some(ts) => Some(parse_rfc3339(ts, "timestamp")?),
            None => None,
        };
        let detail = parse_detail(input.detail.as_deref())?;
        let format = parse_format(input.format.as_deref())?;
        let budget = self
            .service
            .resolve_budget(detail, input.max_tokens, format);
        let slice = self
            .service
            .slice_anomaly(SliceAnomalyParams {
                snapshot_id: input.snapshot_id.map(SnapshotId),
                anomaly_id: input.anomaly_id.map(AnomalyId),
                timestamp,
                window_secs: input.window_secs.unwrap_or(30).min(600),
                sources,
                detail,
                max_tokens: input.max_tokens,
                format,
            })
            .await
            .map_err(domain_to_mcp)?;
        Ok(CallToolResult::success(vec![ContentBlock::text(
            render_anomaly_slice(&slice, budget),
        )]))
    }

    #[tool(
        name = "search_logs",
        description = "Search logs across sources or a cached snapshot by substring/regex, minimum severity, or structured field match, returning automatically deduplicated clusters within a token budget.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    pub async fn search_logs(
        &self,
        Parameters(input): Parameters<SearchLogsInput>,
    ) -> Result<CallToolResult, McpError> {
        let sources = match &input.sources {
            Some(list) => parse_source_ids(list)?,
            None => Vec::new(),
        };
        let min_severity = match input.min_severity.as_deref() {
            Some(s) => Some(Severity::parse_loose(s).ok_or_else(|| {
                McpError::invalid_params(format!("invalid min_severity `{s}`"), None)
            })?),
            None => None,
        };
        let detail = parse_detail(input.detail.as_deref())?;
        let format = parse_format(input.format.as_deref())?;
        let window = build_window(
            self.service.default_window(),
            None,
            None,
            input.last_secs,
            None,
        )?;
        let budget = self
            .service
            .resolve_budget(detail, input.max_tokens, format);
        let report = self
            .service
            .search_logs(SearchLogsParams {
                query: input.query,
                is_regex: input.is_regex.unwrap_or(false),
                min_severity,
                field_key: input.field_key,
                field_value: input.field_value,
                sources,
                snapshot_id: input.snapshot_id.map(SnapshotId),
                window,
                detail,
                max_tokens: input.max_tokens,
                format,
            })
            .await
            .map_err(domain_to_mcp)?;
        Ok(CallToolResult::success(vec![ContentBlock::text(
            render_search_report(&report, budget),
        )]))
    }

    #[tool(
        name = "watch_source",
        description = "Attach a bounded in-memory live ring buffer to a single log source during the current session so subsequent triage/search queries read fresh streamed events immediately.",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    pub async fn watch_source(
        &self,
        Parameters(input): Parameters<WatchSourceInput>,
    ) -> Result<CallToolResult, McpError> {
        let source = LogSourceId::from_str(&input.source).map_err(domain_to_mcp)?;
        let format = parse_format(input.format.as_deref())?;
        let budget = self
            .service
            .resolve_budget(DetailLevel::Compact, None, format);
        let status = self
            .service
            .watch_source(source)
            .await
            .map_err(domain_to_mcp)?;
        Ok(CallToolResult::success(vec![ContentBlock::text(
            render_watch_status(&status, budget),
        )]))
    }

    #[tool(
        name = "unwatch_source",
        description = "Detach and stop an active session live ring buffer for a log source.",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    pub async fn unwatch_source(
        &self,
        Parameters(input): Parameters<WatchSourceInput>,
    ) -> Result<CallToolResult, McpError> {
        let source = LogSourceId::from_str(&input.source).map_err(domain_to_mcp)?;
        let format = parse_format(input.format.as_deref())?;
        let budget = self
            .service
            .resolve_budget(DetailLevel::Compact, None, format);
        let status = self
            .service
            .unwatch_source(&source)
            .map_err(domain_to_mcp)?;
        Ok(CallToolResult::success(vec![ContentBlock::text(
            render_watch_status(&status, budget),
        )]))
    }
}

#[prompt_router]
impl HissMcpServer {
    #[prompt(
        name = "triage-incident",
        description = "Token-efficient workflow to triage a local incident across containers and project log files without pasting raw log tails."
    )]
    pub async fn triage_incident(
        &self,
        Parameters(args): Parameters<TriageIncidentPromptArgs>,
    ) -> Result<Vec<PromptMessage>, McpError> {
        let source_hint = args
            .source
            .as_deref()
            .unwrap_or("<discover via list_sources>");
        let symptom_hint = args
            .symptom
            .as_deref()
            .unwrap_or("unexpected errors or service degradation");
        let text = format!(
            "Investigate incident ({symptom_hint}) on source `{source_hint}` using hiss-mcp in a minimal-token loop:\n\
             1. Call `triage_logs({{}})` directly (or pass `sources: [\"{source_hint}\"]`) to get collapsed stack traces (app frames + occurrence counts), `[NOVEL]`/`[SPIKE]`/`[STEADY]` temporal tags, anomaly windows with precursor triggers, and representative `trace_id`s.\n\
             2. Only drill down where needed: call `slice_anomaly` around an `anomaly_id`, `slice_by_trace` on a representative `trace_id`, or `inspect_cluster` for full frames/variable diffs.\n\
             3. Summarize root cause, frequency, affected services, and exact file:line locations."
        );
        Ok(vec![PromptMessage::new_text(Role::User, text)])
    }

    #[prompt(
        name = "trace-request",
        description = "Stitch a failing request end-to-end across local services by trace_id / request_id."
    )]
    pub async fn trace_request(
        &self,
        Parameters(args): Parameters<TraceRequestPromptArgs>,
    ) -> Result<Vec<PromptMessage>, McpError> {
        let sources_clause = match args.sources.as_deref() {
            Some(s) if !s.trim().is_empty() => format!(" across sources [{s}]"),
            _ => " across the latest snapshot or discovered sources".to_owned(),
        };
        let text = format!(
            "Trace request `{}`{sources_clause}:\n\
             1. Call `slice_by_trace` with `trace_id=\"{}\"` (pass `context_secs=5` if surrounding service logs are needed).\n\
             2. Identify the first failing hop, latency gaps between services, and any attached stack trace.\n\
             3. If the failure matches a recurring stack trace, run `triage_logs` to determine blast radius and occurrence count.",
            args.trace_id, args.trace_id
        );
        Ok(vec![PromptMessage::new_text(Role::User, text)])
    }
}

#[allow(clippy::unused_async_trait_impl)]
#[tool_handler(router = self.tool_router)]
#[prompt_handler(router = self.prompt_router)]
impl ServerHandler for HissMcpServer {
    fn get_info(&self) -> ServerConfig {
        let caps = ServerCapabilities::builder()
            .enable_tools()
            .enable_prompts()
            .build();
        ServerConfig::new(caps)
            .with_server_info(
                Implementation::new("hiss-mcp", env!("CARGO_PKG_VERSION"))
                    .with_title("hiss-mcp Local Log Triage Server"),
            )
            .with_instructions(
                "hiss-mcp ingests container runtime logs (Docker/Compose) and project-scoped local log files, redacts secrets, collapses stack traces with counts, tags clusters [NOVEL]/[SPIKE]/[STEADY], and detects anomaly windows with precursor triggers and cross-service traces.\n\
                 \n\
                 Minimal-call workflow (all tools default to compact text; pass detail=\"balanced\"|\"verbose\" or format=\"json\" only when needed):\n\
                 1. Incident triage: call `triage_logs({})` directly as step 1 (auto-discovers all sources; skip `list_sources`). Optional args: `sources?: string[]`, `detail?`, `last_secs?`, `since?`, `until?`, `max_lines?`, `max_tokens?`, `format?`.\n\
                 2. Known trace ID: call `slice_by_trace({\"trace_id\": \"...\"})` directly (auto-discovers sources or reuses latest snapshot). Optional args: `sources?`, `snapshot_id?`, `context_secs?`, `detail?`, `max_tokens?`, `format?`.\n\
                 3. Targeted drill-downs (reuse snapshot_id from triage_logs):\n\
                    - `slice_anomaly({\"anomaly_id\": \"anom-001\", \"window_secs\": 20})` (or `timestamp` RFC3339; optional `snapshot_id?`, `sources?`, `detail?`)\n\
                    - `inspect_cluster({\"cluster_id\": \"tc-...|tpl-...\"})` (optional `snapshot_id?`, `context_lines?`, `detail?`)\n\
                    - `search_logs({\"query\": \"...\"})` (optional `is_regex?`, `min_severity?`, `field_key?`, `field_value?`, `sources?`, `snapshot_id?`, `detail?`)\n\
                    - `list_sources({})`, `watch_source({\"source\": \"...\"})`, `unwatch_source({\"source\": \"...\"})`",
            )
    }
}

fn parse_source_ids(raw: &[String]) -> Result<Vec<LogSourceId>, McpError> {
    raw.iter()
        .map(|s| LogSourceId::from_str(s).map_err(domain_to_mcp))
        .collect()
}

fn parse_detail(raw: Option<&str>) -> Result<DetailLevel, McpError> {
    match raw.map(str::trim) {
        None | Some("" | "compact") => Ok(DetailLevel::Compact),
        Some("balanced") => Ok(DetailLevel::Balanced),
        Some("verbose") => Ok(DetailLevel::Verbose),
        Some(other) => Err(McpError::invalid_params(
            format!("invalid detail `{other}`: expected compact, balanced, or verbose"),
            None,
        )),
    }
}

fn parse_format(raw: Option<&str>) -> Result<OutputFormat, McpError> {
    match raw.map(str::trim) {
        None | Some("" | "text") => Ok(OutputFormat::Text),
        Some("json") => Ok(OutputFormat::Json),
        Some(other) => Err(McpError::invalid_params(
            format!("invalid format `{other}`: expected text or json"),
            None,
        )),
    }
}

fn parse_rfc3339(raw: &str, field: &str) -> Result<DateTime<Utc>, McpError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| McpError::invalid_params(format!("invalid RFC3339 `{field}`: {err}"), None))
}

fn build_window(
    mut base: QueryWindow,
    since: Option<&str>,
    until: Option<&str>,
    last_secs: Option<u64>,
    max_lines: Option<usize>,
) -> Result<QueryWindow, McpError> {
    if let Some(s) = since {
        base.since = Some(parse_rfc3339(s, "since")?);
        base.last_secs = None;
    } else if let Some(secs) = last_secs {
        base.last_secs = Some(secs.max(1));
    }
    if let Some(u) = until {
        base.until = Some(parse_rfc3339(u, "until")?);
    }
    if let Some(lines) = max_lines {
        base.max_lines = lines.clamp(1, 50_000);
    }
    Ok(base)
}

#[allow(clippy::needless_pass_by_value)]
fn domain_to_mcp(err: DomainError) -> McpError {
    match err {
        DomainError::InvalidSourceId(_) | DomainError::InvalidQuery(_) => {
            McpError::invalid_params(err.to_string(), None)
        }
        DomainError::SourceNotFound(_)
        | DomainError::SnapshotNotFound(_)
        | DomainError::ClusterNotFound(_)
        | DomainError::AnomalyNotFound(_)
        | DomainError::WatchNotFound(_) => McpError::resource_not_found(err.to_string(), None),
        _ => McpError::internal_error(err.to_string(), None),
    }
}
