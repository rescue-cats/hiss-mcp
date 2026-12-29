use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, TimeDelta, Utc};
use globset::{GlobBuilder, GlobMatcher};
use regex::Regex;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use hiss_domain::{
    AnomalyId, AnomalySlice, AppConfig, ClusterId, ClusterInspection, DetailLevel, DomainError,
    FetchResult, LogEvent, LogSource, LogSourceId, OutputFormat, QueryWindow, SearchReport,
    SecretRedactor, Severity, SeverityCounts, SnapshotId, SourceDescriptor, SourceHealth,
    SourceKind, TokenBudget, TraceTimeline, TriageReport, WatchStatus,
};

use crate::anomaly::detect_anomalies;
use crate::collapse::{
    NoiseFilter, classify_temporal_patterns, collapse_events, normalize_volatile,
};
use crate::parse::{DialectRegistry, LogParser};
use crate::redact::DefaultSecretRedactor;
use crate::session::{CachedSnapshot, SessionState};
use crate::trace::slice_by_trace;

#[derive(Debug, Clone)]
pub struct TriageParams {
    pub sources: Vec<LogSourceId>,
    pub window: QueryWindow,
    pub detail: DetailLevel,
    pub max_tokens: Option<usize>,
    pub format: OutputFormat,
}

#[derive(Debug, Clone)]
pub struct InspectClusterParams {
    pub snapshot_id: Option<SnapshotId>,
    pub cluster_id: ClusterId,
    pub context_lines: usize,
    pub detail: DetailLevel,
    pub max_tokens: Option<usize>,
    pub format: OutputFormat,
}

#[derive(Debug, Clone)]
pub struct SliceTraceParams {
    pub trace_id: String,
    pub sources: Vec<LogSourceId>,
    pub snapshot_id: Option<SnapshotId>,
    pub window: QueryWindow,
    pub context_secs: u64,
    pub detail: DetailLevel,
    pub max_tokens: Option<usize>,
    pub format: OutputFormat,
}

#[derive(Debug, Clone)]
pub struct SliceAnomalyParams {
    pub snapshot_id: Option<SnapshotId>,
    pub anomaly_id: Option<AnomalyId>,
    pub timestamp: Option<DateTime<Utc>>,
    pub window_secs: u64,
    pub sources: Vec<LogSourceId>,
    pub detail: DetailLevel,
    pub max_tokens: Option<usize>,
    pub format: OutputFormat,
}

#[derive(Debug, Clone)]
pub struct SearchLogsParams {
    pub query: String,
    pub is_regex: bool,
    pub min_severity: Option<Severity>,
    pub field_key: Option<String>,
    pub field_value: Option<String>,
    pub sources: Vec<LogSourceId>,
    pub snapshot_id: Option<SnapshotId>,
    pub window: QueryWindow,
    pub detail: DetailLevel,
    pub max_tokens: Option<usize>,
    pub format: OutputFormat,
}

/// Main application service coordinating domain ports, processing pipelines, and session state.
pub struct HissService {
    source: Arc<dyn LogSource>,
    config: AppConfig,
    cwd: Option<PathBuf>,
    compose_patterns: Vec<CompiledComposePattern>,
    parser: LogParser,
    noise_filter: NoiseFilter,
    session: SessionState,
}

impl HissService {
    pub fn new(
        source: Arc<dyn LogSource>,
        config: AppConfig,
        dialects: Arc<DialectRegistry>,
        redactor: Arc<dyn SecretRedactor>,
    ) -> Result<Self, DomainError> {
        Self::new_in_dir(
            source,
            config,
            dialects,
            redactor,
            std::env::current_dir().ok(),
        )
    }

    pub fn new_in_dir(
        source: Arc<dyn LogSource>,
        config: AppConfig,
        dialects: Arc<DialectRegistry>,
        redactor: Arc<dyn SecretRedactor>,
        cwd: Option<PathBuf>,
    ) -> Result<Self, DomainError> {
        let compose_patterns = compile_compose_patterns(
            &config.docker.compose_files,
            &config.docker.extra_compose_files,
        )?;
        let parser = LogParser::new(dialects, redactor, &config.trace)?;
        let noise_filter = NoiseFilter::from_config(&config.noise)?;
        let session = SessionState::new(config.session.clone());
        Ok(Self {
            source,
            config,
            cwd,
            compose_patterns,
            parser,
            noise_filter,
            session,
        })
    }

    pub fn with_defaults(
        source: Arc<dyn LogSource>,
        config: AppConfig,
    ) -> Result<Self, DomainError> {
        let dialects = Arc::new(DialectRegistry::with_defaults());
        let redactor: Arc<dyn SecretRedactor> =
            Arc::new(DefaultSecretRedactor::from_config(&config.redaction)?);
        Self::new(source, config, dialects, redactor)
    }

    pub fn with_defaults_in_dir(
        source: Arc<dyn LogSource>,
        config: AppConfig,
        cwd: PathBuf,
    ) -> Result<Self, DomainError> {
        let dialects = Arc::new(DialectRegistry::with_defaults());
        let redactor: Arc<dyn SecretRedactor> =
            Arc::new(DefaultSecretRedactor::from_config(&config.redaction)?);
        Self::new_in_dir(source, config, dialects, redactor, Some(cwd))
    }

    pub fn config(&self) -> &AppConfig {
        &self.config
    }

    pub fn default_window(&self) -> QueryWindow {
        QueryWindow {
            since: None,
            until: None,
            last_secs: Some(self.config.session.default_window_secs),
            max_lines: self.config.session.default_max_lines,
            max_bytes: self.config.session.default_max_bytes,
        }
    }

    pub fn resolve_budget(
        &self,
        detail: DetailLevel,
        max_tokens: Option<usize>,
        format: OutputFormat,
    ) -> TokenBudget {
        TokenBudget::resolve(&self.config.tokens, detail, max_tokens, format)
    }

    pub async fn list_sources(&self) -> Result<Vec<SourceDescriptor>, DomainError> {
        self.source.list_sources().await
    }

    pub async fn triage_logs(&self, params: TriageParams) -> Result<TriageReport, DomainError> {
        let auto_discovered = params.sources.is_empty();
        let plan = if auto_discovered {
            self.resolve_auto_sources().await?
        } else {
            AutoDiscoveryPlan {
                sources: params.sources,
                scope_note: None,
                omitted_sources: 0,
                warnings: Vec::new(),
            }
        };
        let mut warnings = plan.warnings;
        let (fetches, fetch_warnings) = self
            .fetch_many(&plan.sources, &params.window, auto_discovered)
            .await?;
        warnings.extend(fetch_warnings);

        let mut raw_lines = Vec::new();
        let mut truncated_input = false;
        let mut health_by_source: Vec<(LogSourceId, SourceHealth)> = Vec::new();
        let mut health_alerts = Vec::new();
        let mut actual_sources = BTreeSet::new();

        for f in fetches {
            actual_sources.insert(f.source.clone());
            truncated_input |= f.truncated_lines || f.truncated_bytes;
            if let Some(health) = f.health {
                if health.has_lifecycle_fault() {
                    health_alerts.push(format!(
                        "{}: status={} restarts={} oom_killed={} exit={:?}",
                        f.source,
                        health.status,
                        health.restart_count,
                        health.oom_killed,
                        health.exit_code
                    ));
                }
                health_by_source.push((f.source.clone(), health));
            }
            raw_lines.extend(f.lines);
        }

        let total_raw_lines = raw_lines.len();
        let events = self.parser.parse_lines(&raw_lines);
        let total_events = events.len();

        let mut severity_counts = SeverityCounts::default();
        for ev in &events {
            severity_counts.record(ev.severity);
        }

        let mut collapsed = collapse_events(&events, &self.noise_filter, params.detail);
        let anomalies = detect_anomalies(
            &events,
            &collapsed.trace_clusters,
            &collapsed.event_to_cluster,
            &health_by_source,
        );
        classify_temporal_patterns(
            &events,
            &anomalies,
            &mut collapsed.trace_clusters,
            &mut collapsed.template_clusters,
        );

        let snapshot_id = self.session.allocate_snapshot_id();
        let sources_vec: Vec<LogSourceId> = actual_sources.into_iter().collect();
        let estimated_bytes: usize =
            events.iter().map(LogEvent::estimated_bytes).sum::<usize>() + 2048;

        let report = TriageReport {
            snapshot_id: snapshot_id.clone(),
            generated_at: Utc::now(),
            sources: sources_vec.clone(),
            scope_note: plan.scope_note,
            omitted_sources: plan.omitted_sources,
            warnings,
            total_raw_lines,
            total_events,
            suppressed_noise_lines: collapsed.suppressed_noise_lines,
            truncated_input,
            severity_counts,
            health_alerts,
            anomalies: anomalies.clone(),
            trace_clusters: collapsed.trace_clusters.clone(),
            template_clusters: collapsed.template_clusters.clone(),
        };

        self.session.store_snapshot(CachedSnapshot {
            id: snapshot_id,
            created_at: report.generated_at,
            sources: sources_vec,
            events,
            trace_clusters: collapsed.trace_clusters,
            template_clusters: collapsed.template_clusters,
            anomalies,
            estimated_bytes,
        });

        Ok(report)
    }

    pub fn inspect_cluster(
        &self,
        params: &InspectClusterParams,
    ) -> Result<ClusterInspection, DomainError> {
        let snapshot = match &params.snapshot_id {
            Some(sid) => self
                .session
                .get_snapshot(sid)
                .ok_or_else(|| DomainError::SnapshotNotFound(sid.to_string()))?,
            None => self
                .session
                .find_snapshot_with_cluster(&params.cluster_id)
                .ok_or_else(|| DomainError::ClusterNotFound(params.cluster_id.to_string()))?,
        };

        let trace_cluster = snapshot.find_trace_cluster(&params.cluster_id).cloned();
        let template_cluster = snapshot.find_template_cluster(&params.cluster_id).cloned();
        if trace_cluster.is_none() && template_cluster.is_none() {
            return Err(DomainError::ClusterNotFound(params.cluster_id.to_string()));
        }

        let sample_ids: Vec<u64> = if let Some(tc) = &trace_cluster {
            tc.sample_event_ids.clone()
        } else {
            template_cluster
                .as_ref()
                .map_or_else(Vec::new, |t| t.sample_event_ids.clone())
        };

        let sample_events: Vec<LogEvent> = snapshot
            .events
            .iter()
            .filter(|ev| sample_ids.contains(&ev.id))
            .cloned()
            .collect();

        let (context_before, context_after) = if let Some(first_id) = sample_ids.first()
            && params.context_lines > 0
            && let Some(pos) = snapshot.events.iter().position(|ev| ev.id == *first_id)
        {
            let before_start = pos.saturating_sub(params.context_lines);
            let after_end = (pos + 1 + params.context_lines).min(snapshot.events.len());
            (
                snapshot.events[before_start..pos].to_vec(),
                snapshot.events[(pos + 1)..after_end].to_vec(),
            )
        } else {
            (Vec::new(), Vec::new())
        };

        Ok(ClusterInspection {
            snapshot_id: snapshot.id,
            cluster_id: params.cluster_id.clone(),
            trace_cluster,
            template_cluster,
            sample_events,
            context_before,
            context_after,
        })
    }

    pub async fn slice_by_trace(
        &self,
        params: SliceTraceParams,
    ) -> Result<TraceTimeline, DomainError> {
        if params.trace_id.trim().is_empty() {
            return Err(DomainError::InvalidQuery(
                "trace_id cannot be empty".to_owned(),
            ));
        }

        let (events, sources_searched, warnings) = if let Some(sid) = &params.snapshot_id {
            let snap = self
                .session
                .get_snapshot(sid)
                .ok_or_else(|| DomainError::SnapshotNotFound(sid.to_string()))?;
            (snap.events, snap.sources, Vec::new())
        } else if !params.sources.is_empty() {
            let (fetches, warnings) = self
                .fetch_many(&params.sources, &params.window, false)
                .await?;
            let mut raw = Vec::new();
            let mut srcs = BTreeSet::new();
            for f in fetches {
                srcs.insert(f.source);
                raw.extend(f.lines);
            }
            (
                self.parser.parse_lines(&raw),
                srcs.into_iter().collect(),
                warnings,
            )
        } else if let Some(snap) = self.session.latest_snapshot() {
            (snap.events, snap.sources, Vec::new())
        } else {
            let plan = self.resolve_auto_sources().await?;
            let mut warnings = plan.warnings;
            let (fetches, fetch_warnings) =
                self.fetch_many(&plan.sources, &params.window, true).await?;
            warnings.extend(fetch_warnings);
            let mut raw = Vec::new();
            let mut srcs = BTreeSet::new();
            for f in fetches {
                srcs.insert(f.source);
                raw.extend(f.lines);
            }
            (
                self.parser.parse_lines(&raw),
                srcs.into_iter().collect(),
                warnings,
            )
        };

        let mut timeline = slice_by_trace(
            &events,
            sources_searched,
            &params.trace_id,
            params.context_secs,
        );
        timeline.warnings = warnings;
        Ok(timeline)
    }

    pub async fn slice_anomaly(
        &self,
        params: SliceAnomalyParams,
    ) -> Result<AnomalySlice, DomainError> {
        if let Some(anomaly_id) = &params.anomaly_id {
            let snap = match &params.snapshot_id {
                Some(sid) => self
                    .session
                    .get_snapshot(sid)
                    .ok_or_else(|| DomainError::SnapshotNotFound(sid.to_string()))?,
                None => self
                    .session
                    .find_snapshot_with_anomaly(anomaly_id)
                    .ok_or_else(|| DomainError::AnomalyNotFound(anomaly_id.to_string()))?,
            };
            let anom = snap
                .find_anomaly(anomaly_id)
                .ok_or_else(|| DomainError::AnomalyNotFound(anomaly_id.to_string()))?;
            let pad = TimeDelta::seconds(i64::try_from(params.window_secs).unwrap_or(600));
            let start = anom.start - pad;
            let end = anom.end + pad;
            let filtered: Vec<LogEvent> = snap
                .events
                .iter()
                .filter(|ev| ev.timestamp.is_some_and(|ts| ts >= start && ts <= end))
                .cloned()
                .collect();
            let collapsed = collapse_events(&filtered, &self.noise_filter, params.detail);
            let highlighted =
                select_highlighted_events(filtered, params.detail.max_anomaly_highlights());
            return Ok(AnomalySlice {
                anomaly_id: Some(anom.anomaly_id.clone()),
                start,
                end,
                reasons: anom.reasons.clone(),
                suppressed_noise_lines: collapsed.suppressed_noise_lines,
                trace_clusters: collapsed.trace_clusters,
                template_clusters: collapsed.template_clusters,
                highlighted_events: highlighted,
            });
        }

        let center = params.timestamp.ok_or_else(|| {
            DomainError::InvalidQuery(
                "provide either `anomaly_id` or an RFC3339 `timestamp` for slice_anomaly"
                    .to_owned(),
            )
        })?;
        let half = TimeDelta::seconds(i64::try_from(params.window_secs.max(10)).unwrap_or(600));
        let start = center - half;
        let end = center + half;

        let events = if let Some(sid) = &params.snapshot_id {
            let snap = self
                .session
                .get_snapshot(sid)
                .ok_or_else(|| DomainError::SnapshotNotFound(sid.to_string()))?;
            snap.events
                .into_iter()
                .filter(|ev| ev.timestamp.is_some_and(|ts| ts >= start && ts <= end))
                .collect()
        } else if !params.sources.is_empty() {
            let window = QueryWindow {
                since: Some(start),
                until: Some(end),
                last_secs: None,
                max_lines: self.config.session.default_max_lines,
                max_bytes: self.config.session.default_max_bytes,
            };
            let (fetches, _) = self.fetch_many(&params.sources, &window, false).await?;
            let raw: Vec<_> = fetches.into_iter().flat_map(|f| f.lines).collect();
            self.parser.parse_lines(&raw)
        } else {
            return Err(DomainError::InvalidQuery(
                "specify `sources` or `snapshot_id` when slicing by timestamp".to_owned(),
            ));
        };

        let collapsed = collapse_events(&events, &self.noise_filter, params.detail);
        let highlighted = select_highlighted_events(events, params.detail.max_anomaly_highlights());

        Ok(AnomalySlice {
            anomaly_id: None,
            start,
            end,
            reasons: Vec::new(),
            suppressed_noise_lines: collapsed.suppressed_noise_lines,
            trace_clusters: collapsed.trace_clusters,
            template_clusters: collapsed.template_clusters,
            highlighted_events: highlighted,
        })
    }

    pub async fn search_logs(&self, params: SearchLogsParams) -> Result<SearchReport, DomainError> {
        let compiled_regex = if params.is_regex && !params.query.is_empty() {
            Some(Regex::new(&params.query).map_err(|e| {
                DomainError::InvalidQuery(format!("invalid regex `{}`: {e}", params.query))
            })?)
        } else {
            None
        };
        let lower_needle = params.query.to_ascii_lowercase();

        let (events, sources_searched, warnings) = if let Some(sid) = &params.snapshot_id {
            let snap = self
                .session
                .get_snapshot(sid)
                .ok_or_else(|| DomainError::SnapshotNotFound(sid.to_string()))?;
            (snap.events, snap.sources, Vec::new())
        } else if !params.sources.is_empty() {
            let (fetches, warnings) = self
                .fetch_many(&params.sources, &params.window, false)
                .await?;
            let mut raw = Vec::new();
            let mut srcs = BTreeSet::new();
            for f in fetches {
                srcs.insert(f.source);
                raw.extend(f.lines);
            }
            (
                self.parser.parse_lines(&raw),
                srcs.into_iter().collect(),
                warnings,
            )
        } else if let Some(snap) = self.session.latest_snapshot() {
            (snap.events, snap.sources, Vec::new())
        } else {
            let plan = self.resolve_auto_sources().await?;
            let mut warnings = plan.warnings;
            let (fetches, fetch_warnings) =
                self.fetch_many(&plan.sources, &params.window, true).await?;
            warnings.extend(fetch_warnings);
            let mut raw = Vec::new();
            let mut srcs = BTreeSet::new();
            for f in fetches {
                srcs.insert(f.source);
                raw.extend(f.lines);
            }
            (
                self.parser.parse_lines(&raw),
                srcs.into_iter().collect(),
                warnings,
            )
        };

        let matched: Vec<LogEvent> = events
            .into_iter()
            .filter(|ev| {
                if let Some(min_sev) = params.min_severity
                    && ev.severity < min_sev
                {
                    return false;
                }
                if let Some(fk) = &params.field_key {
                    let Some(val) = ev.fields.get(fk) else {
                        return false;
                    };
                    if let Some(expected) = &params.field_value
                        && !val.eq_ignore_ascii_case(expected)
                    {
                        return false;
                    }
                }
                if params.query.is_empty() {
                    return true;
                }
                if let Some(re) = &compiled_regex {
                    re.is_match(&ev.message) || re.is_match(&ev.raw)
                } else {
                    ev.message.to_ascii_lowercase().contains(&lower_needle)
                        || ev.raw.to_ascii_lowercase().contains(&lower_needle)
                }
            })
            .collect();

        let total_matches = matched.len();
        let collapsed = collapse_events(&matched, &self.noise_filter, params.detail);
        let sample_events = matched
            .into_iter()
            .take(params.detail.max_search_samples())
            .collect();

        Ok(SearchReport {
            query: params.query,
            sources_searched,
            warnings,
            total_matches,
            suppressed_noise_lines: collapsed.suppressed_noise_lines,
            trace_clusters: collapsed.trace_clusters,
            template_clusters: collapsed.template_clusters,
            sample_events,
        })
    }

    pub async fn watch_source(&self, source: LogSourceId) -> Result<WatchStatus, DomainError> {
        let ring = self.session.create_watch_ring(&source)?;
        let guard = self.source.start_watch(&source, ring.clone()).await?;
        Ok(self.session.register_watch(source, ring, guard))
    }

    pub fn unwatch_source(&self, source: &LogSourceId) -> Result<WatchStatus, DomainError> {
        self.session.stop_watch(source)
    }

    pub fn active_watches(&self) -> Vec<WatchStatus> {
        self.session.active_watches()
    }

    /// Stop all active background watch streams cleanly during server shutdown (ADR-0010).
    pub fn shutdown(&self) -> usize {
        self.session.stop_all_watches()
    }

    async fn resolve_auto_sources(&self) -> Result<AutoDiscoveryPlan, DomainError> {
        let discovered = self.source.list_sources().await?;
        let max_sources = self.config.session.max_auto_sources.max(1);

        // Exclude synthetic `compose:<project>` groups during auto-discovery so Compose containers
        // are never fetched twice (ADR-0009).
        let concrete: Vec<SourceDescriptor> = discovered
            .into_iter()
            .filter(|d| d.id.kind() != SourceKind::ComposeProject)
            .collect();

        if concrete.is_empty() {
            return Err(DomainError::InvalidQuery(
                "no log sources discovered; specify `sources` explicitly or configure hiss.toml"
                    .to_owned(),
            ));
        }

        let mut docker_sources: Vec<&SourceDescriptor> = Vec::new();
        let mut file_sources: Vec<&SourceDescriptor> = Vec::new();
        for desc in &concrete {
            match desc.id.kind() {
                SourceKind::DockerContainer => docker_sources.push(desc),
                SourceKind::LocalFile => file_sources.push(desc),
                SourceKind::ComposeProject => {}
            }
        }

        let total_concrete = concrete.len();
        let mut warnings = Vec::new();

        // Workspace Compose auto-detection (only when hiss.toml doesn't specify explicit Docker filters).
        let explicit_docker_filter = !self.config.docker.allow_compose_projects.is_empty()
            || !self.config.docker.allow_containers.is_empty();
        if !explicit_docker_filter
            && let Some(project) = detect_workspace_compose_project(
                self.cwd.as_deref(),
                &docker_sources,
                &self.compose_patterns,
            )
        {
            let matching_containers: Vec<&SourceDescriptor> = docker_sources
                .iter()
                .copied()
                .filter(|d| {
                    d.group.as_deref() == Some(project.as_str())
                        || d.labels
                            .get("com.docker.compose.project")
                            .map(String::as_str)
                            == Some(project.as_str())
                })
                .collect();

            if !matching_containers.is_empty() {
                // Strict workspace scoping: ONLY this Compose project's containers + workspace `.log` files.
                let prioritized = prioritize_sources(&matching_containers, &file_sources);
                let selected: Vec<LogSourceId> =
                    prioritized.into_iter().take(max_sources).collect();
                let omitted_sources = total_concrete.saturating_sub(selected.len());
                return Ok(AutoDiscoveryPlan {
                    sources: selected,
                    scope_note: Some(format!("workspace compose:{project}")),
                    omitted_sources,
                    warnings,
                });
            }

            warnings.push(format!(
                "detected workspace compose project `{project}`, but no matching containers are running"
            ));
            if !file_sources.is_empty() {
                let mut selected: Vec<LogSourceId> =
                    file_sources.iter().map(|d| d.id.clone()).collect();
                selected.sort();
                selected.dedup();
                selected.truncate(max_sources);
                let omitted_sources = total_concrete.saturating_sub(selected.len());
                return Ok(AutoDiscoveryPlan {
                    sources: selected,
                    scope_note: Some("workspace local files".to_owned()),
                    omitted_sources,
                    warnings,
                });
            }
        }

        // General prioritized auto-discovery across container runtimes and workspace files.
        let prioritized = prioritize_sources(&docker_sources, &file_sources);

        let selected: Vec<LogSourceId> = prioritized.into_iter().take(max_sources).collect();
        let omitted_sources = total_concrete.saturating_sub(selected.len());
        let scope_note = if omitted_sources > 0 {
            Some(format!("auto (top {} prioritized)", selected.len()))
        } else {
            None
        };

        Ok(AutoDiscoveryPlan {
            sources: selected,
            scope_note,
            omitted_sources,
            warnings,
        })
    }

    async fn fetch_many(
        &self,
        sources: &[LogSourceId],
        window: &QueryWindow,
        auto_discovered: bool,
    ) -> Result<(Vec<FetchResult>, Vec<String>), DomainError> {
        let strict_single = !auto_discovered && sources.len() == 1;
        let concurrency = self.config.session.fetch_concurrency.max(1);
        let semaphore = Arc::new(Semaphore::new(concurrency));
        let now = Utc::now();

        let mut indexed_results: Vec<(usize, Vec<FetchResult>)> = Vec::new();
        let mut warnings = Vec::new();
        let mut join_set: JoinSet<(usize, LogSourceId, Result<Vec<FetchResult>, DomainError>)> =
            JoinSet::new();

        for (idx, src) in sources.iter().enumerate() {
            if let Some((watched, active_streams)) = self.session.watched_snapshot(src) {
                if active_streams == 0 {
                    warnings.push(format!(
                        "watch `{src}` has 0 active streams (watched container may have stopped or file may have been removed)"
                    ));
                }
                if !watched.is_empty() {
                    let since = window.effective_since(now);
                    let mut by_source: BTreeMap<LogSourceId, Vec<_>> = BTreeMap::new();
                    for line in watched {
                        let after_since =
                            since.is_none_or(|s| line.timestamp.is_none_or(|t| t >= s));
                        let before_until = window
                            .until
                            .is_none_or(|u| line.timestamp.is_none_or(|t| t <= u));
                        if after_since && before_until {
                            by_source.entry(line.source.clone()).or_default().push(line);
                        }
                    }
                    let grouped: Vec<FetchResult> = if by_source.is_empty() {
                        vec![FetchResult {
                            source: src.clone(),
                            lines: Vec::new(),
                            truncated_lines: false,
                            truncated_bytes: false,
                            health: None,
                        }]
                    } else {
                        by_source
                            .into_iter()
                            .map(|(concrete_src, lines)| FetchResult {
                                source: concrete_src,
                                lines,
                                truncated_lines: false,
                                truncated_bytes: false,
                                health: None,
                            })
                            .collect()
                    };
                    indexed_results.push((idx, grouped));
                    continue;
                }
            }

            let sem = semaphore.clone();
            let adapter = self.source.clone();
            let src_owned = src.clone();
            let win_owned = window.clone();
            join_set.spawn(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return (
                        idx,
                        src_owned,
                        Err(DomainError::Adapter {
                            adapter: "engine".to_owned(),
                            message: "fetch concurrency semaphore closed".to_owned(),
                        }),
                    );
                };
                let res = adapter.fetch(&src_owned, &win_owned).await;
                (idx, src_owned, res)
            });
        }

        let mut first_error: Option<DomainError> = None;

        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((idx, src, Ok(fetched))) => {
                    let _ = src;
                    indexed_results.push((idx, fetched));
                }
                Ok((_, src, Err(err))) => {
                    if strict_single {
                        return Err(err);
                    }
                    warnings.push(format!("source `{src}` skipped: {err}"));
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
                Err(join_err) => {
                    let err = DomainError::Adapter {
                        adapter: "engine".to_owned(),
                        message: format!("fetch task panicked: {join_err}"),
                    };
                    if strict_single {
                        return Err(err);
                    }
                    warnings.push(format!("source fetch failed: {err}"));
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }
        }

        if indexed_results.is_empty()
            && let Some(err) = first_error
        {
            return Err(err);
        }

        indexed_results.sort_by_key(|(idx, _)| *idx);
        let results: Vec<FetchResult> = indexed_results
            .into_iter()
            .flat_map(|(_, batch)| batch)
            .collect();
        Ok((results, warnings))
    }
}

struct AutoDiscoveryPlan {
    sources: Vec<LogSourceId>,
    scope_note: Option<String>,
    omitted_sources: usize,
    warnings: Vec<String>,
}

fn is_unhealthy_container(desc: &SourceDescriptor) -> bool {
    if desc.health.has_lifecycle_fault() {
        return true;
    }
    let lower = desc.health.status.to_ascii_lowercase();
    lower.contains("restarting") || lower.contains("unhealthy") || lower.contains("oom")
}

fn is_running_container(desc: &SourceDescriptor) -> bool {
    desc.health
        .status
        .to_ascii_lowercase()
        .starts_with("running")
}

fn prioritize_sources(
    docker: &[&SourceDescriptor],
    files: &[&SourceDescriptor],
) -> Vec<LogSourceId> {
    let mut tier1_unhealthy: Vec<LogSourceId> = Vec::new();
    let mut tier3_running: Vec<LogSourceId> = Vec::new();
    let mut tier4_exited: Vec<LogSourceId> = Vec::new();

    for desc in docker {
        if is_unhealthy_container(desc) {
            tier1_unhealthy.push(desc.id.clone());
        } else if is_running_container(desc) {
            tier3_running.push(desc.id.clone());
        } else {
            tier4_exited.push(desc.id.clone());
        }
    }

    let mut tier2_files: Vec<LogSourceId> = files.iter().map(|d| d.id.clone()).collect();

    tier1_unhealthy.sort();
    tier2_files.sort();
    tier3_running.sort();
    tier4_exited.sort();

    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for id in tier1_unhealthy
        .into_iter()
        .chain(tier2_files)
        .chain(tier3_running)
        .chain(tier4_exited)
    {
        if seen.insert(id.clone()) {
            out.push(id);
        }
    }
    out
}

struct CompiledComposePattern {
    pattern: String,
    matcher: GlobMatcher,
    has_glob: bool,
    static_prefix: PathBuf,
    max_rel_depth: usize,
    parent_dir_exact: Option<String>,
}

fn has_glob_meta(s: &str) -> bool {
    s.contains(['*', '?', '[', '{'])
}

fn compile_compose_patterns(
    compose_files: &[String],
    extra_compose_files: &[String],
) -> Result<Vec<CompiledComposePattern>, DomainError> {
    let mut compiled = Vec::new();
    let mut seen = BTreeSet::new();

    for (label, raw) in compose_files
        .iter()
        .map(|p| ("docker.compose_files", p))
        .chain(
            extra_compose_files
                .iter()
                .map(|p| ("docker.extra_compose_files", p)),
        )
    {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let normalized = trimmed.replace('\\', "/");
        let normalized = normalized.trim_start_matches("./").to_owned();
        if normalized.is_empty()
            || normalized.starts_with('/')
            || Path::new(&normalized).is_absolute()
            || normalized.split('/').any(|seg| seg == "..")
        {
            return Err(DomainError::Config(format!(
                "invalid {label} pattern `{raw}`: must be a relative path inside the workspace without `..`"
            )));
        }
        if !seen.insert(normalized.clone()) {
            continue;
        }

        let matcher = GlobBuilder::new(&normalized)
            .literal_separator(true)
            .build()
            .map_err(|err| DomainError::Config(format!("invalid {label} glob `{raw}`: {err}")))?
            .compile_matcher();

        let segments: Vec<&str> = normalized.split('/').collect();
        let has_glob = has_glob_meta(&normalized);
        let mut static_prefix = PathBuf::new();
        for seg in &segments[..segments.len().saturating_sub(1)] {
            if has_glob_meta(seg) {
                break;
            }
            static_prefix.push(seg);
        }
        let max_rel_depth = if segments.contains(&"**") {
            4
        } else {
            segments.len()
        };
        let parent_segments = &segments[..segments.len().saturating_sub(1)];
        let parent_dir_exact = if parent_segments.iter().all(|seg| !has_glob_meta(seg)) {
            Some(parent_segments.join("/"))
        } else {
            None
        };

        compiled.push(CompiledComposePattern {
            pattern: normalized,
            matcher,
            has_glob,
            static_prefix,
            max_rel_depth,
            parent_dir_exact,
        });
    }

    Ok(compiled)
}

fn collect_workspace_roots(canon_cwd: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut dir: Option<&Path> = Some(canon_cwd);
    for _ in 0..8 {
        let Some(cur) = dir else { break };
        roots.push(cur.to_path_buf());
        if cur.join(".git").exists() {
            break;
        }
        dir = cur.parent();
    }
    roots
}

fn path_to_slash_rel(path: &Path) -> String {
    path.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn strip_prefix_rel(candidate: &Path, root: &Path) -> Option<String> {
    if let Ok(rel) = candidate.strip_prefix(root) {
        return Some(path_to_slash_rel(rel));
    }
    let canon_candidate = fs::canonicalize(candidate).ok()?;
    let rel = canon_candidate.strip_prefix(root).ok()?;
    Some(path_to_slash_rel(rel))
}

fn is_ignored_walk_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | "target" | "node_modules" | "vendor" | ".venv" | ".hg" | ".svn"
    )
}

fn find_matching_compose_files(cur: &Path, pat: &CompiledComposePattern) -> Vec<PathBuf> {
    const MAX_VISITED_ENTRIES: usize = 512;

    if !pat.has_glob {
        let candidate = cur.join(&pat.pattern);
        return if candidate.is_file() {
            vec![candidate]
        } else {
            Vec::new()
        };
    }

    let start_dir = if pat.static_prefix.as_os_str().is_empty() {
        cur.to_path_buf()
    } else {
        cur.join(&pat.static_prefix)
    };
    if !start_dir.is_dir() {
        return Vec::new();
    }

    let prefix_depth = pat.static_prefix.components().count();
    let mut matches = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(start_dir, prefix_depth)];
    let mut visited = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > MAX_VISITED_ENTRIES {
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            let next_depth = depth + 1;
            if ft.is_file() {
                if next_depth <= pat.max_rel_depth
                    && let Ok(rel) = path.strip_prefix(cur)
                    && pat.matcher.is_match(path_to_slash_rel(rel))
                {
                    matches.push(path);
                }
            } else if ft.is_dir()
                && next_depth < pat.max_rel_depth
                && !entry.file_name().to_str().is_some_and(is_ignored_walk_dir)
            {
                stack.push((path, next_depth));
            }
        }
        if visited > MAX_VISITED_ENTRIES {
            break;
        }
    }

    matches.sort();
    matches
}

fn detect_workspace_compose_project(
    cwd: Option<&Path>,
    docker_sources: &[&SourceDescriptor],
    compose_patterns: &[CompiledComposePattern],
) -> Option<String> {
    let cwd = cwd?;
    let canon_cwd = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());

    // 1a. Prefer exact or ancestor match against Docker's `com.docker.compose.project.working_dir` label.
    let mut best_label_match: Option<(usize, String)> = None;
    for desc in docker_sources {
        let Some(wd) = desc.labels.get("com.docker.compose.project.working_dir") else {
            continue;
        };
        let wd_path = fs::canonicalize(wd).unwrap_or_else(|_| PathBuf::from(wd));
        if canon_cwd == wd_path || canon_cwd.starts_with(&wd_path) {
            let project = desc
                .labels
                .get("com.docker.compose.project")
                .cloned()
                .or_else(|| desc.group.clone());
            if let Some(proj) = project {
                let depth = wd_path.components().count();
                if best_label_match
                    .as_ref()
                    .is_none_or(|(best_depth, _)| depth > *best_depth)
                {
                    best_label_match = Some((depth, proj));
                }
            }
        }
    }
    if let Some((_, proj)) = best_label_match {
        return Some(proj);
    }

    let workspace_roots = collect_workspace_roots(&canon_cwd);

    // 1b. Match running containers whose Compose `config_files` (or `working_dir`) match a configured
    // pattern inside the workspace (handles subdirectory layouts like `docker/docker-compose.yml`).
    let mut best_pattern_label_match: Option<(usize, usize, String)> = None;
    for (root_dist, root) in workspace_roots.iter().enumerate() {
        for desc in docker_sources {
            let Some(proj) = desc
                .labels
                .get("com.docker.compose.project")
                .cloned()
                .or_else(|| desc.group.clone())
            else {
                continue;
            };

            let config_files: Vec<&str> = desc
                .labels
                .get("com.docker.compose.project.config_files")
                .map_or_default(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect()
                });

            let matched_pat_idx = if config_files.is_empty() {
                desc.labels
                    .get("com.docker.compose.project.working_dir")
                    .and_then(|wd| strip_prefix_rel(Path::new(wd), root))
                    .and_then(|rel_wd| {
                        compose_patterns
                            .iter()
                            .position(|p| p.parent_dir_exact.as_deref() == Some(rel_wd.as_str()))
                    })
            } else {
                config_files
                    .iter()
                    .filter_map(|cf| strip_prefix_rel(Path::new(cf), root))
                    .filter_map(|rel| {
                        compose_patterns
                            .iter()
                            .position(|p| p.matcher.is_match(&rel))
                    })
                    .min()
            };

            if let Some(pat_idx) = matched_pat_idx {
                let is_better = best_pattern_label_match.as_ref().is_none_or(
                    |(best_dist, best_idx, best_proj)| {
                        (root_dist, pat_idx, proj.as_str())
                            < (*best_dist, *best_idx, best_proj.as_str())
                    },
                );
                if is_better {
                    best_pattern_label_match = Some((root_dist, pat_idx, proj));
                }
            }
        }
    }
    if let Some((_, _, proj)) = best_pattern_label_match {
        return Some(proj);
    }

    // 2. Fall back to walking upward from `cwd` (stopping at `.git`) for configured compose patterns.
    for cur in &workspace_roots {
        for pat in compose_patterns {
            let files = find_matching_compose_files(cur, pat);
            if let Some(candidate) = files.first() {
                if let Some(explicit_name) = parse_compose_top_level_name(candidate) {
                    return Some(explicit_name);
                }
                if let Some(base) = candidate
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                {
                    let normalized = normalize_compose_project_name(base);
                    if !normalized.is_empty() {
                        return Some(normalized);
                    }
                }
            }
        }
    }

    None
}

fn parse_compose_top_level_name(path: &Path) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    for line in content.lines() {
        // Strictly match column-0 top-level `name:` to avoid service-level nested keys.
        if let Some(rest) = line.strip_prefix("name:") {
            let without_comment = rest.split('#').next().unwrap_or(rest).trim();
            let unquoted = without_comment
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| {
                    without_comment
                        .strip_prefix('\'')
                        .and_then(|s| s.strip_suffix('\''))
                })
                .unwrap_or(without_comment)
                .trim();
            let normalized = normalize_compose_project_name(unquoted);
            if !normalized.is_empty() {
                return Some(normalized);
            }
        }
    }
    None
}

fn normalize_compose_project_name(raw: &str) -> String {
    raw.to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect()
}

/// Select chronological, deduplicated key `WARN+` events inside an anomaly window.
/// Keeps the first and last occurrence of each `(source, normalized_template)` so a
/// repetitive error storm never crowds out triggering or recovery events from other sources.
fn select_highlighted_events(events: Vec<LogEvent>, limit: usize) -> Vec<LogEvent> {
    let mut warn_plus: Vec<LogEvent> = events
        .into_iter()
        .filter(|ev| ev.severity >= Severity::Warn)
        .collect();
    warn_plus.sort_by(|a, b| a.timestamp.cmp(&b.timestamp).then_with(|| a.id.cmp(&b.id)));

    let mut groups: BTreeMap<(LogSourceId, String), (usize, Option<usize>)> = BTreeMap::new();
    for (idx, ev) in warn_plus.iter().enumerate() {
        let key = (ev.source.clone(), normalize_volatile(&ev.message));
        groups
            .entry(key)
            .and_modify(|(_, last)| *last = Some(idx))
            .or_insert((idx, None));
    }

    let mut picked_indices: Vec<usize> = Vec::new();
    for (first, last) in groups.values() {
        picked_indices.push(*first);
        if let Some(last_idx) = last {
            picked_indices.push(*last_idx);
        }
    }
    picked_indices.sort_unstable();
    picked_indices.dedup();
    picked_indices.truncate(limit);

    picked_indices
        .into_iter()
        .map(|idx| warn_plus[idx].clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hiss_domain::{BoxFuture, RawLineSink, RawLogLine, StreamKind, WatchGuard};
    use std::sync::Mutex;

    struct NoopGuard(usize);
    impl WatchGuard for NoopGuard {
        fn stop(&self) {}
        fn active_streams(&self) -> usize {
            self.0
        }
    }

    struct MockSource {
        descriptors: Vec<SourceDescriptor>,
        fetches: BTreeMap<LogSourceId, Result<Vec<FetchResult>, String>>,
        sinks: Mutex<BTreeMap<LogSourceId, Arc<dyn RawLineSink>>>,
    }

    impl MockSource {
        fn new(
            descriptors: Vec<SourceDescriptor>,
            fetches: BTreeMap<LogSourceId, Result<Vec<FetchResult>, String>>,
        ) -> Arc<Self> {
            Arc::new(Self {
                descriptors,
                fetches,
                sinks: Mutex::new(BTreeMap::new()),
            })
        }
    }

    impl LogSource for MockSource {
        fn list_sources(&self) -> BoxFuture<'_, Result<Vec<SourceDescriptor>, DomainError>> {
            let out = self.descriptors.clone();
            Box::pin(async move { Ok(out) })
        }

        fn fetch(
            &self,
            source: &LogSourceId,
            _window: &QueryWindow,
        ) -> BoxFuture<'_, Result<Vec<FetchResult>, DomainError>> {
            let res = self.fetches.get(source).cloned();
            let src_s = source.to_string();
            Box::pin(async move {
                match res {
                    Some(Ok(batch)) => Ok(batch),
                    Some(Err(msg)) => Err(DomainError::SourceNotFound(msg)),
                    None => Err(DomainError::SourceNotFound(src_s)),
                }
            })
        }

        fn start_watch(
            &self,
            source: &LogSourceId,
            sink: Arc<dyn RawLineSink>,
        ) -> BoxFuture<'_, Result<Box<dyn WatchGuard>, DomainError>> {
            self.sinks.lock().unwrap().insert(source.clone(), sink);
            Box::pin(async move { Ok(Box::new(NoopGuard(2)) as Box<dyn WatchGuard>) })
        }
    }

    fn make_desc(
        id: LogSourceId,
        group: Option<&str>,
        status: &str,
        oom: bool,
        labels: BTreeMap<String, String>,
    ) -> SourceDescriptor {
        SourceDescriptor {
            display_name: id.target().to_owned(),
            id,
            group: group.map(str::to_owned),
            labels,
            health: SourceHealth {
                status: status.to_owned(),
                oom_killed: oom,
                ..SourceHealth::default()
            },
        }
    }

    fn ok_fetch(src: &LogSourceId, raw: &str) -> Vec<FetchResult> {
        vec![FetchResult {
            source: src.clone(),
            lines: vec![RawLogLine {
                source: src.clone(),
                stream: StreamKind::Stdout,
                timestamp: Some(Utc::now()),
                raw: raw.to_owned(),
                metadata: BTreeMap::new(),
            }],
            truncated_lines: false,
            truncated_bytes: false,
            health: None,
        }]
    }

    #[tokio::test]
    async fn auto_discovery_dedups_compose_groups_prioritizes_unhealthy_and_caps() {
        let dir = tempfile::tempdir().unwrap();
        let bad = LogSourceId::docker("broken-worker").unwrap();
        let file = LogSourceId::file("app.log").unwrap();
        let run1 = LogSourceId::docker("api-1").unwrap();
        let run2 = LogSourceId::docker("api-2").unwrap();
        let compose = LogSourceId::compose("shop").unwrap();
        let exited = LogSourceId::docker("clean-job").unwrap();

        let descriptors = vec![
            make_desc(
                run1.clone(),
                Some("shop"),
                "running (Up 1h)",
                false,
                BTreeMap::new(),
            ),
            make_desc(
                run2.clone(),
                Some("shop"),
                "running (Up 1h)",
                false,
                BTreeMap::new(),
            ),
            make_desc(
                bad.clone(),
                Some("shop"),
                "exited (Exited (137))",
                true,
                BTreeMap::new(),
            ),
            make_desc(
                compose,
                Some("shop"),
                "group (3 services)",
                false,
                BTreeMap::new(),
            ),
            make_desc(
                file.clone(),
                Some("local_files"),
                "file (10 bytes)",
                false,
                BTreeMap::new(),
            ),
            make_desc(
                exited,
                Some("shop"),
                "exited (Exited (0))",
                false,
                BTreeMap::new(),
            ),
        ];

        let mut fetches = BTreeMap::new();
        fetches.insert(bad.clone(), Ok(ok_fetch(&bad, "ERROR oom")));
        fetches.insert(file.clone(), Ok(ok_fetch(&file, "ERROR local")));
        fetches.insert(run1.clone(), Ok(ok_fetch(&run1, "INFO ok1")));
        fetches.insert(run2.clone(), Ok(ok_fetch(&run2, "INFO ok2")));

        let mut cfg = AppConfig::default();
        cfg.session.max_auto_sources = 3;
        let svc = HissService::with_defaults_in_dir(
            MockSource::new(descriptors, fetches),
            cfg,
            dir.path().to_path_buf(),
        )
        .unwrap();

        let report = svc
            .triage_logs(TriageParams {
                sources: vec![],
                window: svc.default_window(),
                detail: DetailLevel::Compact,
                max_tokens: None,
                format: OutputFormat::Text,
            })
            .await
            .unwrap();

        // Top 3 must be: unhealthy container, local file, and first running container (no compose double-fetch).
        assert_eq!(report.sources.len(), 3);
        assert!(report.sources.contains(&bad));
        assert!(report.sources.contains(&file));
        assert!(report.sources.contains(&run1));
        assert!(!report.sources.contains(&run2));
        assert_eq!(report.omitted_sources, 2);
        assert_eq!(report.total_raw_lines, 3);
    }

    #[tokio::test]
    async fn auto_discovery_strictly_scopes_to_workspace_compose_project() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("compose.yaml"),
            "name: my-shop\nservices:\n  api: {}\n",
        )
        .unwrap();

        let shop_api = LogSourceId::docker("my-shop-api").unwrap();
        let other_app = LogSourceId::docker("unrelated-db").unwrap();
        let local_log = LogSourceId::file("logs/dev.log").unwrap();

        let descriptors = vec![
            make_desc(
                shop_api.clone(),
                Some("my-shop"),
                "running",
                false,
                BTreeMap::new(),
            ),
            make_desc(
                other_app.clone(),
                Some("other"),
                "running",
                false,
                BTreeMap::new(),
            ),
            make_desc(
                local_log.clone(),
                Some("local_files"),
                "file (10 bytes)",
                false,
                BTreeMap::new(),
            ),
        ];

        let mut fetches = BTreeMap::new();
        fetches.insert(shop_api.clone(), Ok(ok_fetch(&shop_api, "ERROR shop fail")));
        fetches.insert(
            other_app.clone(),
            Ok(ok_fetch(&other_app, "ERROR unrelated")),
        );
        fetches.insert(local_log.clone(), Ok(ok_fetch(&local_log, "WARN dev log")));

        let svc = HissService::with_defaults_in_dir(
            MockSource::new(descriptors, fetches),
            AppConfig::default(),
            dir.path().to_path_buf(),
        )
        .unwrap();

        let report = svc
            .triage_logs(TriageParams {
                sources: vec![],
                window: svc.default_window(),
                detail: DetailLevel::Compact,
                max_tokens: None,
                format: OutputFormat::Text,
            })
            .await
            .unwrap();

        assert_eq!(
            report.scope_note.as_deref(),
            Some("workspace compose:my-shop")
        );
        assert!(report.sources.contains(&shop_api));
        assert!(report.sources.contains(&local_log));
        assert!(!report.sources.contains(&other_app));
        assert_eq!(report.omitted_sources, 1);
    }

    #[tokio::test]
    async fn auto_discovery_errors_clearly_when_no_container_or_file_sources_exist() {
        let dir = tempfile::tempdir().unwrap();
        let svc = HissService::with_defaults_in_dir(
            MockSource::new(Vec::new(), BTreeMap::new()),
            AppConfig::default(),
            dir.path().to_path_buf(),
        )
        .unwrap();

        let err = svc
            .triage_logs(TriageParams {
                sources: vec![],
                window: svc.default_window(),
                detail: DetailLevel::Compact,
                max_tokens: None,
                format: OutputFormat::Text,
            })
            .await
            .unwrap_err();

        assert!(err.to_string().contains("no log sources discovered"));
    }

    #[tokio::test]
    async fn fetch_many_partial_success_warns_on_multi_source_and_fails_fast_on_single() {
        let dir = tempfile::tempdir().unwrap();
        let good = LogSourceId::docker("good").unwrap();
        let gone = LogSourceId::docker("gone").unwrap();

        let mut fetches = BTreeMap::new();
        fetches.insert(good.clone(), Ok(ok_fetch(&good, "ERROR still here")));
        fetches.insert(gone.clone(), Err("docker:gone".to_owned()));

        let svc = HissService::with_defaults_in_dir(
            MockSource::new(vec![], fetches),
            AppConfig::default(),
            dir.path().to_path_buf(),
        )
        .unwrap();

        // Single explicit failing source must fail fast.
        let single_err = svc
            .triage_logs(TriageParams {
                sources: vec![gone.clone()],
                window: svc.default_window(),
                detail: DetailLevel::Compact,
                max_tokens: None,
                format: OutputFormat::Text,
            })
            .await;
        assert!(single_err.is_err());

        // Multi-source explicit call with 1 valid + 1 gone returns partial results + warning.
        let multi = svc
            .triage_logs(TriageParams {
                sources: vec![good.clone(), gone],
                window: svc.default_window(),
                detail: DetailLevel::Compact,
                max_tokens: None,
                format: OutputFormat::Text,
            })
            .await
            .unwrap();
        assert_eq!(multi.sources, vec![good]);
        assert_eq!(multi.warnings.len(), 1);
        assert!(multi.warnings[0].contains("docker:gone"));
    }

    #[tokio::test]
    async fn triage_reads_fan_out_compose_watch_ring_grouped_by_concrete_container() {
        let dir = tempfile::tempdir().unwrap();
        let compose = LogSourceId::compose("shop").unwrap();
        let api = LogSourceId::docker("shop-api").unwrap();
        let worker = LogSourceId::docker("shop-worker").unwrap();

        let mock = MockSource::new(vec![], BTreeMap::new());
        let svc = HissService::with_defaults_in_dir(
            mock.clone(),
            AppConfig::default(),
            dir.path().to_path_buf(),
        )
        .unwrap();

        let status = svc.watch_source(compose.clone()).await.unwrap();
        assert_eq!(status.active_streams, 2);

        {
            let sinks = mock.sinks.lock().unwrap();
            let sink = sinks.get(&compose).unwrap();
            sink.push(RawLogLine {
                source: api.clone(),
                stream: StreamKind::Stdout,
                timestamp: Some(Utc::now()),
                raw: "ERROR api boom".to_owned(),
                metadata: BTreeMap::new(),
            });
            sink.push(RawLogLine {
                source: worker.clone(),
                stream: StreamKind::Stderr,
                timestamp: Some(Utc::now()),
                raw: "ERROR worker boom".to_owned(),
                metadata: BTreeMap::new(),
            });
        }

        let report = svc
            .triage_logs(TriageParams {
                sources: vec![compose],
                window: svc.default_window(),
                detail: DetailLevel::Compact,
                max_tokens: None,
                format: OutputFormat::Text,
            })
            .await
            .unwrap();

        assert!(report.sources.contains(&api));
        assert!(report.sources.contains(&worker));
        assert_eq!(report.total_raw_lines, 2);
    }

    #[test]
    fn slice_anomaly_highlighted_events_preserve_chronological_order() {
        let base = Utc::now();
        let src = LogSourceId::file("indexer.log").unwrap();
        let mk = |id: u64, offset_secs: i64, severity: Severity, msg: &str| LogEvent {
            id,
            source: src.clone(),
            stream: StreamKind::Stderr,
            timestamp: Some(base + TimeDelta::seconds(offset_secs)),
            severity,
            message: msg.to_owned(),
            raw: msg.to_owned(),
            trace_id: None,
            span_id: None,
            fields: BTreeMap::new(),
            stack_trace: None,
        };

        let events = vec![
            mk(1, 0, Severity::Warn, "precursor config reload rev=482"),
            mk(2, 5, Severity::Error, "error spike #1"),
            mk(3, 10, Severity::Fatal, "fatal crash #2"),
            mk(4, 25, Severity::Warn, "rollback config rev=481"),
        ];

        let highlighted = select_highlighted_events(events, 3);
        assert_eq!(highlighted.len(), 3);
        let timestamps: Vec<_> = highlighted.iter().filter_map(|e| e.timestamp).collect();
        assert!(
            timestamps.windows(2).all(|w| w[0] <= w[1]),
            "highlighted anomaly events must remain chronologically ordered: {timestamps:?}"
        );
    }

    #[tokio::test]
    async fn auto_discovery_matches_subdir_compose_via_docker_config_files_label() {
        let dir = tempfile::tempdir().unwrap();
        let canon = fs::canonicalize(dir.path()).unwrap();
        let compose_file = canon.join("docker").join("docker-compose.yml");
        fs::create_dir_all(compose_file.parent().unwrap()).unwrap();
        fs::write(&compose_file, "services:\n  api: {}\n").unwrap();

        let api = LogSourceId::docker("custom-proj-api").unwrap();
        let other = LogSourceId::docker("other-stack-db").unwrap();

        let mut labels = BTreeMap::new();
        labels.insert(
            "com.docker.compose.project".to_owned(),
            "custom-proj".to_owned(),
        );
        labels.insert(
            "com.docker.compose.project.working_dir".to_owned(),
            compose_file.parent().unwrap().display().to_string(),
        );
        labels.insert(
            "com.docker.compose.project.config_files".to_owned(),
            compose_file.display().to_string(),
        );

        let descriptors = vec![
            make_desc(api.clone(), Some("custom-proj"), "running", false, labels),
            make_desc(
                other.clone(),
                Some("other-stack"),
                "running",
                false,
                BTreeMap::new(),
            ),
        ];

        let mut fetches = BTreeMap::new();
        fetches.insert(api.clone(), Ok(ok_fetch(&api, "ERROR subdir compose")));
        fetches.insert(other.clone(), Ok(ok_fetch(&other, "ERROR unrelated")));

        let svc = HissService::with_defaults_in_dir(
            MockSource::new(descriptors, fetches),
            AppConfig::default(),
            dir.path().to_path_buf(),
        )
        .unwrap();

        let report = svc
            .triage_logs(TriageParams {
                sources: vec![],
                window: svc.default_window(),
                detail: DetailLevel::Compact,
                max_tokens: None,
                format: OutputFormat::Text,
            })
            .await
            .unwrap();

        assert_eq!(
            report.scope_note.as_deref(),
            Some("workspace compose:custom-proj")
        );
        assert_eq!(report.sources, vec![api]);
        assert_eq!(report.omitted_sources, 1);
    }

    #[tokio::test]
    async fn auto_discovery_finds_local_and_extra_compose_files_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("docker-compose.local.yml"),
            "name: local-dev\nservices:\n  web: {}\n",
        )
        .unwrap();

        let web = LogSourceId::docker("local-dev-web").unwrap();
        let descriptors = vec![make_desc(
            web.clone(),
            Some("local-dev"),
            "running",
            false,
            BTreeMap::new(),
        )];
        let mut fetches = BTreeMap::new();
        fetches.insert(web.clone(), Ok(ok_fetch(&web, "ERROR local dev")));

        let svc = HissService::with_defaults_in_dir(
            MockSource::new(descriptors, fetches),
            AppConfig::default(),
            dir.path().to_path_buf(),
        )
        .unwrap();

        let report = svc
            .triage_logs(TriageParams {
                sources: vec![],
                window: svc.default_window(),
                detail: DetailLevel::Compact,
                max_tokens: None,
                format: OutputFormat::Text,
            })
            .await
            .unwrap();
        assert_eq!(
            report.scope_note.as_deref(),
            Some("workspace compose:local-dev")
        );
        assert_eq!(report.sources, vec![web]);

        // Now verify `extra_compose_files` picks up custom subdirectory glob layouts.
        let dir2 = tempfile::tempdir().unwrap();
        let custom_dir = dir2.path().join("infra");
        fs::create_dir_all(&custom_dir).unwrap();
        fs::write(
            custom_dir.join("compose.staging.yaml"),
            "name: stage-app\nservices:\n  api: {}\n",
        )
        .unwrap();

        let api = LogSourceId::docker("stage-app-api").unwrap();
        let descriptors2 = vec![make_desc(
            api.clone(),
            Some("stage-app"),
            "running",
            false,
            BTreeMap::new(),
        )];
        let mut fetches2 = BTreeMap::new();
        fetches2.insert(api.clone(), Ok(ok_fetch(&api, "ERROR stage")));

        let mut cfg = AppConfig::default();
        cfg.docker
            .extra_compose_files
            .push("infra/compose.*.{yaml,yml}".to_owned());

        let svc2 = HissService::with_defaults_in_dir(
            MockSource::new(descriptors2, fetches2),
            cfg,
            dir2.path().to_path_buf(),
        )
        .unwrap();

        let report2 = svc2
            .triage_logs(TriageParams {
                sources: vec![],
                window: svc2.default_window(),
                detail: DetailLevel::Compact,
                max_tokens: None,
                format: OutputFormat::Text,
            })
            .await
            .unwrap();
        assert_eq!(
            report2.scope_note.as_deref(),
            Some("workspace compose:stage-app")
        );
        assert_eq!(report2.sources, vec![api]);
    }

    #[test]
    fn compose_patterns_reject_parent_traversal_and_absolute_paths() {
        let mut cfg = AppConfig::default();
        cfg.docker
            .extra_compose_files
            .push("../outside/docker-compose.yml".to_owned());
        let err = HissService::with_defaults(MockSource::new(vec![], BTreeMap::new()), cfg)
            .err()
            .expect("parent traversal must fail config validation");
        assert!(err.to_string().contains("must be a relative path"));

        let mut cfg2 = AppConfig::default();
        cfg2.docker
            .compose_files
            .push("/etc/docker-compose.yml".to_owned());
        let err2 = HissService::with_defaults(MockSource::new(vec![], BTreeMap::new()), cfg2)
            .err()
            .expect("absolute path must fail config validation");
        assert!(err2.to_string().contains("must be a relative path"));
    }
}
