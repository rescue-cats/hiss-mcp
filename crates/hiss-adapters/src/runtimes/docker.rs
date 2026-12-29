use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::{Buf, BytesMut};
use chrono::{DateTime, Utc};
use globset::{Glob, GlobSet, GlobSetBuilder};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use tokio::net::UnixStream;
use tokio::task::JoinHandle;
use url::form_urlencoded;

use hiss_domain::{
    BoxFuture, ContainerRuntime, DockerScopeConfig, DomainError, FetchResult, LogSource,
    LogSourceId, QueryWindow, RawLineSink, RawLogLine, SourceDescriptor, SourceHealth, SourceKind,
    StreamKind, WatchGuard,
};

struct MultiWatchGuard {
    handles: std::sync::Mutex<Vec<JoinHandle<()>>>,
    active_streams: Arc<AtomicUsize>,
}

impl WatchGuard for MultiWatchGuard {
    fn stop(&self) {
        if let Ok(mut guard) = self.handles.lock() {
            for h in guard.drain(..) {
                h.abort();
            }
        }
        self.active_streams.store(0, Ordering::Relaxed);
    }

    fn active_streams(&self) -> usize {
        self.active_streams.load(Ordering::Relaxed)
    }
}

impl Drop for MultiWatchGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

struct StreamCountGuard(Arc<AtomicUsize>);

impl Drop for StreamCountGuard {
    fn drop(&mut self) {
        let _ = self
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_sub(1))
            });
    }
}

/// Pure-Rust Docker Engine HTTP-over-Unix-socket adapter with Compose project grouping (ADR-0003).
pub struct DockerAdapter {
    socket_path: PathBuf,
    allow_containers: Option<GlobSet>,
    deny_containers: Option<GlobSet>,
    allow_compose_projects: Option<GlobSet>,
}

impl DockerAdapter {
    pub fn from_config(config: &DockerScopeConfig) -> Result<Self, DomainError> {
        validate_compose_file_patterns(&config.compose_files, "compose_files")?;
        validate_compose_file_patterns(&config.extra_compose_files, "extra_compose_files")?;
        Ok(Self {
            socket_path: resolve_docker_socket_path(config.socket_path.as_deref()),
            allow_containers: build_optional_globset(&config.allow_containers, "allow_containers")?,
            deny_containers: build_optional_globset(&config.deny_containers, "deny_containers")?,
            allow_compose_projects: build_optional_globset(
                &config.allow_compose_projects,
                "allow_compose_projects",
            )?,
        })
    }

    pub fn socket_path(&self) -> &PathBuf {
        &self.socket_path
    }

    pub async fn health_check(&self) -> Result<String, DomainError> {
        let (status, body) = self.get_bytes("/_ping").await?;
        if status != StatusCode::OK {
            return Err(DomainError::Adapter {
                adapter: "docker".to_owned(),
                message: format!("unexpected /_ping status {status}"),
            });
        }
        let text = String::from_utf8_lossy(&body).trim().to_owned();
        Ok(format!(
            "connected to {} (ping={text})",
            self.socket_path.display()
        ))
    }

    fn is_container_allowed(&self, name: &str, compose_project: Option<&str>) -> bool {
        if let Some(deny) = &self.deny_containers
            && deny.is_match(name)
        {
            return false;
        }
        if let Some(allow) = &self.allow_containers
            && !allow.is_match(name)
        {
            return false;
        }
        if let Some(allow_proj) = &self.allow_compose_projects {
            match compose_project {
                Some(proj) if allow_proj.is_match(proj) => {}
                _ => return false,
            }
        }
        true
    }

    async fn get_bytes(&self, uri: &str) -> Result<(StatusCode, Vec<u8>), DomainError> {
        let stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|err| DomainError::Adapter {
                adapter: "docker".to_owned(),
                message: format!(
                    "failed to connect to Docker socket `{}`: {err}",
                    self.socket_path.display()
                ),
            })?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) =
            http1::handshake(io)
                .await
                .map_err(|err| DomainError::Adapter {
                    adapter: "docker".to_owned(),
                    message: format!("Docker HTTP handshake failed: {err}"),
                })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method("GET")
            .uri(uri)
            .header("Host", "docker")
            .body(Empty::<bytes::Bytes>::new())
            .map_err(|err| DomainError::Adapter {
                adapter: "docker".to_owned(),
                message: format!("failed to build Docker request: {err}"),
            })?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|err| DomainError::Adapter {
                adapter: "docker".to_owned(),
                message: format!("Docker request `{uri}` failed: {err}"),
            })?;
        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|err| DomainError::Adapter {
                adapter: "docker".to_owned(),
                message: format!("failed to read Docker response body: {err}"),
            })?
            .to_bytes()
            .to_vec();
        Ok((status, bytes))
    }

    async fn list_containers_raw(&self) -> Result<Vec<DockerContainerSummary>, DomainError> {
        let (status, body) = self.get_bytes("/containers/json?all=true").await?;
        if status != StatusCode::OK {
            return Err(DomainError::Adapter {
                adapter: "docker".to_owned(),
                message: format!(
                    "GET /containers/json returned {status}: {}",
                    String::from_utf8_lossy(&body)
                ),
            });
        }
        serde_json::from_slice(&body).map_err(|err| DomainError::Adapter {
            adapter: "docker".to_owned(),
            message: format!("failed to parse Docker containers JSON: {err}"),
        })
    }

    async fn inspect_container(&self, id: &str) -> Result<DockerContainerInspect, DomainError> {
        let encoded = encode_path_segment(id);
        let (status, body) = self
            .get_bytes(&format!("/containers/{encoded}/json"))
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Err(DomainError::SourceNotFound(format!("docker:{id}")));
        }
        if status != StatusCode::OK {
            return Err(DomainError::Adapter {
                adapter: "docker".to_owned(),
                message: format!(
                    "GET /containers/{id}/json returned {status}: {}",
                    String::from_utf8_lossy(&body)
                ),
            });
        }
        serde_json::from_slice(&body).map_err(|err| DomainError::Adapter {
            adapter: "docker".to_owned(),
            message: format!("failed to parse container inspect JSON: {err}"),
        })
    }

    async fn fetch_single_container(
        &self,
        target: &str,
        window: &QueryWindow,
    ) -> Result<FetchResult, DomainError> {
        let inspect = self.inspect_container(target).await?;
        let clean_name = inspect.name.trim_start_matches('/').to_owned();
        let compose_proj = inspect
            .config
            .labels
            .get("com.docker.compose.project")
            .map(String::as_str);

        if !self.is_container_allowed(&clean_name, compose_proj) {
            return Err(DomainError::AccessDenied {
                target: format!("docker:{clean_name}"),
                reason: "blocked by docker container/compose allowlist or denylist in config"
                    .to_owned(),
            });
        }

        let now = Utc::now();
        let qs = {
            let mut query = form_urlencoded::Serializer::new(String::new());
            query
                .append_pair("stdout", "1")
                .append_pair("stderr", "1")
                .append_pair("timestamps", "1")
                .append_pair("tail", &window.max_lines.to_string());
            if let Some(since) = window.effective_since(now) {
                query.append_pair("since", &since.timestamp().to_string());
            }
            if let Some(until) = window.until {
                query.append_pair("until", &until.timestamp().to_string());
            }
            query.finish()
        };
        let encoded = encode_path_segment(&inspect.id);
        let (status, body) = self
            .get_bytes(&format!("/containers/{encoded}/logs?{qs}"))
            .await?;
        if status != StatusCode::OK {
            return Err(DomainError::Adapter {
                adapter: "docker".to_owned(),
                message: format!(
                    "GET /containers/{clean_name}/logs returned {status}: {}",
                    String::from_utf8_lossy(&body)
                ),
            });
        }

        let source_id = LogSourceId::docker(&clean_name)?;
        let (lines, truncated_lines, truncated_bytes) = decode_docker_logs(
            &source_id,
            &body,
            inspect.config.tty,
            window.max_lines,
            window.max_bytes,
        );

        let health = SourceHealth {
            status: inspect.state.status.clone(),
            restart_count: inspect.restart_count,
            oom_killed: inspect.state.oom_killed,
            exit_code: if inspect.state.status == "running" {
                None
            } else {
                Some(inspect.state.exit_code)
            },
            fault_summary: if inspect.state.oom_killed {
                Some("container was OOMKilled".to_owned())
            } else if !inspect.state.error.is_empty() {
                Some(inspect.state.error.clone())
            } else {
                None
            },
        };

        Ok(FetchResult {
            source: source_id,
            lines,
            truncated_lines,
            truncated_bytes,
            health: Some(health),
        })
    }

    async fn resolve_compose_containers(&self, project: &str) -> Result<Vec<String>, DomainError> {
        let containers = self.list_containers_raw().await?;
        let mut names = Vec::new();
        for c in containers {
            let proj = c
                .labels
                .get("com.docker.compose.project")
                .map(String::as_str);
            if proj == Some(project) {
                let name = primary_container_name(&c);
                if self.is_container_allowed(&name, proj) {
                    names.push(name);
                }
            }
        }
        if names.is_empty() {
            return Err(DomainError::SourceNotFound(format!("compose:{project}")));
        }
        Ok(names)
    }
}

impl LogSource for DockerAdapter {
    fn list_sources(&self) -> BoxFuture<'_, Result<Vec<SourceDescriptor>, DomainError>> {
        Box::pin(async move {
            let containers = self.list_containers_raw().await?;
            let mut descriptors = Vec::new();
            let mut compose_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();

            for c in containers {
                let name = primary_container_name(&c);
                let proj = c.labels.get("com.docker.compose.project").cloned();
                if !self.is_container_allowed(&name, proj.as_deref()) {
                    continue;
                }
                if let Some(p) = &proj {
                    compose_groups
                        .entry(p.clone())
                        .or_default()
                        .push(name.clone());
                }
                let exit_code = parse_exited_code(&c.status);
                let health = SourceHealth {
                    status: format!("{} ({})", c.state, c.status),
                    restart_count: 0,
                    oom_killed: c.status.contains("OOM"),
                    exit_code,
                    fault_summary: if c.state == "restarting" {
                        Some("container is in restart loop".to_owned())
                    } else if c.status.contains("(unhealthy)") {
                        Some("container healthcheck is unhealthy".to_owned())
                    } else if exit_code.is_some_and(|code| code != 0) {
                        Some(format!("container exited with code {}", exit_code.unwrap()))
                    } else {
                        None
                    },
                };
                let mut labels = BTreeMap::new();
                for (k, v) in c.labels {
                    if k.starts_with("com.docker.compose.") {
                        labels.insert(k, v);
                    }
                }
                descriptors.push(SourceDescriptor {
                    id: LogSourceId::docker(&name)?,
                    display_name: name,
                    group: proj,
                    labels,
                    health,
                });
            }

            // Emit first-class `compose:<project>` group descriptors.
            for (proj, members) in compose_groups {
                let mut labels = BTreeMap::new();
                labels.insert("containers".to_owned(), members.join(","));
                descriptors.push(SourceDescriptor {
                    id: LogSourceId::compose(&proj)?,
                    display_name: format!(
                        "Compose project `{proj}` ({} containers)",
                        members.len()
                    ),
                    group: Some(proj.clone()),
                    labels,
                    health: SourceHealth {
                        status: format!("group ({} services)", members.len()),
                        ..SourceHealth::default()
                    },
                });
            }

            Ok(descriptors)
        })
    }

    fn fetch(
        &self,
        source: &LogSourceId,
        window: &QueryWindow,
    ) -> BoxFuture<'_, Result<Vec<FetchResult>, DomainError>> {
        let source = source.clone();
        let window = window.clone();
        Box::pin(async move {
            match source.kind() {
                SourceKind::DockerContainer => {
                    let res = self
                        .fetch_single_container(source.target(), &window)
                        .await?;
                    Ok(vec![res])
                }
                SourceKind::ComposeProject => {
                    let members = self.resolve_compose_containers(source.target()).await?;
                    let mut out = Vec::with_capacity(members.len());
                    for name in members {
                        out.push(self.fetch_single_container(&name, &window).await?);
                    }
                    Ok(out)
                }
                SourceKind::LocalFile => Err(DomainError::InvalidSourceId(source.to_string())),
            }
        })
    }

    fn start_watch(
        &self,
        source: &LogSourceId,
        sink: Arc<dyn RawLineSink>,
    ) -> BoxFuture<'_, Result<Box<dyn WatchGuard>, DomainError>> {
        let source = source.clone();
        Box::pin(async move {
            let targets: Vec<String> = match source.kind() {
                SourceKind::DockerContainer => vec![source.target().to_owned()],
                SourceKind::ComposeProject => {
                    self.resolve_compose_containers(source.target()).await?
                }
                SourceKind::LocalFile => {
                    return Err(DomainError::InvalidSourceId(source.to_string()));
                }
            };

            let mut inspected = Vec::with_capacity(targets.len());
            for target in &targets {
                let inspect = self.inspect_container(target).await?;
                let clean_name = inspect.name.trim_start_matches('/').to_owned();
                let compose_proj = inspect
                    .config
                    .labels
                    .get("com.docker.compose.project")
                    .map(String::as_str);
                if !self.is_container_allowed(&clean_name, compose_proj) {
                    return Err(DomainError::AccessDenied {
                        target: format!("docker:{clean_name}"),
                        reason: "blocked by docker container allowlist/denylist".to_owned(),
                    });
                }
                inspected.push((inspect, clean_name));
            }

            let active_streams = Arc::new(AtomicUsize::new(inspected.len()));
            let mut handles = Vec::with_capacity(inspected.len());
            for (inspect, clean_name) in inspected {
                let src_id = LogSourceId::docker(&clean_name)?;
                let handle = spawn_container_log_follower(
                    self.socket_path.clone(),
                    inspect.id,
                    src_id,
                    inspect.config.tty,
                    sink.clone(),
                    active_streams.clone(),
                );
                handles.push(handle);
            }

            Ok(Box::new(MultiWatchGuard {
                handles: std::sync::Mutex::new(handles),
                active_streams,
            }) as Box<dyn WatchGuard>)
        })
    }
}

fn spawn_container_log_follower(
    socket_path: PathBuf,
    container_id: String,
    src_id: LogSourceId,
    tty: bool,
    sink: Arc<dyn RawLineSink>,
    active_streams: Arc<AtomicUsize>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let _guard = StreamCountGuard(active_streams);
        let Ok(stream) = UnixStream::connect(&socket_path).await else {
            return;
        };
        let io = TokioIo::new(stream);
        let Ok((mut sender, conn)) = http1::handshake(io).await else {
            return;
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let uri = format!(
            "/containers/{}/logs?follow=1&stdout=1&stderr=1&timestamps=1&tail=0",
            encode_path_segment(&container_id)
        );
        let Ok(req) = Request::builder()
            .method("GET")
            .uri(uri)
            .header("Host", "docker")
            .body(Empty::<bytes::Bytes>::new())
        else {
            return;
        };
        let Ok(resp) = sender.send_request(req).await else {
            return;
        };
        let mut body = resp.into_body();
        let mut buf = BytesMut::new();
        while let Some(Ok(frame)) = body.frame().await {
            if let Ok(chunk) = frame.into_data() {
                buf.extend_from_slice(&chunk);
                if tty {
                    while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                        let line_bytes = buf.split_to(pos + 1);
                        let text = String::from_utf8_lossy(&line_bytes);
                        push_docker_line(&src_id, StreamKind::Stdout, &text, &*sink);
                    }
                } else {
                    while buf.len() >= 8 {
                        let stream_code = buf[0];
                        let frame_len =
                            u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
                        if buf.len() < 8 + frame_len {
                            break;
                        }
                        buf.advance(8);
                        let payload = buf.split_to(frame_len);
                        let kind = if stream_code == 2 {
                            StreamKind::Stderr
                        } else {
                            StreamKind::Stdout
                        };
                        for line in String::from_utf8_lossy(&payload).lines() {
                            push_docker_line(&src_id, kind, line, &*sink);
                        }
                    }
                }
            }
        }
    })
}

fn parse_exited_code(status: &str) -> Option<i64> {
    let rest = status.strip_prefix("Exited (")?;
    let (num, _) = rest.split_once(')')?;
    num.parse::<i64>().ok()
}

/// Decode Docker log payloads (both multiplexed 8-byte framed streams and raw TTY streams).
pub fn decode_docker_logs(
    source: &LogSourceId,
    payload: &[u8],
    tty: bool,
    max_lines: usize,
    max_bytes: usize,
) -> (Vec<RawLogLine>, bool, bool) {
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    let mut truncated_lines = false;
    let mut truncated_bytes = false;

    let mut emit = |stream: StreamKind, line: &str| -> bool {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return true;
        }
        if out.len() >= max_lines {
            truncated_lines = true;
            return false;
        }
        if total_bytes + trimmed.len() > max_bytes {
            truncated_bytes = true;
            return false;
        }
        let (ts, rest) = split_docker_timestamp(trimmed);
        total_bytes += rest.len();
        out.push(RawLogLine {
            source: source.clone(),
            stream,
            timestamp: ts,
            raw: rest.to_owned(),
            metadata: BTreeMap::new(),
        });
        true
    };

    if tty {
        for line in String::from_utf8_lossy(payload).lines() {
            if !emit(StreamKind::Stdout, line) {
                break;
            }
        }
        return (out, truncated_lines, truncated_bytes);
    }

    // Multiplexed 8-byte header framing: [stream_type (1=stdout, 2=stderr), 0, 0, 0, len_be_u32]
    let mut pos = 0usize;
    let mut parsed_any_frame = false;
    while pos + 8 <= payload.len() {
        let stream_code = payload[pos];
        if !matches!(stream_code, 0..=2)
            || payload[pos + 1] != 0
            || payload[pos + 2] != 0
            || payload[pos + 3] != 0
        {
            break;
        }
        let frame_len = u32::from_be_bytes([
            payload[pos + 4],
            payload[pos + 5],
            payload[pos + 6],
            payload[pos + 7],
        ]) as usize;
        pos += 8;
        if pos + frame_len > payload.len() {
            break;
        }
        parsed_any_frame = true;
        let stream = if stream_code == 2 {
            StreamKind::Stderr
        } else {
            StreamKind::Stdout
        };
        let chunk = String::from_utf8_lossy(&payload[pos..pos + frame_len]);
        for line in chunk.lines() {
            if !emit(stream, line) {
                return (out, truncated_lines, truncated_bytes);
            }
        }
        pos += frame_len;
    }

    // Fallback if server returned unframed raw text despite tty=false.
    if !parsed_any_frame && !payload.is_empty() {
        for line in String::from_utf8_lossy(payload).lines() {
            if !emit(StreamKind::Stdout, line) {
                break;
            }
        }
    }

    (out, truncated_lines, truncated_bytes)
}

fn push_docker_line(source: &LogSourceId, stream: StreamKind, line: &str, sink: &dyn RawLineSink) {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return;
    }
    let (ts, rest) = split_docker_timestamp(trimmed);
    sink.push(RawLogLine {
        source: source.clone(),
        stream,
        timestamp: ts,
        raw: rest.to_owned(),
        metadata: BTreeMap::new(),
    });
}

fn split_docker_timestamp(line: &str) -> (Option<DateTime<Utc>>, &str) {
    if let Some((first, rest)) = line.split_once(' ')
        && let Ok(dt) = DateTime::parse_from_rfc3339(first)
    {
        return (Some(dt.with_timezone(&Utc)), rest);
    }
    (None, line)
}

fn primary_container_name(c: &DockerContainerSummary) -> String {
    c.names.first().map_or_else(
        || c.id.chars().take(12).collect(),
        |n| n.trim_start_matches('/').to_owned(),
    )
}

fn encode_path_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn validate_compose_file_patterns(patterns: &[String], label: &str) -> Result<(), DomainError> {
    for raw in patterns {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let normalized = trimmed.replace('\\', "/");
        let normalized = normalized.trim_start_matches("./");
        if normalized.is_empty()
            || normalized.starts_with('/')
            || std::path::Path::new(normalized).is_absolute()
            || normalized.split('/').any(|seg| seg == "..")
        {
            return Err(DomainError::Config(format!(
                "invalid docker.{label} pattern `{raw}`: must be a relative path inside the workspace without `..`"
            )));
        }
        Glob::new(normalized).map_err(|err| {
            DomainError::Config(format!("invalid docker.{label} glob `{raw}`: {err}"))
        })?;
    }
    Ok(())
}

fn build_optional_globset(
    patterns: &[String],
    label: &str,
) -> Result<Option<GlobSet>, DomainError> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    let unique: BTreeSet<&String> = patterns.iter().collect();
    for pat in unique {
        let glob = Glob::new(pat)
            .map_err(|err| DomainError::Config(format!("invalid {label} glob `{pat}`: {err}")))?;
        builder.add(glob);
    }
    builder
        .build()
        .map(Some)
        .map_err(|err| DomainError::Config(format!("failed to compile {label} globset: {err}")))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DockerContainerSummary {
    id: String,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    state: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    labels: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DockerContainerInspect {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    restart_count: u32,
    #[serde(default)]
    state: DockerContainerState,
    #[serde(default)]
    config: DockerContainerConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DockerContainerState {
    #[serde(default)]
    status: String,
    #[serde(default, rename = "OOMKilled")]
    oom_killed: bool,
    #[serde(default)]
    exit_code: i64,
    #[serde(default)]
    error: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DockerContainerConfig {
    #[serde(default)]
    tty: bool,
    #[serde(default)]
    labels: BTreeMap<String, String>,
}

impl ContainerRuntime for DockerAdapter {
    fn runtime_name(&self) -> &'static str {
        "docker"
    }

    fn handles(&self, kind: SourceKind) -> bool {
        matches!(
            kind,
            SourceKind::DockerContainer | SourceKind::ComposeProject
        )
    }

    fn health_check(&self) -> BoxFuture<'_, Result<String, DomainError>> {
        Box::pin(async move { Self::health_check(self).await })
    }
}

/// Resolve the Docker Unix domain socket path (ADR-0003, ADR-0011).
///
/// Precedence:
/// 1. Explicit `configured` path (from `HISS_DOCKER_SOCKET`, `DOCKER_HOST=unix://`, or `hiss.toml`).
/// 2. First existing UDS candidate across rootless Linux, macOS (Docker Desktop / Colima /
///    `OrbStack` / Rancher Desktop), and `/var/run/docker.sock`.
/// 3. Fallback `/var/run/docker.sock`.
pub fn resolve_docker_socket_path(configured: Option<&str>) -> PathBuf {
    let candidates = default_docker_socket_candidates();
    resolve_docker_socket_from_candidates(configured, &candidates)
}

fn default_docker_socket_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(xdg_runtime) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg_runtime.trim().is_empty()
    {
        candidates.push(PathBuf::from(xdg_runtime.trim()).join("docker.sock"));
    }
    if let Some(uid) = current_linux_uid() {
        let rootless = PathBuf::from(format!("/run/user/{uid}/docker.sock"));
        if !candidates.contains(&rootless) {
            candidates.push(rootless);
        }
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        let home_dir = PathBuf::from(home.trim());
        candidates.push(home_dir.join(".docker/run/docker.sock"));
        candidates.push(home_dir.join(".colima/default/docker.sock"));
        candidates.push(home_dir.join(".orbstack/run/docker.sock"));
        candidates.push(home_dir.join(".rd/docker.sock"));
    }
    candidates.push(PathBuf::from("/var/run/docker.sock"));
    candidates
}

fn current_linux_uid() -> Option<u32> {
    if let Ok(uid_str) = std::env::var("UID")
        && let Ok(uid) = uid_str.trim().parse::<u32>()
    {
        return Some(uid);
    }
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse::<u32>().ok();
        }
    }
    None
}

fn resolve_docker_socket_from_candidates(
    configured: Option<&str>,
    candidates: &[PathBuf],
) -> PathBuf {
    if let Some(explicit) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(explicit);
    }
    for cand in candidates {
        if cand.exists() {
            return cand.clone();
        }
    }
    PathBuf::from("/var/run/docker.sock")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_docker_socket_with_explicit_override_and_candidate_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.sock");
        let rootless = dir.path().join("rootless-docker.sock");
        let fallback = dir.path().join("var-run-docker.sock");
        std::fs::write(&rootless, b"").unwrap();
        std::fs::write(&fallback, b"").unwrap();

        let candidates = vec![missing.clone(), rootless.clone(), fallback];

        // Explicit configuration always wins, even if it does not exist yet.
        assert_eq!(
            resolve_docker_socket_from_candidates(Some("/custom/docker.sock"), &candidates),
            PathBuf::from("/custom/docker.sock")
        );

        // Omitted configuration selects the first existing candidate (rootless before fallback).
        assert_eq!(
            resolve_docker_socket_from_candidates(None, &candidates),
            rootless
        );

        // When no candidate exists, falls back to /var/run/docker.sock.
        assert_eq!(
            resolve_docker_socket_from_candidates(None, &[missing]),
            PathBuf::from("/var/run/docker.sock")
        );
    }

    #[test]
    fn decodes_docker_multiplexed_8byte_frames() {
        let src = LogSourceId::docker("api").unwrap();
        let line1 = b"2026-12-27T10:00:00Z hello stdout\n";
        let line2 = b"2026-12-27T10:00:01Z boom stderr\n";

        let mut payload = Vec::new();
        payload.extend_from_slice(&[1, 0, 0, 0]);
        payload.extend_from_slice(&(line1.len() as u32).to_be_bytes());
        payload.extend_from_slice(line1);
        payload.extend_from_slice(&[2, 0, 0, 0]);
        payload.extend_from_slice(&(line2.len() as u32).to_be_bytes());
        payload.extend_from_slice(line2);

        let (decoded, trunc_l, trunc_b) = decode_docker_logs(&src, &payload, false, 100, 10_000);
        assert!(!trunc_l && !trunc_b);
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].stream, StreamKind::Stdout);
        assert_eq!(decoded[0].raw, "hello stdout");
        assert!(decoded[0].timestamp.is_some());
        assert_eq!(decoded[1].stream, StreamKind::Stderr);
        assert_eq!(decoded[1].raw, "boom stderr");
    }
}
