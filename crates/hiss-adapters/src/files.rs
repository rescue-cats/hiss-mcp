use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use globset::{Glob, GlobSet, GlobSetBuilder};
use tokio::task::JoinHandle;

use hiss_domain::{
    BoxFuture, DomainError, FetchResult, FileScopeConfig, LogSource, LogSourceId, QueryWindow,
    RawLineSink, RawLogLine, SourceDescriptor, SourceHealth, SourceKind, StreamKind, WatchGuard,
};

const BUILTIN_DENY_PATTERNS: &[&str] = &[
    "**/.env",
    "**/.env.*",
    "**/*.pem",
    "**/*.key",
    "**/id_rsa*",
    "**/id_ed25519*",
    "**/.ssh/**",
    "**/.aws/**",
    "**/.gnupg/**",
    "/etc/shadow",
    "/etc/gshadow",
    "/proc/*/environ",
];

const MAX_GLOB_WATCH_FILES: usize = 25;

struct FileWatchGuard {
    handle: std::sync::Mutex<Option<JoinHandle<()>>>,
    active_streams: Arc<AtomicUsize>,
}

impl WatchGuard for FileWatchGuard {
    fn stop(&self) {
        if let Ok(mut guard) = self.handle.lock()
            && let Some(h) = guard.take()
        {
            h.abort();
        }
        self.active_streams.store(0, Ordering::Relaxed);
    }

    fn active_streams(&self) -> usize {
        self.active_streams.load(Ordering::Relaxed)
    }
}

struct TrackedFile {
    src_id: LogSourceId,
    offset: u64,
    inode: u64,
}

impl Drop for FileWatchGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Symlink-safe path access guard enforcing allowed roots and sensitive-path denylist (ADR-0006).
#[derive(Clone)]
pub struct PathGuard {
    allowed_roots: Vec<PathBuf>,
    deny_set: GlobSet,
}

impl PathGuard {
    pub fn from_config(cwd: &Path, config: &FileScopeConfig) -> Result<Self, DomainError> {
        let mut allowed_roots = Vec::new();
        if let Ok(canon_cwd) = fs::canonicalize(cwd) {
            allowed_roots.push(canon_cwd);
        }
        for root in &config.allowed_roots {
            let p = PathBuf::from(root);
            let abs = if p.is_absolute() { p } else { cwd.join(p) };
            if let Ok(canon) = fs::canonicalize(&abs)
                && !allowed_roots.contains(&canon)
            {
                allowed_roots.push(canon);
            }
        }

        let mut builder = GlobSetBuilder::new();
        for pat in BUILTIN_DENY_PATTERNS {
            builder.add(Glob::new(pat).expect("builtin deny glob is valid"));
        }
        for pat in &config.extra_deny_patterns {
            let g = Glob::new(pat).map_err(|err| {
                DomainError::Config(format!(
                    "invalid files.extra_deny_patterns glob `{pat}`: {err}"
                ))
            })?;
            builder.add(g);
        }
        let deny_set = builder
            .build()
            .map_err(|err| DomainError::Config(format!("failed to compile deny globset: {err}")))?;

        Ok(Self {
            allowed_roots,
            deny_set,
        })
    }

    pub fn allowed_roots(&self) -> &[PathBuf] {
        &self.allowed_roots
    }

    /// Canonicalize and validate that `raw_path` is NOT denied and IS inside an allowed root.
    pub fn validate_path(&self, raw_path: &Path, cwd: &Path) -> Result<PathBuf, DomainError> {
        let candidate = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            cwd.join(raw_path)
        };

        let canonical = fs::canonicalize(&candidate).map_err(|err| {
            DomainError::SourceNotFound(format!("file:{} ({err})", raw_path.display()))
        })?;

        if !canonical.is_file() {
            return Err(DomainError::InvalidQuery(format!(
                "`{}` is not a regular file",
                canonical.display()
            )));
        }

        // Always evaluate sensitive-path denylist first (both raw and canonicalized paths).
        if self.is_denied(&candidate) || self.is_denied(&canonical) {
            return Err(DomainError::AccessDenied {
                target: format!("file:{}", raw_path.display()),
                reason: "matches sensitive-path denylist".to_owned(),
            });
        }

        let in_allowed_root = self
            .allowed_roots
            .iter()
            .any(|root| canonical.starts_with(root));
        if !in_allowed_root {
            return Err(DomainError::AccessDenied {
                target: format!("file:{}", raw_path.display()),
                reason: format!(
                    "outside allowed roots (configure files.allowed_roots in hiss.toml); canonical path `{}`",
                    canonical.display()
                ),
            });
        }

        Ok(canonical)
    }

    fn is_denied(&self, path: &Path) -> bool {
        if self.deny_set.is_match(path) {
            return true;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && (name == ".env" || name.starts_with(".env."))
        {
            return true;
        }
        false
    }
}

/// Scoped, rotation-aware local log file adapter supporting single paths and globs (ADR-0003).
pub struct LocalFileAdapter {
    cwd: PathBuf,
    guard: PathGuard,
}

impl LocalFileAdapter {
    pub fn from_config(cwd: PathBuf, config: &FileScopeConfig) -> Result<Self, DomainError> {
        let guard = PathGuard::from_config(&cwd, config)?;
        Ok(Self { cwd, guard })
    }

    pub fn allowed_roots(&self) -> &[PathBuf] {
        self.guard.allowed_roots()
    }

    fn resolve_paths(&self, target: &str) -> Result<Vec<PathBuf>, DomainError> {
        let is_glob = target.contains('*') || target.contains('?') || target.contains('[');
        if !is_glob {
            return Ok(vec![
                self.guard.validate_path(Path::new(target), &self.cwd)?,
            ]);
        }

        let pattern = if Path::new(target).is_absolute() {
            target.to_owned()
        } else {
            self.cwd.join(target).to_string_lossy().into_owned()
        };

        let entries = glob::glob(&pattern).map_err(|err| {
            DomainError::InvalidQuery(format!("invalid file glob `{target}`: {err}"))
        })?;

        let mut matched = Vec::new();
        for entry in entries.flatten() {
            if entry.is_file()
                && let Ok(valid) = self.guard.validate_path(&entry, &self.cwd)
            {
                matched.push(valid);
            }
        }
        matched.sort();
        matched.dedup();
        if matched.is_empty() {
            return Err(DomainError::SourceNotFound(format!("file:{target}")));
        }
        Ok(matched)
    }
}

impl LogSource for LocalFileAdapter {
    fn list_sources(&self) -> BoxFuture<'_, Result<Vec<SourceDescriptor>, DomainError>> {
        Box::pin(async move {
            let mut found = Vec::new();
            for root in self.guard.allowed_roots() {
                for pat in ["*.log", "logs/*.log", "logs/**/*.log", "log/*.log"] {
                    let full_pat = root.join(pat).to_string_lossy().into_owned();
                    if let Ok(paths) = glob::glob(&full_pat) {
                        for p in paths.flatten() {
                            if found.len() >= 25 {
                                break;
                            }
                            if p.is_file()
                                && let Ok(valid) = self.guard.validate_path(&p, &self.cwd)
                                && !found.contains(&valid)
                            {
                                found.push(valid);
                            }
                        }
                    }
                }
            }
            let mut out = Vec::with_capacity(found.len());
            for path in found {
                let display = path
                    .strip_prefix(&self.cwd)
                    .unwrap_or(&path)
                    .display()
                    .to_string();
                let size = fs::metadata(&path).map_or(0, |m| m.len());
                out.push(SourceDescriptor {
                    id: LogSourceId::file(display.clone())?,
                    display_name: display,
                    group: Some("local_files".to_owned()),
                    labels: BTreeMap::new(),
                    health: SourceHealth {
                        status: format!("file ({size} bytes)"),
                        ..SourceHealth::default()
                    },
                });
            }
            Ok(out)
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
            if source.kind() != SourceKind::LocalFile {
                return Err(DomainError::InvalidSourceId(source.to_string()));
            }
            let paths = self.resolve_paths(source.target())?;
            let mut results = Vec::with_capacity(paths.len());
            for path in paths {
                let path_clone = path.clone();
                let max_lines = window.max_lines;
                let max_bytes = window.max_bytes;
                let (raw_strings, trunc_lines, trunc_bytes) =
                    tokio::task::spawn_blocking(move || {
                        read_file_tail(&path_clone, max_lines, max_bytes)
                    })
                    .await
                    .map_err(|err| DomainError::Adapter {
                        adapter: "files".to_owned(),
                        message: format!("file read task panicked: {err}"),
                    })??;

                let display = path
                    .strip_prefix(&self.cwd)
                    .unwrap_or(&path)
                    .display()
                    .to_string();
                let src_id = LogSourceId::file(display)?;
                let lines = raw_strings
                    .into_iter()
                    .map(|raw| RawLogLine {
                        source: src_id.clone(),
                        stream: StreamKind::File,
                        timestamp: None,
                        raw,
                        metadata: BTreeMap::new(),
                    })
                    .collect();

                results.push(FetchResult {
                    source: src_id,
                    lines,
                    truncated_lines: trunc_lines,
                    truncated_bytes: trunc_bytes,
                    health: None,
                });
            }
            Ok(results)
        })
    }

    fn start_watch(
        &self,
        source: &LogSourceId,
        sink: Arc<dyn RawLineSink>,
    ) -> BoxFuture<'_, Result<Box<dyn WatchGuard>, DomainError>> {
        let source = source.clone();
        Box::pin(async move {
            if source.kind() != SourceKind::LocalFile {
                return Err(DomainError::InvalidSourceId(source.to_string()));
            }
            let target = source.target();
            let is_glob = target.contains('*') || target.contains('?') || target.contains('[');

            if !is_glob {
                let path = self.guard.validate_path(Path::new(target), &self.cwd)?;
                let src_id = source.clone();
                let active_streams = Arc::new(AtomicUsize::new(1));
                let active_for_task = active_streams.clone();

                let handle = tokio::spawn(async move {
                    let mut offset = fs::metadata(&path).map_or(0, |m| m.len());
                    let mut inode = fs::metadata(&path).map_or(0, |m| m.ino());
                    let mut ticker = tokio::time::interval(Duration::from_millis(250));

                    loop {
                        ticker.tick().await;
                        tail_single_file(&path, &src_id, &mut offset, &mut inode, &sink).await;
                    }
                });
                let _ = active_for_task;

                return Ok(Box::new(FileWatchGuard {
                    handle: std::sync::Mutex::new(Some(handle)),
                    active_streams,
                }) as Box<dyn WatchGuard>);
            }

            let pattern = if Path::new(target).is_absolute() {
                target.to_owned()
            } else {
                self.cwd.join(target).to_string_lossy().into_owned()
            };
            // Validate glob syntax upfront before spawning the background task.
            let initial_entries = glob::glob(&pattern).map_err(|err| {
                DomainError::InvalidQuery(format!("invalid file glob `{target}`: {err}"))
            })?;

            let mut tracked: BTreeMap<PathBuf, TrackedFile> = BTreeMap::new();
            for entry in initial_entries.flatten() {
                if tracked.len() >= MAX_GLOB_WATCH_FILES {
                    break;
                }
                if entry.is_file()
                    && let Ok(valid) = self.guard.validate_path(&entry, &self.cwd)
                {
                    let display = valid
                        .strip_prefix(&self.cwd)
                        .unwrap_or(&valid)
                        .display()
                        .to_string();
                    if let Ok(src_id) = LogSourceId::file(display) {
                        let meta = fs::metadata(&valid).ok();
                        tracked.insert(
                            valid,
                            TrackedFile {
                                src_id,
                                offset: meta.as_ref().map_or(0, fs::Metadata::len),
                                inode: meta.as_ref().map_or(0, MetadataExt::ino),
                            },
                        );
                    }
                }
            }

            let active_streams = Arc::new(AtomicUsize::new(tracked.len()));
            let active_for_task = active_streams.clone();
            let guard = self.guard.clone();
            let cwd = self.cwd.clone();

            let handle = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_millis(250));
                let mut ticks = 0u64;

                loop {
                    ticker.tick().await;
                    ticks += 1;

                    // Refresh glob matches every ~1s to discover newly created files (tailed from byte 0).
                    if ticks.is_multiple_of(4) && tracked.len() < MAX_GLOB_WATCH_FILES {
                        let pat = pattern.clone();
                        let g = guard.clone();
                        let c = cwd.clone();
                        if let Ok(discovered) = tokio::task::spawn_blocking(move || {
                            let mut out = Vec::new();
                            if let Ok(entries) = glob::glob(&pat) {
                                for entry in entries.flatten() {
                                    if entry.is_file()
                                        && let Ok(valid) = g.validate_path(&entry, &c)
                                    {
                                        out.push(valid);
                                    }
                                }
                            }
                            out.sort();
                            out.dedup();
                            out
                        })
                        .await
                        {
                            for path in discovered {
                                if tracked.len() >= MAX_GLOB_WATCH_FILES {
                                    break;
                                }
                                if tracked.contains_key(&path) {
                                    continue;
                                }
                                let display = path
                                    .strip_prefix(&cwd)
                                    .unwrap_or(&path)
                                    .display()
                                    .to_string();
                                if let Ok(src_id) = LogSourceId::file(display) {
                                    let inode = fs::metadata(&path).map_or(0, |m| m.ino());
                                    tracked.insert(
                                        path,
                                        TrackedFile {
                                            src_id,
                                            offset: 0,
                                            inode,
                                        },
                                    );
                                }
                            }
                            active_for_task.store(tracked.len(), Ordering::Relaxed);
                        }
                    }

                    for (path, state) in &mut tracked {
                        tail_single_file(
                            path,
                            &state.src_id,
                            &mut state.offset,
                            &mut state.inode,
                            &sink,
                        )
                        .await;
                    }
                }
            });

            Ok(Box::new(FileWatchGuard {
                handle: std::sync::Mutex::new(Some(handle)),
                active_streams,
            }) as Box<dyn WatchGuard>)
        })
    }
}

async fn tail_single_file(
    path: &Path,
    src_id: &LogSourceId,
    offset: &mut u64,
    inode: &mut u64,
    sink: &Arc<dyn RawLineSink>,
) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    let cur_ino = meta.ino();
    let cur_len = meta.len();
    // Handle log rotation or truncation cleanly.
    if cur_ino != *inode || cur_len < *offset {
        *inode = cur_ino;
        *offset = 0;
    }
    if cur_len == *offset {
        return;
    }
    let path_for_read = path.to_path_buf();
    let start_offset = *offset;
    let read_res = tokio::task::spawn_blocking(move || -> std::io::Result<(u64, String)> {
        let mut f = File::open(&path_for_read)?;
        f.seek(SeekFrom::Start(start_offset))?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        let new_offset = start_offset + buf.len() as u64;
        Ok((new_offset, String::from_utf8_lossy(&buf).into_owned()))
    })
    .await;

    if let Ok(Ok((new_offset, chunk))) = read_res {
        *offset = new_offset;
        for line in chunk.lines() {
            if !line.is_empty() {
                sink.push(RawLogLine {
                    source: src_id.clone(),
                    stream: StreamKind::File,
                    timestamp: None,
                    raw: line.to_owned(),
                    metadata: BTreeMap::new(),
                });
            }
        }
    }
}

/// Seek from EOF and read at most `max_bytes` / `max_lines` lines from a local log file.
pub fn read_file_tail(
    path: &Path,
    max_lines: usize,
    max_bytes: usize,
) -> Result<(Vec<String>, bool, bool), DomainError> {
    let mut file = File::open(path).map_err(|err| DomainError::Adapter {
        adapter: "files".to_owned(),
        message: format!("failed to open `{}`: {err}", path.display()),
    })?;
    let file_len = file
        .metadata()
        .map_err(|err| DomainError::Adapter {
            adapter: "files".to_owned(),
            message: format!("failed to stat `{}`: {err}", path.display()),
        })?
        .len();

    let cap = max_bytes.max(1024) as u64;
    let truncated_bytes = file_len > cap;
    let start_pos = file_len.saturating_sub(cap);
    file.seek(SeekFrom::Start(start_pos))
        .map_err(|err| DomainError::Adapter {
            adapter: "files".to_owned(),
            message: format!("failed to seek `{}`: {err}", path.display()),
        })?;

    let mut buf = Vec::with_capacity((file_len - start_pos) as usize);
    file.read_to_end(&mut buf)
        .map_err(|err| DomainError::Adapter {
            adapter: "files".to_owned(),
            message: format!("failed to read `{}`: {err}", path.display()),
        })?;

    let text = String::from_utf8_lossy(&buf);
    let mut all_lines: Vec<String> = text.lines().map(str::to_owned).collect();
    // If we sought into the middle of a file, drop the likely partial first line.
    if truncated_bytes && !all_lines.is_empty() {
        all_lines.remove(0);
    }

    let truncated_lines = all_lines.len() > max_lines;
    if truncated_lines {
        let drop_n = all_lines.len() - max_lines;
        all_lines.drain(0..drop_n);
    }
    Ok((all_lines, truncated_lines, truncated_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn blocks_sensitive_files_and_escapes_outside_root() {
        let dir = tempfile::tempdir().unwrap();
        let log_file = dir.path().join("app.log");
        let env_file = dir.path().join(".env");
        fs::write(&log_file, "2026-12-27T10:00:00Z INFO hello\n").unwrap();
        fs::write(&env_file, "SECRET=123\n").unwrap();

        let outside_dir = tempfile::tempdir().unwrap();
        let outside_file = outside_dir.path().join("other.log");
        fs::write(&outside_file, "outside\n").unwrap();

        let guard = PathGuard::from_config(dir.path(), &FileScopeConfig::default()).unwrap();
        assert!(
            guard
                .validate_path(Path::new("app.log"), dir.path())
                .is_ok()
        );
        assert!(matches!(
            guard.validate_path(Path::new(".env"), dir.path()),
            Err(DomainError::AccessDenied { .. })
        ));
        assert!(matches!(
            guard.validate_path(&outside_file, dir.path()),
            Err(DomainError::AccessDenied { .. })
        ));
    }

    #[test]
    fn reads_tail_bounded_by_max_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.log");
        let mut f = File::create(&path).unwrap();
        for i in 0..50 {
            writeln!(f, "line-{i}").unwrap();
        }
        let (lines, trunc_l, trunc_b) = read_file_tail(&path, 5, 1024 * 1024).unwrap();
        assert!(trunc_l);
        assert!(!trunc_b);
        assert_eq!(
            lines,
            vec!["line-45", "line-46", "line-47", "line-48", "line-49"]
        );
    }

    #[tokio::test]
    async fn glob_watch_tails_existing_and_discovers_newly_created_files() {
        struct VecSink(std::sync::Mutex<Vec<RawLogLine>>);
        impl RawLineSink for VecSink {
            fn push(&self, line: RawLogLine) {
                self.0.lock().unwrap().push(line);
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        fs::create_dir_all(&logs).unwrap();
        let f1 = logs.join("api.log");
        fs::write(&f1, "old line before watch\n").unwrap();

        let adapter =
            LocalFileAdapter::from_config(dir.path().to_path_buf(), &FileScopeConfig::default())
                .unwrap();
        let sink = Arc::new(VecSink(std::sync::Mutex::new(Vec::new())));
        let guard = adapter
            .start_watch(&LogSourceId::file("logs/*.log").unwrap(), sink.clone())
            .await
            .unwrap();
        assert_eq!(guard.active_streams(), 1);

        // Append to existing file and create a brand-new matching file.
        let mut open1 = fs::OpenOptions::new().append(true).open(&f1).unwrap();
        writeln!(open1, "live api event").unwrap();
        drop(open1);

        let f2 = logs.join("worker.log");
        fs::write(&f2, "brand new worker event\n").unwrap();

        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(guard.active_streams(), 2);

        let lines = sink.0.lock().unwrap().clone();
        assert!(
            lines
                .iter()
                .any(|l| l.source.target().ends_with("api.log") && l.raw == "live api event")
        );
        assert!(lines.iter().any(
            |l| l.source.target().ends_with("worker.log") && l.raw == "brand new worker event"
        ));
        assert!(!lines.iter().any(|l| l.raw.contains("old line")));

        guard.stop();
        assert_eq!(guard.active_streams(), 0);
    }
}
