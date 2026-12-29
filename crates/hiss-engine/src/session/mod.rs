use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use chrono::{DateTime, Utc};

use hiss_domain::{
    AnomalyId, AnomalyWindow, ClusterId, DomainError, LogEvent, LogSourceId, RawLineSink,
    RawLogLine, SessionLimits, SnapshotId, TemplateCluster, TraceCluster, WatchGuard, WatchStatus,
};

/// In-memory indexed snapshot cached per MCP session (ADR-0002).
#[derive(Debug, Clone)]
pub struct CachedSnapshot {
    pub id: SnapshotId,
    pub created_at: DateTime<Utc>,
    pub sources: Vec<LogSourceId>,
    pub events: Vec<LogEvent>,
    pub trace_clusters: Vec<TraceCluster>,
    pub template_clusters: Vec<TemplateCluster>,
    pub anomalies: Vec<AnomalyWindow>,
    pub estimated_bytes: usize,
}

impl CachedSnapshot {
    pub fn find_trace_cluster(&self, id: &ClusterId) -> Option<&TraceCluster> {
        self.trace_clusters.iter().find(|c| &c.cluster_id == id)
    }

    pub fn find_template_cluster(&self, id: &ClusterId) -> Option<&TemplateCluster> {
        self.template_clusters.iter().find(|c| &c.cluster_id == id)
    }

    pub fn find_anomaly(&self, id: &AnomalyId) -> Option<&AnomalyWindow> {
        self.anomalies.iter().find(|a| &a.anomaly_id == id)
    }
}

/// Thread-safe bounded ring buffer backing an active `watch_source` subscription.
pub struct WatchRingBuffer {
    source: LogSourceId,
    started_at: DateTime<Utc>,
    max_events: usize,
    max_bytes: usize,
    inner: Mutex<RingInner>,
}

struct RingInner {
    lines: VecDeque<RawLogLine>,
    member_counts: BTreeMap<LogSourceId, usize>,
    buffered_bytes: usize,
    dropped_events: u64,
}

impl WatchRingBuffer {
    pub fn new(source: LogSourceId, max_events: usize, max_bytes: usize) -> Self {
        Self {
            source,
            started_at: Utc::now(),
            max_events: max_events.max(1),
            max_bytes: max_bytes.max(1024),
            inner: Mutex::new(RingInner {
                lines: VecDeque::new(),
                member_counts: BTreeMap::new(),
                buffered_bytes: 0,
                dropped_events: 0,
            }),
        }
    }

    pub fn snapshot_lines(&self) -> Vec<RawLogLine> {
        let guard = self.inner.lock().expect("watch ring mutex poisoned");
        guard.lines.iter().cloned().collect()
    }

    pub fn status(&self, active: bool, active_streams: usize) -> WatchStatus {
        let guard = self.inner.lock().expect("watch ring mutex poisoned");
        let streams = if active { active_streams } else { 0 };
        let mut warnings = Vec::new();
        if active && streams == 0 {
            warnings.push(format!(
                "watch `{}` has 0 active streams (watched container may have stopped or file may have been removed)",
                self.source
            ));
        }
        WatchStatus {
            source: self.source.clone(),
            active,
            active_streams: streams,
            buffered_events: guard.lines.len(),
            buffered_bytes: guard.buffered_bytes,
            dropped_events: guard.dropped_events,
            started_at: self.started_at,
            warnings,
        }
    }
}

impl RawLineSink for WatchRingBuffer {
    fn push(&self, line: RawLogLine) {
        let line_bytes = line.raw.len() + 64;
        let mut guard = self.inner.lock().expect("watch ring mutex poisoned");
        while guard.lines.len() >= self.max_events
            || (guard.buffered_bytes + line_bytes > self.max_bytes && !guard.lines.is_empty())
        {
            // Per-member fair eviction (ADR-0009): when multiple concrete sources share a
            // fan-out ring (`compose:<project>` / `file:<glob>`), evict the oldest line from
            // the member with the largest buffered count so a noisy service cannot starve siblings.
            let evicted = if guard.member_counts.len() <= 1 {
                guard.lines.pop_front()
            } else {
                let victim = guard
                    .member_counts
                    .iter()
                    .max_by_key(|&(_, count)| *count)
                    .map(|(src, _)| src.clone());
                if let Some(victim_src) = victim
                    && let Some(pos) = guard.lines.iter().position(|l| l.source == victim_src)
                {
                    guard.lines.remove(pos)
                } else {
                    guard.lines.pop_front()
                }
            };
            if let Some(evicted) = evicted {
                guard.buffered_bytes = guard.buffered_bytes.saturating_sub(evicted.raw.len() + 64);
                guard.dropped_events += 1;
                if let Some(cnt) = guard.member_counts.get_mut(&evicted.source) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        guard.member_counts.remove(&evicted.source);
                    }
                }
            }
        }
        guard.buffered_bytes += line_bytes;
        *guard.member_counts.entry(line.source.clone()).or_insert(0) += 1;
        guard.lines.push_back(line);
    }
}

struct ActiveWatch {
    ring: Arc<WatchRingBuffer>,
    guard: Box<dyn WatchGuard>,
}

impl Drop for ActiveWatch {
    fn drop(&mut self) {
        self.guard.stop();
    }
}

/// Bounded LRU snapshot store + live watch registry for an active MCP session (ADR-0002).
pub struct SessionState {
    limits: SessionLimits,
    next_snap_seq: AtomicU64,
    snapshots: RwLock<SnapshotStore>,
    watches: RwLock<BTreeMap<LogSourceId, ActiveWatch>>,
}

#[derive(Default)]
struct SnapshotStore {
    entries: HashMap<SnapshotId, CachedSnapshot>,
    lru_order: VecDeque<SnapshotId>,
    total_bytes: usize,
}

impl SessionState {
    pub fn new(limits: SessionLimits) -> Self {
        Self {
            limits,
            next_snap_seq: AtomicU64::new(1),
            snapshots: RwLock::new(SnapshotStore::default()),
            watches: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn allocate_snapshot_id(&self) -> SnapshotId {
        let seq = self.next_snap_seq.fetch_add(1, Ordering::Relaxed);
        SnapshotId(format!("snap-{seq:04}"))
    }

    pub fn store_snapshot(&self, snapshot: CachedSnapshot) {
        let mut store = self.snapshots.write().expect("snapshot rwlock poisoned");
        let id = snapshot.id.clone();
        let bytes = snapshot.estimated_bytes;

        if let Some(prev) = store.entries.remove(&id) {
            store.total_bytes = store.total_bytes.saturating_sub(prev.estimated_bytes);
            store.lru_order.retain(|existing| existing != &id);
        }

        store.total_bytes += bytes;
        store.entries.insert(id.clone(), snapshot);
        store.lru_order.push_back(id);

        while store.total_bytes > self.limits.max_snapshot_memory_bytes && store.entries.len() > 1 {
            let Some(oldest_id) = store.lru_order.pop_front() else {
                break;
            };
            if let Some(evicted) = store.entries.remove(&oldest_id) {
                store.total_bytes = store.total_bytes.saturating_sub(evicted.estimated_bytes);
            }
        }
    }

    pub fn get_snapshot(&self, id: &SnapshotId) -> Option<CachedSnapshot> {
        let mut store = self.snapshots.write().expect("snapshot rwlock poisoned");
        let snap = store.entries.get(id).cloned()?;
        store.lru_order.retain(|existing| existing != id);
        store.lru_order.push_back(id.clone());
        Some(snap)
    }

    pub fn latest_snapshot(&self) -> Option<CachedSnapshot> {
        let store = self.snapshots.read().expect("snapshot rwlock poisoned");
        let last_id = store.lru_order.back()?;
        store.entries.get(last_id).cloned()
    }

    pub fn find_snapshot_with_cluster(&self, cluster_id: &ClusterId) -> Option<CachedSnapshot> {
        let store = self.snapshots.read().expect("snapshot rwlock poisoned");
        for id in store.lru_order.iter().rev() {
            if let Some(snap) = store.entries.get(id)
                && (snap.find_trace_cluster(cluster_id).is_some()
                    || snap.find_template_cluster(cluster_id).is_some())
            {
                return Some(snap.clone());
            }
        }
        None
    }

    pub fn find_snapshot_with_anomaly(&self, anomaly_id: &AnomalyId) -> Option<CachedSnapshot> {
        let store = self.snapshots.read().expect("snapshot rwlock poisoned");
        for id in store.lru_order.iter().rev() {
            if let Some(snap) = store.entries.get(id)
                && snap.find_anomaly(anomaly_id).is_some()
            {
                return Some(snap.clone());
            }
        }
        None
    }

    pub fn create_watch_ring(
        &self,
        source: &LogSourceId,
    ) -> Result<Arc<WatchRingBuffer>, DomainError> {
        let watches = self.watches.read().expect("watches rwlock poisoned");
        if watches.contains_key(source) {
            return Err(DomainError::WatchAlreadyActive(source.to_string()));
        }
        Ok(Arc::new(WatchRingBuffer::new(
            source.clone(),
            self.limits.watch_ring_capacity_events,
            self.limits.watch_ring_max_bytes,
        )))
    }

    pub fn register_watch(
        &self,
        source: LogSourceId,
        ring: Arc<WatchRingBuffer>,
        guard: Box<dyn WatchGuard>,
    ) -> WatchStatus {
        let streams = guard.active_streams();
        let status = ring.status(true, streams);
        let mut watches = self.watches.write().expect("watches rwlock poisoned");
        watches.insert(source, ActiveWatch { ring, guard });
        status
    }

    pub fn stop_watch(&self, source: &LogSourceId) -> Result<WatchStatus, DomainError> {
        let mut watches = self.watches.write().expect("watches rwlock poisoned");
        let Some(active) = watches.remove(source) else {
            return Err(DomainError::WatchNotFound(source.to_string()));
        };
        active.guard.stop();
        Ok(active.ring.status(false, 0))
    }

    /// Stop all active watch subscriptions atomically (ADR-0010).
    pub fn stop_all_watches(&self) -> usize {
        let mut watches = self.watches.write().expect("watches rwlock poisoned");
        let drained = std::mem::take(&mut *watches);
        let count = drained.len();
        for (_, active) in drained {
            active.guard.stop();
        }
        count
    }

    pub fn watched_lines(&self, source: &LogSourceId) -> Option<Vec<RawLogLine>> {
        let watches = self.watches.read().expect("watches rwlock poisoned");
        watches.get(source).map(|w| w.ring.snapshot_lines())
    }

    /// Return buffered lines and live stream count for an active watch (ADR-0010).
    pub fn watched_snapshot(&self, source: &LogSourceId) -> Option<(Vec<RawLogLine>, usize)> {
        let watches = self.watches.read().expect("watches rwlock poisoned");
        watches
            .get(source)
            .map(|w| (w.ring.snapshot_lines(), w.guard.active_streams()))
    }

    pub fn active_watches(&self) -> Vec<WatchStatus> {
        let watches = self.watches.read().expect("watches rwlock poisoned");
        watches
            .values()
            .map(|w| w.ring.status(true, w.guard.active_streams()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hiss_domain::StreamKind;

    #[test]
    fn evicts_oldest_snapshots_when_memory_cap_exceeded() {
        let limits = SessionLimits {
            max_snapshot_memory_bytes: 200,
            ..SessionLimits::default()
        };
        let state = SessionState::new(limits);

        for i in 1..=3 {
            let id = SnapshotId(format!("snap-000{i}"));
            state.store_snapshot(CachedSnapshot {
                id,
                created_at: Utc::now(),
                sources: vec![],
                events: vec![],
                trace_clusters: vec![],
                template_clusters: vec![],
                anomalies: vec![],
                estimated_bytes: 120,
            });
        }

        assert!(
            state
                .get_snapshot(&SnapshotId("snap-0001".to_owned()))
                .is_none()
        );
        assert!(
            state
                .get_snapshot(&SnapshotId("snap-0002".to_owned()))
                .is_none()
        );
        assert!(
            state
                .get_snapshot(&SnapshotId("snap-0003".to_owned()))
                .is_some()
        );
    }

    #[test]
    fn watch_ring_buffer_drops_oldest_when_full() {
        let src = LogSourceId::docker("api").unwrap();
        let ring = WatchRingBuffer::new(src.clone(), 2, 10_000);
        for i in 0..4 {
            ring.push(RawLogLine {
                source: src.clone(),
                stream: StreamKind::Stdout,
                timestamp: None,
                raw: format!("line-{i}"),
                metadata: BTreeMap::new(),
            });
        }
        let lines = ring.snapshot_lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].raw, "line-2");
        assert_eq!(lines[1].raw, "line-3");
        assert_eq!(ring.status(true, 1).dropped_events, 2);
    }

    #[test]
    fn fan_out_ring_fair_eviction_protects_quiet_sibling_from_noisy_member() {
        let compose_src = LogSourceId::compose("shop").unwrap();
        let quiet = LogSourceId::docker("shop-db").unwrap();
        let noisy = LogSourceId::docker("shop-nginx").unwrap();
        let ring = WatchRingBuffer::new(compose_src, 4, 100_000);

        ring.push(RawLogLine {
            source: quiet.clone(),
            stream: StreamKind::Stderr,
            timestamp: None,
            raw: "db deadlock".to_owned(),
            metadata: BTreeMap::new(),
        });
        for i in 0..8 {
            ring.push(RawLogLine {
                source: noisy.clone(),
                stream: StreamKind::Stdout,
                timestamp: None,
                raw: format!("GET /item/{i} 200"),
                metadata: BTreeMap::new(),
            });
        }

        let lines = ring.snapshot_lines();
        assert_eq!(lines.len(), 4);
        assert!(
            lines
                .iter()
                .any(|l| l.source == quiet && l.raw == "db deadlock"),
            "quiet sibling must survive noisy-member eviction"
        );
        assert_eq!(ring.status(true, 2).dropped_events, 5);
    }

    #[test]
    fn dead_watch_stream_surfaces_warning_and_stop_all_watches_clears_registry() {
        struct DummyGuard {
            streams: usize,
            stopped: Arc<std::sync::atomic::AtomicBool>,
        }
        impl WatchGuard for DummyGuard {
            fn stop(&self) {
                self.stopped.store(true, Ordering::Relaxed);
            }
            fn active_streams(&self) -> usize {
                self.streams
            }
        }

        let state = SessionState::new(SessionLimits::default());
        let src = LogSourceId::docker("exited-worker").unwrap();
        let ring = state.create_watch_ring(&src).unwrap();
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let status = state.register_watch(
            src,
            ring,
            Box::new(DummyGuard {
                streams: 0,
                stopped: stopped.clone(),
            }),
        );
        assert!(status.active);
        assert_eq!(status.active_streams, 0);
        assert_eq!(status.warnings.len(), 1);
        assert!(status.warnings[0].contains("0 active streams"));

        assert_eq!(state.stop_all_watches(), 1);
        assert!(stopped.load(Ordering::Relaxed));
        assert_eq!(state.active_watches().len(), 0);
    }
}
