pub mod analysis;
pub mod budget;
pub mod error;
pub mod events;
pub mod ports;
pub mod security;
pub mod session;
pub mod source;

pub use analysis::{
    AnomalyReason, AnomalySlice, AnomalyWindow, ClusterInspection, FrameOrigin, SearchReport,
    SeverityCounts, StackFrame, StackTrace, TemplateCluster, TemporalPattern, TraceCluster,
    TraceTimeline, TriageReport,
};
pub use budget::{DetailLevel, OutputFormat, TokenBudget, TokenBudgetConfig, estimate_tokens};
pub use error::DomainError;
pub use events::{LogEvent, RawLogLine, Severity, StreamKind};
pub use ports::{
    BoxFuture, ContainerRuntime, LogSource, RawLineSink, SecretRedactor, StackTraceDialect,
    WatchGuard,
};
pub use security::{
    AppConfig, DockerScopeConfig, FileScopeConfig, NoiseConfig, RedactionConfig, TraceConfig,
    default_compose_files,
};
pub use session::{AnomalyId, ClusterId, SessionLimits, SnapshotId, WatchStatus};
pub use source::{
    FetchResult, LogSourceId, QueryWindow, SourceDescriptor, SourceHealth, SourceKind,
};
