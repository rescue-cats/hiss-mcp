use thiserror::Error;

/// Domain-level errors shared across all hexagonal layers.
#[derive(Debug, Error)]
pub enum DomainError {
    #[error(
        "invalid source identifier `{0}`: expected docker:<name>, compose:<project>, or file:<path>"
    )]
    InvalidSourceId(String),

    #[error("source not found: {0}")]
    SourceNotFound(String),

    #[error("access denied for `{target}`: {reason}")]
    AccessDenied { target: String, reason: String },

    #[error("invalid query parameter: {0}")]
    InvalidQuery(String),

    #[error("snapshot not found: {0}")]
    SnapshotNotFound(String),

    #[error("cluster not found: {0}")]
    ClusterNotFound(String),

    #[error("anomaly not found: {0}")]
    AnomalyNotFound(String),

    #[error("watch already active for source: {0}")]
    WatchAlreadyActive(String),

    #[error("no active watch for source: {0}")]
    WatchNotFound(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("adapter error ({adapter}): {message}")]
    Adapter { adapter: String, message: String },
}
