use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::events::RawLogLine;

/// High-level category of a log source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    DockerContainer,
    ComposeProject,
    LocalFile,
}

impl fmt::Display for SourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DockerContainer => write!(f, "docker"),
            Self::ComposeProject => write!(f, "compose"),
            Self::LocalFile => write!(f, "file"),
        }
    }
}

/// Strongly typed source selector (`docker:<id|name>`, `compose:<project>`, `file:<path|glob>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LogSourceId {
    kind: SourceKind,
    target: String,
}

impl LogSourceId {
    pub fn new(kind: SourceKind, target: impl Into<String>) -> Result<Self, DomainError> {
        let target = target.into().trim().to_owned();
        if target.is_empty() {
            return Err(DomainError::InvalidSourceId(format!("{kind}:")));
        }
        Ok(Self { kind, target })
    }

    pub fn docker(name_or_id: impl Into<String>) -> Result<Self, DomainError> {
        Self::new(SourceKind::DockerContainer, name_or_id)
    }

    pub fn compose(project: impl Into<String>) -> Result<Self, DomainError> {
        Self::new(SourceKind::ComposeProject, project)
    }

    pub fn file(path_or_glob: impl Into<String>) -> Result<Self, DomainError> {
        Self::new(SourceKind::LocalFile, path_or_glob)
    }

    pub fn kind(&self) -> SourceKind {
        self.kind
    }

    pub fn target(&self) -> &str {
        &self.target
    }
}

impl fmt::Display for LogSourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind, self.target)
    }
}

impl FromStr for LogSourceId {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let Some((prefix, rest)) = trimmed.split_once(':') else {
            return Err(DomainError::InvalidSourceId(trimmed.to_owned()));
        };
        let kind = match prefix {
            "docker" | "container" => SourceKind::DockerContainer,
            "compose" => SourceKind::ComposeProject,
            "file" => SourceKind::LocalFile,
            _ => return Err(DomainError::InvalidSourceId(trimmed.to_owned())),
        };
        Self::new(kind, rest)
    }
}

/// Health and lifecycle metadata attached to a log source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceHealth {
    pub status: String,
    pub restart_count: u32,
    pub oom_killed: bool,
    pub exit_code: Option<i64>,
    pub fault_summary: Option<String>,
}

impl SourceHealth {
    pub fn has_lifecycle_fault(&self) -> bool {
        self.oom_killed
            || self.restart_count > 0
            || self.exit_code.is_some_and(|code| code != 0)
            || self.fault_summary.is_some()
    }
}

/// Discovery metadata returned by `list_sources`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceDescriptor {
    pub id: LogSourceId,
    pub display_name: String,
    pub group: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub health: SourceHealth,
}

/// Bounded ingestion window parameters (ADR-0002).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryWindow {
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub last_secs: Option<u64>,
    pub max_lines: usize,
    pub max_bytes: usize,
}

impl Default for QueryWindow {
    fn default() -> Self {
        Self {
            since: None,
            until: None,
            last_secs: Some(900),
            max_lines: 10_000,
            max_bytes: 16 * 1024 * 1024,
        }
    }
}

impl QueryWindow {
    pub fn effective_since(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        if let Some(since) = self.since {
            return Some(since);
        }
        self.last_secs
            .and_then(|secs| i64::try_from(secs).ok())
            .and_then(chrono::TimeDelta::try_seconds)
            .map(|delta| now - delta)
    }
}

/// Raw ingestion output returned by a concrete `LogSource` adapter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchResult {
    pub source: LogSourceId,
    pub lines: Vec<RawLogLine>,
    pub truncated_lines: bool,
    pub truncated_bytes: bool,
    pub health: Option<SourceHealth>,
}
