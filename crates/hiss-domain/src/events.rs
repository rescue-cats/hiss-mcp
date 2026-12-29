use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::analysis::StackTrace;
use crate::source::LogSourceId;

/// Normalized log severity ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Fatal => "fatal",
        }
    }

    pub fn parse_loose(raw: &str) -> Option<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        match lower.as_str() {
            "trace" | "trc" | "verbose" | "7" => Some(Self::Trace),
            "debug" | "dbg" => Some(Self::Debug),
            "info" | "inf" | "information" | "notice" | "6" | "5" => Some(Self::Info),
            "warn" | "wrn" | "warning" | "4" => Some(Self::Warn),
            "error" | "err" | "3" => Some(Self::Error),
            "fatal" | "crit" | "critical" | "emerg" | "emergency" | "alert" | "panic" | "2"
            | "1" | "0" => Some(Self::Fatal),
            _ => None,
        }
    }

    pub fn from_syslog_priority(priority: u8) -> Self {
        match priority {
            0..=2 => Self::Fatal,
            3 => Self::Error,
            4 => Self::Warn,
            5 | 6 => Self::Info,
            _ => Self::Debug,
        }
    }

    pub fn is_error_or_higher(self) -> bool {
        self >= Self::Error
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Originating stream channel for a raw log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamKind {
    Stdout,
    Stderr,
    File,
}

/// Unparsed log line emitted by an adapter before engine normalization and redaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawLogLine {
    pub source: LogSourceId,
    pub stream: StreamKind,
    pub timestamp: Option<DateTime<Utc>>,
    pub raw: String,
    pub metadata: BTreeMap<String, String>,
}

/// Normalized, redacted log event processed by `hiss-engine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEvent {
    pub id: u64,
    pub source: LogSourceId,
    pub stream: StreamKind,
    pub timestamp: Option<DateTime<Utc>>,
    pub severity: Severity,
    pub message: String,
    pub fields: BTreeMap<String, String>,
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub stack_trace: Option<StackTrace>,
    pub raw: String,
}

impl LogEvent {
    pub fn estimated_bytes(&self) -> usize {
        self.message.len()
            + self.raw.len()
            + self.trace_id.as_ref().map_or(0, String::len)
            + self.span_id.as_ref().map_or(0, String::len)
            + self
                .fields
                .iter()
                .map(|(k, v)| k.len() + v.len())
                .sum::<usize>()
            + self
                .stack_trace
                .as_ref()
                .map_or(0, |st| st.raw_lines.iter().map(String::len).sum())
            + 128
    }
}
