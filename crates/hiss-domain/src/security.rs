use serde::{Deserialize, Serialize};

use crate::budget::TokenBudgetConfig;
use crate::session::SessionLimits;

/// Secret redaction settings (ADR-0006).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RedactionConfig {
    pub enabled: bool,
    pub custom_patterns: Vec<String>,
    pub exempt_keys: Vec<String>,
}

impl Default for RedactionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            custom_patterns: Vec::new(),
            exempt_keys: vec![
                "token_count".to_owned(),
                "max_tokens".to_owned(),
                "prompt_tokens".to_owned(),
                "completion_tokens".to_owned(),
            ],
        }
    }
}

/// Built-in relative glob patterns searched (in priority order) when discovering
/// a workspace's Docker Compose project (ADR-0009).
pub fn default_compose_files() -> Vec<String> {
    vec![
        "compose.{yaml,yml}".to_owned(),
        "docker-compose.{yaml,yml}".to_owned(),
        "compose.local.{yaml,yml}".to_owned(),
        "docker-compose.local.{yaml,yml}".to_owned(),
        "docker/compose.{yaml,yml}".to_owned(),
        "docker/docker-compose.{yaml,yml}".to_owned(),
        "docker/compose.local.{yaml,yml}".to_owned(),
        "docker/docker-compose.local.{yaml,yml}".to_owned(),
    ]
}

/// Docker adapter configuration and container scoping (ADR-0003, ADR-0009, ADR-0011).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DockerScopeConfig {
    /// Optional explicit Unix domain socket path. When `None`, auto-detects UDS candidates
    /// (`HISS_DOCKER_SOCKET`, `DOCKER_HOST=unix://`, rootless, macOS, `/var/run/docker.sock`).
    pub socket_path: Option<String>,
    pub allow_containers: Vec<String>,
    pub deny_containers: Vec<String>,
    pub allow_compose_projects: Vec<String>,
    /// Ordered relative glob patterns (`globset` syntax) used for workspace Compose auto-discovery.
    pub compose_files: Vec<String>,
    /// Additional relative glob patterns appended after `compose_files` without replacing defaults.
    pub extra_compose_files: Vec<String>,
}

impl Default for DockerScopeConfig {
    fn default() -> Self {
        Self {
            socket_path: None,
            allow_containers: Vec::new(),
            deny_containers: Vec::new(),
            allow_compose_projects: Vec::new(),
            compose_files: default_compose_files(),
            extra_compose_files: Vec::new(),
        }
    }
}

/// Local file adapter scoping rules (ADR-0006, ADR-0013).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileScopeConfig {
    pub allowed_roots: Vec<String>,
    pub extra_deny_patterns: Vec<String>,
}

/// Noise suppression rules (ADR-0004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NoiseConfig {
    pub suppress_healthchecks: bool,
    pub custom_drop_patterns: Vec<String>,
}

impl Default for NoiseConfig {
    fn default() -> Self {
        Self {
            suppress_healthchecks: true,
            custom_drop_patterns: Vec::new(),
        }
    }
}

/// Custom trace-id extraction patterns.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TraceConfig {
    pub custom_patterns: Vec<String>,
}

/// Root layered application configuration (`hiss.toml` + `HISS_*` env overrides).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub session: SessionLimits,
    pub tokens: TokenBudgetConfig,
    pub docker: DockerScopeConfig,
    pub files: FileScopeConfig,
    pub redaction: RedactionConfig,
    pub noise: NoiseConfig,
    pub trace: TraceConfig,
}
