use serde::{Deserialize, Serialize};

/// Controls how much inline context and frame detail is included per response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DetailLevel {
    #[default]
    Compact,
    Balanced,
    Verbose,
}

impl DetailLevel {
    pub fn max_inline_frames(self) -> usize {
        match self {
            Self::Compact => 3,
            Self::Balanced => 5,
            Self::Verbose => 20,
        }
    }

    /// Include dependency/runtime frames alongside application frames only in verbose mode.
    pub fn include_dep_frames(self) -> bool {
        matches!(self, Self::Verbose)
    }

    pub fn max_trace_clusters(self) -> usize {
        match self {
            Self::Compact => 5,
            Self::Balanced => 10,
            Self::Verbose => 30,
        }
    }

    pub fn max_template_clusters(self) -> usize {
        match self {
            Self::Compact => 6,
            Self::Balanced => 10,
            Self::Verbose => 25,
        }
    }

    pub fn max_search_samples(self) -> usize {
        match self {
            Self::Compact => 3,
            Self::Balanced => 5,
            Self::Verbose => 15,
        }
    }

    pub fn max_anomaly_highlights(self) -> usize {
        match self {
            Self::Compact => 8,
            Self::Balanced => 14,
            Self::Verbose => 25,
        }
    }
}

/// Output wire rendering for MCP tool responses (ADR-0005).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    #[default]
    Text,
    Json,
}

/// Configurable default token budgets per detail level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TokenBudgetConfig {
    pub compact_budget: usize,
    pub balanced_budget: usize,
    pub verbose_budget: usize,
}

impl Default for TokenBudgetConfig {
    fn default() -> Self {
        Self {
            compact_budget: 900,
            balanced_budget: 2_000,
            verbose_budget: 6_000,
        }
    }
}

impl TokenBudgetConfig {
    pub fn budget_for(&self, detail: DetailLevel) -> usize {
        match detail {
            DetailLevel::Compact => self.compact_budget,
            DetailLevel::Balanced => self.balanced_budget,
            DetailLevel::Verbose => self.verbose_budget,
        }
    }
}

/// Effective rendering budget for a single MCP call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenBudget {
    pub max_tokens: usize,
    pub detail: DetailLevel,
    pub format: OutputFormat,
}

impl TokenBudget {
    pub fn resolve(
        config: &TokenBudgetConfig,
        detail: DetailLevel,
        max_tokens: Option<usize>,
        format: OutputFormat,
    ) -> Self {
        let max_tokens = max_tokens
            .unwrap_or_else(|| config.budget_for(detail))
            .clamp(128, 32_000);
        Self {
            max_tokens,
            detail,
            format,
        }
    }

    pub fn max_chars(&self) -> usize {
        self.max_tokens.saturating_mul(4)
    }
}

/// Lightweight deterministic token count heuristic (~4 bytes/token).
pub fn estimate_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}
