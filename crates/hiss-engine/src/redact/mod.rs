use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use hiss_domain::{DomainError, RedactionConfig, SecretRedactor};

static PEM_PRIVATE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
        .expect("valid PEM regex")
});

static BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(Bearer)\s+[A-Za-z0-9._~+/=-]{8,}").expect("valid bearer regex")
});

static BASIC_AUTH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(Basic)\s+[A-Za-z0-9+/=]{8,}").expect("valid basic auth regex")
});

static JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
        .expect("valid jwt regex")
});

static URL_CREDS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([a-zA-Z][a-zA-Z0-9+.-]*://)([^:/@\s]+):([^@/\s]+)@")
        .expect("valid url creds regex")
});

static PROVIDER_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(",
        r"AKIA[0-9A-Z]{16}|",
        r"ASIA[0-9A-Z]{16}|",
        r"gh[pousr]_[A-Za-z0-9]{20,}|",
        r"github_pat_[A-Za-z0-9_]{20,}|",
        r"sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}|",
        r"sk_(?:live|test)_[A-Za-z0-9_]{16,}|",
        r"whsec_[A-Za-z0-9_]{16,}|",
        r"xox[baprs]-[A-Za-z0-9-]{10,}",
        r")\b"
    ))
    .expect("valid provider key regex")
});

static JSON_KV_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)("(?:[A-Za-z0-9_.-]*(?:password|passwd|pwd|secret(?:_?key)?|api_?key|access_?token|refresh_?token|private_?key|client_?secret|session_?token|auth_?token|authorization|cookie|set-cookie))"\s*:\s*)"(?:[^"\\]|\\.)*""#,
    )
    .expect("valid json kv secret regex")
});

static KV_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret(?:_?key)?|api_?key|access_?token|refresh_?token|private_?key|client_?secret|session_?token|auth_?token|cookie|set-cookie))\s*([=:])\s*("[^"]*"|'[^']*'|[^\s,;&}"']+)"#,
    )
    .expect("valid kv secret regex")
});

const SENSITIVE_KEY_TOKENS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "private_key",
    "client_secret",
    "authorization",
    "cookie",
    "set-cookie",
    "auth_token",
    "session_token",
    "token",
];

/// Built-in default secret redactor (ADR-0006).
pub struct DefaultSecretRedactor {
    enabled: bool,
    custom_patterns: Vec<Regex>,
    exempt_keys: HashSet<String>,
}

impl DefaultSecretRedactor {
    pub fn from_config(config: &RedactionConfig) -> Result<Self, DomainError> {
        let mut custom_patterns = Vec::with_capacity(config.custom_patterns.len());
        for pattern in &config.custom_patterns {
            let compiled = Regex::new(pattern).map_err(|err| {
                DomainError::Config(format!("invalid redaction regex `{pattern}`: {err}"))
            })?;
            custom_patterns.push(compiled);
        }
        let exempt_keys = config
            .exempt_keys
            .iter()
            .map(|k| k.to_ascii_lowercase())
            .collect();
        Ok(Self {
            enabled: config.enabled,
            custom_patterns,
            exempt_keys,
        })
    }

    fn is_sensitive_key(&self, key: &str) -> bool {
        let lower = key.trim().to_ascii_lowercase();
        if self.exempt_keys.contains(&lower) {
            return false;
        }
        SENSITIVE_KEY_TOKENS
            .iter()
            .any(|needle| lower == *needle || lower.ends_with(needle))
    }
}

impl Default for DefaultSecretRedactor {
    fn default() -> Self {
        Self::from_config(&RedactionConfig::default()).expect("default redaction config is valid")
    }
}

impl SecretRedactor for DefaultSecretRedactor {
    fn redact_text(&self, input: &str) -> String {
        if !self.enabled || input.is_empty() {
            return input.to_owned();
        }
        let s = PEM_PRIVATE_KEY_RE.replace_all(input, "[REDACTED:private_key]");
        let s = BEARER_RE.replace_all(&s, "$1 [REDACTED:bearer]");
        let s = BASIC_AUTH_RE.replace_all(&s, "$1 [REDACTED:basic_auth]");
        let s = JWT_RE.replace_all(&s, "[REDACTED:jwt]");
        let s = URL_CREDS_RE.replace_all(&s, "$1$2:[REDACTED:url_password]@");
        let s = PROVIDER_KEY_RE.replace_all(&s, "[REDACTED:api_key]");
        let s = JSON_KV_SECRET_RE.replace_all(&s, r#"$1"[REDACTED:secret]""#);
        let mut out = KV_SECRET_RE
            .replace_all(&s, "$1$2[REDACTED:secret]")
            .into_owned();
        for re in &self.custom_patterns {
            out = re.replace_all(&out, "[REDACTED:custom]").into_owned();
        }
        out
    }

    fn redact_field(&self, key: &str, value: &str) -> String {
        if !self.enabled {
            return value.to_owned();
        }
        if self.is_sensitive_key(key) {
            return "[REDACTED:secret_field]".to_owned();
        }
        self.redact_text(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_common_secret_patterns() {
        let redactor = DefaultSecretRedactor::default();
        let raw = "Authorization: Bearer supersecrettoken12345 url=postgres://admin:hunter2@db:5432/app key=AKIAIOSFODNN7EXAMPLE";
        let redacted = redactor.redact_text(raw);
        assert!(redacted.contains("Bearer [REDACTED:bearer]"));
        assert!(redacted.contains("postgres://admin:[REDACTED:url_password]@db:5432/app"));
        assert!(redacted.contains("[REDACTED:api_key]"));
        assert!(!redacted.contains("hunter2"));
        assert!(!redacted.contains("supersecrettoken12345"));
    }

    #[test]
    fn redacts_jwt_and_respects_exempt_fields() {
        let redactor = DefaultSecretRedactor::default();
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789";
        assert_eq!(redactor.redact_text(jwt), "[REDACTED:jwt]");
        assert_eq!(
            redactor.redact_field("password", "s3cr3t"),
            "[REDACTED:secret_field]"
        );
        assert_eq!(redactor.redact_field("max_tokens", "2000"), "2000");
    }

    #[test]
    fn redacts_json_encoded_secret_keys_in_raw_lines() {
        let redactor = DefaultSecretRedactor::default();
        let raw = r#"{"user":"alice","password":"supersecretpassword","db_api_key":"k-999"}"#;
        let redacted = redactor.redact_text(raw);
        assert!(redacted.contains(r#""password":"[REDACTED:secret]""#));
        assert!(redacted.contains(r#""db_api_key":"[REDACTED:secret]""#));
        assert!(!redacted.contains("supersecretpassword"));
        assert!(!redacted.contains("k-999"));
    }

    #[test]
    fn redacts_prefixed_env_and_stripe_secrets() {
        let redactor = DefaultSecretRedactor::default();
        let raw = "auth failed STRIPE_API_KEY=sk_live_51NxSecretValue998877 WEBHOOK_SIGNING_SECRET=whsec_998877665544332211 DB_PASSWORD=my_prod_pass";
        let redacted = redactor.redact_text(raw);
        assert!(!redacted.contains("sk_live_51NxSecretValue998877"));
        assert!(!redacted.contains("whsec_998877665544332211"));
        assert!(!redacted.contains("my_prod_pass"));
        assert!(redacted.contains("[REDACTED:"));
    }
}
