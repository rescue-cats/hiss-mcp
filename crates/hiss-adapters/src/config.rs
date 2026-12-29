use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use hiss_domain::{AppConfig, DomainError};

/// Result of loading layered configuration files and `HISS_*` environment overrides (ADR-0006).
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: AppConfig,
    pub loaded_files: Vec<PathBuf>,
    pub cwd: PathBuf,
}

/// Load configuration with strict precedence:
/// defaults -> `/etc/hiss-mcp/config.toml` -> `~/.config/hiss-mcp/config.toml` -> `./hiss.toml` -> explicit `--config` -> `HISS_*` env.
pub fn load_config(explicit_path: Option<&Path>) -> Result<LoadedConfig, DomainError> {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut merged = toml::Value::Table(toml::map::Map::new());
    let mut loaded_files = Vec::new();

    let mut candidates = vec![PathBuf::from("/etc/hiss-mcp/config.toml")];
    if let Some(user_cfg) = user_config_path() {
        candidates.push(user_cfg);
    }
    candidates.push(cwd.join("hiss.toml"));

    for path in candidates {
        if path.is_file() {
            let val = read_toml_file(&path)?;
            merge_toml(&mut merged, val);
            loaded_files.push(path);
        }
    }

    if let Some(explicit) = explicit_path {
        if !explicit.is_file() {
            return Err(DomainError::Config(format!(
                "explicit config file not found: {}",
                explicit.display()
            )));
        }
        let val = read_toml_file(explicit)?;
        merge_toml(&mut merged, val);
        loaded_files.push(explicit.to_path_buf());
    }

    let mut config: AppConfig = merged
        .try_into()
        .map_err(|err| DomainError::Config(format!("failed to parse merged config: {err}")))?;

    apply_env_overrides(&mut config)?;

    Ok(LoadedConfig {
        config,
        loaded_files,
        cwd,
    })
}

fn user_config_path() -> Option<PathBuf> {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(PathBuf::from(xdg).join("hiss-mcp").join("config.toml"));
    }
    env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(|home| {
            PathBuf::from(home)
                .join(".config")
                .join("hiss-mcp")
                .join("config.toml")
        })
}

fn read_toml_file(path: &Path) -> Result<toml::Value, DomainError> {
    let content = fs::read_to_string(path).map_err(|err| {
        DomainError::Config(format!("failed to read `{}`: {err}", path.display()))
    })?;
    content
        .parse::<toml::Value>()
        .map_err(|err| DomainError::Config(format!("invalid TOML in `{}`: {err}", path.display())))
}

fn merge_toml(base: &mut toml::Value, overlay: toml::Value) {
    match (base, overlay) {
        (toml::Value::Table(base_tbl), toml::Value::Table(overlay_tbl)) => {
            for (k, v) in overlay_tbl {
                if let Some(existing) = base_tbl.get_mut(&k) {
                    merge_toml(existing, v);
                } else {
                    base_tbl.insert(k, v);
                }
            }
        }
        (slot, replacement) => {
            *slot = replacement;
        }
    }
}

fn apply_env_overrides(config: &mut AppConfig) -> Result<(), DomainError> {
    if let Ok(host) = env::var("DOCKER_HOST") {
        let trimmed = host.trim();
        if let Some(path) = trimmed.strip_prefix("unix://")
            && !path.is_empty()
        {
            config.docker.socket_path = Some(path.to_owned());
        } else if !trimmed.is_empty() {
            tracing::warn!(
                docker_host = %trimmed,
                "ignoring non-unix DOCKER_HOST (hiss-mcp 1.x Docker adapter is UDS-only per ADR-0003)"
            );
        }
    }
    if let Ok(sock) = env::var("HISS_DOCKER_SOCKET")
        && !sock.trim().is_empty()
    {
        config.docker.socket_path = Some(sock.trim().to_owned());
    }
    if let Ok(roots) = env::var("HISS_ALLOWED_ROOTS")
        && !roots.trim().is_empty()
    {
        for root in roots.split(':').map(str::trim).filter(|s| !s.is_empty()) {
            config.files.allowed_roots.push(root.to_owned());
        }
    }
    if let Ok(redaction) = env::var("HISS_REDACTION_ENABLED") {
        config.redaction.enabled = parse_bool_env("HISS_REDACTION_ENABLED", &redaction)?;
    }
    if let Ok(win) = env::var("HISS_DEFAULT_WINDOW_SECS") {
        config.session.default_window_secs = win.parse().map_err(|_| {
            DomainError::Config(format!("invalid HISS_DEFAULT_WINDOW_SECS: `{win}`"))
        })?;
    }
    if let Ok(lines) = env::var("HISS_DEFAULT_MAX_LINES") {
        config.session.default_max_lines = lines.parse().map_err(|_| {
            DomainError::Config(format!("invalid HISS_DEFAULT_MAX_LINES: `{lines}`"))
        })?;
    }
    if let Ok(max_auto) = env::var("HISS_MAX_AUTO_SOURCES") {
        config.session.max_auto_sources = max_auto.parse().map_err(|_| {
            DomainError::Config(format!("invalid HISS_MAX_AUTO_SOURCES: `{max_auto}`"))
        })?;
    }
    if let Ok(conc) = env::var("HISS_FETCH_CONCURRENCY") {
        config.session.fetch_concurrency = conc.parse().map_err(|_| {
            DomainError::Config(format!("invalid HISS_FETCH_CONCURRENCY: `{conc}`"))
        })?;
    }
    Ok(())
}

fn parse_bool_env(name: &str, raw: &str) -> Result<bool, DomainError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(DomainError::Config(format!(
            "invalid boolean value for {name}: `{raw}`"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_toml_tables_preserving_non_overridden_keys() {
        let mut base: toml::Value = r"
[tokens]
compact_budget = 500
balanced_budget = 1800
"
        .parse()
        .unwrap();
        let overlay: toml::Value = r"
[tokens]
balanced_budget = 2500
"
        .parse()
        .unwrap();
        merge_toml(&mut base, overlay);
        let cfg: AppConfig = base.try_into().unwrap();
        assert_eq!(cfg.tokens.compact_budget, 500);
        assert_eq!(cfg.tokens.balanced_budget, 2500);
        assert_eq!(cfg.tokens.verbose_budget, 6000);
    }

    #[test]
    fn docker_compose_files_preserves_defaults_and_allows_extending() {
        let val: toml::Value = r#"
[docker]
extra_compose_files = ["deploy/compose.dev.{yaml,yml}"]
"#
        .parse()
        .unwrap();
        let cfg: AppConfig = val.try_into().unwrap();
        assert_eq!(
            cfg.docker.compose_files,
            hiss_domain::default_compose_files()
        );
        assert_eq!(
            cfg.docker.extra_compose_files,
            vec!["deploy/compose.dev.{yaml,yml}".to_owned()]
        );
    }
}
