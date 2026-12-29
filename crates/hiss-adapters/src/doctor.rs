use std::fmt::Write as _;
use std::sync::Arc;

use serde::Serialize;

use hiss_domain::ContainerRuntime;

use crate::config::LoadedConfig;
use crate::files::LocalFileAdapter;

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub fn render_text(&self) -> String {
        let mut out = String::from("hiss-mcp doctor\n===============\n");
        for c in &self.checks {
            let icon = if c.ok { "OK  " } else { "WARN" };
            let _ = writeln!(&mut out, "[{icon}] {}: {}", c.name, c.detail);
        }
        out
    }
}

/// Probe registered container runtimes, layered config, project file allowlists, and redaction (ADR-0013, ADR-0014).
pub async fn run_doctor(
    loaded: &LoadedConfig,
    runtimes: &[Arc<dyn ContainerRuntime>],
    files: &LocalFileAdapter,
) -> DoctorReport {
    let mut checks = Vec::new();

    let cfg_detail = if loaded.loaded_files.is_empty() {
        "using built-in zero-config defaults (no hiss.toml loaded)".to_owned()
    } else {
        loaded
            .loaded_files
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(" -> ")
    };
    checks.push(DoctorCheck {
        name: "config".to_owned(),
        ok: true,
        detail: cfg_detail,
    });

    for runtime in runtimes {
        let name = runtime.runtime_name();
        match runtime.health_check().await {
            Ok(msg) => checks.push(DoctorCheck {
                name: name.to_owned(),
                ok: true,
                detail: msg,
            }),
            Err(err) => checks.push(DoctorCheck {
                name: name.to_owned(),
                ok: false,
                detail: format!(
                    "{err} (host: add user to `{name}` group or set DOCKER_HOST=unix:///path/to/docker.sock; \
                     distroless nonroot container UID 65532: pass `--group-add $(stat -c '%g' /var/run/docker.sock)` and mount the socket)"
                ),
            }),
        }
    }

    let roots: Vec<String> = files
        .allowed_roots()
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    checks.push(DoctorCheck {
        name: "files".to_owned(),
        ok: !roots.is_empty(),
        detail: format!("allowed_roots=[{}]", roots.join(", ")),
    });

    checks.push(DoctorCheck {
        name: "redaction".to_owned(),
        ok: loaded.config.redaction.enabled,
        detail: if loaded.config.redaction.enabled {
            format!(
                "enabled (custom_patterns={}, exempt_keys={})",
                loaded.config.redaction.custom_patterns.len(),
                loaded.config.redaction.exempt_keys.len()
            )
        } else {
            "DISABLED in config (secrets will not be masked)".to_owned()
        },
    });

    DoctorReport { checks }
}
