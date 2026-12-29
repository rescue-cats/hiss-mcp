use hiss_mcp::transport;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use hiss_adapters::{CompositeLogSource, DockerAdapter, LocalFileAdapter, load_config, run_doctor};
use hiss_domain::{ContainerRuntime, LogSource};
use hiss_engine::HissService;

#[derive(Debug, Parser)]
#[command(
    name = "hiss-mcp",
    version,
    about = "Local log ingestion, stack-trace collapsing, and anomaly-slicing MCP server"
)]
struct Cli {
    /// Path to an explicit hiss.toml configuration file (highest file precedence).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the MCP server (defaults to stdio transport).
    Serve {
        /// Run over standard I/O (default).
        #[arg(long, conflicts_with = "http")]
        stdio: bool,

        /// Run over Streamable HTTP bound to `<ip>:<port>` (e.g. `127.0.0.1:8787`).
        #[arg(long, value_name = "ADDR")]
        http: Option<SocketAddr>,
    },
    /// Verify container runtime connectivity, config files, project file allowlists, and redaction.
    Doctor {
        /// Output diagnostics as JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    // Log strictly to stderr so stdout stays 100% clean for MCP stdio JSON-RPC framing (ADR-0007).
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("hiss=info,warn")),
        )
        .init();

    let cli = Cli::parse();
    let loaded = load_config(cli.config.as_deref()).context("failed to load configuration")?;

    let docker: Arc<dyn ContainerRuntime> = Arc::new(
        DockerAdapter::from_config(&loaded.config.docker)
            .context("failed to initialize Docker adapter")?,
    );
    let runtimes: Vec<Arc<dyn ContainerRuntime>> = vec![docker];
    let files = Arc::new(
        LocalFileAdapter::from_config(loaded.cwd.clone(), &loaded.config.files)
            .context("failed to initialize local file adapter")?,
    );

    match cli.command.unwrap_or(Commands::Serve {
        stdio: true,
        http: None,
    }) {
        Commands::Doctor { json } => {
            let report = run_doctor(&loaded, &runtimes, &files).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", report.render_text());
            }
            Ok(())
        }
        Commands::Serve { http, .. } => {
            let composite: Arc<dyn LogSource> = Arc::new(CompositeLogSource::new(runtimes, files));
            let service = Arc::new(
                HissService::with_defaults_in_dir(composite, loaded.config, loaded.cwd)
                    .context("failed to initialize hiss-engine service")?,
            );
            if let Some(bind) = http {
                transport::serve_http(service, bind).await
            } else {
                transport::serve_stdio(service).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use hiss_adapters::{CompositeLogSource, DockerAdapter, LocalFileAdapter};
    use hiss_domain::{
        AppConfig, ContainerRuntime, DetailLevel, LogSource, LogSourceId, OutputFormat,
    };
    use hiss_engine::format::render_triage;
    use hiss_engine::{HissService, InspectClusterParams, SliceTraceParams, TriageParams};

    #[tokio::test]
    async fn end_to_end_local_file_triage_collapse_and_trace_slice() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("service.log");
        let sample = "\
2026-12-27T10:00:00Z INFO GET /healthz 200 OK
2026-12-27T10:00:01Z INFO started checkout trace_id=tr-end2end-01
thread 'tokio-worker' panicked at crates/checkout/src/lib.rs:55:10:
failed to charge card with Bearer supersecretjwtvalue123456
stack backtrace:
   0: rust_begin_unwind
             at /rustc/abc/library/std/src/panicking.rs:600:5
   1: checkout::charge_card
             at ./crates/checkout/src/lib.rs:55:10
2026-12-27T10:00:02Z ERROR payment aborted trace_id=tr-end2end-01
thread 'tokio-worker' panicked at crates/checkout/src/lib.rs:55:10:
failed to charge card with Bearer supersecretjwtvalue999999
stack backtrace:
   0: rust_begin_unwind
             at /rustc/abc/library/std/src/panicking.rs:600:5
   1: checkout::charge_card
             at ./crates/checkout/src/lib.rs:55:10
";
        fs::write(&log_path, sample).unwrap();

        let cfg = AppConfig::default();
        let docker: Arc<dyn ContainerRuntime> =
            Arc::new(DockerAdapter::from_config(&cfg.docker).unwrap());
        let files =
            Arc::new(LocalFileAdapter::from_config(dir.path().to_path_buf(), &cfg.files).unwrap());
        let composite: Arc<dyn LogSource> = Arc::new(CompositeLogSource::new(vec![docker], files));
        let service = HissService::with_defaults(composite, cfg).unwrap();

        let src = LogSourceId::file("service.log").unwrap();
        let report = service
            .triage_logs(TriageParams {
                sources: vec![src.clone()],
                window: service.default_window(),
                detail: DetailLevel::Balanced,
                max_tokens: Some(1500),
                format: OutputFormat::Text,
            })
            .await
            .unwrap();

        assert_eq!(report.suppressed_noise_lines, 1);
        assert_eq!(report.trace_clusters.len(), 1);
        assert_eq!(report.trace_clusters[0].count, 2);

        let rendered = render_triage(
            &report,
            service.resolve_budget(DetailLevel::Balanced, Some(1500), OutputFormat::Text),
        );
        assert!(rendered.contains("checkout::charge_card"));
        assert!(rendered.contains("[REDACTED:bearer]"));
        assert!(!rendered.contains("supersecretjwtvalue"));

        let insp = service
            .inspect_cluster(&InspectClusterParams {
                snapshot_id: Some(report.snapshot_id.clone()),
                cluster_id: report.trace_clusters[0].cluster_id.clone(),
                context_lines: 2,
                detail: DetailLevel::Verbose,
                max_tokens: None,
                format: OutputFormat::Text,
            })
            .unwrap();
        assert_eq!(insp.trace_cluster.unwrap().full_frames.len(), 2);

        let timeline = service
            .slice_by_trace(SliceTraceParams {
                trace_id: "tr-end2end-01".to_owned(),
                sources: vec![],
                snapshot_id: Some(report.snapshot_id),
                window: service.default_window(),
                context_secs: 0,
                detail: DetailLevel::Balanced,
                max_tokens: None,
                format: OutputFormat::Text,
            })
            .await
            .unwrap();
        assert_eq!(timeline.matched_events.len(), 2);
    }
}
