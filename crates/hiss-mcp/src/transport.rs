use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use axum::Router;
use axum::body::Body;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use http::{Request, StatusCode, header};
use rmcp::ServiceExt;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::tower::{
    StreamableHttpServerConfig, StreamableHttpService,
};
use tracing::{info, warn};
use url::Url;

use hiss_engine::HissService;

use crate::server::HissMcpServer;

/// Ensure Streamable HTTP bind address is strictly loopback (ADR-0010).
pub fn ensure_loopback_bind(bind: SocketAddr) -> Result<()> {
    if !bind.ip().is_loopback() {
        bail!(
            "refusing to bind Streamable HTTP to non-loopback address `{bind}`: \
             hiss-mcp 1.x HTTP transport is strictly loopback-only (use 127.0.0.1:<port> or [::1]:<port>; \
             for containers use `--stdio` or Linux `--network=host`)"
        );
    }
    Ok(())
}

/// Build the hardened Streamable HTTP router mounted at `/mcp` with `Host` and `Origin` validation (ADR-0010).
pub fn build_http_router(service: Arc<HissService>) -> Router {
    let http_service = StreamableHttpService::new(
        move || Ok(HissMcpServer::new(service.clone())),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default(),
    );

    Router::new()
        .nest_service("/mcp", http_service)
        .layer(middleware::from_fn(validate_loopback_headers))
}

/// Run MCP server over standard I/O (`stdio` primary transport, ADR-0007, ADR-0010).
pub async fn serve_stdio(service: Arc<HissService>) -> Result<()> {
    info!("starting hiss-mcp over stdio transport");
    let server = HissMcpServer::new(service.clone());
    let running = server
        .serve(rmcp::transport::stdio())
        .await
        .context("failed to initialize stdio MCP transport")?;

    let cancel_token = running.cancellation_token();
    let signal_task = tokio::spawn(async move {
        shutdown_signal().await;
        info!("received shutdown signal; stopping stdio MCP server");
        cancel_token.cancel();
    });

    let wait_res = running
        .waiting()
        .await
        .context("stdio MCP server exited with error");
    signal_task.abort();

    let stopped = service.shutdown();
    if stopped > 0 {
        info!(stopped, "stopped active watch subscriptions on shutdown");
    }

    wait_res?;
    Ok(())
}

/// Run MCP server over Streamable HTTP mounted at `/mcp` on a strictly loopback address (ADR-0007, ADR-0010).
pub async fn serve_http(service: Arc<HissService>, bind: SocketAddr) -> Result<()> {
    ensure_loopback_bind(bind)?;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("failed to bind HTTP address {bind}"))?;
    serve_http_on_listener(service, listener, shutdown_signal()).await
}

/// Serve hardened Streamable HTTP on an already-bound loopback listener with a custom shutdown future.
pub async fn serve_http_on_listener<F>(
    service: Arc<HissService>,
    listener: tokio::net::TcpListener,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let local_addr = listener
        .local_addr()
        .context("failed to inspect bound HTTP listener address")?;
    ensure_loopback_bind(local_addr)?;

    info!(%local_addr, "starting hiss-mcp over Streamable HTTP transport at /mcp");
    let router = build_http_router(service.clone());
    let serve_res = axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await
        .context("Streamable HTTP server error");

    let stopped = service.shutdown();
    if stopped > 0 {
        info!(stopped, "stopped active watch subscriptions on shutdown");
    }

    serve_res
}

async fn validate_loopback_headers(req: Request<Body>, next: Next) -> Response {
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(is_loopback_host_header);

    if !host_ok {
        warn!("rejected Streamable HTTP request with missing or non-loopback Host header");
        return (
            StatusCode::FORBIDDEN,
            "Forbidden: Host header must reference a loopback address",
        )
            .into_response();
    }

    if let Some(origin_val) = req.headers().get(header::ORIGIN) {
        let origin_ok = origin_val.to_str().is_ok_and(is_loopback_origin_header);
        if !origin_ok {
            warn!("rejected Streamable HTTP request with non-loopback Origin header");
            return (
                StatusCode::FORBIDDEN,
                "Forbidden: Origin header must be absent or a loopback origin",
            )
                .into_response();
        }
    }

    next.run(req).await
}

fn is_loopback_host_header(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(':') else {
                return false;
            };
            if port.parse::<u16>().is_err() {
                return false;
            }
        }
        ipv6
    } else if let Some((h, port)) = trimmed.rsplit_once(':') {
        if port.parse::<u16>().is_err() {
            return false;
        }
        h
    } else {
        trimmed
    };

    is_loopback_hostname(host)
}

fn is_loopback_origin_header(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return false;
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    parsed.host_str().is_some_and(|host| {
        let bare = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        is_loopback_hostname(bare)
    })
}

fn is_loopback_hostname(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_loopback_bind_addresses() {
        assert!(ensure_loopback_bind("127.0.0.1:8787".parse().unwrap()).is_ok());
        assert!(ensure_loopback_bind("[::1]:8787".parse().unwrap()).is_ok());
        assert!(ensure_loopback_bind("0.0.0.0:8787".parse().unwrap()).is_err());
        assert!(ensure_loopback_bind("[::]:8787".parse().unwrap()).is_err());
        assert!(ensure_loopback_bind("192.168.1.50:8787".parse().unwrap()).is_err());
    }

    #[test]
    fn validates_host_and_origin_headers() {
        assert!(is_loopback_host_header("localhost"));
        assert!(is_loopback_host_header("localhost:8787"));
        assert!(is_loopback_host_header("127.0.0.1:8787"));
        assert!(is_loopback_host_header("[::1]:8787"));
        assert!(!is_loopback_host_header("evil.example.com:8787"));
        assert!(!is_loopback_host_header("127.0.0.1.evil.com"));
        assert!(!is_loopback_host_header(""));

        assert!(is_loopback_origin_header("http://localhost:5173"));
        assert!(is_loopback_origin_header("http://127.0.0.1:6274"));
        assert!(is_loopback_origin_header("https://[::1]:8443"));
        assert!(!is_loopback_origin_header("null"));
        assert!(!is_loopback_origin_header("https://evil.example.com"));
        assert!(!is_loopback_origin_header("http://localhost.evil.com"));
        assert!(!is_loopback_origin_header("file:///tmp/evil.html"));
    }
}
