use std::sync::Arc;

use tracing::warn;

use hiss_domain::{
    BoxFuture, ContainerRuntime, DomainError, FetchResult, LogSource, LogSourceId, QueryWindow,
    RawLineSink, SourceDescriptor, SourceKind, WatchGuard,
};

use crate::files::LocalFileAdapter;

/// Composite `LogSource` routing requests to pluggable container runtimes (Docker now; extensible
/// to containerd, Kata Containers, Podman, CRI) and project-scoped local files (ADR-0013).
pub struct CompositeLogSource {
    runtimes: Vec<Arc<dyn ContainerRuntime>>,
    files: Arc<LocalFileAdapter>,
}

impl CompositeLogSource {
    pub fn new(runtimes: Vec<Arc<dyn ContainerRuntime>>, files: Arc<LocalFileAdapter>) -> Self {
        Self { runtimes, files }
    }

    fn runtime_for(&self, kind: SourceKind) -> Option<&Arc<dyn ContainerRuntime>> {
        self.runtimes.iter().find(|rt| rt.handles(kind))
    }
}

impl LogSource for CompositeLogSource {
    fn list_sources(&self) -> BoxFuture<'_, Result<Vec<SourceDescriptor>, DomainError>> {
        Box::pin(async move {
            let mut all = Vec::new();
            for runtime in &self.runtimes {
                match runtime.list_sources().await {
                    Ok(mut items) => all.append(&mut items),
                    Err(err) => {
                        warn!(
                            runtime = runtime.runtime_name(),
                            "container runtime discovery skipped: {err}"
                        );
                    }
                }
            }
            match self.files.list_sources().await {
                Ok(mut items) => all.append(&mut items),
                Err(err) => warn!("local file discovery skipped: {err}"),
            }
            Ok(all)
        })
    }

    fn fetch(
        &self,
        source: &LogSourceId,
        window: &QueryWindow,
    ) -> BoxFuture<'_, Result<Vec<FetchResult>, DomainError>> {
        let source = source.clone();
        let window = window.clone();
        Box::pin(async move {
            if source.kind() == SourceKind::LocalFile {
                return self.files.fetch(&source, &window).await;
            }
            let Some(runtime) = self.runtime_for(source.kind()) else {
                return Err(DomainError::SourceNotFound(source.to_string()));
            };
            runtime.fetch(&source, &window).await
        })
    }

    fn start_watch(
        &self,
        source: &LogSourceId,
        sink: Arc<dyn RawLineSink>,
    ) -> BoxFuture<'_, Result<Box<dyn WatchGuard>, DomainError>> {
        let source = source.clone();
        Box::pin(async move {
            if source.kind() == SourceKind::LocalFile {
                return self.files.start_watch(&source, sink).await;
            }
            let Some(runtime) = self.runtime_for(source.kind()) else {
                return Err(DomainError::SourceNotFound(source.to_string()));
            };
            runtime.start_watch(&source, sink).await
        })
    }
}
