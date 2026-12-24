//! HTTP Server Implementation
//!
//! Uses Axum to serve HTTP requests and route them to WASM handlers.

use crate::build_manifest::{
    BuildManifest, CallbackContract, ResolvedArtifact, purpose as artifact_purpose,
};
use crate::error::{HttpError, RuntimeError, RuntimeResult, error_envelope};
use crate::rate_limit::{RateLimiter, SharedRateLimiter, rate_limit_middleware};
use crate::router::{HttpMethod, SharedRouter};
use crate::runtime_config::{CorsConfig, RuntimeConfig};
use crate::wasm::{
    AuthContext, RequestContext, SharedDbBridge, SharedIslandsStore, SharedWasmInstance,
    WasmInstance,
};
use crate::websocket::{SharedWsState, WsRouteHandlers, ws_handle_connection};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, State, WebSocketUpgrade},
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use host_bridge::{DbBridge, DbConfig};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::signal;
use tokio::sync::RwLock as TokioRwLock;
use tower_http::cors::{AllowHeaders, AllowMethods, AllowOrigin, Any, CorsLayer};
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;
use tracing::{debug, error, info, warn};

/// Adapter that turns a tokio unbounded-channel receiver into a `futures::Stream`
/// of `Bytes` chunks — used to stream SSE frames as the WASM handler produces them.
struct SseStream {
    rx: tokio::sync::mpsc::UnboundedReceiver<String>,
}

impl futures::Stream for SseStream {
    type Item = Result<bytes::Bytes, std::convert::Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(s)) => {
                std::task::Poll::Ready(Some(Ok(bytes::Bytes::from(s))))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

/// Memory budget tier for WASM instances
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryTier {
    /// 8 MB — lightweight utilities, CLI tools
    Minimal,
    /// 32 MB — standard web applications (default)
    Standard,
    /// 128 MB — data-heavy workloads
    Large,
    /// 512 MB — maximum for special cases
    XLarge,
}

impl MemoryTier {
    /// Maximum bytes allowed for this tier
    pub fn max_bytes(self) -> usize {
        match self {
            MemoryTier::Minimal => 8 * 1024 * 1024,
            MemoryTier::Standard => 32 * 1024 * 1024,
            MemoryTier::Large => 128 * 1024 * 1024,
            MemoryTier::XLarge => 512 * 1024 * 1024,
        }
    }
}

impl std::str::FromStr for MemoryTier {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "minimal" => Ok(MemoryTier::Minimal),
            "standard" => Ok(MemoryTier::Standard),
            "large" => Ok(MemoryTier::Large),
            "xlarge" => Ok(MemoryTier::XLarge),
            _ => Err(format!(
                "Unknown memory tier '{}'. Valid tiers: minimal, standard, large, xlarge",
                s
            )),
        }
    }
}

impl std::fmt::Display for MemoryTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MemoryTier::Minimal => write!(f, "minimal"),
            MemoryTier::Standard => write!(f, "standard"),
            MemoryTier::Large => write!(f, "large"),
            MemoryTier::XLarge => write!(f, "xlarge"),
        }
    }
}

/// Server configuration
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Host address to bind to
    pub host: String,
    /// Port to listen on
    pub port: u16,
    /// Apply the application's `cors:` configuration. CORS is closed by
    /// default: with no `cors:` (no `_cors_configure` call) the server adds
    /// no CORS headers whatever this says; `false` (`--no-cors`) also turns
    /// a declared one off.
    pub cors_enabled: bool,
    /// Request body size limit (bytes)
    pub body_limit: usize,
    /// Database URL (e.g., "sqlite://app.db", "postgres://user:pass@host/db")
    /// If None, database features are disabled
    pub database_url: Option<String>,
    /// Database pool max connections (default: 10)
    pub database_max_connections: u32,
    /// Memory budget tier for WASM instances
    pub memory_tier: MemoryTier,
    /// Explicit memory limit in bytes (overrides tier if set)
    pub memory_limit: Option<usize>,
    /// `true` when `host` was set explicitly (CLI `--host` or `with_host`).
    /// An explicit host wins over a module's `server: host:` declaration.
    pub host_explicit: bool,
    /// `true` when `port` was set explicitly (CLI `--port` or `with_port`).
    /// An explicit port wins over a module's `server: port:` declaration.
    pub port_explicit: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        let memory_tier = std::env::var("CLEAN_MEMORY_TIER")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(MemoryTier::Standard);

        let memory_limit = std::env::var("CLEAN_MEMORY_LIMIT_MB")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .map(|mb| mb * 1024 * 1024);

        Self {
            host: "0.0.0.0".to_string(),
            port: 3000,
            cors_enabled: true,
            body_limit: 10 * 1024 * 1024, // 10MB
            database_url: std::env::var("DATABASE_URL").ok(),
            database_max_connections: 10,
            memory_tier,
            memory_limit,
            host_explicit: false,
            port_explicit: false,
        }
    }
}

impl ServerConfig {
    /// Effective memory limit in bytes: explicit limit if set, otherwise tier default
    pub fn effective_memory_limit(&self) -> usize {
        self.memory_limit
            .unwrap_or_else(|| self.memory_tier.max_bytes())
    }

    /// Set the listen port explicitly. An explicit port takes precedence over
    /// the port a module declares in its `server:` block.
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self.port_explicit = true;
        self
    }

    /// Set the bind host explicitly. An explicit host takes precedence over
    /// the host a module declares in its `server:` block.
    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = host.into();
        self.host_explicit = true;
        self
    }

    /// Apply the listen address a module declared during initialization
    /// (`_http_listen` / `_http_listen_on`). Module values replace the
    /// defaults; values set explicitly by the operator are kept.
    pub fn apply_module_listen(&mut self, runtime_cfg: &RuntimeConfig) {
        if let Some(host) = &runtime_cfg.listen_host {
            if self.host_explicit {
                info!(
                    "Module declares listen host {}; keeping explicit host {}",
                    host, self.host
                );
            } else {
                info!("Applying module listen host: {} (was {})", host, self.host);
                self.host = host.clone();
            }
        }
        if let Some(port) = runtime_cfg.listen_port {
            if self.port_explicit {
                info!(
                    "Module declares listen port {}; keeping explicit port {}",
                    port, self.port
                );
            } else {
                info!("Applying module listen port: {} (was {})", port, self.port);
                self.port = port;
            }
        }
    }

    pub fn with_database(mut self, url: impl Into<String>) -> Self {
        self.database_url = Some(url.into());
        self
    }

    pub fn with_database_pool_size(mut self, max_connections: u32) -> Self {
        self.database_max_connections = max_connections;
        self
    }

    pub fn with_memory_tier(mut self, tier: MemoryTier) -> Self {
        self.memory_tier = tier;
        self
    }

    pub fn with_memory_limit_mb(mut self, mb: usize) -> Self {
        self.memory_limit = Some(mb * 1024 * 1024);
        self
    }

    pub fn socket_addr(&self) -> SocketAddr {
        format!("{}:{}", self.host, self.port)
            .parse()
            .expect("Invalid socket address")
    }
}

/// Application state shared across requests
#[derive(Clone)]
pub struct AppState {
    /// WASM instance for handling requests
    wasm: SharedWasmInstance,
    /// Router with registered routes
    router: SharedRouter,
    /// Island components registered for client-side hydration
    islands_store: SharedIslandsStore,
    /// Content of the frame.ui runtime loader.js served at /loader.js
    loader_js: Arc<String>,
    /// Resolved path to the client-hydration artifact (`frontend.wasm`) when
    /// the build manifest declared one. `None` triggers the legacy CWD +
    /// `public/` probe for Phase B compatibility (manifest absent).
    frontend_wasm_path: Option<Arc<PathBuf>>,
    /// Shared WebSocket state (connections, rooms, route registry).
    ws_state: SharedWsState,
}

impl AppState {
    pub fn new(
        wasm: SharedWasmInstance,
        router: SharedRouter,
        islands_store: SharedIslandsStore,
        loader_js: Arc<String>,
        frontend_wasm_path: Option<Arc<PathBuf>>,
        ws_state: SharedWsState,
    ) -> Self {
        Self {
            wasm,
            router,
            islands_store,
            loader_js,
            frontend_wasm_path,
            ws_state,
        }
    }
}

/// Load the frame.ui runtime loader.js from the installed plugin.
/// Falls back to the embedded stub when the plugin is not installed.
fn load_runtime_loader_js() -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    let plugin_path = format!("{}/.cleen/plugins/frame.ui/runtime/loader.js", home);
    match std::fs::read_to_string(&plugin_path) {
        Ok(content) => {
            info!("Serving frame.ui loader.js from plugin: {}", plugin_path);
            content
        }
        Err(_) => {
            info!(
                "frame.ui plugin loader not found at {}; using embedded stub",
                plugin_path
            );
            LOADER_JS.to_string()
        }
    }
}

/// Complete JavaScript hydration runtime, ES5-compatible for maximum browser support.
///
/// The loader fetches `/islands-manifest.json` on page load, then schedules
/// hydration of every `[data-island][data-client]` element according to its
/// `data-client` strategy ("on", "visible", "idle", or "only").
const LOADER_JS: &str = r#"(function() {
  'use strict';

  var manifest = null;

  function fetchManifest() {
    return fetch('/islands-manifest.json')
      .then(function(r) { return r.json(); })
      .then(function(data) { manifest = data; return data; });
  }

  function loadIsland(el) {
    var componentName = el.getAttribute('data-island');
    if (!componentName || !manifest) return;

    var entry = null;
    for (var i = 0; i < manifest.islands.length; i++) {
      if (manifest.islands[i].component === componentName) {
        entry = manifest.islands[i];
        break;
      }
    }
    if (!entry) return;

    var propsAttr = el.getAttribute('data-props');
    var props = propsAttr ? JSON.parse(propsAttr) : {};

    fetch(entry.module)
      .then(function(r) { return r.arrayBuffer(); })
      .then(function(bytes) { return WebAssembly.instantiate(bytes, buildImports(el, props)); })
      .then(function(result) {
        var instance = result.instance;
        if (instance.exports.hydrate) {
          instance.exports.hydrate();
        } else if (instance.exports.render) {
          instance.exports.render();
        }
        el.setAttribute('data-hydrated', 'true');
      })
      .catch(function(err) {
        console.error('[islands] Failed to load island "' + componentName + '":', err);
      });
  }

  function buildImports(el, props) {
    return {
      env: {
        _dom_set_text: function(ptr, len) {},
        _dom_set_attr: function(namePtr, nameLen, valPtr, valLen) {},
        _dom_add_event: function(evtPtr, evtLen, handlerIdx) {},
        _dom_get_prop: function(keyPtr, keyLen) { return 0; }
      }
    };
  }

  function hydrateAll() {
    var elements = document.querySelectorAll('[data-island][data-client]');
    if (elements.length === 0) return;

    fetchManifest().then(function() {
      for (var i = 0; i < elements.length; i++) {
        var el = elements[i];
        var strategy = el.getAttribute('data-client');
        scheduleHydration(el, strategy);
      }
    });
  }

  function scheduleHydration(el, strategy) {
    switch (strategy) {
      case 'on':
        loadIsland(el);
        break;
      case 'visible':
        if ('IntersectionObserver' in window) {
          var observer = new IntersectionObserver(function(entries) {
            for (var i = 0; i < entries.length; i++) {
              if (entries[i].isIntersecting) {
                loadIsland(entries[i].target);
                observer.unobserve(entries[i].target);
              }
            }
          });
          observer.observe(el);
        } else {
          loadIsland(el);
        }
        break;
      case 'idle':
        if ('requestIdleCallback' in window) {
          requestIdleCallback(function() { loadIsland(el); });
        } else {
          setTimeout(function() { loadIsland(el); }, 200);
        }
        break;
      case 'only':
        loadIsland(el);
        break;
      default:
        loadIsland(el);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', hydrateAll);
  } else {
    hydrateAll();
  }
})();
"#;

/// Open the database named by `--database` / `DATABASE_URL`. A configured
/// database that cannot be opened stops the start: running on without it
/// only moves the failure to the first query (issue #9).
async fn configure_db_bridge(config: &ServerConfig) -> RuntimeResult<SharedDbBridge> {
    let db_bridge: SharedDbBridge = Arc::new(TokioRwLock::new(DbBridge::new()));

    if let Some(ref db_url) = config.database_url {
        info!("Configuring database connection: {}", mask_db_url(db_url));
        let db_config = DbConfig {
            database_url: db_url.clone(),
            max_connections: config.database_max_connections,
            min_connections: 2,
            connection_timeout: 10000,
            query_timeout: 30000,
        };
        let mut bridge = db_bridge.write().await;
        match bridge.configure(db_config).await {
            Ok(()) => info!("Database connection pool initialized"),
            Err(e) => {
                return Err(RuntimeError::config(format!(
                    "Failed to open the database {}: {}",
                    mask_db_url(db_url),
                    e
                )));
            }
        }
    } else {
        info!("No DATABASE_URL configured. Database features disabled.");
    }

    Ok(db_bridge)
}

/// Start the HTTP server with the given WASM module
pub async fn start_server(wasm_path: PathBuf, mut config: ServerConfig) -> RuntimeResult<()> {
    info!("Starting Frame Runtime server");
    info!("Loading WASM module from {:?}", wasm_path);

    // Create shared router
    let router = crate::router::create_shared_router();

    // Configure database bridge
    let db_bridge = configure_db_bridge(&config).await?;

    // Load WASM module with database bridge and memory limit
    let wasm = crate::wasm::create_shared_instance_with_config(
        &wasm_path,
        router.clone(),
        db_bridge,
        config.effective_memory_limit(),
    )?;

    // Read the build manifest (Plugin Contracts v2 — see contracts/artifacts.md §5).
    // The manifest sits next to the WASM and tells us where each artifact lives
    // (`frontend.wasm`, future `theme.css`, etc.). When the manifest is absent
    // we fall back to legacy CWD/public probing for Phase B compatibility.
    let main_wasm_dir = wasm_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let (resolved_artifacts, manifest_callbacks): (Vec<ResolvedArtifact>, Vec<CallbackContract>) =
        match BuildManifest::load_alongside(&wasm_path) {
            Ok(Some(manifest)) => {
                info!(
                    "Loaded build manifest (compiler {}, {} artifact(s), {} callback(s))",
                    manifest.compiler_version,
                    manifest.artifacts.len(),
                    manifest.callbacks.len()
                );
                (
                    manifest.resolve_artifacts(&main_wasm_dir),
                    manifest.callbacks,
                )
            }
            Ok(None) => {
                debug!(
                    "No build-manifest.json next to {:?}; using legacy artifact discovery",
                    wasm_path
                );
                (Vec::new(), Vec::new())
            }
            Err(e) => {
                warn!(
                    "Build manifest present but unreadable; falling back to legacy lookup: {}",
                    e
                );
                (Vec::new(), Vec::new())
            }
        };
    // Install the callbacks on the WASM instance before `_start` runs, so
    // every store — the initialization store and each fresh request store —
    // sees them via `WasmState.callbacks`. Bridges like `_ui_render_page`
    // look them up when they run, at startup or at request time. See
    // contracts/bridge-host-classes.md §4.
    wasm.set_callbacks(Arc::new(manifest_callbacks));

    // Initialize WASM module (registers routes, static dirs, and runtime config).
    // `server:` block bridges (_http_listen_on, _cors_configure, etc.) run
    // during this call and write into `wasm.runtime_config()`.
    wasm.initialize()?;

    // Apply the module's `server:` listen address to the live ServerConfig
    // before binding the listener. Module values replace the defaults; an
    // explicit `--host` / `--port` from the operator wins.
    let runtime_cfg: RuntimeConfig = wasm.runtime_config().read().clone();
    config.apply_module_listen(&runtime_cfg);
    let rate_limiter: Option<SharedRateLimiter> = runtime_cfg.rate_limit.clone().map(|cfg| {
        let session_cookie = wasm
            .session_store()
            .read()
            .expect("session store lock poisoned")
            .config()
            .cookie_name
            .clone();
        Arc::new(RateLimiter::new(cfg).with_session_cookie(session_cookie))
    });
    let cors_runtime: Option<CorsConfig> = runtime_cfg.cors.clone();
    let content_security_policy = runtime_cfg.content_security_policy.clone();

    // Check if any routes were registered
    if router.is_empty() {
        warn!("No routes were registered by the WASM module");
        warn!("The server will start but won't handle any requests");
    } else {
        info!("Registered {} routes:", router.len());
        for route in router.all_routes() {
            info!(
                "  {} {} -> handler {}",
                route.method, route.path, route.handler_name
            );
        }
    }

    // Collect static dirs registered during initialization
    let static_dirs = wasm
        .static_dirs()
        .read()
        .expect("store lock poisoned")
        .clone();

    // ./public/ is the web root (gap UI-03): `public/css/main.css` answers
    // at `/css/main.css` when no route matches (see `serve_public_file`).
    if std::path::Path::new(PUBLIC_DIR).is_dir() {
        info!("Serving ./public/ at the web root — link assets as /<path under public>");
    }

    for (prefix, dir) in &static_dirs {
        info!("Serving static files: {} -> {}", prefix, dir);
    }

    // Collect islands registered during initialization
    let islands_store = wasm.islands_store().clone();
    {
        let store = islands_store.read().expect("store lock poisoned");
        if store.islands.is_empty() {
            info!("No island components registered");
        } else {
            info!("Registered {} island component(s):", store.islands.len());
            for island in &store.islands {
                info!(
                    "  {} -> {} (hydration: {})",
                    island.component, island.module, island.hydration
                );
            }
        }
    }

    // Load the frame.ui runtime loader.js (plugin installation preferred over embedded stub)
    let loader_js = Arc::new(load_runtime_loader_js());

    let frontend_wasm_path: Option<Arc<PathBuf>> = resolved_artifacts
        .iter()
        .find(|a| a.purpose == artifact_purpose::CLIENT_HYDRATION)
        .map(|a| Arc::new(a.absolute_path.clone()));
    if let Some(p) = &frontend_wasm_path {
        info!("Manifest-resolved frontend.wasm at {:?}", p.as_ref());
    }

    // Wire the shared WebSocket state from the WASM instance into the server.
    // The WASM instance uses it during initialization (_http_ws_route calls);
    // the server uses it to look up handlers when a WS connection arrives.
    let ws_state = wasm.ws_state.clone();

    // Start the WebSocket heartbeat task (pings every 30s, closes dead after 60s).
    crate::websocket::start_heartbeat_task(ws_state.clone(), wasm.clone());

    // Start the background job worker loop (polls every second for due jobs).
    crate::jobs::start_worker_loop(
        wasm.jobs_state.clone(),
        wasm.clone(),
        Some(wasm.db_bridge().clone()),
    );

    // Start the cron scheduler monitor (spawns per-schedule tasks as registered).
    crate::jobs::start_cron_scheduler(wasm.jobs_state.clone(), wasm.clone());

    // Create app state
    let state = AppState::new(
        wasm,
        router,
        islands_store,
        loader_js,
        frontend_wasm_path,
        ws_state,
    );

    // Build Axum router
    let app = build_router(
        state,
        &config,
        static_dirs,
        &resolved_artifacts,
        cors_runtime,
        rate_limiter,
        content_security_policy,
    );

    // Start server
    let addr = config.socket_addr();
    info!("Server listening on http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| RuntimeError::server(format!("Failed to bind to {}: {}", addr, e)))?;

    // Connect info gives handlers the peer address (`req.ip()`, rate-limit
    // keys) for clients that connect directly.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|e| RuntimeError::server(format!("Server error: {}", e)))?;

    info!("Server shut down gracefully");
    Ok(())
}

/// Build the Axum router with middleware
fn build_router(
    state: AppState,
    config: &ServerConfig,
    static_dirs: Vec<(String, String)>,
    resolved_artifacts: &[ResolvedArtifact],
    cors_runtime: Option<CorsConfig>,
    rate_limiter: Option<SharedRateLimiter>,
    content_security_policy: Option<String>,
) -> Router {
    // Reserved routes that already have explicit handlers below. Manifest
    // artifacts targeting these paths fall back to the dedicated handler
    // rather than registering a duplicate route.
    const RESERVED_ARTIFACT_NAMES: &[&str] =
        &["frontend.wasm", "loader.js", "islands-manifest.json"];

    let mut app = Router::new()
        // Built-in islands routes — registered before the fallback so they always take priority
        .route(
            "/islands-manifest.json",
            axum::routing::get(serve_islands_manifest),
        )
        .route("/loader.js", axum::routing::get(serve_loader_js))
        .route("/frontend.wasm", axum::routing::get(serve_frontend_wasm));

    // Register routes for every public artifact the manifest declared (other
    // than the ones with dedicated handlers above). Today this covers
    // future plugin-declared assets like `theme.css` (frame.ui) without
    // requiring per-plugin code in the server.
    // See contracts/artifacts.md §8.2.
    for artifact in resolved_artifacts {
        if !artifact.public {
            continue;
        }
        if RESERVED_ARTIFACT_NAMES.contains(&artifact.name.as_str()) {
            continue;
        }
        let route_path = format!("/{}", artifact.name);
        let absolute_path = artifact.absolute_path.clone();
        let content_type = artifact.content_type.clone();
        info!(
            "Manifest artifact route: {} -> {:?} ({})",
            route_path, absolute_path, content_type
        );
        app = app.route(
            &route_path,
            axum::routing::get(move || {
                let absolute_path = absolute_path.clone();
                let content_type = content_type.clone();
                async move { serve_manifest_artifact(absolute_path, content_type).await }
            }),
        );
    }

    let mut app = app
        // Catch-all handler that routes to WASM
        .fallback(handle_request)
        .with_state(state)
        // `--body-limit` replaces axum's 2 MB default for every body
        // extractor (clean-server-old#43).
        .layer(DefaultBodyLimit::max(config.body_limit));

    // Mount static file directories (take priority over fallback)
    for (prefix, dir) in &static_dirs {
        app = app.nest_service(
            prefix.as_str(),
            ServeDir::new(dir).append_index_html_on_directories(true),
        );
    }

    // CORS is closed by default (gap SRV-42): only an application that
    // declares `cors:` (the `_cors_configure` bridge) gets CORS headers.
    // `--no-cors` turns a declared one off too.
    if let Some(runtime_cors) = cors_runtime.filter(|_| config.cors_enabled) {
        let cors = build_cors_layer(&runtime_cors);
        app = app.layer(cors);
    }

    // `security: csp:` (gap SRV-45): HTML responses carry the policy.
    if let Some(policy) = content_security_policy
        .as_deref()
        .and_then(|p| axum::http::HeaderValue::from_str(p).ok())
    {
        app = app.layer(axum::middleware::map_response(move |response: Response| {
            let policy = policy.clone();
            async move { add_content_security_policy(response, &policy) }
        }));
    }

    // Install rate-limit middleware when configured via `_rate_limit_configure`.
    if let Some(limiter) = rate_limiter {
        app = app.layer(axum::middleware::from_fn_with_state(
            limiter,
            rate_limit_middleware,
        ));
    }

    // Add tracing
    app = app.layer(TraceLayer::new_for_http());

    app
}

/// Add `Content-Security-Policy: <policy>` to an HTML response (Content-Type
/// `text/html`) that does not carry the header already.
fn add_content_security_policy(
    mut response: Response,
    policy: &axum::http::HeaderValue,
) -> Response {
    let is_html = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/html"))
        });
    if is_html
        && !response
            .headers()
            .contains_key(header::CONTENT_SECURITY_POLICY)
    {
        response
            .headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, policy.clone());
    }
    response
}

/// Translate a `CorsConfig` (populated by `_cors_configure`) into a tower-http
/// `CorsLayer`. Empty lists or "*" allow Any. `allow_credentials` cannot be
/// combined with `Any` origins per the CORS spec; in that case origins fall
/// back to the configured explicit list (empty list = no origins allowed).
fn build_cors_layer(cfg: &CorsConfig) -> CorsLayer {
    use axum::http::{HeaderName, HeaderValue, Method as AxumMethod};

    let allow_any_origin =
        cfg.allowed_origins.is_empty() || cfg.allowed_origins.iter().any(|o| o.trim() == "*");
    let allow_any_methods =
        cfg.allowed_methods.is_empty() || cfg.allowed_methods.iter().any(|m| m.trim() == "*");
    let allow_any_headers =
        cfg.allowed_headers.is_empty() || cfg.allowed_headers.iter().any(|h| h.trim() == "*");

    let mut layer = CorsLayer::new();

    layer = if allow_any_origin && !cfg.allow_credentials {
        layer.allow_origin(Any)
    } else {
        let origins: Vec<HeaderValue> = cfg
            .allowed_origins
            .iter()
            .filter(|o| o.trim() != "*")
            .filter_map(|o| HeaderValue::from_str(o.trim()).ok())
            .collect();
        layer.allow_origin(AllowOrigin::list(origins))
    };

    layer = if allow_any_methods {
        layer.allow_methods(Any)
    } else {
        let methods: Vec<AxumMethod> = cfg
            .allowed_methods
            .iter()
            .filter_map(|m| AxumMethod::from_bytes(m.trim().as_bytes()).ok())
            .collect();
        layer.allow_methods(AllowMethods::list(methods))
    };

    layer = if allow_any_headers {
        layer.allow_headers(Any)
    } else {
        let headers: Vec<HeaderName> = cfg
            .allowed_headers
            .iter()
            .filter_map(|h| HeaderName::from_bytes(h.trim().as_bytes()).ok())
            .collect();
        layer.allow_headers(AllowHeaders::list(headers))
    };

    if cfg.max_age_secs > 0 {
        layer = layer.max_age(std::time::Duration::from_secs(cfg.max_age_secs as u64));
    }
    if cfg.allow_credentials {
        layer = layer.allow_credentials(true);
    }

    layer
}

/// Serve the islands manifest as JSON.
///
/// Returns the list of registered island components so the client-side loader
/// knows which WASM module to fetch for each `[data-island]` element.
/// Cache-Control is set to `no-cache` because the manifest is regenerated on
/// every server start and may change between deployments.
async fn serve_islands_manifest(State(state): State<AppState>) -> Response {
    #[derive(serde::Serialize)]
    struct Manifest<'a> {
        islands: &'a Vec<crate::wasm::IslandEntry>,
    }

    let store = state.islands_store.read().expect("store lock poisoned");
    let manifest = Manifest {
        islands: &store.islands,
    };

    match serde_json::to_string(&manifest) {
        Ok(json) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CACHE_CONTROL, "no-cache")
            .body(Body::from(json))
            .expect("response builder"),
        Err(e) => {
            error!("Failed to serialize islands manifest: {}", e);
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(error_envelope(
                    "INTERNAL_ERROR",
                    "Failed to generate islands manifest",
                )))
                .expect("response builder")
        }
    }
}

/// Serve the client-side hydration loader JavaScript.
///
/// Prefers the installed frame.ui runtime loader over the embedded stub.
/// The script sets up the client bridge between the browser and frontend.wasm.
async fn serve_loader_js(State(state): State<AppState>) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/javascript")
        .header(header::CACHE_CONTROL, "public, max-age=3600")
        .body(Body::from(state.loader_js.as_ref().clone()))
        .expect("response builder")
}

/// Serve the compiled client-side WASM runtime at /frontend.wasm.
///
/// Manifest-first per contracts/artifacts.md §5: when the build manifest
/// declared a `client_hydration` artifact, serve the file at the resolved
/// path. When the manifest is absent (Phase B compatibility), fall back to
/// the legacy CWD + `public/` probe. When the manifest IS present but the
/// resolved file is missing, return 404 immediately rather than searching
/// ambient directories — the manifest is the source of truth.
async fn serve_frontend_wasm(State(state): State<AppState>) -> Response {
    if let Some(path) = &state.frontend_wasm_path {
        match std::fs::read(path.as_ref()) {
            Ok(bytes) => {
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/wasm")
                    .header(header::CACHE_CONTROL, "public, max-age=60")
                    .body(Body::from(bytes))
                    .expect("response builder");
            }
            Err(e) => {
                error!(
                    "Manifest-declared frontend.wasm missing at {:?}: {}",
                    path.as_ref(),
                    e
                );
                return Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header(header::CONTENT_TYPE, "text/plain")
                    .body(Body::from(format!(
                        "frontend.wasm declared in build-manifest.json but not found at {:?}",
                        path.as_ref()
                    )))
                    .expect("response builder");
            }
        }
    }

    // Phase B fallback: no manifest entry — probe legacy locations.
    let candidates = ["frontend.wasm", "public/frontend.wasm"];
    for path in &candidates {
        match std::fs::read(path) {
            Ok(bytes) => {
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/wasm")
                    .header(header::CACHE_CONTROL, "public, max-age=60")
                    .body(Body::from(bytes))
                    .expect("response builder");
            }
            Err(_) => continue,
        }
    }
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from(
            "frontend.wasm not found — compile client components to generate it",
        ))
        .expect("response builder")
}

/// Serve a manifest-declared public artifact (e.g. `theme.css`).
///
/// Reads the file from the manifest-resolved absolute path and returns it
/// with the declared `Content-Type`. Returns 404 when the file is missing —
/// the manifest is authoritative, no ambient-directory search.
async fn serve_manifest_artifact(absolute_path: PathBuf, content_type: String) -> Response {
    match std::fs::read(&absolute_path) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, content_type)
            .header(header::CACHE_CONTROL, "public, max-age=60")
            .body(Body::from(bytes))
            .expect("response builder"),
        Err(e) => {
            error!(
                "Manifest-declared artifact missing at {:?}: {}",
                absolute_path, e
            );
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::from(format!(
                    "artifact declared in build-manifest.json but not found at {:?}",
                    absolute_path
                )))
                .expect("response builder")
        }
    }
}

/// The application's web root: files under it answer at the same path
/// (`public/css/main.css` at `/css/main.css`, gap UI-03).
const PUBLIC_DIR: &str = "public";

/// A GET or HEAD request for a file under `public/`, when no route matched.
/// `None` when there is no such file (the caller answers 404). Path
/// traversal, directories and dot-segments are handled by `ServeDir`.
async fn serve_public_file(method: &Method, uri: &Uri, headers: &HeaderMap) -> Option<Response> {
    serve_file_under(std::path::Path::new(PUBLIC_DIR), method, uri, headers).await
}

async fn serve_file_under(
    root: &std::path::Path,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Option<Response> {
    if *method != Method::GET && *method != Method::HEAD {
        return None;
    }
    if !root.is_dir() {
        return None;
    }
    let mut builder = axum::http::Request::builder()
        .method(method.clone())
        .uri(uri.clone());
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let request = builder.body(Body::empty()).ok()?;
    let mut service = ServeDir::new(root);
    match service.try_call(request).await {
        Ok(response)
            if response.status() == StatusCode::OK
                || response.status() == StatusCode::NOT_MODIFIED
                || response.status() == StatusCode::PARTIAL_CONTENT =>
        {
            Some(response.map(Body::new))
        }
        Ok(_) => None,
        Err(e) => {
            warn!("Reading public/ for {} failed: {}", uri.path(), e);
            None
        }
    }
}

/// Handle all incoming requests (HTTP, SSE, and WebSocket).
///
/// Outer wrapper that captures timing and the final response status into the
/// dev-mode request ring buffer (see `dev_capture::record_request`). All
/// routing/handler logic lives in `handle_request_inner`; keeping the wrapper
/// thin avoids threading dev-capture state through every early-return path.
///
/// The wrapper is always compiled in; `record_request` becomes a no-op when
/// `CLEAN_DEV != "1"`, so the cost in production is a single env-var lookup
/// per request (~50 ns).
async fn handle_request(
    State(state): State<AppState>,
    connect_info: Option<axum::extract::ConnectInfo<std::net::SocketAddr>>,
    ws_upgrade: Option<WebSocketUpgrade>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    let start = std::time::Instant::now();

    // Snapshot the fields dev-capture needs before we move `method`, `uri`,
    // `headers`, and `body_bytes` into the inner. The captured header pairs
    // are the raw HeaderMap contents; redaction of Cookie/Authorization
    // happens at ring-buffer write time in `dev_capture::record_request`.
    let (path_and_query, method_str, header_pairs, body_snapshot, content_type) =
        if crate::dev_capture::is_enabled() {
            let path = uri.path().to_string();
            let full = match uri.query() {
                Some(q) if !q.is_empty() => format!("{}?{}", path, q),
                _ => path,
            };
            let mut pairs = Vec::with_capacity(headers.len());
            for (k, v) in headers.iter() {
                if let Ok(vs) = v.to_str() {
                    pairs.push((k.as_str().to_string(), vs.to_string()));
                }
            }
            let ct = headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            (
                Some(full),
                Some(method.as_str().to_string()),
                Some(pairs),
                Some(body_bytes.to_vec()),
                ct,
            )
        } else {
            (None, None, None, None, None)
        };

    let peer_addr = connect_info.map(|axum::extract::ConnectInfo(addr)| addr.ip().to_string());
    let response = handle_request_inner(
        State(state),
        ws_upgrade,
        method,
        uri,
        headers,
        body_bytes,
        peer_addr,
    )
    .await;

    if let (Some(pq), Some(m), Some(hs), Some(body)) =
        (path_and_query, method_str, header_pairs, body_snapshot)
    {
        let elapsed = start.elapsed().as_millis().min(u64::MAX as u128) as u64;
        crate::dev_capture::record_request(
            &m,
            &pq,
            response.status().as_u16(),
            elapsed,
            &hs,
            &body,
            content_type.as_deref(),
        );
    }

    response
}

async fn handle_request_inner(
    State(state): State<AppState>,
    ws_upgrade: Option<WebSocketUpgrade>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    // Extract the body as `Bytes` (not `String`) so binary payloads (gzip
    // tarballs, images, application/octet-stream) survive verbatim for
    // `_req_body_bytes`. The UTF-8 string surface consumed by `_req_body`
    // is derived below via `from_utf8_lossy`, matching prior semantics for
    // text handlers.
    body_bytes: Bytes,
    // The connected peer's IP address (`req.ip()` when no forwarding header
    // names the client).
    peer_addr: Option<String>,
) -> Response {
    let body: String = String::from_utf8_lossy(&body_bytes).into_owned();
    let path = uri.path();
    let query_string = uri.query().unwrap_or("");

    debug!("Incoming request: {} {}", method, path);

    // Convert Axum method to our HttpMethod
    let http_method = match method {
        Method::GET => HttpMethod::GET,
        Method::POST => HttpMethod::POST,
        Method::PUT => HttpMethod::PUT,
        Method::PATCH => HttpMethod::PATCH,
        Method::DELETE => HttpMethod::DELETE,
        Method::HEAD => HttpMethod::HEAD,
        Method::OPTIONS => HttpMethod::OPTIONS,
        _ => {
            return error_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "METHOD_NOT_ALLOWED",
                "Method not allowed",
            );
        }
    };

    // Find matching route
    let (route_handler, params) = match state.router.find(http_method, path) {
        Some(result) => result,
        None => {
            debug!("No route found for {} {}", method, path);
            if let Some(file) = serve_public_file(&method, &uri, &headers).await {
                return file;
            }
            if let Some(page) = error_page_response(
                &state,
                StatusCode::NOT_FOUND,
                &method,
                &uri,
                &headers,
                peer_addr.clone(),
            ) {
                return page;
            }
            return error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "Resource not found");
        }
    };

    debug!(
        "Matched route: {} {} -> handler {} (extracted {} params)",
        route_handler.method,
        route_handler.path,
        route_handler.handler_name,
        params.len()
    );
    debug!("Extracted route params: {:?}", params);

    // Try to extract auth context from session cookie
    let auth_context = extract_auth_from_headers(&headers, &state.wasm);

    // Check authentication for protected routes
    if route_handler.protected {
        // Check if user is authenticated
        if auth_context.is_none() {
            debug!("Protected route requires authentication");
            if let Some(page) = error_page_response(
                &state,
                StatusCode::UNAUTHORIZED,
                &method,
                &uri,
                &headers,
                peer_addr.clone(),
            ) {
                return page;
            }
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(error_envelope(
                    "AUTH_ERROR",
                    "Authentication required",
                )))
                .expect("response builder");
        }

        // Check role if required
        if let Some(required_role) = &route_handler.required_role {
            // Roles do not inherit: the user must hold the role itself.
            let has_role = auth_context
                .as_ref()
                .is_some_and(|ctx| ctx.has_role(required_role));

            if !has_role {
                debug!(
                    "Route requires role '{}' but user has '{}'",
                    required_role,
                    auth_context
                        .as_ref()
                        .map(|c| c.roles.join(","))
                        .unwrap_or_else(|| "none".to_string())
                );
                if let Some(page) = error_page_response(
                    &state,
                    StatusCode::FORBIDDEN,
                    &method,
                    &uri,
                    &headers,
                    peer_addr.clone(),
                ) {
                    return page;
                }
                return Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(error_envelope(
                        "PERMISSION_DENIED",
                        "Access denied",
                    )))
                    .expect("response builder");
            }
        }
    }

    // CSRF protection for mutating requests (AUT-32), unless the route is
    // declared csrf("exempt") (AUT-14).
    if !state
        .router
        .is_csrf_exempt(route_handler.method, &route_handler.path)
        && let Some(rejection) = csrf_failure(
            &method,
            &headers,
            &body_bytes,
            auth_context.as_ref(),
            &state.wasm,
        )
    {
        return rejection;
    }
    // The session the request's cookie resolved, kept alive below.
    let cookie_session_id = auth_context.as_ref().and_then(|a| a.session_id.clone());

    // Parse query parameters
    let query_params: HashMap<String, String> =
        url::form_urlencoded::parse(query_string.as_bytes())
            .into_owned()
            .collect();

    // Convert headers
    let header_vec: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|v| (k.as_str().to_string(), v.to_string()))
        })
        .collect();

    // Create request context
    debug!(
        "handle_request: Creating RequestContext with params: {:?}",
        params
    );
    let request_ctx = RequestContext {
        method: method.to_string(),
        path: path.to_string(),
        headers: header_vec,
        body,
        // Preserve the raw wire bytes so `_req_body_bytes` can return them
        // verbatim. The Bytes -> Vec<u8> conversion is a cheap clone from the
        // ref-counted buffer (or a memcpy the first time it's cloned) — not
        // a second read of the request stream.
        body_bytes: Some(body_bytes.to_vec()),
        params,
        query: query_params,
        peer_addr,
    };
    debug!(
        "handle_request: RequestContext params: {:?}",
        request_ctx.params
    );

    // Static redirect routes: registered via _http_redirect_route, no WASM handler needed.
    if let Some((to_path, status_code)) = &route_handler.redirect_destination {
        debug!(
            "Static redirect: {} -> {} ({})",
            request_ctx.path, to_path, status_code
        );
        return Response::builder()
            .status(StatusCode::from_u16(*status_code).unwrap_or(StatusCode::FOUND))
            .header(header::LOCATION, to_path.as_str())
            .body(Body::empty())
            .expect("redirect response builder");
    }

    // WebSocket (LIVE) routes: perform the HTTP→WebSocket upgrade and hand off to
    // the connection handler.
    if route_handler.is_ws {
        // Look up the handler names from the WebSocket route registry.
        let handlers: Option<WsRouteHandlers> = {
            let ws_read = tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(state.ws_state.read())
            });
            ws_read.routes.get(&route_handler.path).cloned()
        };

        let handlers = match handlers {
            Some(h) => h,
            None => {
                error!(
                    "WebSocket route {} is registered but has no handlers in ws_state",
                    route_handler.path
                );
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "WebSocket route misconfigured",
                )
                    .into_response();
            }
        };

        let upgrade = match ws_upgrade {
            Some(u) => u,
            None => {
                // The client did not send an Upgrade: websocket header.
                return Response::builder()
                    .status(StatusCode::UPGRADE_REQUIRED)
                    .header("Upgrade", "websocket")
                    .body(Body::from("This endpoint requires a WebSocket connection."))
                    .expect("response builder");
            }
        };

        let client_id = crate::websocket::new_connection_id();
        let wasm = state.wasm.clone();
        let ws_state = state.ws_state.clone();

        return upgrade.on_upgrade(move |ws_socket| {
            ws_handle_connection(
                ws_socket,
                client_id,
                handlers,
                request_ctx,
                auth_context,
                wasm,
                ws_state,
            )
        });
    }

    // SSE (STREAM) routes keep the connection open and stream frames as the handler emits them.
    if route_handler.is_sse {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let wasm = state.wasm.clone();
        let handler_name = route_handler.handler_name.clone();

        // Run the WASM handler on a blocking thread so it can loop calling _sse_emit*.
        // When the handler returns (or calls _sse_close), the sender is dropped and
        // the stream EOF is delivered to the client.
        tokio::task::spawn_blocking(move || {
            if let Err(e) = wasm.call_handler_sse(&handler_name, request_ctx, auth_context, tx) {
                error!("SSE handler {} error: {}", handler_name, e);
            }
        });

        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header("Cache-Control", "no-cache")
            .header("X-Accel-Buffering", "no")
            .body(Body::from_stream(SseStream { rx }))
            .expect("SSE response builder");
    }

    // Capture inputs needed for the global error handler dispatch path before
    // moving them into the route handler call.
    let global_error_handler = state
        .wasm
        .runtime_config()
        .read()
        .global_error_handler
        .clone();
    let err_ctx_clone = global_error_handler.as_ref().map(|_| request_ctx.clone());
    let err_auth_clone = global_error_handler.as_ref().map(|_| auth_context.clone());

    // Call WASM handler with auth context
    match state
        .wasm
        .call_handler_with_auth(&route_handler.handler_name, request_ctx, auth_context)
    {
        Ok(mut handler_response) => {
            if let Some(session_id) = &cookie_session_id {
                keep_session_cookie_alive(&mut handler_response, session_id, &state.wasm);
            }
            handler_response_to_axum_response(handler_response)
        }
        Err(e) => {
            error!("Handler error: {}", e);

            // If a global error handler is registered via
            // `_http_set_global_error_handler`, invoke it before falling back
            // to the default 500 — except for a trap: a trap is a program
            // bug, not an error the program raised, so it never reaches
            // `handle:` (gap SRV-46). The handler reads `err.message` from
            // the `X-Clean-Error` request header (via `_req_header`): the
            // raised error's own text, or the generic message when the
            // module cannot say (older compilers). Trap kinds and WASM
            // backtraces are only logged.
            let reaches_error_handler = !matches!(e, RuntimeError::Trap { .. });
            if let (true, Some(handler_name), Some(mut err_ctx), Some(err_auth)) = (
                reaches_error_handler,
                global_error_handler,
                err_ctx_clone,
                err_auth_clone,
            ) {
                let error_message = client_error_message(&e);
                err_ctx
                    .headers
                    .push(("X-Clean-Error".to_string(), error_message.clone()));
                debug!(
                    "Dispatching global error handler '{}': {}",
                    handler_name, error_message
                );
                match state
                    .wasm
                    .call_handler_with_auth(&handler_name, err_ctx, err_auth)
                {
                    Ok(handler_response) => {
                        return handler_response_to_axum_response(handler_response);
                    }
                    Err(e2) => {
                        error!(
                            "Global error handler '{}' itself failed: {}",
                            handler_name, e2
                        );
                    }
                }
            }

            let http_err = HttpError::from(e);
            let status =
                StatusCode::from_u16(http_err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            if let Some(page) = error_page_response(&state, status, &method, &uri, &headers, None) {
                return page;
            }
            Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(http_err.to_json().to_string()))
                .expect("response builder")
        }
    }
}

/// The error page of `status` (`routes: error: <code> to "<page>"`, gap
/// SRV-50) for an error answer the server makes itself: no route matched, a
/// protected route without a session or the role, a handler failure. Only a
/// page request gets it — GET or HEAD with an `Accept` naming `text/html`;
/// an API client keeps the JSON error envelope. The page's render handler
/// runs like a GET of the request's path without route parameters, and the
/// answer carries `status`. `None` when no page is registered for the
/// status, the request is not a page request, or the page itself fails
/// (logged; the caller answers with its usual error).
fn error_page_response(
    state: &AppState,
    status: StatusCode,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    peer_addr: Option<String>,
) -> Option<Response> {
    if method != Method::GET && method != Method::HEAD {
        return None;
    }
    let accepts_html = headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.to_ascii_lowercase().contains("text/html"));
    if !accepts_html {
        return None;
    }
    let handler = state
        .wasm
        .runtime_config()
        .read()
        .error_pages
        .get(&status.as_u16())
        .cloned()?;
    let request = RequestContext {
        method: method.to_string(),
        path: uri.path().to_string(),
        headers: headers
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|v| (k.as_str().to_string(), v.to_string()))
            })
            .collect(),
        body: String::new(),
        body_bytes: None,
        params: HashMap::new(),
        query: url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes())
            .into_owned()
            .collect(),
        peer_addr,
    };
    let auth_context = extract_auth_from_headers(headers, &state.wasm);
    match state
        .wasm
        .call_handler_with_auth(&handler, request, auth_context)
    {
        Ok(mut page) => {
            // A page that redirects (a sign-in page, say) keeps its redirect.
            if page.redirect.is_none() {
                page.status = Some(status.as_u16());
            }
            Some(handler_response_to_axum_response(page))
        }
        Err(e) => {
            error!("Error page '{}' for {} failed: {}", handler, status, e);
            None
        }
    }
}

/// The text a client may see for a failed handler: the route message for a
/// missing route, the raised error's own message for an unhandled Clean
/// error, the generic internal-error message for everything else.
/// Trap details and backtraces are only logged.
fn client_error_message(err: &RuntimeError) -> String {
    match err {
        RuntimeError::Route { message } => message.clone(),
        RuntimeError::Raised {
            message: Some(message),
            ..
        } => message.clone(),
        _ => crate::error::INTERNAL_ERROR_MESSAGE.to_string(),
    }
}

/// Translate a WASM `HandlerResponse` into an axum `Response`. Used for both
/// the normal-path response and the global-error-handler response.
fn handler_response_to_axum_response(handler_response: crate::wasm::HandlerResponse) -> Response {
    debug!("Handler returned: {} bytes", handler_response.body.len());

    if let Some((status_code, redirect_url)) = handler_response.redirect {
        debug!("Redirecting {} -> {}", status_code, redirect_url);
        let mut builder = Response::builder()
            .status(StatusCode::from_u16(status_code).unwrap_or(StatusCode::FOUND))
            .header(header::LOCATION, &redirect_url);

        if let Some(cookie) = handler_response.set_cookie {
            builder = builder.header(header::SET_COOKIE, cookie);
        }

        for (name, value) in handler_response.headers {
            builder = builder.header(name.as_str(), value.as_str());
        }

        return builder.body(Body::empty()).expect("response builder");
    }

    if let Some(bytes) = handler_response.body_bytes {
        return binary_response(
            bytes,
            handler_response.status,
            handler_response.set_cookie,
            handler_response.headers,
        );
    }

    let explicit_content_type = handler_response
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone());

    let content_type = explicit_content_type.as_deref().unwrap_or_else(|| {
        if handler_response.body.starts_with('{') || handler_response.body.starts_with('[') {
            "application/json"
        } else if handler_response.body.starts_with("<!")
            || handler_response.body.starts_with("<html")
        {
            "text/html; charset=utf-8"
        } else {
            "text/plain; charset=utf-8"
        }
    });

    let status = handler_response
        .status
        .and_then(|s| StatusCode::from_u16(s).ok())
        .unwrap_or(StatusCode::OK);

    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type);

    if let Some(cookie) = handler_response.set_cookie {
        debug!("Setting cookie: {}", cookie);
        builder = builder.header(header::SET_COOKIE, cookie);
    }

    for (name, value) in handler_response.headers {
        if !name.eq_ignore_ascii_case("content-type") {
            debug!("Setting header: {}={}", name, value);
            builder = builder.header(name.as_str(), value.as_str());
        }
    }

    let body = inject_head_tags(handler_response.body, handler_response.head_links);

    builder.body(Body::from(body)).expect("response builder")
}

/// The response for a binary body set by `_http_respond_bytes`: the bytes
/// are sent exactly as given with a matching Content-Length, under the
/// Content-Type the handler set (no charset added, no head-tag injection);
/// `application/octet-stream` when it set none.
fn binary_response(
    bytes: Vec<u8>,
    status: Option<u16>,
    set_cookie: Option<String>,
    headers: Vec<(String, String)>,
) -> Response {
    let status = status
        .and_then(|s| StatusCode::from_u16(s).ok())
        .unwrap_or(StatusCode::OK);
    // The last Content-Type the handler set wins.
    let content_type = headers
        .iter()
        .rev()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| "application/octet-stream".to_string());

    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, bytes.len());
    if let Some(cookie) = set_cookie {
        builder = builder.header(header::SET_COOKIE, cookie);
    }
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("content-type")
            && !name.eq_ignore_ascii_case("content-length")
        {
            builder = builder.header(name.as_str(), value.as_str());
        }
    }
    builder.body(Body::from(bytes)).expect("response builder")
}

/// AUTH-S008: `timeoutMinutes` is an inactivity timeout. The session store
/// already measures it from the session's last use; this re-sends the
/// session cookie (fresh Max-Age) on every response to a request that used
/// the session, so the browser does not drop it while the user is active.
/// Responses that set or clear the session cookie themselves, and sessions
/// the handler ended, are left alone.
fn keep_session_cookie_alive(
    response: &mut crate::wasm::HandlerResponse,
    session_id: &str,
    wasm: &WasmInstance,
) {
    let store = wasm.session_store().read().expect("store lock poisoned");
    if !store.exists_raw(session_id) {
        return;
    }
    let sets_session_cookie = response
        .set_cookie
        .as_deref()
        .is_some_and(|c| store.is_session_cookie(c))
        || response
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("set-cookie") && store.is_session_cookie(v));
    if !sets_session_cookie {
        response
            .headers
            .push(("Set-Cookie".to_string(), store.format_cookie(session_id)));
    }
}

/// CSRF protection (decisions AUT-14, AUT-32) for POST / PUT / PATCH /
/// DELETE, on whenever the program uses the auth library.
///
/// Every client has one CSRF token, kept in its `cl_csrf` cookie (double
/// submit), with or without a session. The token comes in the
/// `X-CSRF-Token` header or the `_csrf` form field (the hidden input
/// frame.ui adds to non-GET forms) and must equal the cookie's token,
/// compared in constant time. So anonymous forms such as login and
/// register are checked as well as signed-in ones.
///
/// A request that carries neither the `cl_csrf` cookie nor a session cookie
/// is refused only when a browser marks it cross-site (`Sec-Fetch-Site`, or
/// an `Origin` that is not this host): it cannot hold a token. Same-origin
/// requests and clients that are not browsers (webhooks, API clients) pass.
/// A request with a session cookie but no `cl_csrf` cookie is refused.
///
/// `Authorization: Bearer` requests are exempt: a browser never attaches
/// that header to a cross-site request. Returns the 403 response for a
/// request that fails the check.
fn csrf_failure(
    method: &Method,
    headers: &HeaderMap,
    body: &[u8],
    auth: Option<&AuthContext>,
    wasm: &WasmInstance,
) -> Option<Response> {
    if !matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return None;
    }
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim_start().to_ascii_lowercase().starts_with("bearer "));
    if bearer {
        return None;
    }
    if !wasm
        .session_store()
        .read()
        .expect("store lock poisoned")
        .csrf_enabled()
    {
        return None;
    }
    let has_session = auth.is_some_and(|a| a.session_id.is_some());
    let cookie_token = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(crate::session::csrf_token_from_cookie_header);

    let Some(expected) = cookie_token else {
        if !has_session && !is_cross_site_browser_request(headers) {
            return None;
        }
        debug!("CSRF: request without a CSRF cookie refused");
        return Some(csrf_rejection());
    };

    let provided = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_string())
        .or_else(|| csrf_form_field(headers, body));
    if provided.is_some_and(|provided| constant_time_eq(expected.as_bytes(), provided.as_bytes())) {
        return None;
    }
    debug!("CSRF token missing or invalid");
    Some(csrf_rejection())
}

/// An error answer with the SRV-I002 envelope.
fn error_response(status: StatusCode, code: &str, message: &str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(error_envelope(code, message)))
        .expect("response builder")
}

/// The 403 answer of a request that fails the CSRF check.
fn csrf_rejection() -> Response {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(error_envelope(
            "CSRF_FAIL",
            "CSRF token missing or invalid",
        )))
        .expect("response builder")
}

/// Whether a browser marks the request as coming from another site:
/// `Sec-Fetch-Site: cross-site` / `same-site`, or (for browsers without
/// fetch metadata) an `Origin` whose host is not the request's host.
/// Requests without either header (non-browser clients) are not.
fn is_cross_site_browser_request(headers: &HeaderMap) -> bool {
    let text = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim().to_ascii_lowercase())
    };
    if let Some(site) = text("sec-fetch-site") {
        return site == "cross-site" || site == "same-site";
    }
    let Some(origin) = text("origin") else {
        return false;
    };
    let Some(host) = text("x-forwarded-host")
        .and_then(|h| h.split(',').next().map(|h| h.trim().to_string()))
        .or_else(|| text("host"))
    else {
        return true;
    };
    let origin_host = origin
        .split_once("://")
        .map(|(scheme, rest)| {
            let authority = rest.split('/').next().unwrap_or("");
            match (scheme, authority.rsplit_once(':')) {
                ("http", Some((h, "80"))) | ("https", Some((h, "443"))) => h.to_string(),
                _ => authority.to_string(),
            }
        })
        .unwrap_or_default();
    let host = match host.rsplit_once(':') {
        Some((h, "80")) | Some((h, "443")) => h.to_string(),
        _ => host,
    };
    origin_host != host
}

/// The `_csrf` field of an `application/x-www-form-urlencoded` or
/// `multipart/form-data` request body.
fn csrf_form_field(headers: &HeaderMap, body: &[u8]) -> Option<String> {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())?;
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match mime.as_str() {
        "application/x-www-form-urlencoded" => url::form_urlencoded::parse(body)
            .find(|(k, _)| k == "_csrf")
            .map(|(_, v)| v.into_owned()),
        "multipart/form-data" => {
            let boundary = crate::multipart::boundary(content_type)?;
            crate::multipart::parse(body, &boundary)?
                .into_iter()
                .find(|part| !part.is_file() && part.name == "_csrf")
                .map(|part| String::from_utf8_lossy(&part.content).into_owned())
        }
        _ => None,
    }
}

/// Compare two byte strings in time that does not depend on where they differ.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Resolve the caller's identity for a request.
///
/// 1. The session cookie, under the application's configured cookie name
///    (frame.auth `auth: session: cookie`, default `frame.sid`), looked up in
///    the session store — typed sessions and `auth.session.create` blobs.
/// 2. An `Authorization: Bearer <jwt>` header, verified with the
///    application's JWT secret and algorithm (frame-auth AUTH-J004).
fn extract_auth_from_headers(headers: &HeaderMap, wasm: &WasmInstance) -> Option<AuthContext> {
    if let Some(cookie_str) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        let mut store = wasm.session_store().write().expect("store lock poisoned");
        if let Some(session_id) = store.session_id_from_cookie_header(cookie_str)
            && let Some(identity) = store.identity(&session_id)
        {
            debug!(
                "Found valid session {} for user {}",
                session_id, identity.user_id
            );
            return Some(AuthContext {
                user_id: identity.user_id,
                roles: identity.roles,
                claims: identity.claims,
                session_id: Some(session_id),
            });
        }
    }

    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())?;
    let claims = wasm.verify_bearer_token(token)?;
    let identity = crate::session::identity_from_jwt_claims(&claims)?;
    debug!("Verified bearer token for user {}", identity.user_id);
    Some(AuthContext {
        user_id: identity.user_id,
        roles: identity.roles,
        claims: identity.claims,
        session_id: None,
    })
}

/// Graceful shutdown signal handler
async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("Failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("Failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            info!("Received Ctrl+C, shutting down...");
        }
        _ = terminate => {
            info!("Received termination signal, shutting down...");
        }
    }
}

/// Mask password in database URL for logging
fn mask_db_url(url: &str) -> String {
    // Pattern: protocol://user:password@host/db -> protocol://user:***@host/db
    if let Some(at_pos) = url.rfind('@')
        && let Some(colon_pos) = url[..at_pos].rfind(':')
        && colon_pos > 3
        && &url[colon_pos - 1..colon_pos] != "/"
    {
        let protocol_end = url.find("://").map(|p| p + 3).unwrap_or(0);
        if colon_pos > protocol_end {
            return format!("{}***{}", &url[..colon_pos + 1], &url[at_pos..]);
        }
    }
    url.to_string()
}

/// Inject accumulated `<style>` and `<link rel="stylesheet">` tags before `</head>`.
/// If the response is not HTML or has no `</head>`, returns the body unchanged.
fn inject_head_tags(body: String, links: Vec<String>) -> String {
    if links.is_empty() {
        return body;
    }
    let close_head = body.find("</head>");
    let close_head = match close_head {
        Some(pos) => pos,
        None => return body,
    };

    let mut injection = String::new();
    for href in &links {
        injection.push_str(&format!("<link rel=\"stylesheet\" href=\"{}\">\n", href));
    }

    let mut result = String::with_capacity(body.len() + injection.len());
    result.push_str(&body[..close_head]);
    result.push_str(&injection);
    result.push_str(&body[close_head..]);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lay out `s` as a WAT data string of a Clean length-prefixed string.
    fn lp_data(s: &str) -> String {
        let mut out = String::new();
        for b in (s.len() as u32).to_le_bytes() {
            out.push_str(&format!("\\{:02x}", b));
        }
        for b in s.bytes() {
            out.push_str(&format!("\\{:02x}", b));
        }
        out
    }

    /// A module shaped like a frame.auth application: it exports the
    /// generated `__auth_build_cookie_header` and `__auth_jwt_verify` helpers.
    /// `__auth_jwt_verify` accepts exactly the token `abc.def.g`.
    // Updated: convergence gap lib-auth AUT-45 — frame.auth's generated
    // helpers use internal `__auth_*` names; the host calls those.
    fn auth_module() -> Vec<u8> {
        auth_module_with("")
    }

    /// [`auth_module`] with extra exported functions (WAT text).
    fn auth_module_with(extra: &str) -> Vec<u8> {
        let cookie = "app.sid=probe; Path=/; SameSite=Lax; HttpOnly; Max-Age=300";
        let claims = r#"{"sub":"7","roles":["user"],"claims":{}}"#;
        let token = "abc.def.g";
        let wat = format!(
            r#"(module
  (memory (export "memory") 1)
  (global $heap (export "__heap_ptr") (mut i32) (i32.const 8192))
  (data (i32.const 1024) "{cookie}")
  (data (i32.const 2048) "{claims}")
  (data (i32.const 3072) "{token}")
  (data (i32.const 4000) "\00\00\00\00")
  (func (export "malloc") (param $n i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $heap))
    (global.set $heap (i32.and (i32.add (i32.add (global.get $heap) (local.get $n)) (i32.const 7)) (i32.const -8)))
    (local.get $p))
  (func (export "main"))
  (func (export "__auth_build_cookie_header") (param i32) (result i32) (i32.const 1024))
  (func (export "__auth_jwt_verify") (param $t i32) (result i32)
    (local $i i32)
    (if (i32.ne (i32.load (local.get $t)) (i32.load (i32.const 3072)))
      (then (return (i32.const 4000))))
    (block $done
      (loop $next
        (br_if $done (i32.ge_u (local.get $i) (i32.load (i32.const 3072))))
        (if (i32.ne
              (i32.load8_u (i32.add (i32.add (local.get $t) (i32.const 4)) (local.get $i)))
              (i32.load8_u (i32.add (i32.const 3076) (local.get $i))))
          (then (return (i32.const 4000))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $next)))
    (i32.const 2048))
  {extra}
)"#,
            cookie = lp_data(cookie),
            claims = lp_data(claims),
            token = lp_data(token),
        );
        wat::parse_str(&wat).expect("auth module WAT")
    }

    fn headers(pairs: &[(header::HeaderName, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(name.clone(), value.parse().unwrap());
        }
        map
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_uses_configured_session_cookie_and_bearer_jwt() {
        let wasm = WasmInstance::from_bytes(&auth_module(), crate::router::create_shared_router())
            .expect("load module");
        wasm.initialize().expect("initialize");

        // The application's `auth: session:` settings were adopted.
        {
            let store = wasm.session_store().read().unwrap();
            assert_eq!(store.config().cookie_name, "app.sid");
            assert_eq!(store.config().timeout_seconds, 300);
        }

        // A session made by auth.login (raw blob) is recognised through the
        // configured cookie name.
        // Updated: convergence decision 04-libraries AUT-03/AUT-23 (text user
        // id, list of roles).
        wasm.session_store().write().unwrap().store_raw(
            "s1",
            r#"{"userId":"5","roles":["editor"],"claims":{},"expiry":0}"#,
        );
        let ctx = extract_auth_from_headers(&headers(&[(header::COOKIE, "app.sid=s1")]), &wasm)
            .expect("session cookie recognised");
        assert_eq!(ctx.user_id, "5");
        assert_eq!(ctx.roles, vec!["editor".to_string()]);
        assert_eq!(ctx.session_id.as_deref(), Some("s1"));
        // Hardcoded legacy names are no longer the session cookie.
        assert!(
            extract_auth_from_headers(&headers(&[(header::COOKIE, "session=s1")]), &wasm).is_none()
        );

        // Bearer JWTs are verified with the application's own helper.
        let ctx = extract_auth_from_headers(
            &headers(&[(header::AUTHORIZATION, "Bearer abc.def.g")]),
            &wasm,
        )
        .expect("valid bearer token");
        assert_eq!(ctx.user_id, "7");
        assert!(ctx.has_role("user"));
        assert!(ctx.session_id.is_none());
        assert!(
            extract_auth_from_headers(
                &headers(&[(header::AUTHORIZATION, "Bearer abc.def.h")]),
                &wasm
            )
            .is_none()
        );
    }

    /// A frame.auth application (plus the `extra` exports) with a session
    /// `s1`.
    fn session_app(extra: &str) -> WasmInstance {
        let wasm = WasmInstance::from_bytes(
            &auth_module_with(extra),
            crate::router::create_shared_router(),
        )
        .expect("load module");
        wasm.initialize().expect("initialize");
        wasm.session_store()
            .write()
            .unwrap()
            .store_raw("s1", r#"{"userId":"5","roles":["user"],"claims":{}}"#);
        wasm
    }

    /// A frame.auth application (the CSRF check is on) with a session `s1`.
    fn csrf_app() -> WasmInstance {
        session_app(r#"(func (export "__auth_csrf_enabled") (result i32) (i32.const 1))"#)
    }

    fn cookie_auth(session_id: &str) -> AuthContext {
        AuthContext {
            user_id: "5".to_string(),
            roles: vec!["user".to_string()],
            claims: serde_json::json!({}),
            session_id: Some(session_id.to_string()),
        }
    }

    // Updated: convergence decision 04-libraries AUT-32 — one CSRF token per
    // client, in the cl_csrf cookie, for signed-in and anonymous requests
    // alike; there is no session-held token and no global off switch (AUT-14).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn signed_in_mutations_need_the_cookie_token() {
        let wasm = csrf_app();
        let auth = cookie_auth("s1");
        let fails =
            |method: Method, headers: &HeaderMap, body: &str, auth: Option<&AuthContext>| {
                csrf_failure(&method, headers, body.as_bytes(), auth, &wasm).map(|r| r.status())
            };
        let name = |n: &'static str| header::HeaderName::from_static(n);
        let cookie = headers(&[(header::COOKIE, "app.sid=s1; cl_csrf=tok-1")]);

        // No token, a wrong token: 403 for every mutating method.
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            assert_eq!(
                fails(method, &cookie, "", Some(&auth)),
                Some(StatusCode::FORBIDDEN)
            );
        }
        let wrong = headers(&[
            (header::COOKIE, "app.sid=s1; cl_csrf=tok-1"),
            (name("x-csrf-token"), "tok-2"),
        ]);
        assert_eq!(
            fails(Method::POST, &wrong, "", Some(&auth)),
            Some(StatusCode::FORBIDDEN)
        );

        // The X-CSRF-Token header, or the _csrf field of a form body.
        let good = headers(&[
            (header::COOKIE, "app.sid=s1; cl_csrf=tok-1"),
            (name("x-csrf-token"), "tok-1"),
        ]);
        assert_eq!(fails(Method::POST, &good, "", Some(&auth)), None);
        let form = headers(&[
            (header::COOKIE, "app.sid=s1; cl_csrf=tok-1"),
            (header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
        ]);
        assert_eq!(
            fails(Method::POST, &form, "name=a&_csrf=tok-1", Some(&auth)),
            None
        );
        assert_eq!(
            fails(Method::POST, &form, "name=a&_csrf=tok-2", Some(&auth)),
            Some(StatusCode::FORBIDDEN)
        );
        let multipart = headers(&[
            (header::COOKIE, "app.sid=s1; cl_csrf=tok-1"),
            (header::CONTENT_TYPE, "multipart/form-data; boundary=XyZ"),
        ]);
        let body = "--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--XyZ\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\ntok-1\r\n--XyZ--\r\n";
        assert_eq!(fails(Method::POST, &multipart, body, Some(&auth)), None);

        // A signed-in browser without the CSRF cookie cannot pass.
        let session_only = headers(&[
            (header::COOKIE, "app.sid=s1"),
            (name("x-csrf-token"), "tok-1"),
        ]);
        assert_eq!(
            fails(Method::POST, &session_only, "", Some(&auth)),
            Some(StatusCode::FORBIDDEN)
        );

        // GET / HEAD and bearer-token requests need no token.
        assert_eq!(fails(Method::GET, &cookie, "", Some(&auth)), None);
        assert_eq!(fails(Method::HEAD, &cookie, "", Some(&auth)), None);
        let bearer = headers(&[(header::AUTHORIZATION, "Bearer abc.def.g")]);
        let bearer_auth = AuthContext {
            session_id: None,
            ..cookie_auth("s1")
        };
        assert_eq!(fails(Method::POST, &bearer, "", Some(&bearer_auth)), None);
    }

    /// Decision AUT-32 (issue #35): anonymous unsafe requests are checked
    /// too — against the `cl_csrf` cookie token (double submit) — and a
    /// cross-site browser request without the cookie is refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn anonymous_mutations_are_checked_against_the_csrf_cookie() {
        let wasm = csrf_app();
        let fails = |headers: &HeaderMap, body: &str, auth: Option<&AuthContext>| {
            csrf_failure(&Method::POST, headers, body.as_bytes(), auth, &wasm).map(|r| r.status())
        };
        let name = |n: &'static str| header::HeaderName::from_static(n);

        // With the cookie: the token must come along and match.
        let cookie_only = headers(&[(header::COOKIE, "cl_csrf=abc")]);
        assert_eq!(fails(&cookie_only, "", None), Some(StatusCode::FORBIDDEN));
        let with_header = headers(&[
            (header::COOKIE, "theme=dark; cl_csrf=abc"),
            (name("x-csrf-token"), "abc"),
        ]);
        assert_eq!(fails(&with_header, "", None), None);
        let form = headers(&[
            (header::COOKIE, "cl_csrf=abc"),
            (header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
        ]);
        assert_eq!(fails(&form, "email=a%40b.c&_csrf=abc", None), None);
        assert_eq!(
            fails(&form, "email=a%40b.c&_csrf=abd", None),
            Some(StatusCode::FORBIDDEN)
        );

        // Without the cookie: a cross-site browser request cannot hold a
        // token and is refused; same-origin and non-browser requests pass.
        let cross_origin = headers(&[
            (header::ORIGIN, "https://evil.example"),
            (header::HOST, "app.example"),
        ]);
        assert_eq!(fails(&cross_origin, "", None), Some(StatusCode::FORBIDDEN));
        let cross_fetch = headers(&[(name("sec-fetch-site"), "cross-site")]);
        assert_eq!(fails(&cross_fetch, "", None), Some(StatusCode::FORBIDDEN));
        let null_origin = headers(&[(header::ORIGIN, "null"), (header::HOST, "app.example")]);
        assert_eq!(fails(&null_origin, "", None), Some(StatusCode::FORBIDDEN));
        let same_origin = headers(&[
            (header::ORIGIN, "https://app.example"),
            (header::HOST, "app.example:443"),
        ]);
        assert_eq!(fails(&same_origin, "", None), None);
        let same_fetch = headers(&[(name("sec-fetch-site"), "same-origin")]);
        assert_eq!(fails(&same_fetch, "", None), None);
        assert_eq!(fails(&HeaderMap::new(), "", None), None);

        // Bearer-token requests stay exempt, even cross-site.
        let bearer = headers(&[
            (header::AUTHORIZATION, "Bearer abc.def.ghi"),
            (name("sec-fetch-site"), "cross-site"),
        ]);
        assert_eq!(fails(&bearer, "", None), None);
    }

    /// A program without the auth library has no CSRF check.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_csrf_check_without_the_auth_library() {
        let without =
            WasmInstance::from_bytes(&auth_module(), crate::router::create_shared_router())
                .expect("load module");
        without.initialize().expect("initialize");
        let cross = headers(&[(
            header::HeaderName::from_static("sec-fetch-site"),
            "cross-site",
        )]);
        assert_eq!(
            csrf_failure(&Method::POST, &cross, b"", None, &without).map(|r| r.status()),
            None
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn csrf_setting_is_read_from_the_module() {
        assert!(csrf_app().session_store().read().unwrap().csrf_enabled());
        let without =
            WasmInstance::from_bytes(&auth_module(), crate::router::create_shared_router())
                .expect("load module");
        without.initialize().expect("initialize");
        assert!(!without.session_store().read().unwrap().csrf_enabled());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn active_session_cookie_is_renewed() {
        let wasm = session_app("");
        let response = |set_cookie: Option<&str>, headers: Vec<(String, String)>| {
            crate::wasm::HandlerResponse {
                body: String::new(),
                body_bytes: None,
                set_cookie: set_cookie.map(str::to_string),
                headers,
                redirect: None,
                status: None,
                head_links: Vec::new(),
            }
        };

        // A request that used the session gets its cookie back with a fresh
        // Max-Age (AUTH-S008: the timeout runs from the last activity).
        let mut plain = response(None, Vec::new());
        keep_session_cookie_alive(&mut plain, "s1", &wasm);
        let renewed: Vec<&String> = plain
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v)
            .collect();
        assert_eq!(renewed.len(), 1);
        assert!(renewed[0].starts_with("app.sid=s1;"), "{}", renewed[0]);
        assert!(renewed[0].contains("Max-Age=300"), "{}", renewed[0]);

        // Other cookies do not count as the session cookie.
        let mut refresh = response(
            None,
            vec![(
                "Set-Cookie".to_string(),
                "frame.refresh=t; Path=/".to_string(),
            )],
        );
        keep_session_cookie_alive(&mut refresh, "s1", &wasm);
        assert_eq!(refresh.headers.len(), 2);

        // A response that sets or clears the session cookie keeps its own.
        let mut login = response(Some("app.sid=new; Path=/"), Vec::new());
        keep_session_cookie_alive(&mut login, "s1", &wasm);
        assert!(login.headers.is_empty());
        let mut logout = response(
            None,
            vec![("Set-Cookie".to_string(), "app.sid=; Max-Age=0".to_string())],
        );
        keep_session_cookie_alive(&mut logout, "s1", &wasm);
        assert_eq!(logout.headers.len(), 1);

        // A session the handler ended is not renewed.
        wasm.session_store().write().unwrap().delete_raw("s1");
        let mut ended = response(None, Vec::new());
        keep_session_cookie_alive(&mut ended, "s1", &wasm);
        assert!(ended.headers.is_empty());
    }

    #[test]
    fn module_listen_port_applies_unless_explicit() {
        let module = RuntimeConfig {
            listen_port: Some(3476),
            ..RuntimeConfig::default()
        };
        let mut config = ServerConfig::default();
        config.apply_module_listen(&module);
        assert_eq!(config.port, 3476);

        let mut explicit = ServerConfig::default().with_port(4000);
        explicit.apply_module_listen(&module);
        assert_eq!(explicit.port, 4000);
    }

    #[test]
    fn test_server_config_default() {
        let config = ServerConfig::default();
        assert_eq!(config.host, "0.0.0.0");
        assert_eq!(config.port, 3000);
        assert!(config.cors_enabled);
    }

    #[test]
    fn test_server_config_builder() {
        let config = ServerConfig::default()
            .with_port(8080)
            .with_host("127.0.0.1");

        assert_eq!(config.port, 8080);
        assert_eq!(config.host, "127.0.0.1");
    }

    #[test]
    fn test_socket_addr() {
        let config = ServerConfig::default().with_port(8080);
        let addr = config.socket_addr();
        assert_eq!(addr.port(), 8080);
    }

    #[tokio::test]
    async fn public_dir_is_the_web_root() {
        // Gap UI-03: public/css/main.css answers at /css/main.css; a missing
        // file, a traversal and a POST are not served.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("public");
        std::fs::create_dir_all(root.join("css")).unwrap();
        std::fs::write(root.join("css/main.css"), b"body{}").unwrap();
        std::fs::write(tmp.path().join("secret.txt"), b"x").unwrap();
        let get = |p: &str| p.parse::<Uri>().unwrap();
        let headers = HeaderMap::new();
        let found = serve_file_under(&root, &Method::GET, &get("/css/main.css"), &headers)
            .await
            .expect("served");
        assert_eq!(found.status(), StatusCode::OK);
        assert_eq!(
            found.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/css"
        );
        assert!(
            serve_file_under(&root, &Method::GET, &get("/css/none.css"), &headers)
                .await
                .is_none()
        );
        assert!(
            serve_file_under(&root, &Method::GET, &get("/../secret.txt"), &headers)
                .await
                .is_none()
        );
        assert!(
            serve_file_under(&root, &Method::POST, &get("/css/main.css"), &headers)
                .await
                .is_none()
        );
        assert!(
            serve_file_under(&root, &Method::GET, &get("/public/css/main.css"), &headers)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn serve_manifest_artifact_returns_file_when_present() {
        let dir = tempfile::tempdir().unwrap();
        let css_path = dir.path().join("theme.css");
        std::fs::write(&css_path, b":root{--c:0}").unwrap();

        let response = serve_manifest_artifact(css_path.clone(), "text/css".to_string()).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/css")
        );
    }

    #[tokio::test]
    async fn serve_manifest_artifact_returns_404_when_missing() {
        // Manifest-declared artifact is missing on disk. Spec §5: NO ambient
        // search — must return 404 instead of probing CWD or public/.
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist.css");

        let response = serve_manifest_artifact(missing.clone(), "text/css".to_string()).await;

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn build_manifest_resolves_frontend_wasm_to_main_wasm_dir() {
        // End-to-end check that the loader resolves frontend.wasm against the
        // WASM directory (not CWD) — the SRV004 contract guarantee.
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        let main_wasm = dist.join("app.wasm");
        std::fs::write(&main_wasm, b"WASM").unwrap();
        std::fs::write(dist.join("frontend.wasm"), b"FRONTEND").unwrap();
        std::fs::write(
            dist.join(crate::build_manifest::BUILD_MANIFEST_FILENAME),
            r#"{
                "schema_version": "1.0.0",
                "compiler_version": "0.30.257",
                "artifacts": [
                    {
                        "name": "frontend.wasm",
                        "path_relative": "frontend.wasm",
                        "purpose": "client_hydration",
                        "public": true,
                        "content_type": "application/wasm"
                    }
                ]
            }"#,
        )
        .unwrap();

        let manifest = BuildManifest::load_alongside(&main_wasm).unwrap().unwrap();
        let resolved = manifest.resolve_artifacts(&dist);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].name, "frontend.wasm");
        assert_eq!(resolved[0].absolute_path, dist.join("frontend.wasm"));
        assert!(resolved[0].public);
    }

    /// A handler that sends a binary body with `_http_respond_bytes` and
    /// returns `""` (frame.server's `res.binary`): the HTTP response carries
    /// exactly those bytes — 0x00, 0xFF and invalid UTF-8 included — with a
    /// matching Content-Length and the Content-Type as given.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn binary_handler_body_reaches_the_response_byte_for_byte() {
        let wat = r#"(module
  (import "env" "_http_respond_bytes" (func $rb (param i64 i32 i32 i32) (result i32)))
  (import "env" "_http_set_header" (func $sh (param i32 i32 i32 i32)))
  (memory (export "memory") 1)
  (global $heap (export "__heap_ptr") (mut i32) (i32.const 8192))
  (data (i32.const 512) "\07\00\00\00\00\ff\c3\28\00\fe\0a")
  (data (i32.const 600) "image/png")
  (data (i32.const 640) "X-Kind")
  (data (i32.const 660) "raw")
  (data (i32.const 700) "\00\00\00\00")
  (func (export "malloc") (param $n i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (local.get $n)))
    (local.get $p))
  (func (export "main"))
  (func (export "binary") (result i32)
    (call $sh (i32.const 640) (i32.const 6) (i32.const 660) (i32.const 3))
    (drop (call $rb (i64.const 201) (i32.const 600) (i32.const 9) (i32.const 512)))
    (i32.const 700))
  (func (export "binary_returns_zero") (result i32)
    (call $rb (i64.const 200) (i32.const 600) (i32.const 0) (i32.const 512)))
)"#;
        let wasm = WasmInstance::from_bytes(
            &wat::parse_str(wat).expect("binary module WAT"),
            crate::router::create_shared_router(),
        )
        .expect("load module");
        wasm.initialize().expect("initialize");
        let request = || RequestContext {
            method: "GET".to_string(),
            path: "/file".to_string(),
            headers: Vec::new(),
            body: String::new(),
            body_bytes: None,
            params: HashMap::new(),
            query: HashMap::new(),
            peer_addr: None,
        };
        let expected: &[u8] = &[0x00, 0xFF, 0xC3, 0x28, 0x00, 0xFE, 0x0A];

        let handler_response = wasm
            .call_handler_with_auth("binary", request(), None)
            .expect("handler runs");
        assert_eq!(handler_response.body_bytes.as_deref(), Some(expected));
        let response = handler_response_to_axum_response(handler_response);
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "image/png");
        assert_eq!(response.headers()[header::CONTENT_LENGTH], "7");
        assert_eq!(response.headers()["x-kind"], "raw");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        assert_eq!(&body[..], expected);

        // The handler's own return value (here the bridge's 0) is ignored,
        // and an empty Content-Type falls back to application/octet-stream.
        let response = handler_response_to_axum_response(
            wasm.call_handler_with_auth("binary_returns_zero", request(), None)
                .expect("handler runs"),
        );
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/octet-stream"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        assert_eq!(&body[..], expected);
    }
}
