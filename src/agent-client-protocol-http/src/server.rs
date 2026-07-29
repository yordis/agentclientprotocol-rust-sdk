use std::sync::Arc;

use agent_client_protocol::{Client, ConnectTo};
use axum::{
    Router,
    extract::WebSocketUpgrade,
    extract::ws::rejection::WebSocketUpgradeRejection,
    http::{
        HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header,
        header::InvalidHeaderValue, uri::Authority,
    },
    middleware,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tracing::warn;

use crate::connection::ConnectionRegistry;

#[derive(Debug, Clone)]
pub struct ServerOptions {
    pub path: String,
    pub cors: CorsOptions,
    pub health_endpoint: bool,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            path: "/acp".to_string(),
            cors: CorsOptions::default(),
            health_endpoint: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CorsOptions {
    #[default]
    Disabled,
    AllowOrigins(Vec<HeaderValue>),
    AllowAnyOrigin,
}

impl CorsOptions {
    #[must_use]
    pub fn disabled() -> Self {
        Self::Disabled
    }

    #[must_use]
    pub fn allow_any_origin() -> Self {
        Self::AllowAnyOrigin
    }

    pub fn allow_origins<I, S>(origins: I) -> Result<Self, InvalidHeaderValue>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        origins
            .into_iter()
            .map(|origin| HeaderValue::from_str(origin.as_ref()))
            .collect::<Result<Vec<_>, _>>()
            .map(Self::AllowOrigins)
    }

    fn allow_origin_layer(&self) -> Option<AllowOrigin> {
        match self {
            Self::Disabled => None,
            Self::AllowOrigins(origins) => Some(AllowOrigin::list(origins.clone())),
            Self::AllowAnyOrigin => Some(AllowOrigin::any()),
        }
    }

    /// Decides whether a request carrying `headers` is allowed to reach the
    /// server. This is enforced independently of the `Origin` header the
    /// tower-http `CorsLayer` reflects back, since a browser only honors CORS
    /// voluntarily; a hostile page can still fire the request and read
    /// nothing back. A missing `Origin` header always passes, since
    /// non-browser clients do not send one. Same-host and loopback-to-loopback
    /// requests are always allowed too, even under `Disabled`, because they
    /// are not cross-origin in the security sense: this router has no other
    /// way to learn its own bind address, so the request's own `Host` header
    /// stands in for it.
    fn allows_origin(&self, headers: &HeaderMap) -> bool {
        let Some(origin) = headers.get(header::ORIGIN) else {
            return true;
        };
        let Some(origin_host) = origin_host(origin) else {
            return false;
        };

        match self {
            Self::AllowAnyOrigin => return true,
            Self::AllowOrigins(origins) => {
                if origins.iter().any(|allowed| allowed == origin) {
                    return true;
                }
            }
            Self::Disabled => {}
        }

        let Some(request_host) = request_host(headers) else {
            return false;
        };
        origin_host.eq_ignore_ascii_case(&request_host)
            || (is_loopback_host(&origin_host) && is_loopback_host(&request_host))
    }
}

/// Extracts the host component from an `Origin` header value, keeping IPv6
/// brackets intact. Returns `None` when the value is not valid UTF-8, does
/// not parse as a [`Uri`], or has no host component.
fn origin_host(origin: &HeaderValue) -> Option<String> {
    origin
        .to_str()
        .ok()?
        .parse::<Uri>()
        .ok()?
        .host()
        .map(str::to_owned)
}

/// Extracts the host component from the request's `Host` header, keeping
/// IPv6 brackets intact. Returns `None` when the header is missing, not
/// valid UTF-8, or does not parse as an [`Authority`].
fn request_host(headers: &HeaderMap) -> Option<String> {
    let host = headers.get(header::HOST)?.to_str().ok()?;
    Some(host.parse::<Authority>().ok()?.host().to_owned())
}

/// Matches `localhost`, `127.0.0.1`, or `::1`, ignoring case and a
/// surrounding pair of IPv6 brackets.
fn is_loopback_host(host: &str) -> bool {
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

pub struct AcpHttpServer {
    registry: Arc<ConnectionRegistry>,
    options: ServerOptions,
}

impl std::fmt::Debug for AcpHttpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcpHttpServer")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl AcpHttpServer {
    pub fn new<F, C>(factory: F) -> Self
    where
        F: Fn() -> C + Send + Sync + 'static,
        C: ConnectTo<Client>,
    {
        Self {
            registry: Arc::new(ConnectionRegistry::new(Arc::new(factory))),
            options: ServerOptions::default(),
        }
    }

    #[must_use]
    pub fn with_options(mut self, options: ServerOptions) -> Self {
        self.options = options;
        self
    }

    pub fn into_router(self) -> Router {
        let registry = self.registry.clone();
        let path = self.options.path.clone();
        let cors = self.options.cors.clone();

        let mut router = Router::new()
            .route(
                &path,
                post(crate::http_server::handle_post).with_state(registry.clone()),
            )
            .route(&path, get(handle_get).with_state(registry.clone()))
            .route(
                &path,
                delete(crate::http_server::handle_delete).with_state(registry),
            );

        if self.options.health_endpoint {
            router = router.route("/health", get(health));
        }

        // Applied before the CorsLayer below so the CorsLayer stays the
        // outermost layer and still handles preflight requests.
        router = router.layer(middleware::from_fn_with_state(cors.clone(), enforce_origin));

        if let Some(allow_origin) = cors.allow_origin_layer() {
            router = router.layer(default_cors(allow_origin));
        }

        router
    }
}

/// Rejects any request whose `Origin` header `cors` does not allow, on every
/// route (`/acp` and `/health`), not only the WebSocket upgrade.
async fn enforce_origin(
    axum::extract::State(cors): axum::extract::State<CorsOptions>,
    request: axum::extract::Request,
    next: middleware::Next,
) -> Response {
    if cors.allows_origin(request.headers()) {
        return next.run(request).await;
    }

    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    warn!(?origin, path = %request.uri().path(), "rejected request: Origin is not allowed");
    (StatusCode::FORBIDDEN, "Origin is not allowed").into_response()
}

async fn health() -> &'static str {
    "ok"
}

fn default_cors(allow_origin: AllowOrigin) -> CorsLayer {
    CorsLayer::new()
        .allow_origin(allow_origin)
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers([
            header::CONTENT_TYPE,
            header::ACCEPT,
            HeaderName::from_static("acp-connection-id"),
            HeaderName::from_static("acp-session-id"),
            HeaderName::from_static("acp-protocol-version"),
            header::SEC_WEBSOCKET_VERSION,
            header::SEC_WEBSOCKET_KEY,
            header::CONNECTION,
            header::UPGRADE,
        ])
        .expose_headers([
            HeaderName::from_static("acp-connection-id"),
            HeaderName::from_static("acp-session-id"),
        ])
}

async fn handle_get(
    ws_upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    axum::extract::State(registry): axum::extract::State<Arc<ConnectionRegistry>>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    match ws_upgrade {
        Ok(ws) => crate::websocket_server::handle_ws_upgrade(registry, ws),
        Err(_) => crate::http_server::handle_get(registry, request).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_client_protocol::Channel;
    use axum::body::Body;
    use futures::future::BoxFuture;
    use tower::{Layer as _, ServiceExt as _, service_fn};

    use crate::connection::AgentFactory;

    fn headers(origin: Option<&str>, host: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(origin) = origin {
            headers.insert(header::ORIGIN, HeaderValue::from_str(origin).unwrap());
        }
        if let Some(host) = host {
            headers.insert(header::HOST, HeaderValue::from_str(host).unwrap());
        }
        headers
    }

    #[test]
    fn cors_is_disabled_by_default() {
        assert_eq!(ServerOptions::default().cors, CorsOptions::Disabled);
    }

    #[test]
    fn disabled_cors_rejects_cross_origin_requests() {
        assert!(CorsOptions::disabled().allows_origin(&headers(None, Some("example.com"))));
        assert!(
            !CorsOptions::disabled()
                .allows_origin(&headers(Some("https://evil.example"), Some("example.com"),))
        );
    }

    #[test]
    fn cors_allowlist_matches_configured_origins() {
        let cors = CorsOptions::allow_origins(["http://localhost:5173"]).unwrap();

        assert!(cors.allows_origin(&headers(None, Some("example.com"))));
        assert!(cors.allows_origin(&headers(Some("http://localhost:5173"), Some("example.com"),)));
        assert!(!cors.allows_origin(&headers(Some("http://localhost:3000"), Some("example.com"),)));
    }

    #[test]
    fn explicit_allow_any_origin_accepts_a_foreign_origin() {
        assert!(CorsOptions::allow_any_origin().allows_origin(&headers(
            Some("https://example.com"),
            Some("internal.example"),
        )));
    }

    #[test]
    fn malformed_origin_is_rejected() {
        assert!(
            !CorsOptions::disabled()
                .allows_origin(&headers(Some("not a uri"), Some("example.com"),))
        );
    }

    #[test]
    fn origin_matching_request_host_is_allowed_ignoring_case_and_port() {
        assert!(CorsOptions::disabled().allows_origin(&headers(
            Some("HTTP://Example.com:1234"),
            Some("example.com:5678"),
        )));
    }

    #[test]
    fn loopback_origin_with_loopback_host_is_allowed() {
        for (origin, host) in [
            ("http://localhost:5173", "127.0.0.1:8080"),
            ("http://127.0.0.1:5173", "[::1]:8080"),
            ("http://[::1]:5173", "localhost:8080"),
        ] {
            assert!(
                CorsOptions::disabled().allows_origin(&headers(Some(origin), Some(host))),
                "expected origin {origin} with Host {host} to be allowed"
            );
        }
    }

    #[test]
    fn loopback_origin_with_public_host_is_rejected_under_disabled() {
        assert!(
            !CorsOptions::disabled()
                .allows_origin(&headers(Some("http://localhost:5173"), Some("example.com"),))
        );
    }

    #[test]
    fn bracketed_ipv6_origin_matches_bracketed_ipv6_host() {
        assert!(CorsOptions::disabled().allows_origin(&headers(
            Some("http://[2001:db8::1]:5173"),
            Some("[2001:db8::1]:8080"),
        )));
    }

    struct UnusedAgentFactory;

    impl AgentFactory for UnusedAgentFactory {
        fn spawn_agent(
            &self,
        ) -> (
            Channel,
            BoxFuture<'static, agent_client_protocol::Result<()>>,
        ) {
            panic!("origin-check tests must short-circuit before an agent is spawned");
        }
    }

    fn router_with_cors(cors: CorsOptions) -> Router {
        AcpHttpServer {
            registry: Arc::new(ConnectionRegistry::new(Arc::new(UnusedAgentFactory))),
            options: ServerOptions {
                cors,
                ..ServerOptions::default()
            },
        }
        .into_router()
    }

    #[tokio::test]
    async fn origin_check_allows_every_verb_without_an_origin_header() {
        let router = router_with_cors(CorsOptions::disabled());

        for method in ["POST", "GET", "DELETE"] {
            let response = router
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method(method)
                        .uri("/acp")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_ne!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{method} without an Origin header should not be rejected"
            );
        }
    }

    #[tokio::test]
    async fn origin_check_rejects_a_cross_site_origin_on_every_verb() {
        let router = router_with_cors(CorsOptions::disabled());

        for method in ["POST", "GET", "DELETE"] {
            let response = router
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method(method)
                        .uri("/acp")
                        .header(header::ORIGIN, "https://evil.example")
                        .header(header::HOST, "example.com")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method}");
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            assert_eq!(body, "Origin is not allowed");
        }
    }

    #[tokio::test]
    async fn allow_any_origin_uses_wildcard_cors_header() {
        let response = default_cors(
            CorsOptions::allow_any_origin()
                .allow_origin_layer()
                .expect("CORS layer"),
        )
        .layer(service_fn(|_: axum::http::Request<Body>| async {
            Ok::<_, std::convert::Infallible>(Response::new(Body::empty()))
        }))
        .oneshot(
            axum::http::Request::builder()
                .header(header::ORIGIN, "https://example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(
            response.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            Some(&HeaderValue::from_static("*"))
        );
        assert!(response.headers().get(header::VARY).is_none());
    }

    #[tokio::test]
    async fn allowlisted_origins_vary_by_origin() {
        let response = default_cors(
            CorsOptions::allow_origins(["https://example.com"])
                .unwrap()
                .allow_origin_layer()
                .expect("CORS layer"),
        )
        .layer(service_fn(|_: axum::http::Request<Body>| async {
            Ok::<_, std::convert::Infallible>(Response::new(Body::empty()))
        }))
        .oneshot(
            axum::http::Request::builder()
                .header(header::ORIGIN, "https://example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(
            response.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            Some(&HeaderValue::from_static("https://example.com"))
        );
        assert_eq!(
            response.headers().get(header::VARY),
            Some(&HeaderValue::from_static("origin"))
        );
    }
}
