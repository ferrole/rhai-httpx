//! Policy-controlled HTTP package for the [rhai](https://rhai.rs) scripting language.
//!
//! [`HttpxPackage`] registers a small, **policy-guarded** HTTP API into a rhai
//! [`Engine`](rhai::Engine). Every outgoing request is checked against an
//! [`HttpxPolicy`] before any socket is opened: host allow/block lists (glob),
//! method whitelist, connect/idle timeout, redirect cap and response-size cap.
//!
//! The same policy engine is available as **plain Rust** —
//! [`HttpxPackage::send`] takes a [`HttpxRequest`] and returns a
//! [`HttpxResponse`] with no rhai types involved, so hosts can reuse it for
//! background-thread work (task runners, workers) while scripts get the
//! package API.
//!
//! # Example
//!
//! ```rust
//! use rhai::Engine;
//! use rhai::packages::Package;
//! use rhai_httpx::{HttpxPackage, HttpxPolicy};
//!
//! let mut engine = Engine::new();
//!
//! // Only these hosts (glob) are reachable from scripts; everything else fails.
//! let policy = HttpxPolicy::default().with_allowed_hosts(["api.example.com", "*.example.org"]);
//! HttpxPackage::with_policy(policy).register_into_engine(&mut engine);
//!
//! // In a script:
//! //   let r = http_get("https://api.example.com/v1/ping");
//! //   if r.ok { print(r.body) }
//! ```
//!
//! # Script API
//!
//! All functions return an object map:
//!
//! | field         | type     | meaning                                   |
//! |---------------|----------|-------------------------------------------|
//! | `ok`          | `bool`   | status code is 2xx                        |
//! | `status`      | `int`    | HTTP status code                          |
//! | `status_text` | `string` | HTTP status reason phrase (may be empty)  |
//! | `url`         | `string` | final URL after redirects                 |
//! | `headers`     | `map`    | response headers, name → value            |
//! | `body`        | `string` | response body (UTF-8, lossy)              |
//! | `body_b64`    | `string` | response body, exact bytes (base64)       |
//!
//! * `http_get(url)` / `http_get(url, headers)`
//! * `http_post(url, body)` / `http_post(url, body, headers)`
//! * `http_post_json(url, body)` — shorthand for `http_post` with a
//!   `Content-Type: application/json` header
//! * `http_request(opts)` — full control:
//!   `{ method, url, headers?, body?, timeout_secs? }`. A per-call
//!   `timeout_secs` is silently clamped to the policy timeout (can only
//!   shorten, never lengthen).
//!
//! Network failures (DNS, connect, timeout, policy violation, size cap, too
//! many redirects) raise a rhai runtime error whose message starts with
//! `httpx:`. HTTP error statuses (4xx/5xx) are **not** errors — check `r.ok`.
//!
//! # Threading
//!
//! The API is backed by [`reqwest::blocking`]. Do **not** evaluate scripts
//! that call these functions on an async runtime worker thread — blocking
//! inside tokio panics. For hosts with a UI thread, prefer the plain-Rust
//! [`HttpxPackage::send`] on a background thread and hand results back
//! through your own message channel.
//!
//! # Security notes
//!
//! * Host matching is name-based against the URL host. It does **not** pin
//!   DNS: a rebinding attack can point an allowed name at an internal IP.
//!   For hostile script sources, also firewall egress at the host level.
//! * `127.0.0.1`, `::1`, `.local` and friends are only blocked when you block
//!   them (e.g. `blocked_hosts: ["127.0.0.1", "localhost", "*.local", "*"]`
//!   with a matching allowlist).
//! * Bodies are capped by [`HttpxPolicy::max_response_bytes`] *before* being
//!   fully buffered, so a hostile server cannot balloon memory mid-transfer.

use std::fmt;
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::Instant;

use rhai::packages::Package;
use rhai::{Dynamic, EvalAltResult, FuncRegistration, Map, Module, Position, Shared};

/// 供下游做 URL 解析/声明匹配用的 URL 类型（转出口，避免下游直连 reqwest）。
pub use reqwest::Url;

/// Default idle timeout for a full request.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default connect timeout.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default response-size cap (4 MiB).
const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Default redirect cap.
const DEFAULT_MAX_REDIRECTS: usize = 5;

/// Loopback hosts that must always bypass a configured proxy (local dev
/// servers, host-intercepted URLs) — OS proxy bypass lists are NOT honored
/// by the proxy layer, so we hard-code the safe set here.
fn no_proxy_loopback() -> Option<reqwest::NoProxy> {
    reqwest::NoProxy::from_string("127.0.0.1,localhost,::1,[::1]")
}

/// Methods scripts may request by default.
const DEFAULT_METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

// ---------------------------------------------------------------------------
// Plain-Rust core (no rhai types) — usable from hosts / background threads.
// ---------------------------------------------------------------------------

/// What scripts may talk to, and how much they may fetch.
///
/// All fields are public and `Default` gives a permissive-but-bounded policy
/// (any host, standard methods, 30s timeout, 5 redirects, 4 MiB responses).
///
/// Host patterns are globs matched against the **URL host** (case
/// insensitively): `*` matches any run of characters, `?` a single one. e.g.
/// `api.example.com`, `*.example.com`, `localhost`, `127.0.0.1`, `*`.
/// Strict glob semantics: `*.example.com` matches `api.example.com` (and
/// deeper subdomains) but **not** the bare `example.com` — list both if you
/// want the apex domain covered.
#[derive(Debug, Clone)]
pub struct HttpxPolicy {
    /// Allowed hosts (glob). **Empty = allow every host.**
    pub allowed_hosts: Vec<String>,
    /// Blocked hosts (glob), checked first and winning over `allowed_hosts`.
    pub blocked_hosts: Vec<String>,
    /// HTTP methods scripts may request (upper-case, exact match).
    pub allowed_methods: Vec<String>,
    /// Whole-request timeout (also the ceiling for per-request overrides,
    /// which are clamped down to it).
    pub timeout: Duration,
    /// TCP connect timeout.
    pub connect_timeout: Duration,
    /// Maximum response body size accepted, in bytes.
    pub max_response_bytes: usize,
    /// Maximum number of redirects followed.
    pub max_redirects: usize,
    /// Minimum interval between consecutive requests through one package
    /// (global politeness pacing; sleeps the caller). `0` = off.
    pub min_interval_ms: u64,
    /// Explicit outbound proxy URL (`http://host:port`). `None` = direct.
    /// Loopback hosts (`127.0.0.1`, `localhost`, `::1`) always bypass the
    /// proxy — local dev servers must never be routed through it.
    pub proxy_url: Option<String>,
}

impl Default for HttpxPolicy {
    fn default() -> Self {
        Self {
            allowed_hosts: Vec::new(),
            blocked_hosts: Vec::new(),
            allowed_methods: DEFAULT_METHODS.iter().map(|s| s.to_string()).collect(),
            timeout: DEFAULT_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            min_interval_ms: 0,
            proxy_url: None,
        }
    }
}

impl HttpxPolicy {
    /// Restrict requests to the given hosts (glob patterns).
    #[must_use]
    pub fn with_allowed_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_hosts = hosts.into_iter().map(Into::into).collect();
        self
    }

    /// Forbid the given hosts (glob patterns) even if also allow-listed.
    #[must_use]
    pub fn with_blocked_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.blocked_hosts = hosts.into_iter().map(Into::into).collect();
        self
    }

    /// Cap the response body size.
    #[must_use]
    pub fn with_max_response_bytes(mut self, bytes: usize) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    /// Set the whole-request timeout (and per-request override ceiling).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Space consecutive requests at least `ms` apart (global pacing for
    /// politeness against rate-limited origins; sleeps the caller).
    #[must_use]
    pub fn with_min_interval_ms(mut self, ms: u64) -> Self {
        self.min_interval_ms = ms;
        self
    }

    /// Route requests through an explicit proxy (`http://host:port`).
    /// Loopback hosts bypass it automatically (see [`HttpxPolicy::proxy_url`]).
    #[must_use]
    pub fn with_proxy_url(mut self, url: impl Into<String>) -> Self {
        self.proxy_url = Some(url.into());
        self
    }

    fn host_allowed(&self, host: &str) -> Result<(), String> {
        let host = host.to_ascii_lowercase();
        for pat in &self.blocked_hosts {
            if glob_match(pat.to_ascii_lowercase().as_bytes(), host.as_bytes()) {
                return Err(format!("host '{host}' is blocked by policy"));
            }
        }
        if !self.allowed_hosts.is_empty()
            && !self
                .allowed_hosts
                .iter()
                .any(|pat| glob_match(pat.to_ascii_lowercase().as_bytes(), host.as_bytes()))
        {
            return Err(format!(
                "host '{host}' is not in the policy allowlist (allowed: {})",
                self.allowed_hosts.join(", ")
            ));
        }
        Ok(())
    }

    fn method_allowed(&self, method: &str) -> Result<(), String> {
        if self
            .allowed_methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(method))
        {
            Ok(())
        } else {
            Err(format!(
                "method '{method}' is not allowed by policy (allowed: {})",
                self.allowed_methods.join(", ")
            ))
        }
    }
}

/// A single outbound request (plain Rust, rhai-free).
#[derive(Debug, Clone)]
pub struct HttpxRequest {
    /// HTTP method, e.g. `"GET"` / `"POST"`.
    pub method: String,
    /// Absolute URL.
    pub url: String,
    /// Request headers.
    pub headers: Vec<(String, String)>,
    /// Request body, if any.
    pub body: Option<String>,
    /// Whole-request timeout; `None` = policy timeout. Clamped to at most
    /// the policy timeout.
    pub timeout: Option<Duration>,
}

impl HttpxRequest {
    /// A GET with defaults.
    #[must_use]
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: "GET".into(),
            url: url.into(),
            headers: Vec::new(),
            body: None,
            timeout: None,
        }
    }

    /// A POST with a body.
    #[must_use]
    pub fn post(url: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            method: "POST".into(),
            url: url.into(),
            headers: Vec::new(),
            body: Some(body.into()),
            timeout: None,
        }
    }

    /// Set a request header.
    #[must_use]
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

/// A completed HTTP exchange (plain Rust, rhai-free).
#[derive(Debug, Clone)]
pub struct HttpxResponse {
    /// HTTP status code.
    pub status: u16,
    /// HTTP reason phrase (may be empty).
    pub status_text: String,
    /// Final URL after redirects.
    pub url: String,
    /// Response headers in arrival order (repeated names kept).
    pub headers: Vec<(String, String)>,
    /// Response body (UTF-8, lossy). For binary payloads prefer
    /// [`HttpxResponse::body_bytes`] — lossy conversion corrupts them.
    pub body: String,
    /// Response body, exact bytes. Binary-safe twin of [`Self::body`].
    pub body_bytes: Vec<u8>,
}

impl HttpxResponse {
    /// `true` when the status is 2xx.
    #[must_use]
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// First value of the named (case-insensitive) response header.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Failure of a policy-guarded request (plain Rust).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpxError {
    /// Malformed method / URL / headers.
    Bad(String),
    /// Denied by [`HttpxPolicy`] (host, method, timeout above ceiling).
    Policy(String),
    /// Transport-level failure (DNS, connect, timeout, TLS, non-UTF-8 header).
    Network(String),
    /// Response body exceeded [`HttpxPolicy::max_response_bytes`].
    TooLarge { limit: usize },
}

impl fmt::Display for HttpxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bad(m) => write!(f, "httpx: bad request: {m}"),
            Self::Policy(m) => write!(f, "httpx: {m}"),
            Self::Network(m) => write!(f, "httpx: request failed: {m}"),
            Self::TooLarge { limit } => {
                write!(f, "httpx: response exceeds policy limit of {limit} bytes")
            }
        }
    }
}

impl std::error::Error for HttpxError {}

/// Classic iterative wildcard match: `*` = any run, `?` = any single byte.
fn glob_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star, mut after_star) = (None::<usize>, 0usize);
    while t < text.len() {
        if p < pat.len() && (pat[p] == b'?' || pat[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pat.len() && pat[p] == b'*' {
            star = Some(p);
            after_star = t;
            p += 1;
        } else if let Some(s) = star {
            p = s + 1;
            after_star += 1;
            t = after_star;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == b'*' {
        p += 1;
    }
    p == pat.len()
}

// ---------------------------------------------------------------------------
// Request execution — shared by the plain API and the rhai package.
// ---------------------------------------------------------------------------

fn exec_request(
    policy: &HttpxPolicy,
    client: &reqwest::blocking::Client,
    req: &HttpxRequest,
) -> Result<HttpxResponse, HttpxError> {
    let parsed = reqwest::Url::parse(&req.url)
        .map_err(|e| HttpxError::Bad(format!("{:?}: {e}", req.url)))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| HttpxError::Bad(format!("{:?}: no host", req.url)))?;

    policy.host_allowed(host).map_err(HttpxError::Policy)?;
    policy
        .method_allowed(&req.method)
        .map_err(HttpxError::Policy)?;

    let method = reqwest::Method::from_bytes(req.method.to_ascii_uppercase().as_bytes())
        .map_err(|e| HttpxError::Bad(format!("invalid method {:?}: {e}", req.method)))?;
    let mut out = client.request(method, parsed);

    // Per-request timeout may only shorten the policy timeout.
    out = out.timeout(req.timeout.unwrap_or(policy.timeout).min(policy.timeout));

    for (k, v) in &req.headers {
        out = out.header(k, v);
    }
    if let Some(body) = &req.body {
        out = out.body(body.clone());
    }

    let resp = out.send().map_err(|e| {
        if e.is_timeout() {
            HttpxError::Network(format!(
                "timeout after {:?}",
                policy.timeout.min(req.timeout.unwrap_or(policy.timeout))
            ))
        } else {
            HttpxError::Network(e.to_string())
        }
    })?;

    let status = resp.status();
    let status_text = status.canonical_reason().unwrap_or("").to_string();
    let url = resp.url().to_string();
    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(name, value)| {
            let v = value
                .to_str()
                .map_err(|_| {
                    HttpxError::Network(format!("response header '{name}' is not valid UTF-8"))
                })?
                .to_string();
            Ok((name.as_str().to_string(), v))
        })
        .collect::<Result<_, HttpxError>>()?;

    let body_bytes = read_capped(resp, policy.max_response_bytes)?;
    let body = String::from_utf8_lossy(&body_bytes).into_owned();

    Ok(HttpxResponse {
        status: status.as_u16(),
        status_text,
        url,
        headers,
        body,
        body_bytes,
    })
}

/// Stream the body into bytes, aborting once the policy cap is exceeded.
fn read_capped(mut resp: reqwest::blocking::Response, cap: usize) -> Result<Vec<u8>, HttpxError> {
    if let Some(len) = resp.content_length()
        && len > cap as u64
    {
        return Err(HttpxError::TooLarge { limit: cap });
    }
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let n = resp
            .read(&mut chunk)
            .map_err(|e| HttpxError::Network(e.to_string()))?;
        if n == 0 {
            break;
        }
        if buf.len() + n > cap {
            return Err(HttpxError::TooLarge { limit: cap });
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

// ---------------------------------------------------------------------------
// rhai package adapter.
// ---------------------------------------------------------------------------

// `HttpxError` 的 Display 自带 `httpx:` 前缀，这里不再加（否则脚本看到 `httpx: httpx:`）。
fn httpx_err(msg: impl fmt::Display) -> Box<EvalAltResult> {
    Box::new(EvalAltResult::ErrorRuntime(
        format!("{msg}").into(),
        Position::NONE,
    ))
}

/// Convert a plain response into the script-facing object map.
fn response_to_map(resp: HttpxResponse) -> Map {
    use base64::Engine as _;
    let mut header_map = Map::new();
    for (k, v) in &resp.headers {
        let joined = match header_map
            .get(k.as_str())
            .and_then(|d| d.clone().into_string().ok())
        {
            Some(prev) if prev.is_empty() => v.clone(),
            Some(prev) => format!("{prev}, {v}"),
            None => v.clone(),
        };
        header_map.insert(k.clone().into(), Dynamic::from(joined));
    }

    let mut out = Map::new();
    out.insert("ok".into(), Dynamic::from(resp.ok()));
    out.insert("status".into(), Dynamic::from(resp.status as rhai::INT));
    out.insert("status_text".into(), Dynamic::from(resp.status_text));
    out.insert("url".into(), Dynamic::from(resp.url));
    out.insert("headers".into(), header_map.into());
    out.insert("body".into(), Dynamic::from(resp.body));
    out.insert(
        "body_b64".into(),
        Dynamic::from(base64::engine::general_purpose::STANDARD.encode(&resp.body_bytes)),
    );
    out
}

/// rhai [`Package`] exposing the policy-guarded HTTP API.
///
/// Clone the package freely (the policy and the pooled client are shared).
/// Every [`Engine`](rhai::Engine) this package is registered into evaluates
/// under the same policy; build one package per policy if scripts differ.
#[derive(Clone)]
pub struct HttpxPackage {
    policy: Arc<HttpxPolicy>,
    client: Arc<reqwest::blocking::Client>,
    /// Last request instant (global `min_interval_ms` pacing state,
    /// shared across all clones of this package).
    last_request: Arc<Mutex<Option<Instant>>>,
}

impl Default for HttpxPackage {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpxPackage {
    /// A package under the default policy (any host, bounded timeouts/sizes).
    #[must_use]
    pub fn new() -> Self {
        Self::with_policy(HttpxPolicy::default())
    }

    /// A package under a custom policy. The client (connection pool,
    /// connect timeout, redirect cap) is built from the policy here.
    ///
    /// # Panics
    ///
    /// Panics if the TLS backend cannot be initialized (same as
    /// `reqwest::blocking::ClientBuilder::build`).
    #[must_use]
    pub fn with_policy(policy: HttpxPolicy) -> Self {
        let mut builder = reqwest::blocking::Client::builder()
            .connect_timeout(policy.connect_timeout)
            .redirect(reqwest::redirect::Policy::limited(policy.max_redirects));
        if let Some(url) = &policy.proxy_url {
            let proxy = reqwest::Proxy::all(url)
                .expect("rhai-httpx: invalid proxy URL")
                .no_proxy(no_proxy_loopback());
            builder = builder.proxy(proxy);
        }
        let client = builder
            .build()
            .expect("rhai-httpx: failed to build HTTP client");
        Self {
            policy: Arc::new(policy),
            client: Arc::new(client),
            last_request: Arc::new(Mutex::new(None)),
        }
    }

    /// The policy this package enforces.
    #[must_use]
    pub fn policy(&self) -> &HttpxPolicy {
        &self.policy
    }

    /// Run one request under the policy (plain Rust, no rhai involved).
    /// Intended for host-side background threads / task runners.
    ///
    /// # Errors
    ///
    /// Returns [`HttpxError`] on policy denial or transport failure. HTTP
    /// 4xx/5xx statuses are a normal [`HttpxResponse`], not an error.
    pub fn send(&self, req: &HttpxRequest) -> Result<HttpxResponse, HttpxError> {
        self.pace();
        exec_request(&self.policy, &self.client, req)
    }

    /// Global pacing: sleep until at least `min_interval_ms` since the
    /// previous request through this package (any clone shares the state).
    fn pace(&self) {
        if self.policy.min_interval_ms == 0 {
            return;
        }
        let min = Duration::from_millis(self.policy.min_interval_ms);
        let mut last = self.last_request.lock().unwrap();
        if let Some(t) = *last {
            let elapsed = t.elapsed();
            if elapsed < min {
                std::thread::sleep(min - elapsed);
            }
        }
        *last = Some(Instant::now());
    }
}

impl Package for HttpxPackage {
    fn init(_module: &mut Module) {
        // All state is per-instance (the policy), so functions are
        // registered in `as_shared_module` where `self` is available.
    }

    fn as_shared_module(&self) -> Shared<Module> {
        let mut m = Module::new();
        register_http_fns(self, &mut m);
        m.into()
    }
}

/// Register all script functions into `module`, capturing clones of the
/// package in each closure.
fn register_http_fns(pkg: &HttpxPackage, m: &mut Module) {
    fn fallible(r: Result<HttpxResponse, HttpxError>) -> Result<Map, Box<EvalAltResult>> {
        r.map(response_to_map).map_err(httpx_err)
    }

    // `$pkg` is caller-supplied so the call site binds it to the cloned
    // package inside the closure — macro hygiene would otherwise resolve a
    // bare `pkg` in `$call` to the outer `&HttpxPackage` parameter.
    macro_rules! reg {
        ($name:expr, |$pkg:ident| $($arg:ident : $ty:ty),* => $call:expr) => {{
            let captured = pkg.clone();
            FuncRegistration::new($name)
                .in_global_namespace()
                .with_purity(false) // performs I/O — never constant-fold
                .with_volatility(true) // non-deterministic
                .set_into_module(m, move |$($arg: $ty),*| {
                    let $pkg: &HttpxPackage = &captured;
                    fallible($call)
                });
        }};
    }

    // http_get(url) / http_get(url, headers)
    reg!("http_get", |pkg| url: &str => {
        pkg.send(&HttpxRequest::get(url))
    });
    reg!("http_get", |pkg| url: &str, headers: Map => {
        pkg.send(&map_headers(HttpxRequest::get(url), &headers))
    });

    // http_post(url, body) / http_post(url, body, headers)
    reg!("http_post", |pkg| url: &str, body: &str => {
        pkg.send(&HttpxRequest::post(url, body))
    });
    reg!("http_post", |pkg| url: &str, body: &str, headers: Map => {
        pkg.send(&map_headers(HttpxRequest::post(url, body), &headers))
    });

    // http_post_json(url, body) / http_post_json(url, body, headers)
    reg!("http_post_json", |pkg| url: &str, body: &str => {
        pkg.send(&HttpxRequest::post(url, body).header("Content-Type", "application/json"))
    });
    reg!("http_post_json", |pkg| url: &str, body: &str, extra: Map => {
        let mut req = HttpxRequest::post(url, body);
        if !map_has_header(&extra, "Content-Type") {
            req = req.header("Content-Type", "application/json");
        }
        pkg.send(&map_headers(req, &extra))
    });

    // http_request({ method, url, headers?, body?, timeout_secs? })
    reg!("http_request", |pkg| opts: Map => request_from_opts(pkg, &opts));
}

/// Build a request from the `http_request(opts)` script map and send it.
fn request_from_opts(pkg: &HttpxPackage, opts: &Map) -> Result<HttpxResponse, HttpxError> {
    let get_s =
        |k: &str| -> Option<String> { opts.get(k).and_then(|d| d.clone().into_string().ok()) };
    let method = get_s("method")
        .ok_or_else(|| HttpxError::Bad("opts map needs a 'method' string".into()))?;
    let url =
        get_s("url").ok_or_else(|| HttpxError::Bad("opts map needs a 'url' string".into()))?;
    let mut req = HttpxRequest {
        method,
        url,
        ..HttpxRequest::get("")
    };
    if let Some(body) = get_s("body") {
        req.body = Some(body);
    }
    if let Some(secs) = opts
        .get("timeout_secs")
        .and_then(|d| d.clone().try_cast::<rhai::INT>())
        && secs > 0
    {
        req.timeout = Some(Duration::from_secs(secs as u64));
    }
    if let Some(headers) = opts
        .get("headers")
        .and_then(|d| d.clone().try_cast::<Map>())
    {
        for (k, v) in &headers {
            let Ok(v) = v.clone().into_string() else {
                return Err(HttpxError::Bad(
                    "headers must be string name → string value".into(),
                ));
            };
            req.headers.push((k.to_string(), v));
        }
    }
    pkg.send(&req)
}

/// Apply a script header map onto a request.
fn map_headers(mut req: HttpxRequest, headers: &Map) -> HttpxRequest {
    // Keys of a rhai map are always strings (SmartString).
    for (k, v) in headers {
        if let Ok(v) = v.clone().into_string() {
            req.headers.push((k.to_string(), v));
        }
    }
    req
}

fn map_has_header(headers: &Map, name: &str) -> bool {
    headers.keys().any(|k| k.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matches_hosts() {
        let yes = [
            ("*", "anything.example.com"),
            ("example.com", "example.com"),
            ("*.example.com", "api.example.com"),
            ("*.example.com", "a.b.example.com"),
            ("api-?.example.com", "api-1.example.com"),
            ("127.0.0.1", "127.0.0.1"),
        ];
        for (pat, host) in yes {
            assert!(
                glob_match(pat.as_bytes(), host.as_bytes()),
                "{pat} ~ {host}"
            );
        }
        // Strict glob: no bare-domain match, no suffix tricks.
        let no = [
            ("example.com", "evil-example.com"),
            ("*.example.com", "example.com"),
            ("*.example.com", "example.com.evil.io"),
        ];
        for (pat, host) in no {
            assert!(
                !glob_match(pat.as_bytes(), host.as_bytes()),
                "{pat} !~ {host}"
            );
        }
    }

    #[test]
    fn policy_blocks_then_allows() {
        let policy = HttpxPolicy::default()
            .with_allowed_hosts(["*.example.com"])
            .with_blocked_hosts(["secret.example.com"]);
        assert!(policy.host_allowed("api.example.com").is_ok());
        assert!(policy.host_allowed("SECRET.example.com").is_err());
        assert!(policy.host_allowed("evil.com").is_err());

        let open = HttpxPolicy::default();
        assert!(open.host_allowed("anything.com").is_ok());
    }

    #[test]
    fn response_map_carries_binary_b64() {
        let resp = HttpxResponse {
            status: 200,
            status_text: "OK".into(),
            url: "https://x.test/png".into(),
            headers: vec![("content-type".into(), "image/png".into())],
            // 故意放非 UTF-8 字节：body 是 lossy 的，body_b64 必须无损
            body_bytes: vec![0x89, b'P', b'N', b'G', 0xFF, 0x00, 0x0D],
            body: String::from_utf8_lossy(&[0x89, b'P', b'N', b'G', 0xFF, 0x00, 0x0D]).into_owned(),
        };
        let map = response_to_map(resp);
        let b64 = map.get("body_b64").unwrap().clone().into_string().unwrap();
        use base64::Engine as _;
        let round = base64::engine::general_purpose::STANDARD
            .decode(&b64)
            .unwrap();
        assert_eq!(round, vec![0x89, b'P', b'N', b'G', 0xFF, 0x00, 0x0D]);
    }

    #[test]
    fn pacing_spaces_requests() {
        let pkg = HttpxPackage::with_policy(HttpxPolicy::default().with_min_interval_ms(150));
        let t0 = std::time::Instant::now();
        pkg.pace();
        pkg.pace(); // 必须睡到距上次 ≥150ms
        assert!(t0.elapsed() >= std::time::Duration::from_millis(150));
        // min_interval=0 的默认包不睡
        let fast = HttpxPackage::new();
        let t1 = std::time::Instant::now();
        fast.pace();
        fast.pace();
        assert!(t1.elapsed() < std::time::Duration::from_millis(150));
    }

    #[test]
    fn script_error_carries_single_prefix() {
        use rhai::packages::Package;
        let mut engine = rhai::Engine::new();
        let policy = HttpxPolicy::default().with_allowed_hosts(["api.example.com"]);
        HttpxPackage::with_policy(policy).register_into_engine(&mut engine);
        let err = engine
            .eval::<rhai::Map>(r#"http_get("http://10.255.255.1/")"#)
            .unwrap_err();
        let rhai::EvalAltResult::ErrorRuntime(msg, _) = &*err else {
            panic!("应为运行时错误：{err}");
        };
        let msg = msg.to_string();
        assert!(msg.starts_with("httpx: host '10.255.255.1'"), "{msg}");
    }
}
