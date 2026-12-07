//! Serverless overlay transport powered by Arti (`arti-client` 0.49.0),
//! v3 Onion Services, Pluggable Transports (`lyrebird`), and upstream HTTP CONNECT proxies.
//!
//! Strictly enforces:
//! - Zero clearnet fallbacks (only validated v3 `.onion` peer endpoints are permitted).
//! - No plaintext DNS leaks for peer lookups.
//! - Redacted `Debug` output so `.onion` handles and proxy credentials never appear in logs.

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    path::{Path, PathBuf},
    str::FromStr,
    sync::{
        Arc, LazyLock, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use arti_client::{
    BootstrapBehavior, DormantMode, TorClient, TorClientConfig,
    config::{BridgeConfigBuilder, CfgPath, TorClientConfigBuilder, pt::TransportConfigBuilder},
    status::BlockageKind,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STD};
use futures::StreamExt;
use safelog::DisplayRedacted;
use secrecy::{ExposeSecret, SecretString};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, RwLock, Semaphore, mpsc, oneshot},
    task::JoinHandle,
};
use tor_cell::relaycell::msg::Connected;
use tor_chanmgr::ProxyProtocol;
use tor_config::BoolOrAuto;
use tor_hscrypto::pk::{HsIdKey, HsIdKeypair};
use tor_hsservice::{
    RunningOnionService,
    config::OnionServiceConfigBuilder,
    handle_rend_requests,
    status::{Problem, State},
};
use tor_llcrypto::pk::ed25519::{ExpandedKeypair, Keypair as TorEd25519Keypair};
use tor_rtcompat::PreferredRuntime;
use url::Url;
use zeroize::Zeroize;

use crate::{
    crypto::FRAME_BLOCK_SIZE,
    error::{Result, SubrosaError},
    storage::current_unix_ts,
};

/// Virtual port exposed by every Subrosa v3 Onion Service listener.
pub const SUBROSA_VIRTUAL_PORT: u16 = 8443;

/// Maximum accepted wire payload size per frame (1 MiB, 256 x 4-KB blocks).
pub const MAX_WIRE_FRAME_BYTES: usize = 1_048_576;

/// Maximum inbound streams read and processed at the same time per listener.
///
/// Each stream may buffer up to [`MAX_WIRE_FRAME_BYTES`] and costs an ML-KEM decapsulation, so
/// unbounded concurrency would let anyone who knows an endpoint exhaust memory and CPU.
/// Further streams wait for a free slot.
pub const MAX_CONCURRENT_INBOUND_STREAMS: usize = 32;

const CONNECT_AND_WRITE_TIMEOUT: Duration = Duration::from_secs(60);
const ACK_BYTE: u8 = 0x01;
const BUNDLE_REPLY_BYTE: u8 = 0x02;

/// Validated v3 `.onion` endpoint handle (redacted in `Debug`).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct EndpointHandle(String);

impl EndpointHandle {
    /// Parses and strictly validates a 56-character base32 v3 `.onion` address.
    ///
    /// Rejects clearnet hostnames, IP literals, ports, URLs, and v2 addresses.
    ///
    /// # Errors
    /// Returns [`SubrosaError::InvalidEndpoint`] if the address is not a valid v3 `.onion`.
    pub fn parse(raw: &str) -> Result<Self> {
        let normalized = raw.trim().to_ascii_lowercase();
        let Some(stem) = normalized.strip_suffix(".onion") else {
            return Err(SubrosaError::InvalidEndpoint);
        };
        if stem.len() != 56 {
            return Err(SubrosaError::InvalidEndpoint);
        }
        if !stem
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
        {
            return Err(SubrosaError::InvalidEndpoint);
        }
        Ok(Self(normalized))
    }

    /// Returns the canonical lowercase `<56-char>.onion` hostname for Arti dial/storage.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for EndpointHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EndpointHandle([REDACTED])")
    }
}

/// User-selectable outer transport mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    /// Direct connection to Tor relays (optionally via HTTP CONNECT proxy).
    Direct,
    /// `WebTunnel` bridge via `lyrebird` (HTTPS-like obfuscation for strict DPI firewalls).
    BridgeWebTunnel,
    /// obfs4 bridge via `lyrebird`.
    BridgeObfs4,
    /// Snowflake bridge via `lyrebird`.
    BridgeSnowflake,
}

impl TransportMode {
    /// Database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::BridgeWebTunnel => "bridge_webtunnel",
            Self::BridgeObfs4 => "bridge_obfs4",
            Self::BridgeSnowflake => "bridge_snowflake",
        }
    }

    /// Parses a persisted transport mode string.
    ///
    /// # Errors
    /// Returns [`SubrosaError::BridgeConfig`] if unknown.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "direct" => Ok(Self::Direct),
            "bridge_webtunnel" => Ok(Self::BridgeWebTunnel),
            "bridge_obfs4" => Ok(Self::BridgeObfs4),
            "bridge_snowflake" => Ok(Self::BridgeSnowflake),
            _ => Err(SubrosaError::BridgeConfig("unknown transport mode")),
        }
    }

    /// Pluggable transport protocol keyword expected by `lyrebird` and Arti.
    #[must_use]
    pub const fn pt_protocol_name(self) -> Option<&'static str> {
        match self {
            Self::Direct => None,
            Self::BridgeWebTunnel => Some("webtunnel"),
            Self::BridgeObfs4 => Some("obfs4"),
            Self::BridgeSnowflake => Some("snowflake"),
        }
    }
}

/// Upstream corporate HTTP CONNECT proxy configuration (RFC 7231 + RFC 7617 Basic auth).
#[derive(Clone)]
pub struct ProxyConfig {
    /// Proxy URI scheme (`"http"`).
    pub scheme: String,
    /// Corporate proxy IP address or local proxy hostname.
    pub host: String,
    /// Proxy port (`1..=65535`).
    pub port: u16,
    /// Optional Basic auth username.
    pub username: Option<String>,
    /// Optional Basic auth password (`SecretString`, redacted in `Debug`).
    pub password: Option<SecretString>,
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username.as_ref().map(|_| "[REDACTED]"))
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Complete network configuration passed to Arti.
#[derive(Debug, Clone)]
pub struct NetworkConfig {
    /// Direct vs. bridge pluggable transport mode.
    pub mode: TransportMode,
    /// Bridge lines (required when `mode != TransportMode::Direct`).
    pub bridge_lines: Vec<String>,
    /// Path to `lyrebird` PT executable (required when `mode != TransportMode::Direct`).
    pub pt_binary_path: Option<PathBuf>,
    /// Optional upstream HTTP CONNECT proxy.
    pub proxy: Option<ProxyConfig>,
}

/// Eingebaute Brücken aus Tors Moat-Dienst, aktualisiert über `scripts/update_builtin_bridges.sh`.
static BUILTIN_BRIDGES: LazyLock<HashMap<String, Vec<String>>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../assets/builtin_bridges.json")).unwrap_or_default()
});

/// Eingebaute Brücken-Zeilen für Snowflake und obfs4. `WebTunnel` hat keine eingebauten Brücken.
#[must_use]
pub fn builtin_bridge_lines(mode: TransportMode) -> &'static [String] {
    mode.pt_protocol_name()
        .filter(|name| *name != "webtunnel")
        .and_then(|name| BUILTIN_BRIDGES.get(name))
        .map_or(&[], Vec::as_slice)
}

/// Nächster Ausweich-Modus, wenn die Verbindung über `current` blockiert ist.
#[must_use]
pub const fn next_fallback_mode(current: TransportMode) -> Option<TransportMode> {
    match current {
        TransportMode::Direct => Some(TransportMode::BridgeSnowflake),
        TransportMode::BridgeSnowflake => Some(TransportMode::BridgeObfs4),
        TransportMode::BridgeObfs4 | TransportMode::BridgeWebTunnel => None,
    }
}

/// Verhalten, wenn Tor-Verbindungen blockiert sind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackPolicy {
    /// Nie wechseln.
    Off,
    /// Den Wechsel anbieten, aber erst nach Bestätigung ausführen.
    Ask,
    /// Selbständig auf eingebaute Brücken wechseln.
    Auto,
}

impl FallbackPolicy {
    /// Datenbank-Darstellung.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Ask => "ask",
            Self::Auto => "auto",
        }
    }

    /// Liest die Datenbank-Darstellung.
    ///
    /// # Errors
    /// Unbekannte Werte werden abgewiesen.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "off" => Ok(Self::Off),
            "ask" => Ok(Self::Ask),
            "auto" => Ok(Self::Auto),
            _ => Err(SubrosaError::BridgeConfig("unknown fallback policy")),
        }
    }
}

impl NetworkConfig {
    /// Eigene Brücken-Zeilen oder, wenn keine eingetragen sind, die eingebauten.
    #[must_use]
    pub fn effective_bridge_lines(&self) -> &[String] {
        if self.bridge_lines.is_empty() {
            builtin_bridge_lines(self.mode)
        } else {
            &self.bridge_lines
        }
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            mode: TransportMode::Direct,
            bridge_lines: Vec::new(),
            pt_binary_path: default_lyrebird_path(),
            proxy: None,
        }
    }
}

/// Returns the default pluggable transport executable path if present:
/// 1. Bundled inside macOS `.app` (`<exe>/../Resources/subrosa-pt`)
/// 2. Sibling `subrosa-pt` (`subrosa-pt.exe` on Windows) next to the executable
/// 3. Local developer install (`$HOME/.local/bin/lyrebird`)
#[must_use]
pub fn default_lyrebird_path() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        let bundled = exe_dir.join("../Resources/subrosa-pt");
        if bundled.is_file() {
            return Some(bundled);
        }
        let sibling = exe_dir
            .join("subrosa-pt")
            .with_extension(std::env::consts::EXE_EXTENSION);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|h| h.join(".local/bin/lyrebird"))
        .filter(|p| p.is_file())
}

/// Validates and parses a single bridge line ensuring it matches `expected_mode`.
///
/// # Errors
/// Returns [`SubrosaError::BridgeConfig`] if the line is empty, malformed, or does not use
/// the expected pluggable transport protocol.
pub fn parse_bridge_line(
    expected_mode: TransportMode,
    raw_line: &str,
) -> Result<BridgeConfigBuilder> {
    let Some(expected_pt) = expected_mode.pt_protocol_name() else {
        return Err(SubrosaError::BridgeConfig(
            "bridge lines are invalid in direct transport mode",
        ));
    };
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return Err(SubrosaError::BridgeConfig("empty bridge line"));
    }

    // Accept either "Bridge <pt> ..." or "<pt> ...".
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let pt_token = if tokens
        .first()
        .is_some_and(|t| t.eq_ignore_ascii_case("bridge"))
    {
        tokens.get(1).copied()
    } else {
        tokens.first().copied()
    };

    if !pt_token.is_some_and(|t| t.eq_ignore_ascii_case(expected_pt)) {
        return Err(SubrosaError::BridgeConfig(
            "bridge line transport does not match selected mode",
        ));
    }

    BridgeConfigBuilder::from_str(trimmed)
        .map_err(|_| SubrosaError::BridgeConfig("invalid bridge line syntax"))
}

/// Resolves and validates an upstream HTTP CONNECT proxy socket address.
///
/// Only the proxy's own host is resolved locally so Arti/PT can open the TCP hop to the
/// corporate proxy; remote `.onion` peer addresses are never resolved locally.
///
/// # Errors
/// Returns [`SubrosaError::ProxyConfig`] if parameters are invalid or unresolvable.
pub fn resolve_proxy_socket_addr(proxy: &ProxyConfig) -> Result<SocketAddr> {
    let scheme = proxy.scheme.trim().to_ascii_lowercase();
    if scheme != "http" {
        return Err(SubrosaError::ProxyConfig(
            "only 'http' CONNECT proxy scheme is supported; combine with WebTunnel for TLS obfuscation",
        ));
    }
    if proxy.port == 0 {
        return Err(SubrosaError::ProxyConfig("proxy port must be 1..=65535"));
    }
    let host = proxy.host.trim();
    if host.is_empty() {
        return Err(SubrosaError::ProxyConfig("proxy host must not be empty"));
    }
    if proxy.username.as_deref().is_none_or(str::is_empty) && proxy.password.is_some() {
        return Err(SubrosaError::ProxyConfig(
            "proxy password requires a non-empty username",
        ));
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(SocketAddr::new(ip, proxy.port))
    } else {
        (host, proxy.port)
            .to_socket_addrs()
            .map_err(|_| SubrosaError::ProxyConfig("unable to resolve proxy host"))?
            .next()
            .ok_or(SubrosaError::ProxyConfig("proxy host resolved no addresses"))
    }
}

/// Validates an upstream [`ProxyConfig`] and builds Arti's [`ProxyProtocol::HttpConnect`].
///
/// # Errors
/// Returns [`SubrosaError::ProxyConfig`] if parameters are invalid or unresolvable.
pub fn build_proxy_protocol(proxy: &ProxyConfig) -> Result<ProxyProtocol> {
    let socket_addr = resolve_proxy_socket_addr(proxy)?;

    let host_part = match socket_addr.ip() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };

    let mut url = Url::parse(&format!("http://{host_part}:{}", socket_addr.port()))
        .map_err(|_| SubrosaError::ProxyConfig("invalid proxy socket address"))?;

    if let Some(ref user) = proxy.username
        && !user.is_empty()
    {
        url.set_username(user)
            .map_err(|()| SubrosaError::ProxyConfig("invalid proxy username"))?;
        if let Some(ref pass) = proxy.password {
            url.set_password(Some(pass.expose_secret()))
                .map_err(|()| SubrosaError::ProxyConfig("invalid proxy password"))?;
        }
    }

    let mut uri_str = url.to_string();
    let parsed = ProxyProtocol::from_str(&uri_str)
        .map_err(|_| SubrosaError::ProxyConfig("failed to parse proxy protocol URI"));
    uri_str.zeroize();
    parsed
}

/// Starts a loopback-only HTTP CONNECT Basic-Auth adapter in front of an authenticated
/// corporate HTTP CONNECT proxy.
///
/// Workaround for an upstream `tor-chanmgr 0.49.0` bug where `build_http_connect_request`
/// formats `safelog::Sensitive<String>` with `.as_ref()` instead of `.as_inner()`, causing
/// `Basic [scrubbed]:[scrubbed]` on the wire whenever `safelog` redaction is enabled.
///
/// # Errors
/// Returns [`SubrosaError::ProxyConfig`] or [`SubrosaError::Io`] if binding or proxy validation fails.
pub async fn start_loopback_http_auth_adapter(
    upstream_proxy: &ProxyConfig,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let _ = build_proxy_protocol(upstream_proxy)?;
    let upstream_addr = resolve_proxy_socket_addr(upstream_proxy)?;
    let user = upstream_proxy
        .username
        .as_deref()
        .filter(|u| !u.is_empty())
        .ok_or(SubrosaError::ProxyConfig(
            "loopback auth adapter requires non-empty proxy username",
        ))?;
    let pass = upstream_proxy
        .password
        .as_ref()
        .map_or("", |s| s.expose_secret());
    let mut raw_creds = format!("{user}:{pass}");
    let encoded_creds = BASE64_STD.encode(raw_creds.as_bytes());
    raw_creds.zeroize();
    let auth_header = Arc::new(SecretString::from(format!("Basic {encoded_creds}")));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_addr = listener.local_addr()?;

    let handle = tokio::spawn(async move {
        while let Ok((mut local_stream, _)) = listener.accept().await {
            let auth = Arc::clone(&auth_header);
            tokio::spawn(async move {
                let _ = forward_connect_with_auth(&mut local_stream, upstream_addr, &auth).await;
            });
        }
    });

    Ok((local_addr, handle))
}

async fn read_http_headers_exact(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof before end of http headers",
            ));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
        if buf.len() > 16_384 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "http headers exceed 16 KB",
            ));
        }
    }
}

async fn forward_connect_with_auth(
    local_stream: &mut TcpStream,
    upstream_addr: SocketAddr,
    auth_header: &SecretString,
) -> std::io::Result<()> {
    let req_bytes =
        tokio::time::timeout(Duration::from_secs(10), read_http_headers_exact(local_stream))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "local read timeout"))??;

    let req_str = String::from_utf8_lossy(&req_bytes);
    let request_line = req_str.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if !method.eq_ignore_ascii_case("CONNECT") || target.is_empty() {
        local_stream
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await?;
        local_stream.flush().await?;
        return Ok(());
    }

    let mut upstream_stream =
        tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(upstream_addr))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream proxy timeout")
            })??;

    let mut outbound_req = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: {}\r\n\r\n",
        auth_header.expose_secret()
    );
    let write_res = upstream_stream.write_all(outbound_req.as_bytes()).await;
    outbound_req.zeroize();
    write_res?;
    upstream_stream.flush().await?;

    let resp_bytes = tokio::time::timeout(
        Duration::from_secs(15),
        read_http_headers_exact(&mut upstream_stream),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "proxy response timeout"))??;

    local_stream.write_all(&resp_bytes).await?;
    local_stream.flush().await?;

    let status_ok = String::from_utf8_lossy(&resp_bytes)
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .is_some_and(|code| (200..300).contains(&code));

    if status_ok {
        let _ = tokio::io::copy_bidirectional(local_stream, &mut upstream_stream).await;
    }
    Ok(())
}

/// Builds a strictly onion-capable, clearnet-isolated [`TorClientConfig`].
///
/// # Errors
/// Returns [`SubrosaError::BridgeConfig`], [`SubrosaError::ProxyConfig`], or [`SubrosaError::Transport`]
/// if configuration validation fails.
pub fn build_arti_config(
    state_dir: &Path,
    cache_dir: &Path,
    cfg: &NetworkConfig,
) -> Result<TorClientConfig> {
    let mut builder = TorClientConfigBuilder::from_directories(state_dir, cache_dir);
    builder.address_filter().allow_onion_addrs(true);
    // Onion service keys live only in memory. The identity key is derived from the encrypted
    // profile on every start, so a plaintext copy on disk would only help a forensic examiner.
    builder
        .storage()
        .keystore()
        .primary()
        .kind(tor_config::ExplicitOrAuto::Explicit(
            tor_keymgr::config::ArtiKeystoreKind::Ephemeral,
        ));
    // Tune cellular / CGNAT tolerances: allow 30s for 6-hop rendezvous streams and retry
    // HSDir/intro recovery every 45s instead of Arti's 15-minute backoff after cell handoffs.
    builder
        .stream_timeouts()
        .connect_timeout(Duration::from_secs(30));
    builder
        .circuit_timing()
        .request_timeout(Duration::from_secs(60))
        .hs_desc_fetch_attempts(8)
        .hs_intro_rend_attempts(8)
        .hs_dir_requery_interval(Duration::from_secs(45));

    if let Some(ref proxy_cfg) = cfg.proxy {
        let proto = build_proxy_protocol(proxy_cfg)?;
        builder.channel().outbound_proxy(Some(proto));
    }

    if let Some(pt_name) = cfg.mode.pt_protocol_name() {
        if cfg.effective_bridge_lines().is_empty() {
            return Err(SubrosaError::BridgeConfig(
                "at least one bridge line is required for bridge transport mode",
            ));
        }
        let pt_path = cfg.pt_binary_path.as_ref().ok_or(SubrosaError::BridgeConfig(
            "pluggable transport binary path (lyrebird) is required for bridge mode",
        ))?;
        if !pt_path.is_file() {
            return Err(SubrosaError::BridgeConfig(
                "configured pluggable transport binary does not exist",
            ));
        }

        builder
            .bridges()
            .enabled(BoolOrAuto::Explicit(true));
        for line in cfg.effective_bridge_lines() {
            let bridge = parse_bridge_line(cfg.mode, line)?;
            builder.bridges().bridges().push(bridge);
        }

        let parsed_pt = pt_name
            .parse()
            .map_err(|_| SubrosaError::BridgeConfig("invalid PT protocol name"))?;
        let mut transport = TransportConfigBuilder::default();
        transport
            .protocols(vec![parsed_pt])
            .path(CfgPath::new_literal(pt_path))
            .run_on_startup(true);
        builder.bridges().transports().push(transport);
    }

    builder
        .build()
        .map_err(|e| SubrosaError::Transport(format!("tor config build failed: {e}")))
}

/// Explicit 3-stage reachability state for desktop Onion Service health reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachabilityState {
    /// Circuits / descriptor publication still in progress.
    Bootstrapping,
    /// Onion Service descriptor is published and reachable.
    Published,
    /// Reachability degraded or recovering after interruption.
    DegradedRetry,
}

impl ReachabilityState {
    /// Neutral string representation for FFI/UI.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrapping => "bootstrapping",
            Self::Published => "published",
            Self::DegradedRetry => "degraded_retry",
        }
    }
}

const MAX_TELEMETRY_EVENTS: usize = 16;

/// OpSec-safe live event emitted into the in-memory connection monitor ring buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryEvent {
    /// Unix timestamp in seconds.
    pub timestamp_unix: i64,
    /// Category (`info`, `phase`, `tx`, `rx`, `warn`, `error`).
    pub kind: String,
    /// Neutral human-readable German message (never contains endpoints, keys, or content).
    pub message: String,
}

/// Live in-memory connection & circuit telemetry shared between Arti tasks and the FFI status API.
#[derive(Debug, Clone)]
pub struct ConnectionTelemetryState {
    /// Bootstrap progress percentage (`0..=100`).
    pub bootstrap_percent: u8,
    /// Neutral German phase description.
    pub bootstrap_phase: String,
    /// Optional blockage hint derived from Arti status (without raw node details).
    pub blocked_hint: Option<String>,
    /// Whether Arti currently has working connections into the Tor network.
    pub tor_ready: Option<bool>,
    /// Main endpoint reachability state.
    pub main_endpoint_state: Option<ReachabilityState>,
    /// Starting time of the latest main endpoint state, in Unix seconds.
    pub main_endpoint_since_unix: Option<i64>,
    /// Allowlisted description of the main endpoint's current problem.
    pub main_endpoint_problem: Option<&'static str>,
    /// Ephemeral invite endpoint reachability state.
    pub invite_endpoint_state: Option<ReachabilityState>,
    /// Unix timestamp when bootstrap finished.
    pub connected_since_unix: Option<i64>,
    /// Unix timestamp of latest frame TX/RX.
    pub last_activity_unix: Option<i64>,
    /// Total 4-KB-aligned frames acknowledged on TX.
    pub frames_sent: u64,
    /// Total 4-KB-aligned frames accepted on RX.
    pub frames_received: u64,
    /// Total padded bytes sent.
    pub bytes_sent_padded: u64,
    /// Total padded bytes received.
    pub bytes_received_padded: u64,
    /// Latest measured end-to-end delivery duration in milliseconds.
    pub last_roundtrip_ms: Option<u32>,
    /// Ring buffer of recent lifecycle and traffic events (newest last, capped at 16).
    pub events: VecDeque<TelemetryEvent>,
}

impl Default for ConnectionTelemetryState {
    fn default() -> Self {
        Self::offline()
    }
}

impl ConnectionTelemetryState {
    /// Constructs a clean disconnected telemetry snapshot.
    #[must_use]
    pub fn offline() -> Self {
        Self {
            bootstrap_percent: 0,
            bootstrap_phase: "Getrennt".into(),
            blocked_hint: None,
            tor_ready: None,
            main_endpoint_state: None,
            main_endpoint_since_unix: None,
            main_endpoint_problem: None,
            invite_endpoint_state: None,
            connected_since_unix: None,
            last_activity_unix: None,
            frames_sent: 0,
            frames_received: 0,
            bytes_sent_padded: 0,
            bytes_received_padded: 0,
            last_roundtrip_ms: None,
            events: VecDeque::with_capacity(MAX_TELEMETRY_EVENTS),
        }
    }

    /// Appends a bounded ring-buffer event with current timestamp.
    pub fn push_event(&mut self, kind: impl Into<String>, message: impl Into<String>) {
        if self.events.len() >= MAX_TELEMETRY_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(TelemetryEvent {
            timestamp_unix: current_unix_ts(),
            kind: kind.into(),
            message: message.into(),
        });
    }

    /// Records a newly transmitted 4-KB-aligned frame with round-trip duration.
    pub fn record_tx(&mut self, padded_len: usize, rtt_ms: u32) {
        self.frames_sent = self.frames_sent.saturating_add(1);
        self.bytes_sent_padded = self
            .bytes_sent_padded
            .saturating_add(u64::try_from(padded_len).unwrap_or(0));
        self.last_roundtrip_ms = Some(rtt_ms);
        self.last_activity_unix = Some(current_unix_ts());
        let kib = padded_len / 1024;
        self.push_event(
            "tx",
            format!("{kib} KiB verschlüsselt zugestellt ({rtt_ms} ms)"),
        );
    }

    /// Records a newly accepted inbound 4-KB-aligned frame.
    pub fn record_rx(&mut self, padded_len: usize, is_invite: bool) {
        self.frames_received = self.frames_received.saturating_add(1);
        self.bytes_received_padded = self
            .bytes_received_padded
            .saturating_add(u64::try_from(padded_len).unwrap_or(0));
        self.last_activity_unix = Some(current_unix_ts());
        let kib = padded_len / 1024;
        let label = if is_invite {
            format!("Einladungs-Anfrage empfangen ({kib} KiB)")
        } else {
            format!("{kib} KiB verschlüsselt empfangen")
        };
        self.push_event("rx", label);
    }
}

/// Shared async handle for live connection telemetry.
pub type SharedTelemetry = Arc<RwLock<ConnectionTelemetryState>>;

fn frac_to_percent(frac: f32) -> u8 {
    let clamped = frac.clamp(0.0, 1.0);
    for pct in (0u8..=100).rev() {
        if clamped * 100.0 + 0.5 >= f32::from(pct) {
            return pct;
        }
    }
    0
}

fn phase_label_for_percent(pct: u8) -> &'static str {
    if pct >= 100 {
        "Verbindungskern bereit"
    } else if pct >= 60 {
        "Bereite Verbindung vor…"
    } else if pct >= 25 {
        "Netzwerkdaten werden geladen…"
    } else if pct > 0 {
        "Verbinde mit Verzeichnisknoten…"
    } else {
        "Initialisiere Overlay-Verbindung…"
    }
}

fn map_blockage_hint(kind: &BlockageKind, bridge_mode: bool) -> Option<String> {
    let hint = match (kind, bridge_mode) {
        (BlockageKind::Disabled, _) => return None,
        (BlockageKind::ClockSkewed, _) => {
            "Systemzeit prüfen: Uhrzeitabweichung verhindert den Verbindungsaufbau."
        }
        (BlockageKind::Offline, false) => {
            "Keine Verbindung zum Tor-Netz. Internetverbindung, Proxy oder Firewall prüfen."
        }
        (BlockageKind::Offline, true) => {
            "Die Brücke ist nicht erreichbar. Möglicherweise blockiert ein Proxy oder eine Firewall die Verbindung."
        }
        (BlockageKind::Filtering, false) => {
            "Tor-Verbindungen werden blockiert oder verändert, etwa durch einen Proxy mit HTTPS-Prüfung. Eine WebTunnel-Brücke kann helfen."
        }
        (BlockageKind::Filtering, true) => {
            "Die Verbindung zur Brücke wird blockiert oder verändert, etwa durch einen Proxy mit HTTPS-Prüfung."
        }
        (_, false) => "Das Tor-Netz ist derzeit nicht erreichbar.",
        (_, true) => "Über die Brücke ist das Tor-Netz derzeit nicht erreichbar.",
    };
    Some(hint.into())
}

/// Phase label while the directory is loaded but no connection into Tor works yet.
const PHASE_WAITING_FOR_TOR: &str = "Warte auf Verbindung zum Tor-Netz…";

/// How long the main endpoint may stay unpublished before the UI explains a likely cause.
const RECEPTION_STALL_SECS: i64 = 300;

/// Hint shown when the endpoint stays unpublished although Arti reports no blockage.
pub const RECEPTION_STALL_HINT: &str = "Der Empfang wird seit über 5 Minuten eingerichtet. Vermutlich blockiert ein Proxy oder eine Firewall die Tor-Verbindungen.";

const NETWORK_HEALTH_POLL: Duration = Duration::from_secs(15);

/// Keeps reporting whether Tor connections actually work after startup.
///
/// A cached directory lets Arti finish bootstrapping without a single working connection, so
/// without this watcher a blocked network looks "ready" forever.
fn spawn_network_health_watcher(
    client: Arc<TorClient<PreferredRuntime>>,
    telemetry: SharedTelemetry,
    bridge_mode: bool,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(NETWORK_HEALTH_POLL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_hint: Option<String> = None;
        loop {
            interval.tick().await;
            let status = client.bootstrap_status();
            let ready = status.ready_for_traffic();
            let blockage = status
                .blocked()
                .filter(|_| !ready)
                .and_then(|b| map_blockage_hint(&b.kind(), bridge_mode).map(|hint| (hint, b.to_string())));
            let now = current_unix_ts();
            let mut guard = telemetry.write().await;
            let was_ready = guard.tor_ready.replace(ready);
            if ready && was_ready == Some(false) {
                guard.push_event("info", "Verbindung zum Tor-Netz hergestellt");
            }
            if ready {
                guard.bootstrap_percent = 100;
                guard.bootstrap_phase = "Verbindungskern bereit".into();
            } else {
                guard.bootstrap_percent = frac_to_percent(status.as_frac()).min(99);
                guard.bootstrap_phase = PHASE_WAITING_FOR_TOR.into();
            }
            let stalled = guard.main_endpoint_state == Some(ReachabilityState::Bootstrapping)
                && guard
                    .main_endpoint_since_unix
                    .is_some_and(|since| now.saturating_sub(since) >= RECEPTION_STALL_SECS);
            let hint = blockage
                .as_ref()
                .map(|(hint, _)| hint.clone())
                .or_else(|| stalled.then(|| RECEPTION_STALL_HINT.to_owned()));
            if hint != last_hint {
                match (&blockage, &hint) {
                    (Some((hint, detail)), _) => {
                        guard.push_event("warn", format!("{hint} Arti meldet: {detail}"));
                    }
                    (None, Some(hint)) => guard.push_event("warn", hint.clone()),
                    (None, None) => {}
                }
            }
            guard.blocked_hint.clone_from(&hint);
            last_hint = hint;
        }
    })
}

/// Incoming invite frame paired with a one-shot ACK channel so invalid invites can be
/// silently dropped on the transport layer with zero ACK or error byte.
pub type InviteFrameVerdict = (Vec<u8>, oneshot::Sender<bool>);

/// Action taken by the dedicated invite Onion Service listener after inspecting an inbound frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InviteStreamReply {
    /// Silently close the stream with zero bytes written (anti-spam / expired / consumed invite).
    SilentDrop,
    /// Write single `ACK_BYTE` (`0x01`) confirming single-use `InviteAccept` consumption.
    Ack,
    /// Write `BUNDLE_REPLY_BYTE` (`0x02`) + 4-KB-aligned ephemeral PQ-encrypted `KeyPackage` bundle.
    Payload(Vec<u8>),
}

/// Incoming invite stream frame paired with a rich reply channel supporting bundle fetch & ACK.
pub type InviteStreamExchange = (Vec<u8>, oneshot::Sender<InviteStreamReply>);

struct ActiveInviteService {
    nickname: String,
    service: Arc<PersistentService>,
    endpoint: EndpointHandle,
    listener_task: JoinHandle<()>,
    status_watcher_task: JoinHandle<()>,
}

type RendRequestStream =
    std::pin::Pin<Box<dyn futures::Stream<Item = tor_hsservice::StreamRequest> + Send>>;

type RequestRoute = Option<(u64, mpsc::Sender<tor_hsservice::StreamRequest>)>;

/// Onion service kept for the lifetime of the process.
///
/// Arti keeps an onion service's on-disk lock (and its tasks) after the handle is dropped, so
/// launching the same nickname again in this process fails. A transport restart therefore
/// re-attaches to the running service instead of relaunching it.
struct PersistentService {
    onion_service: Arc<RunningOnionService>,
    endpoint: EndpointHandle,
    route: Arc<std::sync::Mutex<RequestRoute>>,
    _forwarder: JoinHandle<()>,
}

impl PersistentService {
    fn new(onion_service: Arc<RunningOnionService>, requests: RendRequestStream) -> Result<Self> {
        let hs_id = onion_service
            .onion_address()
            .ok_or_else(|| SubrosaError::Transport("missing onion address".into()))?;
        let endpoint = EndpointHandle::parse(&hs_id.display_unredacted().to_string())?;
        let route = Arc::new(std::sync::Mutex::new(None));
        let forward_route: Arc<std::sync::Mutex<RequestRoute>> = Arc::clone(&route);
        let forwarder = tokio::spawn(async move {
            let mut requests = requests;
            while let Some(request) = requests.next().await {
                let target = lock_unpoisoned(&forward_route)
                    .as_ref()
                    .map(|(_, tx)| tx.clone());
                // Without an attached transport the request is dropped, which refuses the stream.
                if let Some(tx) = target {
                    let _ = tx.send(request).await;
                }
            }
        });
        Ok(Self {
            onion_service,
            endpoint,
            route,
            _forwarder: forwarder,
        })
    }

    /// Routes all further requests to a new stream owned by the transport with `token`.
    fn attach(
        &self,
        token: u64,
    ) -> impl futures::Stream<Item = tor_hsservice::StreamRequest> + Unpin + Send + 'static {
        let (tx, rx) = mpsc::channel(64);
        *lock_unpoisoned(&self.route) = Some((token, tx));
        Box::pin(futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|request| (request, rx))
        }))
    }

    /// Stops routing requests to the transport with `token`, unless a newer one took over.
    fn detach(&self, token: u64) {
        let mut route = lock_unpoisoned(&self.route);
        if route.as_ref().is_some_and(|(owner, _)| *owner == token) {
            *route = None;
        }
    }
}

fn lock_unpoisoned<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

type ServiceRegistry = Arc<std::sync::Mutex<HashMap<String, Arc<PersistentService>>>>;

/// Arti client shared by every transport started on the same state directory in this process.
///
/// Arti never releases the state-directory lock of a dropped client, so a second client would
/// run read-only: bridges and onion services then fail to start. Restarts reconfigure this one.
struct SharedNode {
    client: Arc<TorClient<PreferredRuntime>>,
    /// Proxy built into Arti's channel manager at creation; Arti cannot change it later.
    direct_proxy: Option<String>,
    adapter_proxy: Option<ProxyConfig>,
    _proxy_adapter: Option<ProxyAdapterTask>,
    services: ServiceRegistry,
    active_token: Arc<AtomicU64>,
}

struct NodeHandle {
    client: Arc<TorClient<PreferredRuntime>>,
    services: ServiceRegistry,
    active_token: Arc<AtomicU64>,
}

static SHARED_NODES: LazyLock<std::sync::Mutex<HashMap<PathBuf, SharedNode>>> =
    LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

static NEXT_TRANSPORT_TOKEN: AtomicU64 = AtomicU64::new(1);

/// Error text when a setting can only take effect after restarting the app.
pub const RESTART_REQUIRED_PROXY: &str =
    "app restart required: the proxy for direct connections is fixed until Subrosa restarts";

fn proxy_fingerprint(proxy: Option<&ProxyConfig>) -> Option<String> {
    use sha2::{Digest, Sha256};
    proxy.map(|p| {
        let password = p
            .password
            .as_ref()
            .map(|pw| BASE64_STD.encode(Sha256::digest(pw.expose_secret().as_bytes())));
        format!(
            "{}|{}|{}|{}|{}",
            p.scheme.trim().to_ascii_lowercase(),
            p.host.trim().to_ascii_lowercase(),
            p.port,
            p.username.as_deref().unwrap_or_default(),
            password.unwrap_or_default()
        )
    })
}

/// Returns the process-wide Arti client for `state_dir`, creating it on first use and
/// reconfiguring it for `cfg` afterwards.
async fn acquire_shared_node(
    state_dir: &Path,
    cache_dir: &Path,
    cfg: &NetworkConfig,
) -> Result<NodeHandle> {
    let fingerprint = proxy_fingerprint(cfg.proxy.as_ref());
    let existing = lock_unpoisoned(&SHARED_NODES).get(state_dir).map(|node| {
        (
            Arc::clone(&node.client),
            node.direct_proxy.clone(),
            node.adapter_proxy.clone(),
            Arc::clone(&node.services),
            Arc::clone(&node.active_token),
        )
    });

    if let Some((client, direct_proxy, adapter_proxy, services, active_token)) = existing {
        if cfg.mode == TransportMode::Direct && direct_proxy != fingerprint {
            return Err(SubrosaError::Transport(RESTART_REQUIRED_PROXY.into()));
        }
        let mut effective = cfg.clone();
        if cfg.mode == TransportMode::Direct && adapter_proxy.is_some() {
            effective.proxy = adapter_proxy;
        }
        let arti_config = build_arti_config(state_dir, cache_dir, &effective)?;
        client
            .reconfigure(&arti_config, tor_config::Reconfigure::AllOrNothing)
            .map_err(|e| SubrosaError::Transport(format!("reconfigure failed: {}", error_chain(&e))))?;
        client.set_dormant(DormantMode::Normal);
        return Ok(NodeHandle {
            client,
            services,
            active_token,
        });
    }

    let (effective_cfg, proxy_adapter) = if cfg.mode == TransportMode::Direct
        && cfg
            .proxy
            .as_ref()
            .is_some_and(|p| p.username.as_deref().is_some_and(|u| !u.is_empty()))
    {
        let upstream = cfg
            .proxy
            .as_ref()
            .ok_or(SubrosaError::ProxyConfig("missing proxy config"))?;
        let (adapter_addr, task) = start_loopback_http_auth_adapter(upstream).await?;
        let mut adapted = cfg.clone();
        adapted.proxy = Some(ProxyConfig {
            scheme: "http".into(),
            host: adapter_addr.ip().to_string(),
            port: adapter_addr.port(),
            username: None,
            password: None,
        });
        (adapted, Some(ProxyAdapterTask(task)))
    } else {
        (cfg.clone(), None)
    };
    let adapter_proxy = proxy_adapter.as_ref().and(effective_cfg.proxy.clone());

    let arti_config = build_arti_config(state_dir, cache_dir, &effective_cfg)?;
    let client = TorClient::builder()
        .config(arti_config)
        .bootstrap_behavior(BootstrapBehavior::Manual)
        .create_unbootstrapped_async()
        .await
        .map_err(|e| SubrosaError::Transport(format!("bootstrap failed: {}", error_chain(&e))))?;
    let services: ServiceRegistry = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let active_token = Arc::new(AtomicU64::new(0));
    lock_unpoisoned(&SHARED_NODES).insert(
        state_dir.to_path_buf(),
        SharedNode {
            client: Arc::clone(&client),
            direct_proxy: fingerprint,
            adapter_proxy,
            _proxy_adapter: proxy_adapter,
            services: Arc::clone(&services),
            active_token: Arc::clone(&active_token),
        },
    );
    Ok(NodeHandle {
        client,
        services,
        active_token,
    })
}

/// Returns the running main onion service for `onion_seed`, launching it once per process.
fn obtain_main_service(
    client: &TorClient<PreferredRuntime>,
    services: &ServiceRegistry,
    hs_nickname: &str,
    onion_seed: Option<[u8; 32]>,
) -> Result<Arc<PersistentService>> {
    let expected_ep = onion_seed
        .as_ref()
        .map(derive_onion_endpoint_from_seed)
        .transpose()?;
    let nickname_str = {
        let registry = lock_unpoisoned(services);
        let existing = match expected_ep {
            Some(ref ep) => registry.values().find(|svc| &svc.endpoint == ep),
            None => registry.get(hs_nickname),
        };
        if let Some(svc) = existing {
            return Ok(Arc::clone(svc));
        }
        // A different identity (for example after a restore) cannot reuse the locked nickname.
        if registry.contains_key(hs_nickname) {
            format!("{hs_nickname}-{}", registry.len())
        } else {
            hs_nickname.to_owned()
        }
    };

    let nickname = nickname_str
        .parse()
        .map_err(|_| SubrosaError::Transport("invalid onion service nickname".into()))?;
    let hs_config = OnionServiceConfigBuilder::default()
        .nickname(nickname)
        .build()
        .map_err(|e| SubrosaError::Transport(format!("onion service config error: {e}")))?;

    let launch_failed =
        |e: arti_client::Error| SubrosaError::Transport(format!("launch onion service failed: {}", error_chain(&e)));
    let launched: Option<(Arc<RunningOnionService>, RendRequestStream)> =
        if let Some(seed) = onion_seed {
            let (hsid_kp, _) = derive_onion_keypair_from_seed(&seed)?;
            // If the keystore already holds this nickname from an earlier run, fall back to a
            // normal launch and verify the launched address below.
            match client.launch_onion_service_with_hsid(hs_config.clone(), hsid_kp) {
                Ok(launched) => launched.map(|(svc, reqs)| {
                    (svc, Box::pin(handle_rend_requests(reqs)) as RendRequestStream)
                }),
                Err(_) => client
                    .launch_onion_service(hs_config)
                    .map_err(launch_failed)?
                    .map(|(svc, reqs)| {
                        (svc, Box::pin(handle_rend_requests(reqs)) as RendRequestStream)
                    }),
            }
        } else {
            client
                .launch_onion_service(hs_config)
                .map_err(launch_failed)?
                .map(|(svc, reqs)| (svc, Box::pin(handle_rend_requests(reqs)) as RendRequestStream))
        };
    let Some((svc, requests)) = launched else {
        return Err(SubrosaError::Transport("onion service disabled".into()));
    };
    let service = PersistentService::new(svc, requests)?;
    if expected_ep.as_ref().is_some_and(|ep| ep != &service.endpoint) {
        return Err(SubrosaError::Transport(
            "launched onion address does not match restored identity seed".into(),
        ));
    }
    let service = Arc::new(service);
    lock_unpoisoned(services).insert(nickname_str, Arc::clone(&service));
    Ok(service)
}

/// Derives a deterministic Arti `HsIdKeypair` and v3 `.onion` endpoint from a 32-byte identity seed.
///
/// Used both offline (to bind the local device record & `DeviceCert` to the exact permanent `.onion`)
/// and online during backup restore to resume reachability on the backed-up `.onion` address.
///
/// # Errors
/// Returns [`SubrosaError`] if key derivation or `.onion` address validation fails.
pub fn derive_onion_keypair_from_seed(seed: &[u8; 32]) -> Result<(HsIdKeypair, EndpointHandle)> {
    let kp = TorEd25519Keypair::from_bytes(seed);
    let expanded = ExpandedKeypair::from(&kp);
    let hsid_kp = HsIdKeypair::from(expanded);
    let hs_id = HsIdKey::from(&hsid_kp).id();
    let endpoint = EndpointHandle::parse(&hs_id.display_unredacted().to_string())?;
    Ok((hsid_kp, endpoint))
}

/// Offline convenience wrapper deriving the exact v3 `.onion` handle from a 32-byte identity seed.
///
/// # Errors
/// Returns [`SubrosaError`] if endpoint derivation fails.
pub fn derive_onion_endpoint_from_seed(seed: &[u8; 32]) -> Result<EndpointHandle> {
    let (_, ep) = derive_onion_keypair_from_seed(seed)?;
    Ok(ep)
}

/// Live Arti transport node hosting a v3 Onion Service and opening outbound `.onion` streams.
pub struct SubrosaTransport {
    client: Arc<TorClient<PreferredRuntime>>,
    main_service: Arc<PersistentService>,
    services: ServiceRegistry,
    token: u64,
    active_token: Arc<AtomicU64>,
    local_endpoint: EndpointHandle,
    telemetry: SharedTelemetry,
    listener_task: JoinHandle<()>,
    status_watcher_task: JoinHandle<()>,
    path_paused: Arc<AtomicBool>,
    keepalive_task: JoinHandle<()>,
    health_task: JoinHandle<()>,
    invite_service: Mutex<Option<ActiveInviteService>>,
}

struct ProxyAdapterTask(JoinHandle<()>);

impl Drop for ProxyAdapterTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl fmt::Debug for SubrosaTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubrosaTransport")
            .field("local_endpoint", &self.local_endpoint)
            .finish_non_exhaustive()
    }
}

impl Drop for SubrosaTransport {
    fn drop(&mut self) {
        self.listener_task.abort();
        self.status_watcher_task.abort();
        self.keepalive_task.abort();
        self.health_task.abort();
        self.main_service.detach(self.token);
        if let Ok(mut guard) = self.invite_service.try_lock()
            && let Some(active) = guard.take()
        {
            active.listener_task.abort();
            active.status_watcher_task.abort();
            active.service.detach(self.token);
        }
        // The shared client outlives this transport; keep it quiet until the next start,
        // unless a newer transport already took it over.
        if self.active_token.load(Ordering::SeqCst) == self.token {
            self.client.set_dormant(DormantMode::Soft);
        }
    }
}

impl SubrosaTransport {
    /// Bootstraps Arti with an ephemeral or newly-persisted Onion Service identity.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Transport`] if Tor bootstrap or Onion Service startup fails.
    pub async fn start(
        state_dir: &Path,
        cache_dir: &Path,
        cfg: &NetworkConfig,
        hs_nickname: &str,
        incoming_tx: mpsc::Sender<Vec<u8>>,
    ) -> Result<Self> {
        Self::start_with_seed(state_dir, cache_dir, cfg, hs_nickname, None, incoming_tx).await
    }

    /// Bootstraps Arti using an optional deterministic 32-byte v3 Onion Service identity seed.
    ///
    /// Frames sent to the main endpoint are forwarded directly to `incoming_tx` and immediately
    /// acknowledged on channel receipt.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Transport`] if Tor bootstrap or Onion Service startup fails.
    pub async fn start_with_seed(
        state_dir: &Path,
        cache_dir: &Path,
        cfg: &NetworkConfig,
        hs_nickname: &str,
        onion_seed: Option<[u8; 32]>,
        incoming_tx: mpsc::Sender<Vec<u8>>,
    ) -> Result<Self> {
        let (verdict_tx, mut verdict_rx) = mpsc::channel::<InviteFrameVerdict>(64);
        let bridge = tokio::spawn(async move {
            while let Some((frame, reply)) = verdict_rx.recv().await {
                let accepted = incoming_tx.send(frame).await.is_ok();
                let _ = reply.send(accepted);
            }
        });
        match Self::start_with_seed_verdict(
            state_dir,
            cache_dir,
            cfg,
            hs_nickname,
            onion_seed,
            verdict_tx,
        )
        .await
        {
            Ok(transport) => Ok(transport),
            Err(err) => {
                bridge.abort();
                Err(err)
            }
        }
    }

    /// Bootstraps Arti using an optional deterministic 32-byte v3 Onion Service identity seed,
    /// deferring wire `ACK_BYTE` until the caller sends `true` on the [`InviteFrameVerdict`] channel.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Transport`] if Tor bootstrap or Onion Service startup fails.
    pub async fn start_with_seed_verdict(
        state_dir: &Path,
        cache_dir: &Path,
        cfg: &NetworkConfig,
        hs_nickname: &str,
        onion_seed: Option<[u8; 32]>,
        incoming_tx: mpsc::Sender<InviteFrameVerdict>,
    ) -> Result<Self> {
        let telemetry = Arc::new(RwLock::new(ConnectionTelemetryState::offline()));
        Self::start_with_seed_verdict_telemetry(
            state_dir,
            cache_dir,
            cfg,
            hs_nickname,
            onion_seed,
            incoming_tx,
            telemetry,
        )
        .await
    }

    /// Bootstraps Arti with live telemetry updates fed into `telemetry`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Transport`] if Tor bootstrap or Onion Service startup fails.
    #[allow(clippy::too_many_lines)]
    pub async fn start_with_seed_verdict_telemetry(
        state_dir: &Path,
        cache_dir: &Path,
        cfg: &NetworkConfig,
        hs_nickname: &str,
        onion_seed: Option<[u8; 32]>,
        incoming_tx: mpsc::Sender<InviteFrameVerdict>,
        telemetry: SharedTelemetry,
    ) -> Result<Self> {
        static INIT_RUSTLS: std::sync::Once = std::sync::Once::new();
        INIT_RUSTLS.call_once(|| {
            // Arti link TLS uses `ring` (audited clean in Cargo.lock); end-to-end PQ confidentiality
            // is enforced by Subrosa's ML-KEM-1024 + X25519 envelope and MLS X-Wing layer.
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
        });

        let NodeHandle {
            client,
            services,
            active_token,
        } = acquire_shared_node(state_dir, cache_dir, cfg).await?;
        let token = NEXT_TRANSPORT_TOKEN.fetch_add(1, Ordering::SeqCst);
        active_token.store(token, Ordering::SeqCst);
        let bridge_mode = cfg.mode != TransportMode::Direct;

        tokio::select! {
            result = client.bootstrap() => {
                result.map_err(|err| {
                    SubrosaError::Transport(format!("bootstrap failed: {}", error_chain(&err)))
                })?;
            }
            () = watch_bootstrap_progress(&client, &telemetry, bridge_mode) => {
                return Err(SubrosaError::Transport("bootstrap status stream closed".into()));
            }
        }

        {
            // A cached directory completes bootstrap without any working connection.
            let status = client.bootstrap_status();
            let ready = status.ready_for_traffic();
            let mut guard = telemetry.write().await;
            guard.tor_ready = Some(ready);
            guard.blocked_hint = None;
            guard.connected_since_unix = Some(current_unix_ts());
            if ready {
                guard.bootstrap_percent = 100;
                guard.bootstrap_phase = "Verbindungskern bereit".into();
                guard.push_event("phase", "Netzwerkverbindung aufgebaut");
            } else {
                guard.bootstrap_percent = frac_to_percent(status.as_frac()).min(99);
                guard.bootstrap_phase = PHASE_WAITING_FOR_TOR.into();
                guard.push_event("phase", "Tor-Verzeichnis geladen, warte auf Verbindung zum Tor-Netz");
            }
        }

        let main_service = obtain_main_service(&client, &services, hs_nickname, onion_seed)?;
        let local_endpoint = main_service.endpoint.clone();

        {
            let mut status = telemetry.write().await;
            status.main_endpoint_state = Some(ReachabilityState::Bootstrapping);
            status.main_endpoint_since_unix = Some(current_unix_ts());
        }
        let status_watcher_task = spawn_endpoint_status_watcher(
            &main_service.onion_service,
            Arc::clone(&telemetry),
            EndpointRole::Main,
        );
        let listener_task = spawn_inbound_listener(
            main_service.attach(token),
            incoming_tx,
            Arc::clone(&telemetry),
            false,
        );
        let path_paused = Arc::new(AtomicBool::new(false));
        let keepalive_task = spawn_cgnat_keepalive(Arc::clone(&client), Arc::clone(&path_paused));
        let health_task =
            spawn_network_health_watcher(Arc::clone(&client), Arc::clone(&telemetry), bridge_mode);

        Ok(Self {
            client,
            main_service,
            services,
            token,
            active_token,
            local_endpoint,
            telemetry,
            listener_task,
            status_watcher_task,
            path_paused,
            keepalive_task,
            health_task,
            invite_service: Mutex::new(None),
        })
    }

    /// Returns the current 3-stage reachability state of the local Onion Service.
    pub async fn reachability_state(&self) -> ReachabilityState {
        self.telemetry
            .read()
            .await
            .main_endpoint_state
            .unwrap_or(ReachabilityState::Bootstrapping)
    }

    /// Ensures a dedicated rotatable invite Onion Service is running and returns its `.onion` handle.
    ///
    /// Frames sent to this invite endpoint must pass single-use `invite_secret` validation before an ACK
    /// byte is returned; invalid/expired/reused requests are dropped silently at the transport layer.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Transport`] if launching the invite service fails.
    pub async fn ensure_invite_endpoint(
        &self,
        generation: u64,
        incoming_invite_tx: mpsc::Sender<InviteFrameVerdict>,
    ) -> Result<EndpointHandle> {
        let mut guard = self.invite_service.lock().await;
        if let Some(ref existing) = *guard {
            return Ok(existing.endpoint.clone());
        }
        let (ex_tx, mut ex_rx) = mpsc::channel::<InviteStreamExchange>(32);
        tokio::spawn(async move {
            while let Some((frame, reply_tx)) = ex_rx.recv().await {
                let (b_tx, b_rx) = oneshot::channel();
                if incoming_invite_tx.send((frame, b_tx)).await.is_ok()
                    && b_rx.await.unwrap_or(false)
                {
                    let _ = reply_tx.send(InviteStreamReply::Ack);
                } else {
                    let _ = reply_tx.send(InviteStreamReply::SilentDrop);
                }
            }
        });
        let active = self.launch_invite_exchange_listener(generation, ex_tx)?;
        let ep = active.endpoint.clone();
        *guard = Some(active);
        Ok(ep)
    }

    /// Starts (if not already running) the dedicated rotatable invite Onion Service using the full
    /// [`InviteStreamExchange`] protocol (`InviteFetchRequest` bundle replies + `InviteAccept` ACKs).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Transport`] if launching the invite Onion Service fails.
    pub async fn ensure_invite_exchange_endpoint(
        &self,
        generation: u64,
        incoming_invite_tx: mpsc::Sender<InviteStreamExchange>,
    ) -> Result<EndpointHandle> {
        let mut guard = self.invite_service.lock().await;
        if let Some(ref existing) = *guard {
            return Ok(existing.endpoint.clone());
        }
        let active = self.launch_invite_exchange_listener(generation, incoming_invite_tx)?;
        let ep = active.endpoint.clone();
        *guard = Some(active);
        Ok(ep)
    }

    /// Rotates the dedicated invite Onion Service cleanly (drops old endpoint and spins up `next_generation`).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Transport`] if launching the replacement invite service fails.
    pub async fn rotate_invite_service(
        &self,
        next_generation: u64,
        incoming_invite_tx: mpsc::Sender<InviteFrameVerdict>,
    ) -> Result<EndpointHandle> {
        let mut guard = self.invite_service.lock().await;
        if let Some(old) = guard.take() {
            old.listener_task.abort();
            old.status_watcher_task.abort();
            let _ = old.status_watcher_task.await;
            old.service.detach(self.token);
            lock_unpoisoned(&self.services).remove(&old.nickname);
        }
        self.telemetry.write().await.invite_endpoint_state = None;
        let (ex_tx, mut ex_rx) = mpsc::channel::<InviteStreamExchange>(32);
        tokio::spawn(async move {
            while let Some((frame, reply_tx)) = ex_rx.recv().await {
                let (b_tx, b_rx) = oneshot::channel();
                if incoming_invite_tx.send((frame, b_tx)).await.is_ok()
                    && b_rx.await.unwrap_or(false)
                {
                    let _ = reply_tx.send(InviteStreamReply::Ack);
                } else {
                    let _ = reply_tx.send(InviteStreamReply::SilentDrop);
                }
            }
        });
        let active = self.launch_invite_exchange_listener(next_generation, ex_tx)?;
        let ep = active.endpoint.clone();
        *guard = Some(active);
        Ok(ep)
    }

    fn launch_invite_exchange_listener(
        &self,
        generation: u64,
        incoming_invite_tx: mpsc::Sender<InviteStreamExchange>,
    ) -> Result<ActiveInviteService> {
        let nick_str = format!("subrosa-invite-{generation}");
        let existing = lock_unpoisoned(&self.services).get(&nick_str).cloned();
        let service = if let Some(service) = existing {
            service
        } else {
            let nickname = nick_str
                .parse()
                .map_err(|_| SubrosaError::Transport("invalid invite hs nickname".into()))?;
            let hs_config = OnionServiceConfigBuilder::default()
                .nickname(nickname)
                .build()
                .map_err(|e| SubrosaError::Transport(format!("invite hs config error: {e}")))?;
            let (svc, rend_reqs) = self
                .client
                .launch_onion_service(hs_config)
                .map_err(|e| {
                    SubrosaError::Transport(format!("launch invite hs failed: {}", error_chain(&e)))
                })?
                .ok_or_else(|| SubrosaError::Transport("invite onion service disabled".into()))?;
            let service = Arc::new(PersistentService::new(
                svc,
                Box::pin(handle_rend_requests(rend_reqs)),
            )?);
            lock_unpoisoned(&self.services).insert(nick_str.clone(), Arc::clone(&service));
            service
        };
        let endpoint = service.endpoint.clone();

        let status_watcher_task = spawn_endpoint_status_watcher(
            &service.onion_service,
            Arc::clone(&self.telemetry),
            EndpointRole::Invite,
        );
        let listener_task = spawn_invite_exchange_listener(
            service.attach(self.token),
            incoming_invite_tx,
            Arc::clone(&self.telemetry),
        );

        Ok(ActiveInviteService {
            nickname: nick_str,
            service,
            endpoint,
            listener_task,
            status_watcher_task,
        })
    }

    /// Reduces connection activity during a network outage without dropping service state.
    pub fn pause_until_path_returns(&self) {
        self.path_paused.store(true, Ordering::Relaxed);
        self.client.set_dormant(DormantMode::Soft);
    }

    /// Wakes the existing client after a network path change while Arti repairs its circuits.
    pub fn wake_after_path_change(&self) {
        self.path_paused.store(false, Ordering::Relaxed);
        self.client.set_dormant(DormantMode::Normal);
    }

    /// Returns this node's local v3 `.onion` endpoint handle.
    #[must_use]
    pub const fn local_endpoint(&self) -> &EndpointHandle {
        &self.local_endpoint
    }

    /// Waits until the local Onion Service reaches a reachable state (published descriptor).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Transport`] if the timeout expires before reaching reachable state.
    pub async fn wait_until_reachable(&self, timeout: Duration) -> Result<()> {
        wait_for_service_reachable(&self.main_service.onion_service, timeout).await
    }

    /// Waits until the dedicated invite Onion Service reaches a reachable state (published descriptor).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Transport`] if no invite service is active or the timeout expires.
    pub async fn wait_until_invite_reachable(&self, timeout: Duration) -> Result<()> {
        let svc = {
            let guard = self.invite_service.lock().await;
            guard
                .as_ref()
                .map(|active| Arc::clone(&active.service.onion_service))
        };
        let Some(svc) = svc else {
            return Err(SubrosaError::Transport(
                "no active invite onion service".into(),
            ));
        };
        wait_for_service_reachable(&svc, timeout).await
    }

    /// Sends a 4-KB-aligned encrypted frame exclusively over Tor to a peer `.onion` endpoint.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Padding`] or [`SubrosaError::Transport`] on alignment, dial,
    /// write, or acknowledgment failure.
    pub async fn send_frame(&self, target: &EndpointHandle, padded_frame: &[u8]) -> Result<()> {
        if padded_frame.is_empty()
            || padded_frame.len() > MAX_WIRE_FRAME_BYTES
            || !padded_frame.len().is_multiple_of(FRAME_BLOCK_SIZE)
        {
            return Err(SubrosaError::Padding(
                "outbound frame must be non-empty 4096-byte aligned",
            ));
        }
        let len_u32 = u32::try_from(padded_frame.len())
            .map_err(|_| SubrosaError::Padding("outbound frame length overflow"))?;
        let started = Instant::now();

        let mut stream = tokio::time::timeout(
            CONNECT_AND_WRITE_TIMEOUT,
            self.client.connect((target.as_str(), SUBROSA_VIRTUAL_PORT)),
        )
        .await
        .map_err(|_| SubrosaError::Transport("onion stream connect timed out".into()))?
        .map_err(|e| SubrosaError::Transport(format!("onion stream connect failed: {e}")))?;

        tokio::time::timeout(CONNECT_AND_WRITE_TIMEOUT, async {
            stream.write_all(&len_u32.to_be_bytes()).await?;
            stream.write_all(padded_frame).await?;
            stream.flush().await?;
            let mut ack = [0u8; 1];
            stream.read_exact(&mut ack).await?;
            if ack[0] != ACK_BYTE {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "unexpected ack byte",
                ));
            }
            Ok::<(), std::io::Error>(())
        })
        .await
        .map_err(|_| SubrosaError::Transport("onion stream write/ack timed out".into()))?
        .map_err(|e| SubrosaError::Transport(format!("onion stream i/o failed: {e}")))?;

        let rtt_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        self.telemetry
            .write()
            .await
            .record_tx(padded_frame.len(), rtt_ms);

        Ok(())
    }

    /// Sends a 4-KB-aligned `InviteFetchRequest` over Tor to an invite `.onion` endpoint and reads
    /// back the 4-KB-aligned ephemeral PQ-encrypted `OneTimeInviteToken` bundle.
    ///
    /// # Errors
    /// Returns [`SubrosaError`] if alignment fails, the peer is unreachable, or the invite was
    /// silently dropped (expired or already consumed).
    pub async fn exchange_invite_frame(
        &self,
        target: &EndpointHandle,
        padded_request: &[u8],
    ) -> Result<Vec<u8>> {
        if padded_request.is_empty()
            || padded_request.len() > MAX_WIRE_FRAME_BYTES
            || !padded_request.len().is_multiple_of(FRAME_BLOCK_SIZE)
        {
            return Err(SubrosaError::Padding(
                "invite request frame must be non-empty 4096-byte aligned",
            ));
        }
        let len_u32 = u32::try_from(padded_request.len())
            .map_err(|_| SubrosaError::Padding("invite request length overflow"))?;
        let started = Instant::now();

        let mut stream = tokio::time::timeout(
            CONNECT_AND_WRITE_TIMEOUT,
            self.client.connect((target.as_str(), SUBROSA_VIRTUAL_PORT)),
        )
        .await
        .map_err(|_| SubrosaError::Transport("onion stream connect timed out".into()))?
        .map_err(|e| SubrosaError::Transport(format!("onion stream connect failed: {e}")))?;

        stream
            .write_all(&len_u32.to_be_bytes())
            .await
            .map_err(|e| SubrosaError::Transport(format!("invite request write failed: {e}")))?;
        stream
            .write_all(padded_request)
            .await
            .map_err(|e| SubrosaError::Transport(format!("invite request write failed: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| SubrosaError::Transport(format!("invite request flush failed: {e}")))?;

        let mut tag = [0u8; 1];
        match tokio::time::timeout(CONNECT_AND_WRITE_TIMEOUT, stream.read_exact(&mut tag)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return Err(SubrosaError::Serialization("invite_expired_or_consumed")),
            Err(_) => {
                return Err(SubrosaError::Transport(
                    "invite bundle exchange timed out".into(),
                ));
            }
        }
        if tag[0] != BUNDLE_REPLY_BYTE {
            return Err(SubrosaError::Serialization("invite_expired_or_consumed"));
        }
        let response = read_padded_frame(&mut stream)
            .await
            .ok_or_else(|| SubrosaError::Transport("invite bundle reply truncated".into()))?;

        let rtt_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        {
            let mut tel = self.telemetry.write().await;
            tel.record_tx(padded_request.len(), rtt_ms);
            tel.record_rx(response.len(), true);
        }
        Ok(response)
    }
}

async fn watch_bootstrap_progress(
    client: &TorClient<PreferredRuntime>,
    telemetry: &SharedTelemetry,
    bridge_mode: bool,
) {
    let mut events = client.bootstrap_events();
    let mut last_logged_phase = None;
    let mut last_blocked: Option<String> = None;
    while let Some(status) = events.next().await {
        let pct = frac_to_percent(status.as_frac());
        let blocked = status
            .blocked()
            .and_then(|b| map_blockage_hint(&b.kind(), bridge_mode));
        let mut guard = telemetry.write().await;
        guard.bootstrap_percent = pct.max(guard.bootstrap_percent);
        guard.bootstrap_phase = phase_label_for_percent(guard.bootstrap_percent).into();
        guard.blocked_hint.clone_from(&blocked);
        let phase = phase_label_for_percent(guard.bootstrap_percent);
        if (25..100).contains(&guard.bootstrap_percent) && last_logged_phase != Some(phase) {
            last_logged_phase = Some(phase);
            guard.push_event("phase", phase);
        }
        if let Some(ref hint) = blocked
            && last_blocked.as_ref() != Some(hint)
        {
            guard.push_event("warn", hint.clone());
        }
        last_blocked = blocked;
    }
}

fn spawn_cgnat_keepalive(
    client: Arc<TorClient<PreferredRuntime>>,
    path_paused: Arc<AtomicBool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(45));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if !path_paused.load(Ordering::Relaxed) {
                client.set_dormant(DormantMode::Normal);
            }
        }
    })
}

/// Renders an error with all of its sources, because Arti's top-level messages such as
/// "Problem with a pluggable transport" omit the actual cause.
pub(crate) fn error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut out = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        let text = cause.to_string();
        if !out.ends_with(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        source = cause.source();
    }
    out
}

fn map_hs_state(state: State, ever_published: bool) -> ReachabilityState {
    match state {
        State::Running | State::DegradedReachable => ReachabilityState::Published,
        State::Bootstrapping | State::Shutdown if !ever_published => {
            ReachabilityState::Bootstrapping
        }
        _ => ReachabilityState::DegradedRetry,
    }
}

#[derive(Clone, Copy)]
enum EndpointRole {
    Main,
    Invite,
}

fn endpoint_problem_label(problem: &Problem) -> &'static str {
    match problem {
        Problem::DescriptorUpload(_) => "Die Veröffentlichung im Netzwerk ist fehlgeschlagen.",
        Problem::Ipt(_) => "Empfangsverbindungen konnten nicht aufgebaut werden.",
        Problem::Runtime(_) => "Der Empfangsdienst meldet einen internen Fehler.",
        Problem::Pow(_) => "Der Empfangsschutz meldet einen Fehler.",
        _ => "Der Empfangsdienst meldet eine Störung.",
    }
}

fn spawn_endpoint_status_watcher(
    svc: &RunningOnionService,
    telemetry: SharedTelemetry,
    role: EndpointRole,
) -> JoinHandle<()> {
    let mut statuses = svc.status_events();
    tokio::spawn(async move {
        let name = match role {
            EndpointRole::Main => "Haupt-Endpunkt",
            EndpointRole::Invite => "Einladungs-Endpunkt",
        };
        let mut ever_published = false;
        while let Some(status) = statuses.next().await {
            let next = map_hs_state(status.state(), ever_published);
            let mut guard = telemetry.write().await;
            let previous = match role {
                EndpointRole::Main => {
                    guard.main_endpoint_problem = if next == ReachabilityState::DegradedRetry {
                        status.current_problem().map(endpoint_problem_label)
                    } else {
                        None
                    };
                    let previous = guard.main_endpoint_state.replace(next);
                    if previous != Some(next) {
                        guard.main_endpoint_since_unix = Some(current_unix_ts());
                    }
                    previous
                }
                EndpointRole::Invite => guard.invite_endpoint_state.replace(next),
            };
            if previous == Some(next) {
                continue;
            }
            match next {
                ReachabilityState::Published => {
                    let event = if ever_published {
                        "wieder erreichbar"
                    } else {
                        "veröffentlicht"
                    };
                    guard.push_event("info", format!("{name} {event}"));
                    ever_published = true;
                }
                ReachabilityState::DegradedRetry => {
                    guard.push_event("info", format!("{name} eingeschränkt erreichbar"));
                }
                ReachabilityState::Bootstrapping => {}
            }
        }
    })
}

fn spawn_inbound_listener<S>(
    mut stream_reqs: S,
    incoming_tx: mpsc::Sender<InviteFrameVerdict>,
    telemetry: SharedTelemetry,
    is_invite: bool,
) -> JoinHandle<()>
where
    S: futures::Stream<Item = tor_hsservice::StreamRequest> + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_INBOUND_STREAMS));
        while let Some(stream_req) = stream_reqs.next().await {
            let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
                return;
            };
            let tx = incoming_tx.clone();
            let tel = Arc::clone(&telemetry);
            tokio::spawn(async move {
                let _permit = permit;
                let Ok(mut stream) = stream_req.accept(Connected::new_empty()).await else {
                    return;
                };
                let Some(frame) = read_padded_frame(&mut stream).await else {
                    return;
                };
                let frame_len = frame.len();
                let (verdict_tx, verdict_rx) = oneshot::channel();
                if tx.send((frame, verdict_tx)).await.is_err() {
                    return;
                }
                if let Ok(Ok(true)) =
                    tokio::time::timeout(Duration::from_secs(10), verdict_rx).await
                {
                    let _ = stream.write_all(&[ACK_BYTE]).await;
                    let _ = stream.flush().await;
                    tel.write().await.record_rx(frame_len, is_invite);
                }
            });
        }
    })
}

fn spawn_invite_exchange_listener<S>(
    mut stream_reqs: S,
    incoming_tx: mpsc::Sender<InviteStreamExchange>,
    telemetry: SharedTelemetry,
) -> JoinHandle<()>
where
    S: futures::Stream<Item = tor_hsservice::StreamRequest> + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_INBOUND_STREAMS));
        while let Some(stream_req) = stream_reqs.next().await {
            let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
                return;
            };
            let tx = incoming_tx.clone();
            let tel = Arc::clone(&telemetry);
            tokio::spawn(async move {
                let _permit = permit;
                let Ok(mut stream) = stream_req.accept(Connected::new_empty()).await else {
                    return;
                };
                let Some(frame) = read_padded_frame(&mut stream).await else {
                    return;
                };
                let frame_len = frame.len();
                let (reply_tx, reply_rx) = oneshot::channel();
                if tx.send((frame, reply_tx)).await.is_err() {
                    return;
                }
                let Ok(Ok(verdict)) =
                    tokio::time::timeout(Duration::from_secs(15), reply_rx).await
                else {
                    return;
                };
                match verdict {
                    InviteStreamReply::SilentDrop => {}
                    InviteStreamReply::Ack => {
                        let _ = stream.write_all(&[ACK_BYTE]).await;
                        let _ = stream.flush().await;
                        tel.write().await.record_rx(frame_len, true);
                    }
                    InviteStreamReply::Payload(resp) => {
                        if resp.is_empty()
                            || resp.len() > MAX_WIRE_FRAME_BYTES
                            || !resp.len().is_multiple_of(FRAME_BLOCK_SIZE)
                        {
                            return;
                        }
                        let Ok(len_u32) = u32::try_from(resp.len()) else {
                            return;
                        };
                        if stream.write_all(&[BUNDLE_REPLY_BYTE]).await.is_ok()
                            && stream.write_all(&len_u32.to_be_bytes()).await.is_ok()
                            && stream.write_all(&resp).await.is_ok()
                        {
                            let _ = stream.flush().await;
                            let mut guard = tel.write().await;
                            guard.record_rx(frame_len, true);
                            guard.record_tx(resp.len(), 0);
                        }
                    }
                }
            });
        }
    })
}

async fn wait_for_service_reachable(
    svc: &RunningOnionService,
    timeout: Duration,
) -> Result<()> {
    let mut events = svc.status_events();
    if matches!(
        svc.status().state(),
        State::Running | State::DegradedReachable
    ) {
        return Ok(());
    }

    tokio::time::timeout(timeout, async {
        while let Some(status) = events.next().await {
            if matches!(status.state(), State::Running | State::DegradedReachable) {
                return Ok(());
            }
        }
        Err(SubrosaError::Transport(
            "onion service status stream ended".into(),
        ))
    })
    .await
    .map_err(|_| SubrosaError::Transport("timed out waiting for onion service reachability".into()))?
}

async fn read_padded_frame<S>(stream: &mut S) -> Option<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    // Both the timeout and the I/O result must succeed; a short read must never yield a
    // zero-filled or partially filled frame.
    let mut len_buf = [0u8; 4];
    if !matches!(
        tokio::time::timeout(CONNECT_AND_WRITE_TIMEOUT, stream.read_exact(&mut len_buf)).await,
        Ok(Ok(_))
    ) {
        return None;
    }
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if !(FRAME_BLOCK_SIZE..=MAX_WIRE_FRAME_BYTES).contains(&frame_len)
        || !frame_len.is_multiple_of(FRAME_BLOCK_SIZE)
    {
        return None;
    }
    let mut frame = vec![0u8; frame_len];
    if !matches!(
        tokio::time::timeout(CONNECT_AND_WRITE_TIMEOUT, stream.read_exact(&mut frame)).await,
        Ok(Ok(_))
    ) {
        return None;
    }
    Some(frame)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    const SAMPLE_ONION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";

    #[tokio::test]
    async fn read_padded_frame_rejects_truncated_streams() {
        let mut header_only: &[u8] = &4096u32.to_be_bytes();
        assert!(read_padded_frame(&mut header_only).await.is_none());

        let mut truncated = 4096u32.to_be_bytes().to_vec();
        truncated.extend_from_slice(&[0xAB; 100]);
        assert!(read_padded_frame(&mut truncated.as_slice()).await.is_none());

        let mut complete = 4096u32.to_be_bytes().to_vec();
        complete.extend_from_slice(&[0xCD; 4096]);
        assert_eq!(
            read_padded_frame(&mut complete.as_slice()).await,
            Some(vec![0xCD; 4096])
        );
    }

    #[test]
    fn endpoint_handle_rejects_clearnet_and_redacts_debug() -> Result<()> {
        let valid = EndpointHandle::parse(&SAMPLE_ONION.to_ascii_uppercase())?;
        assert_eq!(valid.as_str(), SAMPLE_ONION);
        let dbg = format!("{valid:?}");
        assert!(!dbg.contains("aaaa"));
        assert!(dbg.contains("[REDACTED]"));

        for bad in [
            "example.com",
            "127.0.0.1",
            "192.168.1.1:8080",
            "http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
            "short.onion",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa11.onion",
        ] {
            assert!(
                matches!(EndpointHandle::parse(bad), Err(SubrosaError::InvalidEndpoint)),
                "unexpectedly accepted endpoint: {bad}"
            );
        }
        Ok(())
    }

    #[test]
    fn builtin_bridges_parse_and_fallback_chain_ends() -> Result<()> {
        for mode in [TransportMode::BridgeSnowflake, TransportMode::BridgeObfs4] {
            let lines = builtin_bridge_lines(mode);
            assert!(!lines.is_empty(), "{mode:?}");
            for line in lines {
                parse_bridge_line(mode, line)?;
            }
        }
        assert_eq!(builtin_bridge_lines(TransportMode::BridgeWebTunnel).len(), 0);
        assert_eq!(builtin_bridge_lines(TransportMode::Direct).len(), 0);
        let cfg = NetworkConfig {
            mode: TransportMode::BridgeSnowflake,
            ..NetworkConfig::default()
        };
        assert_eq!(cfg.effective_bridge_lines().len(), 2);
        let mut mode = TransportMode::Direct;
        let mut chain = Vec::new();
        while let Some(next) = next_fallback_mode(mode) {
            chain.push(next);
            mode = next;
        }
        assert_eq!(chain, [TransportMode::BridgeSnowflake, TransportMode::BridgeObfs4]);
        for policy in [FallbackPolicy::Off, FallbackPolicy::Ask, FallbackPolicy::Auto] {
            assert_eq!(FallbackPolicy::parse(policy.as_str())?, policy);
        }
        assert!(FallbackPolicy::parse("sometimes").is_err());
        Ok(())
    }

    #[test]
    fn bridge_line_parser_validates_modes() {
        let obfs4_line = "Bridge obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg iat-mode=0";
        assert!(parse_bridge_line(TransportMode::BridgeObfs4, obfs4_line).is_ok());
        assert!(parse_bridge_line(TransportMode::BridgeWebTunnel, obfs4_line).is_err());
        assert!(parse_bridge_line(TransportMode::Direct, obfs4_line).is_err());

        let wt_line = "Bridge webtunnel [2001:db8:2466:9027:1998:3084:5913:6833]:443 796B966ADBF0B65AD768A6E443A2EB525E7FE433 url=https://example.com/secret-path";
        assert!(parse_bridge_line(TransportMode::BridgeWebTunnel, wt_line).is_ok());

        let sf_line = "Bridge snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/";
        assert!(parse_bridge_line(TransportMode::BridgeSnowflake, sf_line).is_ok());
    }

    #[test]
    fn blockage_hints_name_the_bridge_only_in_bridge_mode() {
        let direct = map_blockage_hint(&BlockageKind::Filtering, false).unwrap_or_default();
        let bridge = map_blockage_hint(&BlockageKind::Filtering, true).unwrap_or_default();
        assert!(direct.contains("WebTunnel"));
        assert!(bridge.contains("Brücke") && !bridge.contains("WebTunnel-Brücke kann"));
        assert!(
            map_blockage_hint(&BlockageKind::Offline, true)
                .is_some_and(|hint| hint.contains("Brücke ist nicht erreichbar"))
        );
        assert_eq!(map_blockage_hint(&BlockageKind::Disabled, true), None);
    }

    #[test]
    fn proxy_fingerprint_tracks_every_setting_without_exposing_the_password() {
        let base = ProxyConfig {
            scheme: "http".into(),
            host: "Proxy.Firma.local".into(),
            port: 3128,
            username: Some("marco".into()),
            password: Some(SecretString::from("geheim-123")),
        };
        let fingerprint = proxy_fingerprint(Some(&base)).unwrap_or_default();
        assert!(!fingerprint.contains("geheim-123"));
        assert_eq!(proxy_fingerprint(None), None);

        let mut same_host_other_case = base.clone();
        same_host_other_case.host = "proxy.firma.local ".into();
        assert_eq!(proxy_fingerprint(Some(&same_host_other_case)), Some(fingerprint.clone()));

        let mut other_password = base.clone();
        other_password.password = Some(SecretString::from("anders"));
        let mut other_port = base.clone();
        other_port.port = 8080;
        for changed in [other_password, other_port] {
            assert_ne!(proxy_fingerprint(Some(&changed)), Some(fingerprint.clone()));
        }
    }

    #[test]
    fn proxy_and_arti_config_builders_enforce_safety_and_redaction() -> Result<()> {
        let proxy = ProxyConfig {
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port: 8888,
            username: Some("corp_user".into()),
            password: Some(SecretString::from("super-secret-proxy-pw")),
        };
        let dbg = format!("{proxy:?}");
        assert!(!dbg.contains("super-secret-proxy-pw"));
        assert!(!dbg.contains("corp_user"));
        assert!(dbg.contains("[REDACTED]"));

        let proto = build_proxy_protocol(&proxy)?;
        assert!(matches!(proto, ProxyProtocol::HttpConnect { .. }));

        // Password without username must fail cleanly
        let bad_proxy = ProxyConfig {
            username: None,
            ..proxy.clone()
        };
        assert!(matches!(
            build_proxy_protocol(&bad_proxy),
            Err(SubrosaError::ProxyConfig(_))
        ));

        let dir = tempdir()?;
        let state_dir = dir.path().join("state");
        let cache_dir = dir.path().join("cache");

        // Direct + proxy
        let direct_cfg = NetworkConfig {
            mode: TransportMode::Direct,
            bridge_lines: vec![],
            pt_binary_path: None,
            proxy: Some(proxy.clone()),
        };
        assert!(build_arti_config(&state_dir, &cache_dir, &direct_cfg).is_ok());

        // Bridge + PT binary + proxy
        let fake_pt = dir.path().join("lyrebird");
        std::fs::write(&fake_pt, b"")?;
        let bridge_cfg = NetworkConfig {
            mode: TransportMode::BridgeObfs4,
            bridge_lines: vec![
                "Bridge obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg iat-mode=0".into(),
            ],
            pt_binary_path: Some(fake_pt),
            proxy: Some(proxy),
        };
        assert!(build_arti_config(&state_dir, &cache_dir, &bridge_cfg).is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn loopback_http_auth_adapter_injects_basic_credentials() -> Result<()> {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream_listener.local_addr()?;
        let expected_auth = format!(
            "Basic {}",
            BASE64_STD.encode(b"alice_corp:pass_secret_123")
        );

        let upstream_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = upstream_listener.accept().await {
                let Ok(hdrs) = read_http_headers_exact(&mut sock).await else {
                    return;
                };
                let text = String::from_utf8_lossy(&hdrs);
                let ok = text.lines().any(|line| {
                    line.split_once(':').is_some_and(|(k, v)| {
                        k.trim().eq_ignore_ascii_case("proxy-authorization")
                            && v.trim() == expected_auth
                    })
                });
                if ok {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let _ = sock.flush().await;
                    let mut ping = [0u8; 4];
                    if sock.read_exact(&mut ping).await.is_ok() {
                        let _ = sock.write_all(b"PONG").await;
                    }
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                        .await;
                }
            }
        });

        let proxy_cfg = ProxyConfig {
            scheme: "http".into(),
            host: upstream_addr.ip().to_string(),
            port: upstream_addr.port(),
            username: Some("alice_corp".into()),
            password: Some(SecretString::from("pass_secret_123")),
        };
        let (adapter_addr, adapter_task) = start_loopback_http_auth_adapter(&proxy_cfg).await?;

        let mut client = TcpStream::connect(adapter_addr).await?;
        client
            .write_all(b"CONNECT 198.51.100.10:443 HTTP/1.1\r\nHost: 198.51.100.10:443\r\n\r\n")
            .await?;
        client.flush().await?;
        let resp = read_http_headers_exact(&mut client).await?;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));

        client.write_all(b"PING").await?;
        let mut pong = [0u8; 4];
        client.read_exact(&mut pong).await?;
        assert_eq!(&pong, b"PONG");

        adapter_task.abort();
        upstream_task.abort();
        Ok(())
    }

    #[test]
    fn derive_onion_endpoint_from_seed_is_deterministic_and_unique() -> Result<()> {
        let ep1 = derive_onion_endpoint_from_seed(&[0x11u8; 32])?;
        let ep1_repeat = derive_onion_endpoint_from_seed(&[0x11u8; 32])?;
        let ep2 = derive_onion_endpoint_from_seed(&[0x22u8; 32])?;
        assert_eq!(ep1, ep1_repeat);
        assert_ne!(ep1, ep2);
        assert!(
            std::path::Path::new(ep1.as_str())
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("onion"))
        );
        assert_eq!(ep1.as_str().len(), 62);
        Ok(())
    }

    #[test]
    fn connection_telemetry_state_tracks_ring_buffer_and_padded_traffic() {
        let mut state = ConnectionTelemetryState::offline();
        assert_eq!(state.bootstrap_percent, 0);
        assert!(state.events.is_empty());

        for idx in 0..25 {
            state.push_event("info", format!("ereignis-{idx}"));
        }
        assert_eq!(state.events.len(), MAX_TELEMETRY_EVENTS);
        assert_eq!(state.events.front().map(|e| e.message.as_str()), Some("ereignis-9"));

        state.record_tx(8192, 420);
        state.record_rx(4096, false);
        state.record_rx(4096, true);
        assert_eq!(state.frames_sent, 1);
        assert_eq!(state.bytes_sent_padded, 8192);
        assert_eq!(state.last_roundtrip_ms, Some(420));
        assert_eq!(state.frames_received, 2);
        assert_eq!(state.bytes_received_padded, 8192);
        assert_eq!(frac_to_percent(0.0), 0);
        assert_eq!(frac_to_percent(0.54), 54);
        assert_eq!(frac_to_percent(1.0), 100);
    }

    #[test]
    fn published_endpoint_reports_recovery_when_arti_bootstraps_again() {
        assert_eq!(
            map_hs_state(State::Bootstrapping, true),
            ReachabilityState::DegradedRetry
        );
        assert_eq!(
            map_hs_state(State::Running, true),
            ReachabilityState::Published
        );
        assert_eq!(
            map_hs_state(State::Shutdown, true),
            ReachabilityState::DegradedRetry
        );
    }

    #[test]
    fn map_hs_state_treats_degraded_reachable_as_published_and_recovering_as_retry() {
        assert_eq!(
            map_hs_state(State::Running, false),
            ReachabilityState::Published
        );
        assert_eq!(
            map_hs_state(State::DegradedReachable, false),
            ReachabilityState::Published
        );
        assert_eq!(
            map_hs_state(State::Recovering, false),
            ReachabilityState::DegradedRetry
        );
        assert_eq!(
            map_hs_state(State::DegradedUnreachable, false),
            ReachabilityState::DegradedRetry
        );
        assert_eq!(
            map_hs_state(State::Broken, false),
            ReachabilityState::DegradedRetry
        );
        assert_eq!(
            map_hs_state(State::Bootstrapping, false),
            ReachabilityState::Bootstrapping
        );
    }
}
