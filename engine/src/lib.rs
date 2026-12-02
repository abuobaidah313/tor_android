use std::{
    ffi::CStr,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::raw::c_char,
    path::PathBuf,
    slice,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI32, AtomicU16, AtomicU32, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use arti_client::{
    BootstrapBehavior, TorClient, TorClientConfig,
    config::{
        BridgeConfigBuilder, TorClientConfigBuilder, onion_service::OnionServiceConfigBuilder,
    },
};
use async_channel::{Receiver, Sender};
use async_std::net::{TcpListener, TcpStream};
use futures::{
    FutureExt, StreamExt,
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
};
use once_cell::sync::Lazy;
use parking_lot::{Mutex, RwLock};
use safelog::DisplayRedacted;
use serde::Deserialize;
use tor_cell::relaycell::msg::Connected;
use tor_config::ExplicitOrAuto;
use tor_hscrypto::pk::HsIdKeypair;
use tor_hsservice::{HsNickname, StreamRequest, handle_rend_requests};
use tor_keymgr::config::ArtiKeystoreKind;
use tor_llcrypto::pk::ed25519;
use tor_proto::stream::IncomingStreamRequest;
use tor_rtcompat::{ToplevelBlockOn, async_std::AsyncStdRustlsRuntime};
use zeroize::Zeroizing;

#[cfg(target_os = "windows")]
const ARTI_COMPONENT_VERSION: &str = "0.48.0";
#[cfg(not(target_os = "windows"))]
const ARTI_COMPONENT_VERSION: &str = "0.48.0";

#[cfg(target_os = "windows")]
fn init_windows_tracing() {
    use std::sync::Once;
    use tracing_subscriber::EnvFilter;

    static INIT: Once = Once::new();
    INIT.call_once(|| {
        // RUST_LOG can override this when deeper diagnostics are needed.  The
        // default is intentionally focused on directory bootstrap and avoids
        // turning every Tor subsystem up to debug.
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            EnvFilter::new(
                "warn,chat_tor_native=info,arti_client=debug,tor_dirmgr=trace,tor_dirclient=trace,tor_guardmgr=debug,tor_chanmgr=debug,tor_circmgr=debug,tor_proto=debug,tor_netdoc=trace,tor_checkable=trace,tor_consdiff=trace,tor_log_ratelim=trace",
            )
        });

        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(true)
            .with_thread_ids(true)
            .with_thread_names(true)
            .with_ansi(false)
            .try_init();

        // This one unconditional line proves that the new DLL is loaded and
        // records the Windows clock used by Arti. A bad clock is one documented
        // cause of a directory bootstrap that fetches without making progress.
        eprintln!(
            "chat_tor_native: Windows Tor diagnostics enabled; Arti components={}; transport=async-std/rustls; flowctl-cc=disabled; fallback-bootstrap=IPv4-only; system_time={:?}",
            ARTI_COMPONENT_VERSION,
            std::time::SystemTime::now(),
        );
    });
}

// Stable native ABI status values used by Dart:
// 0 stopped/idle, 1 native service starting or Tor bootstrapping,
// 2 connected, 3 stopping current Tor session, 4 failed.
static PROBE_REQUESTED: AtomicBool = AtomicBool::new(false);
// Only application bytes read from a remote onion stream count. Local writes
// and directory traffic do not prove an established chat circuit is usable.
static REMOTE_READS: AtomicU32 = AtomicU32::new(0);
static OUTBOUND_OPENS: AtomicU32 = AtomicU32::new(0);
static LAST_DIAL_PROBE: Mutex<Option<Instant>> = Mutex::new(None);
static LINK_ONLINE: AtomicBool = AtomicBool::new(true);
static LINK_EPOCH: AtomicU32 = AtomicU32::new(0);
static VERIFIED_LINK: AtomicU32 = AtomicU32::new(0);
static LINK_EVENTS: Lazy<(Sender<()>, Receiver<()>)> = Lazy::new(|| async_channel::bounded(1));
static STATUS: AtomicI32 = AtomicI32::new(0);
static OUTBOUND_PORT: AtomicU16 = AtomicU16::new(0);
static INBOX_PORT: AtomicU16 = AtomicU16::new(0);
static VIRTUAL_PORT: AtomicU16 = AtomicU16::new(17666);
static ONION: Lazy<RwLock<String>> = Lazy::new(|| RwLock::new(String::new()));
static ERROR: Lazy<RwLock<String>> = Lazy::new(|| RwLock::new(String::new()));
static BOOTSTRAP_DETAIL: Lazy<RwLock<String>> =
    Lazy::new(|| RwLock::new(String::from("native Tor service idle")));
static BRIDGE_TOKEN: Lazy<RwLock<String>> = Lazy::new(|| RwLock::new(String::new()));
static TOR_BRIDGE_LINES: Lazy<RwLock<Vec<String>>> = Lazy::new(|| RwLock::new(Vec::new()));

// FFI calls may arrive concurrently from Flutter's UI isolate and its Android
// foreground-service isolate. This lock only serializes tiny command/config
// updates; it never owns or blocks the Arti runtime itself.
static CONTROL: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

// Exactly one process-wide native service thread is created. Unlike previous
// builds, Flutter never creates/destroys an async runtime. The service thread
// owns one explicit Arti runtime for the process lifetime and receives lightweight
// start/stop commands over this channel. Android stays on its already-working
// Arti 0.45 async-std/rustls stack. Windows uses the same published Arti 0.45
// component generation and the exact same async-std/rustls transport features.
// Windows-only congestion control is intentionally disabled. During first
// directory bootstrap only, the compiled-in fallback list is restricted to
// IPv4 ORPorts to avoid black-holed IPv6 sibling attempts.
//
// IMPORTANT: Windows does not add its own directory-consensus watchdog. Arti's
// directory manager is allowed to run its normal retry/backoff state machine.
static SERVICE_TX: Lazy<Mutex<Option<Sender<ControlCommand>>>> = Lazy::new(|| Mutex::new(None));
static SERVICE_THREAD_ALIVE: AtomicBool = AtomicBool::new(false);

#[derive(Deserialize)]
struct BridgeRequest {
    token: String,
    host: String,
    port: u16,
    #[serde(default)]
    bridge_protocol: Option<u8>,
    #[serde(default)]
    op: Option<String>,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    want_ready: Option<bool>,
    #[serde(default)]
    want_structured_errors: Option<bool>,
}

struct SessionConfig {
    state: PathBuf,
    cache: PathBuf,
    seed: Zeroizing<[u8; 32]>,
    bridge_lines: Vec<String>,
}

enum ControlCommand {
    Start(SessionConfig),
    Stop,
}

fn cstr(ptr: *const u8) -> Result<String> {
    if ptr.is_null() {
        return Err(anyhow!("null string"));
    }
    let c = unsafe { CStr::from_ptr(ptr as *const c_char) };
    Ok(c.to_str()?.to_owned())
}

fn is_v3_onion(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let Some(label) = lower.strip_suffix(".onion") else {
        return false;
    };
    label.len() == 56
        && label
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

fn set_error(err: impl std::fmt::Display) {
    let message = err.to_string();
    *ERROR.write() = message.clone();
    *BOOTSTRAP_DETAIL.write() = format!("failed: {message}");
    OUTBOUND_PORT.store(0, Ordering::SeqCst);
    STATUS.store(4, Ordering::SeqCst);
}

fn set_bootstrap_detail(value: impl Into<String>) {
    *BOOTSTRAP_DETAIL.write() = value.into();
}

fn reset_session_state() {
    STATUS.store(0, Ordering::SeqCst);
    OUTBOUND_PORT.store(0, Ordering::SeqCst);
    ONION.write().clear();
    ERROR.write().clear();
    BRIDGE_TOKEN.write().clear();
    INBOX_PORT.store(0, Ordering::SeqCst);
    set_bootstrap_detail("native Tor service idle");
}

async fn wait_for_cancel(cancel: Receiver<()>) {
    // Closing the channel wakes all stream and session waiters at once.
    let _ = cancel.recv().await;
}

fn build_config(
    state: PathBuf,
    cache: PathBuf,
    bridge_lines: &[String],
) -> Result<TorClientConfig> {
    let mut b = TorClientConfigBuilder::from_directories(state, cache);

    // The durable onion identity seed belongs to Flutter secure storage.
    // Arti's primary keystore stays memory-only in this embedding.
    b.storage()
        .keystore()
        .primary()
        .kind(ExplicitOrAuto::Explicit(ArtiKeystoreKind::Ephemeral));

    // Keep Arti's built-in directory download schedules. The previous Windows
    // override increased retry counts/parallelism, but the failing trace shows a
    // single attempt remaining online and authenticated while stuck at
    // NoConsensus. Changing the retry schedule does not address that runtime-level
    // stall and diverges from Arti's tested defaults.

    #[cfg(target_os = "windows")]
    {
        // The v4 trace proved that Windows receives a useful consensus response,
        // while Arti simultaneously races IPv4 and IPv6 ORPorts for the compiled-in
        // fallback directories. Some of those sibling attempts remain alive until
        // their circuits expire. Restrict ONLY the initial fallback-directory list
        // to IPv4 on Windows so a broken/black-holed IPv6 path cannot keep the
        // bootstrap request graph pending after an IPv4 response has succeeded.
        // Once a consensus is available, normal Tor path selection is unchanged.
        let fallbacks = b.tor_network().fallback_caches();
        let mut removed_ipv6_orports = 0_usize;
        fallbacks.retain_mut(|fallback| {
            let ports = fallback.orports();
            let before = ports.len();
            ports.retain(|addr| addr.is_ipv4());
            removed_ipv6_orports += before.saturating_sub(ports.len());
            !ports.is_empty()
        });
        tracing::info!(
            target: "chat_tor_native",
            removed_ipv6_orports,
            remaining_fallbacks = fallbacks.len(),
            "Windows bootstrap fallback list restricted to IPv4 ORPorts"
        );
    }

    // Arti itself does not ship PT executables. This checkpoint supports
    // ordinary/vanilla bridge lines. obfs4/WebTunnel can be added by bundling
    // a reviewed PT component and enabling Arti's pt-client feature.
    for line in bridge_lines {
        let bridge: BridgeConfigBuilder =
            line.parse().with_context(|| "invalid Tor bridge line")?;
        match bridge.get_transport().unwrap_or("bridge") {
            "" | "-" | "bridge" => {}
            transport => {
                return Err(anyhow!(
                    "Tor bridge transport '{transport}' is not bundled; use a direct bridge or bundle a pluggable transport"
                ));
            }
        }
        b.bridges().bridges().push(bridge);
    }

    Ok(b.build()?)
}

fn describe_bootstrap(client: &TorClient<AsyncStdRustlsRuntime>) -> String {
    let status = client.bootstrap_status();
    let progress = (status.as_frac() * 100.0).clamp(0.0, 100.0);
    let ready = status.ready_for_traffic();
    if let Some(blockage) = status.blocked() {
        format!("progress={progress:.1}%; ready={ready}; blocked: {blockage:?}; status={status:?}")
    } else {
        format!("progress={progress:.1}%; ready={ready}; status={status:?}")
    }
}

async fn pump<R, W>(mut reader: R, mut writer: W, from_onion: bool) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // Arti DataStream buffers writes. Flush every forwarded chunk so small chat
    // frames/receipts are not held waiting for a larger Tor-cell batch.
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let n = reader.read(&mut buffer).await?;
        if n == 0 {
            writer.flush().await?;
            writer.close().await?;
            return Ok(());
        }
        if from_onion {
            REMOTE_READS.fetch_add(1, Ordering::Relaxed);
        }
        writer.write_all(&buffer[..n]).await?;
        writer.flush().await?;
    }
}

async fn relay_bidirectional<A, B>(a: A, b: B) -> std::io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (a_read, a_write) = a.split();
    let (b_read, b_write) = b.split();
    let _ = futures::future::try_join(pump(a_read, b_write, false), pump(b_read, a_write, true)).await?;
    Ok(())
}

async fn relay_with_cancel<A, B>(a: A, b: B, cancel: Receiver<()>) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let relay = relay_bidirectional(a, b).fuse();
    let stopped = wait_for_cancel(cancel).fuse();
    futures::pin_mut!(relay, stopped);
    futures::select! {
        result = relay => result.map_err(Into::into),
        _ = stopped => Ok(()),
    }
}

// TOR_CHAT_STEP06_PREFACE_HARDENED: bound memory and idle time before token validation.
const MAX_BRIDGE_PREFACE_BYTES: usize = 4096;
const BRIDGE_PREFACE_TIMEOUT: Duration = Duration::from_secs(10);

// The BufReader may also receive P2P data after the newline. Consume exactly
// the preface bytes here and retain the reader when forwarding the P2P stream.
async fn read_bounded_bridge_preface<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> std::io::Result<Option<String>> {
    let mut raw = Vec::with_capacity(256);
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(None);
        }
        let end = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |position| position + 1);
        if raw.len().saturating_add(end) > MAX_BRIDGE_PREFACE_BYTES {
            return Ok(None);
        }
        let found_newline = available[end - 1] == b'\n';
        raw.extend_from_slice(&available[..end]);
        futures::io::AsyncBufRead::consume(std::pin::Pin::new(&mut *reader), end);
        if found_newline {
            return Ok(String::from_utf8(raw).ok());
        }
    }
}

async fn write_bridge_outcome<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    request_id: &str,
    code: Option<&str>,
) -> Result<()> {
    let bytes = bridge_control_response(request_id, code)?;
    reader.get_mut().write_all(&bytes).await?;
    reader.get_mut().flush().await?;
    Ok(())
}

// An offline peer and an unusable local circuit can produce the same dial
// error. Verify the local path separately, once per window across all peers.
fn request_dial_health_check() {
    let mut last = LAST_DIAL_PROBE.lock();
    if last.is_some_and(|at| at.elapsed() < Duration::from_secs(60)) {
        return;
    }
    *last = Some(Instant::now());
    PROBE_REQUESTED.store(true, Ordering::SeqCst);
    let _ = LINK_EVENTS.0.try_send(());
}

async fn handle_outbound_connection(
    client: Arc<TorClient<AsyncStdRustlsRuntime>>,
    socket: TcpStream,
    cancel: Receiver<()>,
) -> Result<()> {
    let mut reader = BufReader::new(socket);
    let line = {
        let preface = async_std::future::timeout(
            BRIDGE_PREFACE_TIMEOUT,
            read_bounded_bridge_preface(&mut reader),
        )
        .fuse();
        let stopped = wait_for_cancel(cancel.clone()).fuse();
        futures::pin_mut!(preface, stopped);
        futures::select! {
            result = preface => match result {
                Ok(Ok(Some(line))) => line,
                _ => return Ok(()),
            },
            _ = stopped => return Ok(()),
        }
    };

    let Ok(req) = serde_json::from_str::<BridgeRequest>(line.trim()) else {
        return Ok(());
    };
    // Fail closed on legacy/partial requests. No P2P bytes are forwarded until
    // the peer has seen a matching READY reply for the v2 request ID.
    let Ok(request_id) = bridge_v2_request_id(&req) else {
        return Ok(());
    };
    let request_id = request_id.to_owned();
    if req.token != *BRIDGE_TOKEN.read() {
        write_bridge_outcome(&mut reader, &request_id, Some("TOR_BRIDGE_TOKEN_INVALID")).await?;
        return Ok(());
    }
    let release_tls = req.op.as_deref() == Some("release_tls");
    let allowed = if release_tls {
        req.port == 443 && matches!(req.host.as_str(), "github.com" | "release-assets.githubusercontent.com")
    } else {
        is_v3_onion(&req.host) && req.port != 0
    };
    if !allowed {
        write_bridge_outcome(&mut reader, &request_id, Some("TOR_BRIDGE_REQUEST_INVALID")).await?;
        return Ok(());
    }

    let connect = async_std::future::timeout(
        Duration::from_secs(40),
        client.connect((req.host.as_str(), req.port)),
    )
    .fuse();
    let stopped = wait_for_cancel(cancel.clone()).fuse();
    futures::pin_mut!(connect, stopped);
    let tor_stream = futures::select! {
        result = connect => match result {
            Ok(Ok(stream)) => stream,
            Ok(Err(_)) => {
                request_dial_health_check();
                write_bridge_outcome(&mut reader, &request_id, Some("TOR_BRIDGE_ONION_UNREACHABLE")).await?;
                return Ok(());
            }
            Err(_) => {
                request_dial_health_check();
                write_bridge_outcome(&mut reader, &request_id, Some("TOR_BRIDGE_STREAM_TIMEOUT")).await?;
                return Ok(());
            }
        },
        _ = stopped => return Ok(()),
    };
    if cancel.is_closed() {
        return Ok(());
    }
    OUTBOUND_OPENS.fetch_add(1, Ordering::Relaxed);
    if !release_tls {
        write_bridge_outcome(&mut reader, &request_id, None).await?;
    }
    // Keep BufReader intact: any early P2P bytes remain available to the relay.
    relay_with_cancel(reader, tor_stream, cancel).await
}

// BEGIN_DIR opens through Arti's authenticated relay connection. It opens
// optimistically, so wait for the relay's CONNECTED cell before trusting it.
async fn verify_outbound_link(client: &TorClient<AsyncStdRustlsRuntime>) -> Result<()> {
    let directory = client.dirmgr()?.timely_netdir()?;
    let tunnel = client.circmgr()?.get_or_launch_dir(directory.as_ref().into()).await?;
    let mut stream = tunnel.begin_dir_stream().await?;
    stream.wait_for_connection().await?;
    Ok(())
}

async fn monitor_tor_traffic(client: Arc<TorClient<AsyncStdRustlsRuntime>>) -> Result<()> {
    let mut missed = 0;
    let mut previous_epoch = LINK_EPOCH.load(Ordering::SeqCst);
    loop {
        let interval = match missed { 0 => 30, 1 => 3, _ => 10 };
        let _ = async_std::future::timeout(Duration::from_secs(interval), LINK_EVENTS.1.recv()).await;
        let epoch = LINK_EPOCH.load(Ordering::SeqCst);
        if epoch != previous_epoch {
            missed = 0;
            previous_epoch = epoch;
        }
        let forced = PROBE_REQUESTED.swap(false, Ordering::SeqCst);
        if !LINK_ONLINE.load(Ordering::SeqCst) || STATUS.load(Ordering::SeqCst) != 2 {
            missed = 0;
            continue;
        }
        let verified = epoch == VERIFIED_LINK.load(Ordering::SeqCst);
        if verified && !forced && missed == 0 && tor_proto::time_since_last_incoming_traffic()
            .is_some_and(|age| age < Duration::from_secs(60)) {
            continue;
        }
        let reads_before = REMOTE_READS.load(Ordering::Relaxed);
        let opens_before = OUTBOUND_OPENS.load(Ordering::Relaxed);
        let result = async_std::future::timeout(Duration::from_secs(25), verify_outbound_link(&client)).await;
        if epoch != LINK_EPOCH.load(Ordering::SeqCst) || !LINK_ONLINE.load(Ordering::SeqCst) {
            missed = 0;
            continue;
        }
        let idle_traffic = verified && !forced && missed == 0
            && REMOTE_READS.load(Ordering::Relaxed) != reads_before;
        if matches!(result, Ok(Ok(()))) || idle_traffic
            || OUTBOUND_OPENS.load(Ordering::Relaxed) != opens_before {
            VERIFIED_LINK.store(epoch, Ordering::SeqCst);
            missed = 0;
            continue;
        }
        missed += 1;
        if missed == 2 {
            VERIFIED_LINK.store(epoch.wrapping_sub(1), Ordering::SeqCst);
        } else if missed >= 3 {
            return Err(anyhow!("repeated outbound Tor reachability failures"));
        }
    }
}

async fn serve_onion_stream(
    stream: StreamRequest,
    inbox_port: u16,
    virtual_port: u16,
    cancel: Receiver<()>,
) -> Result<()> {
    match stream.request() {
        IncomingStreamRequest::Begin(begin) if u16::from(begin.port()) == virtual_port => {
            let accept = stream.accept(Connected::new_empty()).fuse();
            let stopped = wait_for_cancel(cancel.clone()).fuse();
            futures::pin_mut!(accept, stopped);
            let tor_stream = futures::select! {
                result = accept => result?,
                _ = stopped => return Ok(()),
            };

            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), inbox_port);
            let connect = TcpStream::connect(addr).fuse();
            let stopped = wait_for_cancel(cancel.clone()).fuse();
            futures::pin_mut!(connect, stopped);
            let local = futures::select! {
                result = connect => result.context("connect local P2P inbox")?,
                _ = stopped => return Ok(()),
            };

            relay_with_cancel(local, tor_stream, cancel).await
        }
        _ => {
            let _ = stream.shutdown_circuit();
            Ok(())
        }
    }
}

async fn run_session(
    runtime: AsyncStdRustlsRuntime,
    mut cfg: SessionConfig,
    cancel: Receiver<()>,
) -> Result<()> {
    if cancel.is_closed() {
        return Ok(());
    }

    LINK_ONLINE.store(true, Ordering::SeqCst);
    VERIFIED_LINK.store(LINK_EPOCH.load(Ordering::SeqCst), Ordering::SeqCst);
    set_bootstrap_detail("native service: building Tor configuration");
    let tor_cfg = build_config(cfg.state, cfg.cache, &cfg.bridge_lines)?;
    if cancel.is_closed() {
        return Ok(());
    }

    // IMPORTANT: this is the only TorClient constructor in the process. The
    // permanent Rust service owns one explicit async-std/rustls runtime. This
    // deliberately matches the transport/runtime stack that already works on
    // Android. Windows no longer enables a separate congestion-control feature.
    #[cfg(target_os = "windows")]
    set_bootstrap_detail(format!(
        "native service: creating Arti {ARTI_COMPONENT_VERSION} client on async-std/rustls runtime; flowctl-cc disabled"
    ));
    #[cfg(not(target_os = "windows"))]
    set_bootstrap_detail(format!(
        "native service: creating Arti {ARTI_COMPONENT_VERSION} client on async-std/rustls runtime"
    ));
    // `create_unbootstrapped_async()` borrows the builder. The builder's option
    // setters consume and return `Self`, so bind the completed builder first,
    // then create the borrowing future from that stable value.
    let client_builder = TorClient::with_runtime(runtime.clone())
        .config(tor_cfg)
        .bootstrap_behavior(BootstrapBehavior::Manual)
        .local_resource_timeout(Duration::ZERO);
    let create = client_builder.create_unbootstrapped_async().fuse();
    let stopped = wait_for_cancel(cancel.clone()).fuse();
    futures::pin_mut!(create, stopped);
    let client = futures::select! {
        result = create => result.context("create unbootstrapped Tor client")?,
        _ = stopped => return Ok(()),
    };

    set_bootstrap_detail(format!(
        "native service: Arti {ARTI_COMPONENT_VERSION} client created; starting Tor network bootstrap"
    ));
    let bootstrap = client.bootstrap().fuse();
    futures::pin_mut!(bootstrap);
    let bootstrap_started = Instant::now();
    let mut best_progress = client.bootstrap_status().as_frac();
    let mut last_progress_at = bootstrap_started;

    loop {
        let heartbeat = async_std::task::sleep(Duration::from_secs(3)).fuse();
        let stopped = wait_for_cancel(cancel.clone()).fuse();
        futures::pin_mut!(heartbeat, stopped);
        futures::select! {
            result = bootstrap => {
                result.context("Tor bootstrap failed")?;
                break;
            }
            _ = stopped => return Ok(()),
            _ = heartbeat => {
                let elapsed = bootstrap_started.elapsed().as_secs();
                let current_progress = client.bootstrap_status().as_frac();
                if current_progress > best_progress + 0.001 {
                    best_progress = current_progress;
                    last_progress_at = Instant::now();
                }
                set_bootstrap_detail(format!(
                    "{}; elapsed={}s; no_progress={}s",
                    describe_bootstrap(&client),
                    elapsed,
                    last_progress_at.elapsed().as_secs(),
                ));

                // Do not impose a Windows-only "NoConsensus" timeout here.
                // Arti owns directory bootstrap retry/backoff. A slow or filtered
                // network can legitimately spend more than 90 seconds constructing
                // a directory circuit and then recover. Aborting here used to reset
                // that work before Arti could finish or report its own error.
            }
        }
    }

    set_bootstrap_detail("Tor bootstrap complete; preparing local P2P bridge");
    let bridge = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .context("bind local outbound Tor bridge")?;
    OUTBOUND_PORT.store(bridge.local_addr()?.port(), Ordering::SeqCst);

    let id_key = ed25519::Keypair::from(&*cfg.seed);
    let expanded = ed25519::ExpandedKeypair::from(&id_key);
    let hsid_key = HsIdKeypair::from(expanded);
    cfg.seed.fill(0);

    let nickname: HsNickname = "chat-p2p".parse()?;
    let svc_cfg = OnionServiceConfigBuilder::default()
        .nickname(nickname)
        .build()?;
    let Some((service, rend_requests)) =
        client.launch_onion_service_with_hsid(svc_cfg, hsid_key)?
    else {
        return Err(anyhow!("onion service disabled"));
    };

    let onion = service
        .onion_address()
        .ok_or_else(|| anyhow!("onion service address unavailable"))?
        .display_unredacted()
        .to_string();
    if !is_v3_onion(&onion) {
        return Err(anyhow!("invalid generated onion address"));
    }
    *ONION.write() = onion;
    let health = monitor_tor_traffic(client.clone()).fuse();
    futures::pin_mut!(health);

    // The onion address is derived locally and exists before publication.
    // Follow Arti's client and service status streams for actual readiness.
    let mut client_events = Box::pin(client.bootstrap_events());
    let mut service_events = Box::pin(service.status_events());
    let mut previously_ready = false;
    let mut recovery_deadline = None;
    let mut stream_requests = Box::pin(handle_rend_requests(rend_requests));
    loop {
        // Reachability of our published address governs new inbound dials.
        // Outbound chat only requires the authenticated Tor client and bridge.
        if matches!(service.status().state(), tor_hsservice::status::State::Broken) {
            return Err(anyhow!("onion service failed to recover"));
        }
        let ready = client.bootstrap_status().ready_for_traffic();
        if ready && !previously_ready {
            set_bootstrap_detail("Tor client ready for outgoing traffic");
            STATUS.store(2, Ordering::SeqCst);
            previously_ready = true;
            recovery_deadline = None;
        } else if previously_ready && !ready {
            // Keep the same client, guards, identity and listener while Arti
            // rebuilds circuits or republishes a temporarily unreachable service.
            STATUS.store(1, Ordering::SeqCst);
            previously_ready = false;
            recovery_deadline = Some(Instant::now() + Duration::from_secs(120));
        }
        let recovery = async {
            match recovery_deadline {
                Some(deadline) => async_std::task::sleep(deadline.saturating_duration_since(Instant::now())).await,
                None => futures::future::pending::<()>().await,
            }
        }.fuse();
        futures::pin_mut!(recovery);
        let accept_local = bridge.accept().fuse();
        let next_rend = stream_requests.next().fuse();
        let client_changed = client_events.next().fuse();
        let service_changed = service_events.next().fuse();
        let stopped = wait_for_cancel(cancel.clone()).fuse();
        futures::pin_mut!(accept_local, next_rend, stopped, client_changed, service_changed);

        futures::select! {
            _ = stopped => break,
            result = health => return result,
            _ = recovery => return Err(anyhow!("Tor client recovery timed out")),
            update = client_changed => {
                if update.is_none() { return Err(anyhow!("Tor status stream closed")); }
            }
            update = service_changed => {
                if update.is_none() { return Err(anyhow!("Onion status stream closed")); }
            }
            accepted = accept_local => {
                match accepted {
                    Ok((socket, _)) => {
                        let client = client.clone();
                        let cancel = cancel.clone();
                        async_std::task::spawn(async move {
                            let _ = handle_outbound_connection(client, socket, cancel).await;
                        });
                    }
                    Err(err) => {
                        if !cancel.is_closed() {
                            return Err(err).context("accept local outbound Tor bridge");
                        }
                    }
                }
            }
            request = next_rend => {
                let Some(req) = request else {
                    if cancel.is_closed() {
                        break;
                    }
                    return Err(anyhow!("onion service request stream ended"));
                };
                let inbox = INBOX_PORT.load(Ordering::SeqCst);
                let virt = VIRTUAL_PORT.load(Ordering::SeqCst);
                let cancel = cancel.clone();
                async_std::task::spawn(async move {
                    let _ = serve_onion_stream(req, inbox, virt, cancel).await;
                });
            }
        }
    }

    drop(service);
    Ok(())
}

async fn native_service_loop(
    runtime: AsyncStdRustlsRuntime,
    rx: Receiver<ControlCommand>,
) -> Result<()> {
    let mut queued_start: Option<SessionConfig> = None;

    loop {
        let cfg = if let Some(cfg) = queued_start.take() {
            cfg
        } else {
            match rx.recv().await {
                Ok(ControlCommand::Start(cfg)) => cfg,
                Ok(ControlCommand::Stop) => {
                    reset_session_state();
                    continue;
                }
                Err(_) => return Ok(()),
            }
        };

        ERROR.write().clear();
        ONION.write().clear();
        OUTBOUND_PORT.store(0, Ordering::SeqCst);
        STATUS.store(1, Ordering::SeqCst);
        set_bootstrap_detail("native service: starting Tor session");

        let (_cancel_sender, cancel) = async_channel::bounded::<()>(1);
        let session = run_session(runtime.clone(), cfg, cancel.clone()).fuse();
        futures::pin_mut!(session);

        let mut stopping = false;
        let mut start_after_stop: Option<SessionConfig> = None;

        loop {
            let command = rx.recv().fuse();
            futures::pin_mut!(command);
            futures::select! {
                result = session => {
                    let was_cancelled = !cancel.close();
                    if was_cancelled {
                        reset_session_state();
                    } else {
                        match result {
                            Ok(()) => set_error("Tor session ended unexpectedly"),
                            Err(err) => set_error(err),
                        }
                    }
                    break;
                }
                command = command => {
                    match command {
                        Ok(ControlCommand::Stop) => {
                            if !stopping {
                                stopping = true;
                                STATUS.store(3, Ordering::SeqCst);
                                set_bootstrap_detail("native service: stopping current Tor session");
                                cancel.close();
                            }
                            start_after_stop = None;
                        }
                        Ok(ControlCommand::Start(new_cfg)) => {
                            if stopping {
                                // A restart command arrived while teardown was in
                                // progress. Keep only the newest start request.
                                start_after_stop = Some(new_cfg);
                            } else {
                                // Duplicate starts are common when both Flutter
                                // isolates observe connectivity changes. Routing
                                // ports/token are updated synchronously by FFI,
                                // so an active Tor session must not be recreated.
                                drop(new_cfg);
                            }
                        }
                        Err(_) => {
                            stopping = true;
                            cancel.close();
                        }
                    }
                }
            }
        }

        if let Some(cfg) = start_after_stop {
            queued_start = Some(cfg);
        }
    }
}

fn native_service_main(rx: Receiver<ControlCommand>) {
    SERVICE_THREAD_ALIVE.store(true, Ordering::SeqCst);
    #[cfg(target_os = "windows")]
    init_windows_tracing();
    set_bootstrap_detail(format!(
        "native service: initializing Arti {ARTI_COMPONENT_VERSION} explicit async-std/rustls runtime"
    ));

    // Match the already-working Android runtime on Windows too. Arti's binary
    // installs a Rustls crypto provider before constructing this runtime. If a
    // compatible provider is already installed, the second install is harmless.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let result = (|| -> Result<()> {
        let runtime = AsyncStdRustlsRuntime::create()
            .context("create dedicated async-std/rustls Arti runtime")?;

        #[cfg(target_os = "windows")]
        {
            // Arti's embedding documentation recommends installing the runtime
            // used by its rate-limited logging subsystem before constructing a
            // TorClient. Without this, repeated circuit/directory failures can be
            // absent from the visible trace even though bootstrap is waiting on
            // them.
            match tor_log_ratelim::install_runtime(runtime.clone()) {
                Ok(()) => eprintln!("chat_tor_native: Arti rate-limited logging runtime installed"),
                Err(err) => eprintln!(
                    "chat_tor_native: Arti rate-limited logging runtime install result: {err:?}"
                ),
            }
        }

        set_bootstrap_detail("native service ready; waiting for Tor start command");
        runtime.clone().block_on(native_service_loop(runtime, rx))
    })();

    SERVICE_THREAD_ALIVE.store(false, Ordering::SeqCst);
    if let Err(err) = result {
        set_error(err);
    }
}

fn service_sender() -> Result<Sender<ControlCommand>> {
    let mut slot = SERVICE_TX.lock();
    if let Some(sender) = slot.as_ref() {
        if !sender.is_closed() {
            return Ok(sender.clone());
        }
    }

    // A failed runtime initialization drops the receiver and closes the old
    // channel. Let a later user/automatic retry recreate the permanent native
    // service instead of poisoning the process until app restart.
    let (tx, rx) = async_channel::unbounded();
    thread::Builder::new()
        .name("chat-tor-service".into())
        .spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                native_service_main(rx);
            }));
            if outcome.is_err() {
                SERVICE_THREAD_ALIVE.store(false, Ordering::SeqCst);
                set_error("native Tor service panicked");
            }
        })
        .context("spawn native Tor service thread")?;
    *slot = Some(tx.clone());
    Ok(tx)
}

#[unsafe(no_mangle)]
pub extern "C" fn chat_tor_set_bridges(bridge_lines_json: *const u8) -> i32 {
    let result = (|| -> Result<()> {
        let raw = cstr(bridge_lines_json)?;
        let lines: Vec<String> =
            serde_json::from_str(&raw).context("Tor bridges must be a JSON string array")?;
        if lines.len() > 16 {
            return Err(anyhow!("too many Tor bridge lines"));
        }

        let mut clean = Vec::with_capacity(lines.len());
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.len() > 1024 || trimmed.contains('\0') {
                return Err(anyhow!("invalid Tor bridge line length/content"));
            }
            clean.push(trimmed.to_owned());
        }

        let _control = CONTROL.lock();
        let mut configured = TOR_BRIDGE_LINES.write();
        let code = STATUS.load(Ordering::SeqCst);
        if matches!(code, 1 | 2 | 3) {
            if *configured == clean {
                return Ok(());
            }
            return Err(anyhow!(
                "cannot change Tor bridges while a Tor session is active; restart first"
            ));
        }
        *configured = clean;
        Ok(())
    })();

    match result {
        Ok(()) => 0,
        Err(err) => {
            *ERROR.write() = err.to_string();
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn chat_tor_start(
    state_dir: *const u8,
    cache_dir: *const u8,
    inbox_port: u16,
    virtual_port: u16,
    seed_ptr: *const u8,
    seed_len: u32,
    bridge_token: *const u8,
) -> i32 {
    let result = (|| -> Result<()> {
        if seed_ptr.is_null() || seed_len != 32 {
            return Err(anyhow!("onion seed must be 32 bytes"));
        }
        if inbox_port == 0 || virtual_port == 0 {
            return Err(anyhow!("invalid port"));
        }

        let state = PathBuf::from(cstr(state_dir)?);
        let cache = PathBuf::from(cstr(cache_dir)?);
        let token = cstr(bridge_token)?;
        if token.len() < 24 {
            return Err(anyhow!("bridge token too short"));
        }

        let mut seed_bytes = [0_u8; 32];
        seed_bytes.copy_from_slice(unsafe { slice::from_raw_parts(seed_ptr, 32) });
        let seed = Zeroizing::new(seed_bytes);

        let _control = CONTROL.lock();
        INBOX_PORT.store(inbox_port, Ordering::SeqCst);
        VIRTUAL_PORT.store(virtual_port, Ordering::SeqCst);
        *BRIDGE_TOKEN.write() = token;

        let code = STATUS.load(Ordering::SeqCst);
        if matches!(code, 1 | 2) {
            // The permanent native service already has a session. Updating the
            // loopback inbox/token above is enough for Flutter isolate handoff.
            return Ok(());
        }

        let bridge_lines = TOR_BRIDGE_LINES.read().clone();
        STATUS.store(1, Ordering::SeqCst);
        OUTBOUND_PORT.store(0, Ordering::SeqCst);
        ERROR.write().clear();
        set_bootstrap_detail("native service: queueing Tor start command");

        let sender = service_sender()?;
        sender
            .try_send(ControlCommand::Start(SessionConfig {
                state,
                cache,
                seed,
                bridge_lines,
            }))
            .map_err(|err| anyhow!("queue native Tor start command: {err}"))?;
        Ok(())
    })();

    match result {
        Ok(()) => 0,
        Err(err) => {
            set_error(err);
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn chat_tor_stop() {
    let _control = CONTROL.lock();
    let code = STATUS.load(Ordering::SeqCst);
    if matches!(code, 1 | 2 | 3) {
        STATUS.store(3, Ordering::SeqCst);
        set_bootstrap_detail("native service: stop command queued");
        let sender = SERVICE_TX.lock().as_ref().cloned();
        if let Some(sender) = sender {
            if sender.is_closed() {
                reset_session_state();
            } else if let Err(err) = sender.try_send(ControlCommand::Stop) {
                set_error(format!("queue native Tor stop command: {err}"));
            }
        } else {
            reset_session_state();
        }
    } else {
        reset_session_state();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn chat_tor_link_changed(online: i32) {
    if online == 2 {
        PROBE_REQUESTED.store(true, Ordering::SeqCst);
    } else {
        LINK_EPOCH.fetch_add(1, Ordering::SeqCst);
        LINK_ONLINE.store(online != 0, Ordering::SeqCst);
    }
    let _ = LINK_EVENTS.0.try_send(());
}

#[unsafe(no_mangle)]
pub extern "C" fn chat_tor_status() -> i32 {
    let status = STATUS.load(Ordering::SeqCst);
    if status == 2 && (!LINK_ONLINE.load(Ordering::SeqCst)
        || LINK_EPOCH.load(Ordering::SeqCst) != VERIFIED_LINK.load(Ordering::SeqCst)) {
        return 1;
    }
    status
}

// Retained for ABI compatibility. This reports whether a Tor session is active
// or stopping, not whether the permanent native service thread exists.
#[unsafe(no_mangle)]
pub extern "C" fn chat_tor_thread_running() -> i32 {
    if matches!(STATUS.load(Ordering::SeqCst), 1 | 2 | 3) {
        1
    } else {
        0
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn chat_tor_service_alive() -> i32 {
    if SERVICE_THREAD_ALIVE.load(Ordering::SeqCst) {
        1
    } else {
        0
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn chat_tor_outbound_port() -> i32 {
    OUTBOUND_PORT.load(Ordering::SeqCst) as i32
}

fn copy_string(value: &str, out: *mut u8, cap: u32) -> i32 {
    let bytes = value.as_bytes();
    let required = bytes.len() as i32;
    if out.is_null() || cap == 0 {
        return required;
    }
    let n = bytes.len().min(cap.saturating_sub(1) as usize);
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, n);
        *out.add(n) = 0;
    }
    required
}

#[unsafe(no_mangle)]
pub extern "C" fn chat_tor_copy_onion(out: *mut u8, cap: u32) -> i32 {
    copy_string(&ONION.read(), out, cap)
}

#[unsafe(no_mangle)]
pub extern "C" fn chat_tor_copy_error(out: *mut u8, cap: u32) -> i32 {
    copy_string(&ERROR.read(), out, cap)
}

#[unsafe(no_mangle)]
pub extern "C" fn chat_tor_copy_bootstrap_detail(out: *mut u8, cap: u32) -> i32 {
    copy_string(&BOOTSTRAP_DETAIL.read(), out, cap)
}

#[cfg(test)]
mod bridge_preface_regression_tests {
    use super::*;
    use futures::io::Cursor;

    #[async_std::test]
    async fn preserves_coalesced_p2p_bytes_after_preface() {
        let input = b"{\"token\":\"t\",\"host\":\"h\",\"port\":1}\nP2P-HELLO".to_vec();
        let mut reader = BufReader::new(Cursor::new(input));
        let line = read_bounded_bridge_preface(&mut reader).await.unwrap();
        assert!(line.unwrap().ends_with('\n'));
        assert_eq!(reader.buffer(), b"P2P-HELLO");
        let mut leftover = Vec::new();
        reader.read_to_end(&mut leftover).await.unwrap();
        assert_eq!(leftover, b"P2P-HELLO");
    }

    #[async_std::test]
    async fn rejects_oversized_preface_without_unbounded_growth() {
        let mut input = vec![b'A'; MAX_BRIDGE_PREFACE_BYTES];
        input.push(b'\n');
        let mut reader = BufReader::new(Cursor::new(input));
        assert!(
            read_bounded_bridge_preface(&mut reader)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[async_std::test]
    async fn accepts_exact_preface_size() {
        let mut input = vec![b'A'; MAX_BRIDGE_PREFACE_BYTES - 1];
        input.push(b'\n');
        let mut reader = BufReader::new(Cursor::new(input));
        let line = read_bounded_bridge_preface(&mut reader)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(line.len(), MAX_BRIDGE_PREFACE_BYTES);
    }

    #[async_std::test]
    async fn rejects_incomplete_preface() {
        let mut reader = BufReader::new(Cursor::new(b"no newline".to_vec()));
        assert!(
            read_bounded_bridge_preface(&mut reader)
                .await
                .unwrap()
                .is_none()
        );
    }
}

// TOR_CHAT_STEP11_V2_HANDSHAKE: control replies are emitted by the outbound
// handler only after Dart is able to parse them without leaking bytes to P2P.
const BRIDGE_CONTROL_VERSION: u8 = 2;
const MAX_BRIDGE_CONTROL_RESPONSE_BYTES: usize = 512;

fn validate_bridge_request_id(request_id: &str) -> Result<()> {
    if request_id.len() < 8
        || request_id.len() > 64
        || !request_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(anyhow!("invalid bridge request id"));
    }
    Ok(())
}

fn bridge_v2_request_id(req: &BridgeRequest) -> Result<&str> {
    if req.bridge_protocol != Some(BRIDGE_CONTROL_VERSION)
        || !matches!(req.op.as_deref(), Some("open" | "release_tls"))
        || req.want_ready != Some(true)
        || req.want_structured_errors != Some(true)
    {
        return Err(anyhow!("invalid bridge control request"));
    }
    let request_id = req
        .request_id
        .as_deref()
        .context("missing bridge request id")?;
    validate_bridge_request_id(request_id)?;
    Ok(request_id)
}

fn bridge_control_response(request_id: &str, code: Option<&str>) -> Result<Vec<u8>> {
    validate_bridge_request_id(request_id)?;
    let response = match code {
        None => serde_json::json!({
            "bridge_protocol": BRIDGE_CONTROL_VERSION,
            "op": "ready",
            "request_id": request_id,
        }),
        Some(code) => {
            let safe_code = match code {
                "TOR_BRIDGE_TOKEN_INVALID"
                | "TOR_BRIDGE_PROTOCOL_UNSUPPORTED"
                | "TOR_BRIDGE_REQUEST_INVALID"
                | "TOR_BRIDGE_OWNER_STALE"
                | "TOR_BRIDGE_BOOTSTRAP_LOST"
                | "TOR_BRIDGE_ONION_UNREACHABLE"
                | "TOR_BRIDGE_REMOTE_REFUSED"
                | "TOR_BRIDGE_STREAM_TIMEOUT"
                | "TOR_BRIDGE_STREAM_FAILED"
                | "TOR_BRIDGE_INTERNAL" => code,
                _ => "TOR_BRIDGE_STREAM_FAILED",
            };
            serde_json::json!({
                "bridge_protocol": BRIDGE_CONTROL_VERSION,
                "op": "error",
                "request_id": request_id,
                "code": safe_code,
            })
        }
    };
    let mut wire = serde_json::to_vec(&response)?;
    wire.push(b'\n');
    if wire.len() > MAX_BRIDGE_CONTROL_RESPONSE_BYTES {
        return Err(anyhow!("bridge control response exceeds byte limit"));
    }
    Ok(wire)
}

#[cfg(test)]
mod bridge_control_contract_tests {
    use super::*;

    #[test]
    fn validates_v2_request_without_accepting_missing_ids() {
        let req: BridgeRequest = serde_json::from_value(serde_json::json!({
            "token": "t",
            "host": "example.onion",
            "port": 80,
            "bridge_protocol": 2,
            "op": "open",
            "request_id": "safe-id_123",
            "want_ready": true,
            "want_structured_errors": true
        }))
        .unwrap();
        assert_eq!(bridge_v2_request_id(&req).unwrap(), "safe-id_123");
        let missing: BridgeRequest = serde_json::from_value(serde_json::json!({
            "token": "t", "host": "example.onion", "port": 80
        }))
        .unwrap();
        assert!(bridge_v2_request_id(&missing).is_err());
        for unsafe_id in ["short", "has\\newline", "space in id", "@"][..].iter() {
            assert!(validate_bridge_request_id(unsafe_id).is_err());
        }
    }

    #[test]
    fn encodes_ready_and_error_as_bounded_single_lines() {
        for outcome in [None, Some("TOR_BRIDGE_REMOTE_REFUSED")] {
            let bytes = bridge_control_response("safe-id_123", outcome).unwrap();
            assert!(bytes.len() <= MAX_BRIDGE_CONTROL_RESPONSE_BYTES);
            assert_eq!(bytes.last(), Some(&b'\n'));
            let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(parsed["request_id"], "safe-id_123");
            assert_eq!(parsed["bridge_protocol"], 2);
            assert_eq!(
                parsed["op"],
                if outcome.is_none() { "ready" } else { "error" }
            );
        }
    }

    #[test]
    fn hides_untrusted_native_error_strings() {
        let bytes = bridge_control_response("safe-id_123", Some("onion.host/secret")).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["code"], "TOR_BRIDGE_STREAM_FAILED");
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains("onion.host"));
    }
}
