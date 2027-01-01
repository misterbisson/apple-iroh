//! # iroh behind a C ABI, for an app that has to ask one question
//!
//! An iroh endpoint that a Swift app can start, dial, and — the part this
//! exists for — **ask which path it actually got**. A QUIC connection between
//! two endpoints behind NAT either hole-punched its way to a direct path or is
//! being carried by a relay, and the difference decides whether video over it
//! is a product or a disappointment.
//!
//! The surface is deliberately small. It is not a general iroh binding: it is
//! the smallest thing that can answer direct-versus-relay from a phone on a
//! café network, and it will grow only as something needs it to.
//!
//! ## Conventions across the boundary
//!
//! - Every function returns `i32`. **Zero or positive is success**; negative is
//!   one of the `ERR_*` constants below. Nothing panics across the boundary —
//!   the crate is built with `panic = "abort"`, so a panic would take the app
//!   down rather than unwind into Swift, and every fallible path returns an
//!   error code instead.
//! - Endpoint ids cross as **64 lowercase hex characters**, written here rather
//!   than using iroh's own `Display`. A caller that reads an id out of one
//!   version and passes it back into another should not be at the mercy of a
//!   formatting change upstream.
//! - String-out functions take a buffer and its capacity, write UTF-8 with no
//!   trailing NUL, and return the number of bytes written. They return
//!   `ERR_BUFFER` rather than truncating, because a truncated endpoint id is a
//!   different endpoint id.

use std::ffi::{c_char, CStr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use iroh::endpoint::{presets, Connection, RecvStream, SendStream};
use iroh::metrics::EndpointMetrics;
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr, Watcher,
};
use iroh_relay::RelayQuicConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// The protocol name two endpoints have to agree on before QUIC will talk.
/// Versioned from the start: a v0 endpoint meeting a v1 endpoint should fail to
/// negotiate rather than half-work.
///
/// `/1` since v0.4.0, which added the pull stream: a v0.3.0 endpoint accepts a
/// connection and then never answers a pull, and "the other side is too old"
/// should not read as "the network carries nothing".
const ALPN: &[u8] = b"apple-iroh/probe/1";

pub const ERR_NOT_STARTED: i32 = -1;
pub const ERR_ALREADY_STARTED: i32 = -2;
pub const ERR_BIND: i32 = -3;
pub const ERR_BAD_ID: i32 = -4;
pub const ERR_CONNECT: i32 = -5;
pub const ERR_BUFFER: i32 = -6;
pub const ERR_NO_REMOTE: i32 = -7;
/// A secret key that is not exactly 32 bytes.
pub const ERR_BAD_KEY: i32 = -8;
/// The held connection to this remote has closed — refused by the other side,
/// timed out, or dropped.
pub const ERR_CLOSED: i32 = -9;
/// A pull could not open its stream, or the stream failed before a byte came.
pub const ERR_STREAM: i32 = -10;
/// A port outside 0–65535, or a loopback listener that could not be bound.
pub const ERR_PORT: i32 = -11;
/// A socket path that is not UTF-8, or too long for a Unix socket address.
pub const ERR_PATH: i32 = -12;
/// A relay list that is empty or has anything wrong in it, a relay that is
/// already listed or isn't, or taking away the last one (v0.12.0).
pub const ERR_RELAY: i32 = -13;

/// The most bytes a Unix socket path can have on Apple platforms: `sun_path`
/// is 104 bytes, and the last holds the NUL.
const UNIX_PATH_MAX: usize = 103;

/// What a dialler writes on a new bidirectional stream to ask for bytes.
const PULL_REQUEST: &[u8] = b"pull";
/// What a forwarder writes first on a stream it wants piped to the other side's
/// exposed port (v0.7.0). The same length as `pull`, so one read of four bytes
/// tells the two apart — and a v0.6.0 endpoint, which reads to the end and
/// compares with `pull`, drops the stream rather than answering it wrongly.
const FORWARD_REQUEST: &[u8] = b"fwd1";
/// **How long one pull is served, at most.** The reader stops the stream when
/// it has timed enough; this is only what ends a stream whose reader went
/// away without saying so.
const SERVE_LIMIT: Duration = Duration::from_secs(120);
const CHUNK: usize = 64 * 1024;

/// Length of a secret key, in bytes.
pub const SECRET_KEY_LEN: i32 = 32;

/// Path flags, returned by [`apple_iroh_path`] as a bitmask.
///
/// A bitmask rather than an enum because **both can be true at once**, and that
/// state is the interesting one. These stacks normally come up on the relay and
/// upgrade once hole punching lands, so a sample showing relay and direct
/// together is the upgrade in progress — which a three-way enum would have to
/// flatten into one answer or the other.
pub const PATH_RELAY: i32 = 1;
pub const PATH_DIRECT: i32 = 2;

static RT: OnceLock<Runtime> = OnceLock::new();
static ENDPOINT: Mutex<Option<Endpoint>> = Mutex::new(None);
/// Dialled connections, held open so there is a live path to report on. A
/// connection that has been dropped tells you nothing about how it was carried.
static DIALLED: Mutex<Vec<(EndpointId, Connection)>> = Mutex::new(Vec::new());

/// **Who may connect in.** Empty means nobody.
///
/// Deny by default, deliberately. The endpoint id is a public key and QUIC's
/// handshake proves the other side holds its secret, so *who* is connecting is
/// already settled cryptographically — what iroh does not decide is whether
/// that someone is welcome. An open accept loop is how a listener ships open,
/// and "the caller forgot to configure it" should fail closed.
///
/// Outgoing dials are not checked against this: a dial names its remote, and
/// the handshake refuses anyone who is not that remote.
static ALLOWED: Mutex<Vec<EndpointId>> = Mutex::new(Vec::new());

/// The relays this endpoint may use, as it was last told. Empty only while
/// nothing is running.
///
/// Kept here because iroh doesn't hand its own list back, and two things need
/// it: a dial names every relay listed, and the last one can't be taken away.
static RELAYS: Mutex<Vec<RelayUrl>> = Mutex::new(Vec::new());

/// Relay states, from [`apple_iroh_home`].
pub const HOME_CONNECTING: i32 = 0;
pub const HOME_CONNECTED: i32 = 1;
pub const HOME_REFUSED: i32 = 2;
pub const HOME_FAILED: i32 = 3;

/// The home relay and what came of the last try at it.
static HOME: Mutex<Option<(RelayUrl, i32)>> = Mutex::new(None);

/// What keeps `HOME`, ended with the endpoint it follows.
static FOLLOWING: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

fn locked<T>(of: &'static Mutex<T>) -> std::sync::MutexGuard<'static, T> {
    of.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Incoming connections closed because their id was not allowed. Counted so a
/// side that sees no connection can tell "nobody arrived" from "somebody
/// arrived and was turned away" — two very different things to debug.
static REFUSED: AtomicI32 = AtomicI32::new(0);

/// The loopback port forwarded streams are piped to; zero exposes nothing.
static EXPOSED: AtomicI32 = AtomicI32::new(0);

/// The Unix socket forwarded streams are piped to instead, when one is set
/// (v0.10.0). Setting either target clears the other, so there is one.
static EXPOSED_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);

fn exposed_path() -> Option<PathBuf> {
    match EXPOSED_PATH.lock() {
        Ok(path) => path.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

fn set_exposed_path(path: Option<PathBuf>) {
    match EXPOSED_PATH.lock() {
        Ok(mut slot) => *slot = path,
        Err(poisoned) => *poisoned.into_inner() = path,
    }
}

/// Loopback listeners this side opened with `apple_iroh_forward`, one per
/// remote, so asking again hands back the same port.
static FORWARDS: Mutex<Vec<(EndpointId, u16, JoinHandle<()>)>> = Mutex::new(Vec::new());

/// **What forwarding has carried**, at the `CARRIED_*` indices. Counted in the
/// library because an instrument has to show that it was in the path: a player
/// that plays from somewhere else looks exactly like one playing over iroh.
pub const CARRIED_FORWARD_STREAMS: usize = 0;
pub const CARRIED_FORWARD_FAILED: usize = 1;
pub const CARRIED_FORWARD_SENT: usize = 2;
pub const CARRIED_FORWARD_RECEIVED: usize = 3;
pub const CARRIED_EXPOSE_STREAMS: usize = 4;
pub const CARRIED_EXPOSE_FAILED: usize = 5;
pub const CARRIED_EXPOSE_SENT: usize = 6;
pub const CARRIED_EXPOSE_RECEIVED: usize = 7;
pub const CARRIED_FIELDS: usize = 8;
static CARRIED: [AtomicU64; CARRIED_FIELDS] = [const { AtomicU64::new(0) }; CARRIED_FIELDS];

fn count(slot: usize, by: u64) {
    CARRIED[slot].fetch_add(by, Ordering::Relaxed);
}

/// **What crossed the network, by the way it went**, at the `MOVED_*` indices
/// (v0.11.0).
pub const MOVED_RELAY_SENT: usize = 0;
pub const MOVED_RELAY_RECEIVED: usize = 1;
pub const MOVED_DIRECT_SENT: usize = 2;
pub const MOVED_DIRECT_RECEIVED: usize = 3;
pub const MOVED_FIELDS: usize = 4;

/// The endpoints that have stopped, added up, and iroh's own counters for the
/// one running now.
///
/// Behind a lock of its own and not `ENDPOINT`'s, which `start` and `stop` hold
/// while they wait on the network. This one is only ever held for a copy, so
/// reading the counts never blocks.
struct Moved {
    before: [u64; MOVED_FIELDS],
    running: Option<EndpointMetrics>,
}

static MOVED: Mutex<Moved> = Mutex::new(Moved { before: [0; MOVED_FIELDS], running: None });

impl Moved {
    fn total(&self) -> [u64; MOVED_FIELDS] {
        let mut out = self.before;
        if let Some(metrics) = &self.running {
            let socket = &metrics.socket;
            out[MOVED_RELAY_SENT] += socket.send_relay.get();
            out[MOVED_RELAY_RECEIVED] += socket.recv_data_relay.get();
            out[MOVED_DIRECT_SENT] += socket.send_ipv4.get() + socket.send_ipv6.get();
            out[MOVED_DIRECT_RECEIVED] += socket.recv_data_ipv4.get() + socket.recv_data_ipv6.get();
        }
        out
    }

    /// Moves on to another endpoint, or to none, keeping what the last counted.
    fn follow(&mut self, next: Option<EndpointMetrics>) {
        self.before = self.total();
        self.running = next;
    }
}

fn moved() -> std::sync::MutexGuard<'static, Moved> {
    match MOVED.lock() {
        Ok(moved) => moved,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn runtime() -> &'static Runtime {
    RT.get_or_init(|| {
        Runtime::new().expect("apple-iroh: could not build a tokio runtime")
    })
}

/// One relay, as the caller gives it: `apple_iroh_relay_entry` in the header.
#[repr(C)]
pub struct RelayEntry {
    /// `https://`, or `http://` to this machine's own loopback address.
    pub url: *const c_char,
    /// What to show the relay, sent as `Authorization: Bearer`. Null for none.
    pub token: *const c_char,
    /// The UDP port the relay tells an endpoint its public address on. Zero is
    /// iroh's own default, 7842.
    pub quic_port: i32,
}

/// Binds an endpoint **with the caller's own relays and no lookup**, and starts
/// accepting. (v0.12.0)
///
/// **There is no other way to start.** Until v0.11.0 the library started with
/// iroh's `N0` preset: n0's public relays, and n0's servers to publish this
/// endpoint's address to and look others up in. That preset isn't used here any
/// more, so a list that is empty or wrong has nothing to fall back to. It is
/// `ERR_RELAY`, and nothing starts.
///
/// `key` is a 32-byte secret key the caller kept, or null with a length of zero
/// for a new one. The endpoint id is the public half, so a new key is a new id.
/// That is fine for two endpoints on one desk and useless for the case this
/// exists for: a Mac left at home and an iPad in a café, where the id the iPad
/// carried out of the door has to still be the Mac's id when it dials. Any other
/// length is `ERR_BAD_KEY` rather than a key silently derived from the wrong
/// bytes.
///
/// Every entry has to be good, or none is used: a typing mistake in one of two
/// relays should be found by whoever made it and not by people far from the
/// other one.
///
/// Accepting matters even for the side that only dials: hole punching is
/// two-sided, and an endpoint that will not accept cannot be punched to.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_start(
    key: *const u8,
    key_len: i32,
    relays: *const RelayEntry,
    relay_count: i32,
) -> i32 {
    let secret = match (key.is_null(), key_len) {
        (true, 0) => SecretKey::generate(),
        (false, SECRET_KEY_LEN) => {
            let mut bytes = [0u8; 32];
            // SAFETY: non-null and exactly 32 bytes, checked above.
            bytes.copy_from_slice(unsafe { std::slice::from_raw_parts(key, 32) });
            SecretKey::from_bytes(&bytes)
        }
        _ => return ERR_BAD_KEY,
    };
    if relays.is_null() || relay_count <= 0 {
        return ERR_RELAY;
    }
    // SAFETY: non-null, and the caller passes that many entries.
    let entries = unsafe { std::slice::from_raw_parts(relays, relay_count as usize) };
    let mut listed: Vec<RelayConfig> = Vec::with_capacity(entries.len());
    for entry in entries {
        match relay_config(entry) {
            Some(config) if !listed.iter().any(|known| known.url == config.url) => listed.push(config),
            _ => return ERR_RELAY,
        }
    }
    start(secret, listed)
}

/// What iroh needs to know of one relay, or nil when the entry isn't one.
fn relay_config(entry: &RelayEntry) -> Option<RelayConfig> {
    let url = relay_url(entry.url)?;
    let port = match entry.quic_port {
        0 => RelayQuicConfig::default().port,
        1..=65535 => entry.quic_port as u16,
        _ => return None,
    };
    // A relay without TLS has no QUIC either.
    let quic = (url.scheme() == "https").then(|| RelayQuicConfig::new(port));
    let config = RelayConfig::new(url, quic);
    if entry.token.is_null() {
        return Some(config);
    }
    // SAFETY: non-null, and the caller passes a NUL-terminated string.
    let token = unsafe { CStr::from_ptr(entry.token) }.to_str().ok()?;
    // It crosses as an HTTP header, so anything but visible ASCII would be a
    // relay that never connects and never says why.
    (!token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic())).then(|| config.with_auth_token(token))
}

/// A relay's address, or nil. Over plain HTTP the token would be there for
/// anybody on the network to read, so that is only for this machine itself.
fn relay_url(text: *const c_char) -> Option<RelayUrl> {
    if text.is_null() {
        return None;
    }
    // SAFETY: non-null, and the caller passes a NUL-terminated string.
    let url: RelayUrl = unsafe { CStr::from_ptr(text) }.to_str().ok()?.parse().ok()?;
    let host = url.host_str().filter(|host| !host.is_empty())?;
    let here = matches!(host, "127.0.0.1" | "[::1]" | "localhost");
    let fine = match url.scheme() {
        "https" => true,
        "http" => here,
        _ => false,
    };
    (fine && url.username().is_empty() && url.password().is_none()).then_some(url)
}

/// **Gives a running endpoint one more relay.** (v0.12.0)
///
/// `ERR_RELAY` for an address already listed, and that matters most when only
/// the token is new: iroh goes on showing a relay the token it first used. To
/// give a new one, spell the address another way, such as `https://relay/?2`,
/// add that, and take the old spelling away. To iroh it is another relay, and to
/// the server the same one.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_add_relay(relay: *const RelayEntry) -> i32 {
    let Some(endpoint) = endpoint() else {
        return ERR_NOT_STARTED;
    };
    // SAFETY: the caller passes null or one entry.
    let Some(config) = unsafe { relay.as_ref() }.and_then(relay_config) else {
        return ERR_RELAY;
    };
    let mut listed = locked(&RELAYS);
    if listed.contains(&config.url) {
        return ERR_RELAY;
    }
    listed.push(config.url.clone());
    runtime().block_on(endpoint.insert_relay(config.url.clone(), config.into()));
    0
}

/// **Takes one relay away from a running endpoint.** (v0.12.0)
///
/// iroh picks its home relay by distance and stays with one that refuses it, so
/// leaving is the caller's to decide. `ERR_RELAY` for one that isn't listed, and
/// for the last: an endpoint always has a relay to be found through.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_remove_relay(url: *const c_char) -> i32 {
    let Some(endpoint) = endpoint() else {
        return ERR_NOT_STARTED;
    };
    let Some(url) = relay_url(url) else {
        return ERR_RELAY;
    };
    let mut listed = locked(&RELAYS);
    if listed.len() < 2 || !listed.contains(&url) {
        return ERR_RELAY;
    }
    listed.retain(|known| *known != url);
    runtime().block_on(endpoint.remove_relay(&url));
    0
}

/// **Which relay this endpoint can be found at**, and what came of the last try
/// at it. (v0.12.0)
///
/// Writes the address into `buf` and a `HOME_*` state into `state`, which may be
/// null. Returns the bytes written, or zero when no relay has been picked yet.
///
/// iroh says it is connecting again between every two tries at a relay that
/// refuses it. This keeps saying refused, or failed, until a try ends another
/// way, so one look is enough.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_home(buf: *mut c_char, cap: i32, state: *mut i32) -> i32 {
    if endpoint().is_none() {
        return ERR_NOT_STARTED;
    }
    let Some((url, now)) = locked(&HOME).clone() else {
        return 0;
    };
    let written = write_out(url.as_str(), buf, cap);
    if written >= 0 && !state.is_null() {
        // SAFETY: non-null, checked here.
        unsafe { *state = now };
    }
    written
}

/// What to say of a home relay, from what was said before and what iroh says
/// now. `outcome` is nil while a try is under way.
fn home_after(before: Option<(RelayUrl, i32)>, url: RelayUrl, outcome: Option<i32>) -> (RelayUrl, i32) {
    let state = outcome.unwrap_or_else(|| match before {
        Some((known, state)) if known == url && state != HOME_CONNECTED => state,
        _ => HOME_CONNECTING,
    });
    (url, state)
}

/// Follows iroh's home relay until the endpoint closes.
async fn follow_home(endpoint: Endpoint) {
    let mut watcher = endpoint.home_relay_status();
    loop {
        {
            let now = watcher.get().into_iter().next().map(|status| {
                let outcome = if status.is_connected() {
                    Some(HOME_CONNECTED)
                } else if status.auth_denied_reason().is_some() {
                    Some(HOME_REFUSED)
                } else {
                    status.last_error().map(|_| HOME_FAILED)
                };
                (status.url().clone(), outcome)
            });
            let mut home = locked(&HOME);
            *home = now.map(|(url, outcome)| home_after(home.take(), url, outcome));
        }
        if watcher.updated().await.is_err() {
            return;
        }
    }
}

/// Writes this endpoint's 32-byte secret key, so a caller that started with
/// a null key can keep the one it was given and reuse it.
///
/// Returns 32. **The caller now holds the thing that is this endpoint's
/// identity**: whoever has these bytes can answer as it.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_secret_key(buf: *mut u8, cap: i32) -> i32 {
    let Some(endpoint) = endpoint() else {
        return ERR_NOT_STARTED;
    };
    if buf.is_null() || cap < SECRET_KEY_LEN {
        return ERR_BUFFER;
    }
    let bytes = endpoint.secret_key().to_bytes();
    // SAFETY: non-null and at least 32 bytes of capacity, checked above.
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, 32) };
    SECRET_KEY_LEN
}

fn start(secret: SecretKey, relays: Vec<RelayConfig>) -> i32 {
    let mut slot = match ENDPOINT.lock() {
        Ok(slot) => slot,
        Err(poisoned) => poisoned.into_inner(),
    };
    if slot.is_some() {
        return ERR_ALREADY_STARTED;
    }
    let urls = relays.iter().map(|relay| relay.url.clone()).collect();
    let built = runtime().block_on(async {
        // `Minimal` is a choice of cryptography and nothing else: no relay, and
        // no service to publish to or look anything up in.
        Endpoint::builder(presets::Minimal)
            .alpns(vec![ALPN.to_vec()])
            .secret_key(secret)
            .relay_mode(RelayMode::Custom(RelayMap::from_iter(relays)))
            .bind()
            .await
    });
    let endpoint = match built {
        Ok(endpoint) => endpoint,
        Err(_) => return ERR_BIND,
    };
    for slot in &CARRIED {
        slot.store(0, Ordering::Relaxed);
    }

    moved().follow(Some(endpoint.metrics().clone()));
    *locked(&RELAYS) = urls;
    *locked(&HOME) = None;
    let following = runtime().spawn(follow_home(endpoint.clone()));
    *locked(&FOLLOWING) = Some(following);

    // Accept in the background and hold whatever arrives. The probe has no
    // protocol yet; what it needs is that a connection exists and stays up so
    // its path can be sampled.
    let accepting = endpoint.clone();
    runtime().spawn(async move {
        while let Some(incoming) = accepting.accept().await {
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let id = conn.remote_id();
                    if is_allowed(&id) {
                        remember(id, conn);
                    } else {
                        REFUSED.fetch_add(1, Ordering::Relaxed);
                        conn.close(1u32.into(), b"not allowed");
                    }
                }
            });
        }
    });

    *slot = Some(endpoint);
    0
}

fn allowed() -> std::sync::MutexGuard<'static, Vec<EndpointId>> {
    match ALLOWED.lock() {
        Ok(list) => list,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn is_allowed(id: &EndpointId) -> bool {
    allowed().contains(id)
}

/// Lets one remote connect in. Idempotent.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_allow(id_hex: *const c_char) -> i32 {
    let Some(id) = parse_id(id_hex) else {
        return ERR_BAD_ID;
    };
    let mut list = allowed();
    if !list.contains(&id) {
        list.push(id);
    }
    0
}

/// Empties the allow list, so nobody new can connect in. Connections already
/// accepted are left alone; call `apple_iroh_stop` to drop those.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_allow_none() {
    allowed().clear();
}

/// How many incoming connections have been refused since the library loaded.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_refused() -> i32 {
    REFUSED.load(Ordering::Relaxed)
}

fn held_closed(id: &EndpointId) -> bool {
    let held = match DIALLED.lock() {
        Ok(held) => held,
        Err(poisoned) => poisoned.into_inner(),
    };
    held.iter()
        .find(|(known, _)| known == id)
        .is_some_and(|(_, conn)| conn.close_reason().is_some())
}

fn remember(id: EndpointId, conn: Connection) {
    serve(conn.clone());
    let mut held = match DIALLED.lock() {
        Ok(held) => held,
        Err(poisoned) => poisoned.into_inner(),
    };
    held.retain(|(known, _)| *known != id);
    held.push((id, conn));
}

fn held(id: &EndpointId) -> Option<Connection> {
    let held = match DIALLED.lock() {
        Ok(held) => held,
        Err(poisoned) => poisoned.into_inner(),
    };
    held.iter().find(|(known, _)| known == id).map(|(_, conn)| conn.clone())
}

/// **Answers pulls and forwards on a held connection**, from either end.
///
/// A pull is a bidirectional stream carrying `pull`; the answer is zeros, in
/// 64 KiB writes, until the reader stops the stream. Zeros because what is
/// being timed is the path and nothing behind it: a file would put this Mac's
/// disk in the reading, and QUIC encrypts every byte, so nothing on the way
/// can compress them.
///
/// A forward is a stream opening with `fwd1`, piped both ways to the loopback
/// port or Unix socket this side exposed, or dropped when it exposed none.
///
/// Both ends serve, so either can time the other direction. Only connections
/// that got past the allow list, or that this side dialled, are ever held.
fn serve(conn: Connection) {
    runtime().spawn(async move {
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            tokio::spawn(async move {
                let mut head = [0u8; 4];
                if recv.read_exact(&mut head).await.is_err() {
                    return;
                }
                if head == FORWARD_REQUEST {
                    expose(send, recv).await;
                    return;
                }
                if head != PULL_REQUEST {
                    return;
                }
                let chunk = vec![0u8; CHUNK];
                let _ = tokio::time::timeout(SERVE_LIMIT, async {
                    while send.write_all(&chunk).await.is_ok() {}
                })
                .await;
                let _ = send.finish();
            });
        }
    });
}

/// Pipes one forwarded stream to the exposed Unix socket or loopback port.
async fn expose(send: SendStream, recv: RecvStream) {
    if let Some(path) = exposed_path() {
        match UnixStream::connect(&path).await {
            Ok(local) => {
                count(CARRIED_EXPOSE_STREAMS, 1);
                pipe(local, send, recv, CARRIED_EXPOSE_SENT, CARRIED_EXPOSE_RECEIVED).await;
            }
            Err(_) => refuse(send, recv),
        }
        return;
    }
    let port = EXPOSED.load(Ordering::Relaxed);
    let local = match port {
        1..=65535 => TcpStream::connect(("127.0.0.1", port as u16)).await.ok(),
        _ => None,
    };
    let Some(local) = local else {
        refuse(send, recv);
        return;
    };
    count(CARRIED_EXPOSE_STREAMS, 1);
    pipe(local, send, recv, CARRIED_EXPOSE_SENT, CARRIED_EXPOSE_RECEIVED).await;
}

/// Ends a forwarded stream that has nowhere to go, and counts it.
fn refuse(mut send: SendStream, mut recv: RecvStream) {
    count(CARRIED_EXPOSE_FAILED, 1);
    let _ = send.reset(1u32.into());
    let _ = recv.stop(1u32.into());
}

/// **Carries one local connection over one QUIC stream**, both ways, counting
/// bytes into `sent` (local → QUIC) and `received` (QUIC → local). The local
/// end is a TCP connection or, on the exposing side, a Unix socket.
///
/// A clean end in one direction is passed on as a half-close and the other
/// direction runs to its own end, which is how an HTTP request and its answer
/// finish. A failure in either direction ends both: the player abandoning a
/// range closes its socket, and the far side has to stop sending rather than
/// push the rest of a clip into a stream nobody reads.
async fn pipe<S: AsyncRead + AsyncWrite>(local: S, mut send: SendStream, mut recv: RecvStream, sent: usize, received: usize) {
    let (mut local_read, mut local_write) = tokio::io::split(local);
    let up = async {
        let mut buf = vec![0u8; CHUNK];
        loop {
            match local_read.read(&mut buf).await {
                Ok(0) => {
                    let _ = send.finish();
                    return true;
                }
                Ok(n) => {
                    if send.write_all(&buf[..n]).await.is_err() {
                        return false;
                    }
                    count(sent, n as u64);
                }
                Err(_) => {
                    let _ = send.reset(0u32.into());
                    return false;
                }
            }
        }
    };
    let down = async {
        let mut buf = vec![0u8; CHUNK];
        loop {
            match recv.read(&mut buf).await {
                Ok(Some(n)) => {
                    if local_write.write_all(&buf[..n]).await.is_err() {
                        let _ = recv.stop(0u32.into());
                        return false;
                    }
                    count(received, n as u64);
                }
                Ok(None) => {
                    let _ = local_write.shutdown().await;
                    return true;
                }
                Err(_) => return false,
            }
        }
    };
    tokio::pin!(up, down);
    tokio::select! {
        clean = &mut up => if clean { down.await; },
        clean = &mut down => if clean { up.await; },
    }
}

/// **Pipes one loopback port on this side to `id_hex`'s exposed port**, and
/// writes the port into `port_out`.
///
/// Binds `127.0.0.1` on a port the system picks — loopback only, so nothing on
/// the local network can use it — and carries each connection made to it over
/// its own stream on the held connection. The connection is looked up at each
/// accept, so a redial is picked up without asking for a new port. Asking again
/// for the same remote returns the same port.
///
/// It forwards bytes, not requests: whatever speaks to the port is speaking to
/// whatever the other side exposed. (v0.7.0)
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_forward(id_hex: *const c_char, port_out: *mut i32) -> i32 {
    if endpoint().is_none() {
        return ERR_NOT_STARTED;
    }
    let Some(id) = parse_id(id_hex) else {
        return ERR_BAD_ID;
    };
    if port_out.is_null() {
        return ERR_BUFFER;
    }
    if held(&id).is_none() {
        return ERR_NO_REMOTE;
    }
    let mut forwards = match FORWARDS.lock() {
        Ok(list) => list,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some((_, port, _)) = forwards.iter().find(|(known, _, task)| *known == id && !task.is_finished()) {
        // SAFETY: non-null, checked above.
        unsafe { *port_out = *port as i32 };
        return 0;
    }
    let Ok(listener) = runtime().block_on(TcpListener::bind(("127.0.0.1", 0))) else {
        return ERR_PORT;
    };
    let Ok(port) = listener.local_addr().map(|addr| addr.port()) else {
        return ERR_PORT;
    };
    let task = runtime().spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Some(conn) = held(&id).filter(|conn| conn.close_reason().is_none()) else {
                    count(CARRIED_FORWARD_FAILED, 1);
                    return;
                };
                let Ok((mut send, recv)) = conn.open_bi().await else {
                    count(CARRIED_FORWARD_FAILED, 1);
                    return;
                };
                if send.write_all(FORWARD_REQUEST).await.is_err() {
                    count(CARRIED_FORWARD_FAILED, 1);
                    return;
                }
                count(CARRIED_FORWARD_STREAMS, 1);
                pipe(tcp, send, recv, CARRIED_FORWARD_SENT, CARRIED_FORWARD_RECEIVED).await;
            });
        }
    });
    forwards.retain(|(known, _, _)| *known != id);
    forwards.push((id, port, task));
    // SAFETY: non-null, checked above.
    unsafe { *port_out = port as i32 };
    0
}

/// **Lets remotes reach one loopback port on this side**, through their
/// `apple_iroh_forward`. Zero exposes nothing, which is where it starts.
///
/// Only connections that are held — allowed in, or dialled from here — can
/// open a stream at all, and only to `127.0.0.1` on this one port: the remote
/// cannot name a host or choose a port. (v0.7.0)
///
/// Clears a socket set with `apple_iroh_expose_unix`. (v0.10.0)
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_expose(port: i32) -> i32 {
    if !(0..=65535).contains(&port) {
        return ERR_PORT;
    }
    set_exposed_path(None);
    EXPOSED.store(port, Ordering::Relaxed);
    0
}

/// **Lets remotes reach one Unix socket on this side** instead of a loopback
/// port. Null or empty exposes nothing. (v0.10.0)
///
/// Any process on the device can connect to a loopback port, so a server
/// behind `apple_iroh_expose` is open to every other app here as well as to
/// the remotes this side allowed. A Unix socket is a file: in an app's own
/// container, the sandbox keeps other apps from reaching it, and the server
/// behind it hears only from this side. That matters most where a server
/// can't see which process connected, as on iOS.
///
/// The socket isn't checked here: a stream that finds nothing listening is
/// refused and counted, as with a port. Clears a port set with
/// `apple_iroh_expose`. `ERR_PATH` for a path that isn't UTF-8 or is longer
/// than 103 bytes, the most a Unix socket address holds.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_expose_unix(path: *const c_char) -> i32 {
    let path = if path.is_null() {
        None
    } else {
        // SAFETY: non-null, and the caller passes a NUL-terminated string.
        let Ok(text) = unsafe { CStr::from_ptr(path) }.to_str() else {
            return ERR_PATH;
        };
        if text.len() > UNIX_PATH_MAX {
            return ERR_PATH;
        }
        (!text.is_empty()).then(|| PathBuf::from(text))
    };
    EXPOSED.store(0, Ordering::Relaxed);
    set_exposed_path(path);
    0
}

/// Writes the `CARRIED_*` counters since the endpoint started, and returns
/// `CARRIED_FIELDS`. (v0.7.0)
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_carried(fields: *mut u64, cap: i32) -> i32 {
    if fields.is_null() || cap < CARRIED_FIELDS as i32 {
        return ERR_BUFFER;
    }
    for (index, slot) in CARRIED.iter().enumerate() {
        // SAFETY: non-null with at least CARRIED_FIELDS of room, checked above.
        unsafe { *fields.add(index) = slot.load(Ordering::Relaxed) };
    }
    CARRIED_FIELDS as i32
}

/// **How many bytes this device sent and received through a relay, and how many
/// directly**, at the `MOVED_*` indices. Returns `MOVED_FIELDS`. (v0.11.0)
///
/// `apple_iroh_selected` says which path is in use when it is asked. This says
/// what each kind of path has carried, which is what a relay is paid for by.
///
/// Counted by iroh's socket, by the QUIC datagram, so it covers every
/// connection and everything QUIC adds: headers, acknowledgements, anything
/// sent again. It is more than `apple_iroh_carried` counts for the same
/// streams.
///
/// **It leaves out what goes around the datagrams.** On a direct path that is
/// UDP and IP headers. On a relayed one it is the relay protocol's own frame (a
/// 32-byte endpoint id, a type, ECN and sometimes a segment size), the relay's
/// pings, and WebSocket, TLS and TCP. The frame matters most where datagrams
/// are small.
///
/// **Relay sent is counted when it is handed to the relay connection**, before
/// the write finishes. If that connection breaks, up to 20 queued items can be
/// counted and never sent, so it can read slightly high.
///
/// **Direct is everything on the endpoint's own UDP sockets**, so it also holds
/// iroh's checks of the network and its tries for a direct path. It is usually
/// not zero where every connection was relayed, and it usually grows with
/// nothing connected: on one Mac, 100 seconds with no peer read 308 KB sent and
/// 117 KB received directly, and nothing through a relay. On a network that
/// drops UDP nothing arrives directly, and received stays at zero. The port
/// mapper has sockets of its own (UPnP, PCP, NAT-PMP), which aren't counted.
///
/// **Since the library loaded, across every endpoint it has run**, unlike
/// `apple_iroh_carried`: an app that rebuilds its endpoint to mend a
/// connection is still in one session. It never blocks, and it works with no
/// endpoint running.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_moved(fields: *mut u64, cap: i32) -> i32 {
    if fields.is_null() || cap < MOVED_FIELDS as i32 {
        return ERR_BUFFER;
    }
    let total = moved().total();
    // SAFETY: non-null with at least MOVED_FIELDS of room, checked above.
    unsafe { std::ptr::copy_nonoverlapping(total.as_ptr(), fields, MOVED_FIELDS) };
    MOVED_FIELDS as i32
}

/// **Times bytes arriving from `id_hex`** for `duration_ms`, and writes how
/// many arrived in each `interval_ms` into `samples`.
///
/// Returns the number of intervals the pull covered. Fewer than
/// `ceil(duration_ms / interval_ms)` means the stream ended early — the other
/// side stopped serving, or the connection went — and the intervals after it
/// were not measured, which is not the same as nothing arriving in them.
///
/// `first_byte_ms`, when not null, gets the milliseconds from asking to the
/// first byte, or -1 if none came.
///
/// **Blocks** for the duration. The path can be sampled from another thread
/// while it runs, and should be: a throughput figure means nothing without
/// the path that carried it.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_pull(
    id_hex: *const c_char,
    duration_ms: i32,
    interval_ms: i32,
    samples: *mut u64,
    cap: i32,
    first_byte_ms: *mut i32,
) -> i32 {
    if endpoint().is_none() {
        return ERR_NOT_STARTED;
    }
    let Some(id) = parse_id(id_hex) else {
        return ERR_BAD_ID;
    };
    if duration_ms <= 0 || interval_ms <= 0 || samples.is_null() {
        return ERR_BUFFER;
    }
    let slots = ((duration_ms + interval_ms - 1) / interval_ms) as usize;
    if cap < 0 || (cap as usize) < slots {
        return ERR_BUFFER;
    }
    let Some(conn) = held(&id) else {
        return ERR_NO_REMOTE;
    };
    if conn.close_reason().is_some() {
        return ERR_CLOSED;
    }
    let interval = interval_ms as u128;
    let pulled = runtime().block_on(async move {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|_| ERR_STREAM)?;
        send.write_all(PULL_REQUEST).await.map_err(|_| ERR_STREAM)?;
        send.finish().map_err(|_| ERR_STREAM)?;
        let began = Instant::now();
        let deadline = began + Duration::from_millis(duration_ms as u64);
        let mut buckets = vec![0u64; slots];
        let mut first = -1i32;
        let mut buf = vec![0u8; CHUNK];
        let mut covered = slots;
        loop {
            match tokio::time::timeout_at(deadline, recv.read(&mut buf)).await {
                Err(_) => break,
                Ok(Ok(Some(n))) => {
                    let at = began.elapsed().as_millis();
                    if first < 0 {
                        first = at as i32;
                    }
                    let slot = ((at / interval) as usize).min(slots - 1);
                    buckets[slot] += n as u64;
                }
                Ok(Ok(None)) | Ok(Err(_)) => {
                    if first < 0 {
                        return Err(ERR_STREAM);
                    }
                    let at = began.elapsed().as_millis();
                    covered = (at.div_ceil(interval) as usize).min(slots);
                    break;
                }
            }
        }
        let _ = recv.stop(0u32.into());
        Ok((buckets, first, covered))
    });
    match pulled {
        Ok((buckets, first, covered)) => {
            // SAFETY: non-null with at least `slots` of capacity, checked above.
            unsafe { std::ptr::copy_nonoverlapping(buckets.as_ptr(), samples, slots) };
            if !first_byte_ms.is_null() {
                // SAFETY: non-null, checked here.
                unsafe { *first_byte_ms = first };
            }
            covered as i32
        }
        Err(code) => code,
    }
}

fn endpoint() -> Option<Endpoint> {
    match ENDPOINT.lock() {
        Ok(slot) => slot.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

/// Writes this endpoint's id as 64 lowercase hex characters.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_endpoint_id(buf: *mut c_char, cap: i32) -> i32 {
    let Some(endpoint) = endpoint() else {
        return ERR_NOT_STARTED;
    };
    write_out(&hex(endpoint.id().as_bytes()), buf, cap)
}

/// Dials a remote by its hex id, **through every relay listed at once**, and
/// holds the connection open.
///
/// With no lookup, an id alone says nothing of where its endpoint is. Whichever
/// of the relays it is connected to answers, so both sides have to list one the
/// other uses.
///
/// **Blocks.** Call it off the main thread: a dial that has to reach a relay,
/// exchange addresses and attempt a hole punch is not a fast operation, and on
/// a bad network it is a slow one.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_connect(id_hex: *const c_char) -> i32 {
    let Some(endpoint) = endpoint() else {
        return ERR_NOT_STARTED;
    };
    let Some(id) = parse_id(id_hex) else {
        return ERR_BAD_ID;
    };
    let through: Vec<_> = locked(&RELAYS).iter().cloned().map(TransportAddr::Relay).collect();
    let dialled = runtime().block_on(async move {
        endpoint.connect(EndpointAddr::from_parts(id, through), ALPN).await
    });
    match dialled {
        Ok(conn) => {
            remember(id, conn);
            0
        }
        Err(_) => ERR_CONNECT,
    }
}

/// **Ends the held connection to one remote.** (v0.12.0)
///
/// A connection through a relay that has gone away says nothing for 35 seconds
/// and then ends, and dialling beside it finds the same dead path. Ended first,
/// the next dial starts clean. What was being carried over it fails, a forward
/// keeps its port, and `apple_iroh_path` says `ERR_CLOSED` until something
/// dials again. The endpoint stays as it is.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_close(id_hex: *const c_char) -> i32 {
    let Some(id) = parse_id(id_hex) else {
        return ERR_BAD_ID;
    };
    let Some(conn) = held(&id) else {
        return ERR_NO_REMOTE;
    };
    conn.close(0u32.into(), b"closed");
    0
}

/// **How many packets have arrived on the held connection**, over every path it
/// has had. (v0.12.0)
///
/// Everything QUIC receives counts, so this moves while nothing is being
/// carried: iroh keeps each path alive with a packet every 5 seconds. That is
/// what tells a slow connection from a dead one. A new connection starts from
/// nothing.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_packets(id_hex: *const c_char, received: *mut u64) -> i32 {
    let Some(id) = parse_id(id_hex) else {
        return ERR_BAD_ID;
    };
    if received.is_null() {
        return ERR_BUFFER;
    }
    let Some(conn) = held(&id) else {
        return ERR_NO_REMOTE;
    };
    if conn.close_reason().is_some() {
        return ERR_CLOSED;
    }
    // SAFETY: non-null, checked above.
    unsafe { *received = conn.stats().udp_rx.datagrams };
    0
}

/// How the connection to `id_hex` is currently being carried, as
/// `PATH_RELAY | PATH_DIRECT`.
///
/// Zero means iroh knows the remote but has no address in active use for it.
/// `ERR_NO_REMOTE` means it has never heard of it, which is a different thing
/// and is worth telling apart when a dial is still in flight.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_path(id_hex: *const c_char) -> i32 {
    let Some(endpoint) = endpoint() else {
        return ERR_NOT_STARTED;
    };
    let Some(id) = parse_id(id_hex) else {
        return ERR_BAD_ID;
    };
    // **A closed connection first, before the addresses.** Measured: a dialler
    // refused by the other side's allow list got `connect -> 0`, and four
    // seconds later `remote_info` still listed an active relay address, so this
    // reported "relayed" for a connection that no longer existed. Addresses say
    // how a remote *could* be reached; only the connection says whether it is.
    if held_closed(&id) {
        return ERR_CLOSED;
    }
    let Some(info) = runtime().block_on(endpoint.remote_info(id)) else {
        return ERR_NO_REMOTE;
    };
    let mut flags = 0;
    for addr in info.addrs() {
        if !matches!(addr.usage(), iroh::endpoint::TransportAddrUsage::Active) {
            continue;
        }
        if addr.addr().is_relay() {
            flags |= PATH_RELAY;
        } else {
            flags |= PATH_DIRECT;
        }
    }
    flags
}

/// **Which path the held connection is sending on**: `PATH_RELAY`,
/// `PATH_DIRECT`, or zero when none is selected.
///
/// `apple_iroh_path` reports which addresses are *open*, and both are open for
/// most of a healthy session: iroh keeps the relay path up after a direct one
/// lands. Measured on a Mac dialling an iPhone on one network: 305 s of
/// "relay and direct" and never direct alone, so the address view cannot say
/// where the bytes went. The connection's selected path can.
///
/// `rtt_us`, when not null, gets that path's round-trip estimate in
/// microseconds — microseconds because a LAN's is under a millisecond.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_selected(id_hex: *const c_char, rtt_us: *mut i32) -> i32 {
    if endpoint().is_none() {
        return ERR_NOT_STARTED;
    }
    let Some(id) = parse_id(id_hex) else {
        return ERR_BAD_ID;
    };
    let Some(conn) = held(&id) else {
        return ERR_NO_REMOTE;
    };
    if conn.close_reason().is_some() {
        return ERR_CLOSED;
    }
    let paths = conn.paths();
    for path in paths.iter() {
        if !path.is_selected() {
            continue;
        }
        if !rtt_us.is_null() {
            let micros = path.rtt().as_micros().min(i32::MAX as u128) as i32;
            // SAFETY: non-null, checked here.
            unsafe { *rtt_us = micros };
        }
        return if path.is_relay() { PATH_RELAY } else { PATH_DIRECT };
    }
    0
}

/// Address kinds, from [`apple_iroh_selected_addr`]. A kind, never the
/// address: a reading is pasted into a ticket, and the finding is what sort of
/// address carried the bytes — a LAN, a tunnel's shared range, the public
/// internet — not which one.
pub const ADDR_UNKNOWN: i32 = 0;
pub const ADDR_RELAY: i32 = 1;
pub const ADDR_LOOPBACK: i32 = 2;
/// RFC 1918 IPv4, or an IPv6 unique local address (fc00::/7).
pub const ADDR_PRIVATE: i32 = 3;
/// 169.254/16 or fe80::/10.
pub const ADDR_LINK_LOCAL: i32 = 4;
/// 100.64/10: carrier-grade NAT, and also the range Tailscale assigns.
pub const ADDR_SHARED: i32 = 5;
pub const ADDR_PUBLIC: i32 = 6;
/// Added to a kind when the address is IPv6.
pub const ADDR_V6: i32 = 16;

fn ip_kind(ip: std::net::IpAddr) -> i32 {
    use std::net::IpAddr;
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            if v4.is_loopback() {
                ADDR_LOOPBACK
            } else if v4.is_private() {
                ADDR_PRIVATE
            } else if v4.is_link_local() {
                ADDR_LINK_LOCAL
            } else if a == 100 && (64..128).contains(&b) {
                ADDR_SHARED
            } else if v4.is_unspecified() {
                ADDR_UNKNOWN
            } else {
                ADDR_PUBLIC
            }
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            let kind = if v6.is_loopback() {
                ADDR_LOOPBACK
            } else if first & 0xfe00 == 0xfc00 {
                ADDR_PRIVATE
            } else if first & 0xffc0 == 0xfe80 {
                ADDR_LINK_LOCAL
            } else if v6.is_unspecified() {
                ADDR_UNKNOWN
            } else {
                ADDR_PUBLIC
            };
            kind + ADDR_V6
        }
    }
}

/// **What kind of address the selected path uses, at each end** (v0.8.0).
///
/// `remote_kind` gets the kind of the address bytes are sent to, and
/// `local_kind` the kind of this device's address on that path; either may be
/// null. Returns the same as [`apple_iroh_selected`]: `PATH_RELAY`,
/// `PATH_DIRECT`, or zero when nothing is selected, with both kinds left at
/// `ADDR_UNKNOWN`.
///
/// Built because a direct path on one Wi-Fi read a 30 ms round trip, and
/// nothing could say whether it crossed the LAN, a VPN tunnel, or went out to
/// the public address and back.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_selected_addr(
    id_hex: *const c_char,
    remote_kind: *mut i32,
    local_kind: *mut i32,
) -> i32 {
    if endpoint().is_none() {
        return ERR_NOT_STARTED;
    }
    let Some(id) = parse_id(id_hex) else {
        return ERR_BAD_ID;
    };
    let Some(conn) = held(&id) else {
        return ERR_NO_REMOTE;
    };
    if conn.close_reason().is_some() {
        return ERR_CLOSED;
    }
    let mut remote = ADDR_UNKNOWN;
    let mut local = ADDR_UNKNOWN;
    let mut selected = 0;
    for path in conn.paths().iter() {
        if !path.is_selected() {
            continue;
        }
        if path.is_relay() {
            selected = PATH_RELAY;
            remote = ADDR_RELAY;
            local = ADDR_RELAY;
        } else {
            selected = PATH_DIRECT;
            if let iroh::TransportAddr::Ip(addr) = path.remote_addr() {
                remote = ip_kind(addr.ip());
            }
            if let iroh::endpoint::LocalTransportAddr::Ip(Some(ip)) = path.local_addr() {
                local = ip_kind(*ip);
            }
        }
        break;
    }
    if !remote_kind.is_null() {
        // SAFETY: non-null, checked here.
        unsafe { *remote_kind = remote };
    }
    if !local_kind.is_null() {
        // SAFETY: non-null, checked here.
        unsafe { *local_kind = local };
    }
    selected
}

/// The relay carrying this remote, or zero bytes written when none is active.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_relay(id_hex: *const c_char, buf: *mut c_char, cap: i32) -> i32 {
    let Some(endpoint) = endpoint() else {
        return ERR_NOT_STARTED;
    };
    let Some(id) = parse_id(id_hex) else {
        return ERR_BAD_ID;
    };
    let Some(info) = runtime().block_on(endpoint.remote_info(id)) else {
        return ERR_NO_REMOTE;
    };
    for addr in info.addrs() {
        if !matches!(addr.usage(), iroh::endpoint::TransportAddrUsage::Active) {
            continue;
        }
        if let iroh::TransportAddr::Relay(url) = addr.addr() {
            return write_out(&url.to_string(), buf, cap);
        }
    }
    0
}

/// Slots `apple_iroh_net_report` writes, in order. Tri-states are `-1`
/// unknown, `0` no, `1` yes.
pub const NET_UDP_V4: usize = 0;
pub const NET_UDP_V6: usize = 1;
pub const NET_VARIES_V4: usize = 2;
pub const NET_VARIES_V6: usize = 3;
pub const NET_PUBLIC_V4: usize = 4;
pub const NET_PUBLIC_V6: usize = 5;
pub const NET_CAPTIVE: usize = 6;
pub const NET_RELAY_US: usize = 7;
pub const NET_FIELDS: i32 = 8;

/// **What iroh last learned about the network this endpoint is on**, as eight
/// integers: whether UDP gets out over IPv4 and IPv6, whether the public
/// address changes with the server asked (the NAT behaviour that makes a hole
/// punch hardest), whether a public IPv4 and IPv6 address was seen, whether a
/// captive portal is suspected, and the round trip to the preferred relay in
/// microseconds (`-1` if none).
///
/// Returns `NET_FIELDS` when a report exists, `0` when iroh has not finished
/// its first one, `ERR_BUFFER` when `cap` is short. **The addresses themselves
/// never cross**: a reading gets pasted into a ticket, and whether a public
/// address exists is the finding, not which one it is.
///
/// iroh re-runs the report on its own schedule and when the network changes, so
/// polling this is how a caller sees the network move.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_net_report(fields: *mut i32, cap: i32) -> i32 {
    let Some(endpoint) = endpoint() else {
        return ERR_NOT_STARTED;
    };
    if fields.is_null() || cap < NET_FIELDS {
        return ERR_BUFFER;
    }
    let mut watcher = endpoint.net_report();
    let Some(report) = iroh::Watcher::get(&mut watcher) else {
        return 0;
    };
    let tri = |value: Option<bool>| match value {
        None => -1,
        Some(false) => 0,
        Some(true) => 1,
    };
    let relay = report.preferred_relay.as_ref().and_then(|url| {
        report
            .relay_latency
            .iter()
            .filter(|(_, seen, _)| *seen == url)
            .map(|(_, _, latency)| latency)
            .min()
    });
    let mut out = [0i32; NET_FIELDS as usize];
    out[NET_UDP_V4] = report.udp_v4 as i32;
    out[NET_UDP_V6] = report.udp_v6 as i32;
    out[NET_VARIES_V4] = tri(report.mapping_varies_by_dest_ipv4);
    out[NET_VARIES_V6] = tri(report.mapping_varies_by_dest_ipv6);
    out[NET_PUBLIC_V4] = report.global_v4.is_some() as i32;
    out[NET_PUBLIC_V6] = report.global_v6.is_some() as i32;
    out[NET_CAPTIVE] = tri(report.captive_portal);
    out[NET_RELAY_US] = relay.map_or(-1, |d| d.as_micros().min(i32::MAX as u128) as i32);
    // SAFETY: non-null with at least NET_FIELDS of capacity, checked above.
    unsafe { std::ptr::copy_nonoverlapping(out.as_ptr(), fields, NET_FIELDS as usize) };
    NET_FIELDS
}

/// Drops every held connection and the endpoint.
///
/// The tokio runtime is deliberately **not** torn down: it is a `OnceLock` for
/// the life of the process, so starting again after stopping reuses it rather
/// than leaving a thread pool behind on every cycle.
#[unsafe(no_mangle)]
pub extern "C" fn apple_iroh_stop() {
    if let Ok(mut forwards) = FORWARDS.lock() {
        for (_, _, task) in forwards.drain(..) {
            task.abort();
        }
    }
    EXPOSED.store(0, Ordering::Relaxed);
    set_exposed_path(None);
    if let Ok(mut held) = DIALLED.lock() {
        held.clear();
    }
    let mut slot = match ENDPOINT.lock() {
        Ok(slot) => slot,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(endpoint) = slot.take() {
        runtime().block_on(endpoint.close());
        moved().follow(None);
    }
    if let Some(following) = locked(&FOLLOWING).take() {
        following.abort();
    }
    locked(&RELAYS).clear();
    *locked(&HOME) = None;
}

// MARK: - Crossing the boundary

fn hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// A 64-character hex id, or nil for anything else — including a null pointer,
/// invalid UTF-8, the wrong length, and 32 bytes that are not a valid key.
fn parse_id(id_hex: *const c_char) -> Option<EndpointId> {
    if id_hex.is_null() {
        return None;
    }
    let text = unsafe { CStr::from_ptr(id_hex) }.to_str().ok()?;
    if text.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    EndpointId::from_bytes(&bytes).ok()
}

/// Writes UTF-8 with no trailing NUL and returns the byte count, or
/// `ERR_BUFFER` if it would not fit. **Never truncates**: half an endpoint id
/// is a different endpoint id, and a caller that got one would spend a long
/// time looking for the wrong bug.
fn write_out(text: &str, buf: *mut c_char, cap: i32) -> i32 {
    if buf.is_null() || cap < 0 {
        return ERR_BUFFER;
    }
    let bytes = text.as_bytes();
    if bytes.len() > cap as usize {
        return ERR_BUFFER;
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, bytes.len()) };
    bytes.len() as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moved_keeps_what_a_stopped_endpoint_counted() {
        let metrics = |by: u64| {
            let metrics = EndpointMetrics::default();
            metrics.socket.send_relay.inc_by(by);
            metrics.socket.recv_data_relay.inc_by(by * 10);
            metrics.socket.send_ipv4.inc_by(by * 100);
            metrics.socket.send_ipv6.inc_by(by * 200);
            metrics.socket.recv_data_ipv4.inc_by(by * 1000);
            metrics.socket.recv_data_ipv6.inc_by(by * 2000);
            metrics
        };
        let mut moved = Moved { before: [0; MOVED_FIELDS], running: None };
        assert_eq!(moved.total(), [0, 0, 0, 0]);
        let first = metrics(1);
        moved.follow(Some(first.clone()));
        assert_eq!(moved.total(), [1, 10, 300, 3000]);
        // The counters are shared with the endpoint, not copied from it.
        first.socket.send_relay.inc_by(4);
        assert_eq!(moved.total(), [5, 10, 300, 3000]);
        moved.follow(None);
        assert_eq!(moved.total(), [5, 10, 300, 3000]);
        moved.follow(Some(metrics(2)));
        assert_eq!(moved.total(), [7, 30, 900, 9000]);
    }

    #[test]
    fn moved_refuses_a_short_buffer() {
        let mut fields = [7u64; MOVED_FIELDS];
        assert_eq!(apple_iroh_moved(fields.as_mut_ptr(), MOVED_FIELDS as i32 - 1), ERR_BUFFER);
        assert_eq!(apple_iroh_moved(std::ptr::null_mut(), MOVED_FIELDS as i32), ERR_BUFFER);
        assert_eq!(fields, [7; MOVED_FIELDS]);
    }

    fn kind(text: &str) -> i32 {
        ip_kind(text.parse().unwrap())
    }

    #[test]
    fn address_kinds_by_range() {
        assert_eq!(kind("127.0.0.1"), ADDR_LOOPBACK);
        assert_eq!(kind("192.168.1.20"), ADDR_PRIVATE);
        assert_eq!(kind("10.0.0.4"), ADDR_PRIVATE);
        assert_eq!(kind("172.31.255.1"), ADDR_PRIVATE);
        assert_eq!(kind("172.32.0.1"), ADDR_PUBLIC);
        assert_eq!(kind("169.254.3.3"), ADDR_LINK_LOCAL);
        assert_eq!(kind("100.64.0.1"), ADDR_SHARED);
        assert_eq!(kind("100.127.255.254"), ADDR_SHARED);
        assert_eq!(kind("100.128.0.1"), ADDR_PUBLIC);
        assert_eq!(kind("100.63.255.255"), ADDR_PUBLIC);
        assert_eq!(kind("8.8.8.8"), ADDR_PUBLIC);
        assert_eq!(kind("::1"), ADDR_LOOPBACK + ADDR_V6);
        assert_eq!(kind("fd7a:115c:a1e0::1"), ADDR_PRIVATE + ADDR_V6);
        assert_eq!(kind("fe80::1"), ADDR_LINK_LOCAL + ADDR_V6);
        assert_eq!(kind("2001:db8::1"), ADDR_PUBLIC + ADDR_V6);
        // A v4 address carried in v6 form is the v4 address.
        assert_eq!(kind("::ffff:192.168.1.20"), ADDR_PRIVATE);
    }

    // MARK: Relays

    use iroh_relay::server::{Access, AccessControl, ClientRequest, Server, ServerConfig};
    use std::ffi::CString;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    /// The library runs one endpoint a process, so these take turns.
    static TURN: Mutex<()> = Mutex::new(());

    /// Stops the endpoint even when the test it was for has failed.
    struct Turn(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

    impl Turn {
        fn take() -> Self {
            Self(locked(&TURN))
        }
    }

    impl Drop for Turn {
        fn drop(&mut self) {
            apple_iroh_stop();
        }
    }

    /// Lets in whoever shows this token.
    #[derive(Debug)]
    struct Wants(&'static str);

    impl AccessControl for Wants {
        async fn on_connect(&self, request: &ClientRequest) -> Access {
            if request.auth_token().as_deref() == Some(self.0) {
                Access::Allow
            } else {
                Access::Deny { reason: Some("not authorized".into()) }
            }
        }
    }

    /// The published relay, on this machine, and where it is.
    fn relay(wants: Option<&'static str>) -> (Server, String) {
        let mut config = iroh_relay::server::RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
        if let Some(token) = wants {
            config.access = Arc::new(Wants(token));
        }
        let mut server = ServerConfig::default();
        server.relay = Some(config);
        let server = runtime().block_on(Server::spawn(server)).unwrap();
        let url = format!("http://{}/", server.http_addr().unwrap());
        (server, url)
    }

    /// `apple_iroh_start` as a caller would, with a new key.
    fn start_with(relays: &[(&str, Option<&str>)]) -> i32 {
        with_entries(relays, |entries| {
            apple_iroh_start(std::ptr::null(), 0, entries.as_ptr(), entries.len() as i32)
        })
    }

    fn add(url: &str, token: Option<&str>) -> i32 {
        with_entries(&[(url, token)], |entries| apple_iroh_add_relay(&entries[0]))
    }

    fn remove(url: &str) -> i32 {
        apple_iroh_remove_relay(CString::new(url).unwrap().as_ptr())
    }

    fn with_entries<T>(relays: &[(&str, Option<&str>)], work: impl FnOnce(&[RelayEntry]) -> T) -> T {
        let held: Vec<_> = relays
            .iter()
            .map(|(url, token)| (CString::new(*url).unwrap(), token.map(|token| CString::new(token).unwrap())))
            .collect();
        let entries: Vec<_> = held
            .iter()
            .map(|(url, token)| RelayEntry {
                url: url.as_ptr(),
                token: token.as_ref().map_or(std::ptr::null(), |token| token.as_ptr()),
                quic_port: 0,
            })
            .collect();
        work(&entries)
    }

    fn home() -> (String, i32) {
        let mut buf = [0u8; 256];
        let mut state = -1;
        let written = apple_iroh_home(buf.as_mut_ptr() as *mut c_char, 256, &mut state);
        assert!(written >= 0, "apple_iroh_home said {written}");
        (String::from_utf8(buf[..written as usize].to_vec()).unwrap(), state)
    }

    fn until(what: &str, patience: u64, mut true_now: impl FnMut() -> bool) {
        let began = std::time::Instant::now();
        while !true_now() {
            assert!(began.elapsed() < Duration::from_secs(patience), "never {what}; home is {:?}", home());
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Another endpoint, with no UDP of its own, so a relay is the only way to
    /// it. It takes every connection and keeps it.
    fn far_side(url: &str) -> (Endpoint, CString) {
        let map = RelayMap::from_iter([RelayConfig::new(url.parse().unwrap(), None)]);
        let far = runtime().block_on(async {
            let far = Endpoint::builder(presets::Minimal)
                .alpns(vec![ALPN.to_vec()])
                .relay_mode(RelayMode::Custom(map))
                .clear_ip_transports()
                .bind()
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(20), far.online()).await.unwrap();
            far
        });
        let accepting = far.clone();
        runtime().spawn(async move {
            let mut kept = Vec::new();
            while let Some(incoming) = accepting.accept().await {
                if let Ok(conn) = incoming.await {
                    kept.push(conn);
                }
            }
        });
        let id = CString::new(hex(far.id().as_bytes())).unwrap();
        (far, id)
    }

    #[test]
    fn nothing_starts_on_a_list_that_is_empty_or_wrong() {
        let _turn = Turn::take();
        assert_eq!(apple_iroh_start(std::ptr::null(), 0, std::ptr::null(), 0), ERR_RELAY);
        assert_eq!(apple_iroh_start(std::ptr::null(), 0, std::ptr::null(), 2), ERR_RELAY);
        assert_eq!(start_with(&[]), ERR_RELAY);
        let good = "https://relay.example.org/";
        for wrong in [
            "",
            "relay.example.org",
            "https://",
            "ftp://relay.example.org/",
            // The token would cross the network in the clear.
            "http://relay.example.org/",
            "http://192.168.1.4/",
            "http://localhost.example.org/",
            "https://user:secret@relay.example.org/",
        ] {
            assert_eq!(start_with(&[(wrong, None)]), ERR_RELAY, "{wrong:?} alone");
            assert_eq!(start_with(&[(good, None), (wrong, None)]), ERR_RELAY, "{wrong:?} beside a good one");
        }
        assert_eq!(start_with(&[(good, None), (good, None)]), ERR_RELAY, "one relay twice");
        for token in ["", "two words", "line\nbreak", "é"] {
            assert_eq!(start_with(&[(good, Some(token))]), ERR_RELAY, "the token {token:?}");
        }
        for port in [-1, 65536] {
            let url = CString::new(good).unwrap();
            let entry = RelayEntry { url: url.as_ptr(), token: std::ptr::null(), quic_port: port };
            assert_eq!(apple_iroh_start(std::ptr::null(), 0, &entry, 1), ERR_RELAY, "port {port}");
        }
        assert!(endpoint().is_none());
        assert!(locked(&RELAYS).is_empty());
        let key = [7u8; 31];
        let url = CString::new(good).unwrap();
        let entry = RelayEntry { url: url.as_ptr(), token: std::ptr::null(), quic_port: 0 };
        assert_eq!(apple_iroh_start(key.as_ptr(), 31, &entry, 1), ERR_BAD_KEY);
    }

    #[test]
    fn an_endpoint_has_the_relays_it_was_given_and_no_lookup() {
        let _turn = Turn::take();
        let (_relay, url) = relay(None);
        assert_eq!(start_with(&[(&url, None)]), 0);
        let running = endpoint().unwrap();
        assert!(running.address_lookup().unwrap().is_empty(), "a lookup service is set up");
        until("connected", 20, || home() == (url.clone(), HOME_CONNECTED));
        assert_eq!(remove(&url), ERR_RELAY, "the last relay was taken away");
        assert_eq!(remove("https://relay.example.org/"), ERR_RELAY, "one never listed was taken away");
        assert_eq!(add(&url, None), ERR_RELAY, "one already listed was added");
        assert_eq!(add("", None), ERR_RELAY);
        assert_eq!(apple_iroh_add_relay(std::ptr::null()), ERR_RELAY);
    }

    #[test]
    fn a_dial_goes_through_every_relay_listed() {
        let _turn = Turn::take();
        let (_one, first) = relay(None);
        let (_two, second) = relay(None);
        let (_far_one, on_first) = far_side(&first);
        let (_far_two, on_second) = far_side(&second);
        assert_eq!(start_with(&[(&first, None), (&second, None)]), 0);
        for id in [&on_first, &on_second] {
            assert_eq!(apple_iroh_connect(id.as_ptr()), 0);
            assert_eq!(apple_iroh_selected(id.as_ptr(), std::ptr::null_mut()), PATH_RELAY);
        }
    }

    #[test]
    fn a_refusal_is_said_until_a_new_token_is_given_under_another_spelling() {
        let _turn = Turn::take();
        let (_relay, url) = relay(Some("right"));
        assert_eq!(start_with(&[(&url, Some("wrong"))]), 0);
        until("refused", 20, || home() == (url.clone(), HOME_REFUSED));
        // Several tries go by, and iroh says it is connecting before each.
        for _ in 0..60 {
            assert_eq!(home(), (url.clone(), HOME_REFUSED));
            std::thread::sleep(Duration::from_millis(50));
        }
        let respelled = format!("{url}?2");
        assert_eq!(add(&respelled, Some("right")), 0);
        assert_eq!(remove(&url), 0);
        until("connected", 20, || home() == (respelled.clone(), HOME_CONNECTED));
    }

    #[test]
    fn a_relay_that_has_gone_is_failed_and_can_be_left_for_another() {
        let _turn = Turn::take();
        let (going, first) = relay(None);
        let (_two, second) = relay(None);
        assert_eq!(start_with(&[(&first, None)]), 0);
        until("connected", 20, || home() == (first.clone(), HOME_CONNECTED));
        runtime().block_on(going.shutdown()).ok();
        until("failed", 30, || home() == (first.clone(), HOME_FAILED));
        assert_eq!(add(&second, None), 0);
        assert_eq!(remove(&first), 0);
        until("on the other", 20, || home() == (second.clone(), HOME_CONNECTED));
    }

    #[test]
    fn a_connection_counts_packets_while_idle_and_is_closed_alone() {
        let _turn = Turn::take();
        let (_relay, url) = relay(None);
        let (_far, id) = far_side(&url);
        let (_other, other) = far_side(&url);
        let packets = |id: &CString| {
            let mut received = 0u64;
            (apple_iroh_packets(id.as_ptr(), &mut received), received)
        };
        assert_eq!(packets(&id), (ERR_NO_REMOTE, 0));
        assert_eq!(apple_iroh_close(id.as_ptr()), ERR_NO_REMOTE);
        assert_eq!(start_with(&[(&url, None)]), 0);
        assert_eq!(apple_iroh_connect(id.as_ptr()), 0);
        assert_eq!(apple_iroh_connect(other.as_ptr()), 0);
        std::thread::sleep(Duration::from_secs(2));
        let (ok, before) = packets(&id);
        assert_eq!(ok, 0);
        assert!(before > 0);
        // Nothing is carried. iroh's own packet comes every 5 seconds.
        std::thread::sleep(Duration::from_secs(11));
        let (_, after) = packets(&id);
        assert!(after >= before + 2, "{before} packets, and 11 s later {after}");

        assert_eq!(apple_iroh_close(id.as_ptr()), 0);
        assert_eq!(packets(&id).0, ERR_CLOSED);
        assert_eq!(apple_iroh_path(id.as_ptr()), ERR_CLOSED);
        assert_eq!(packets(&other).0, 0, "the other connection ended too");
        assert_eq!(apple_iroh_connect(id.as_ptr()), 0, "no dialling again");
        assert_eq!(packets(&id).0, 0);
    }
}
