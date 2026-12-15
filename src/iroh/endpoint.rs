#[cfg(not(target_arch = "wasm32"))]
use web_time::{SystemTime, UNIX_EPOCH};
// Iroh-backed [`MaEndpoint`] implementation.

use async_trait::async_trait;
use iroh::{
    endpoint::{presets, Connection, SendStream},
    protocol::{AcceptError, ProtocolHandler, Router},
    Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey,
};
use tokio::io::AsyncWriteExt;
#[cfg(not(target_arch = "wasm32"))]
use tokio::time::timeout;
use tracing::debug;
#[cfg(not(target_arch = "wasm32"))]
use tracing::warn;

use crate::constants::DEFAULT_RELAY_URL;
use crate::endpoint::{MaEndpoint, DEFAULT_INBOX_CAPACITY};
use crate::error::{Error, Result};
use crate::inbox::Inbox;
use crate::ipfs::DidDocumentResolver;
use crate::iroh::channel::Channel;
use crate::outbox::{Outbox, OutboxWire};
use crate::transport::transport_string;
use crate::{Did, Document, EncryptionKey, Envelope, MaError, Message, ReplayGuard};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use tokio::sync::Mutex as AsyncMutex;

const DEFAULT_MAX_INBOUND_MESSAGE_SIZE: usize = 1024 * 1024;
/// Maximum time to wait for a complete inbound stream before treating the
/// connection as a slowloris/stall attack and dropping it.
const DEFAULT_INBOUND_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

type ConnectLocks = Mutex<HashMap<(String, String), Arc<AsyncMutex<()>>>>;

#[derive(Clone)]
struct InboundSecurity {
    recipient_key: EncryptionKey,
    resolver: Arc<dyn DidDocumentResolver>,
    replay_guard: Arc<Mutex<ReplayGuard>>,
}

impl std::fmt::Debug for InboundSecurity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InboundSecurity")
            .finish_non_exhaustive()
    }
}

impl InboundSecurity {
    fn new(recipient_key: EncryptionKey, resolver: Arc<dyn DidDocumentResolver>) -> Self {
        Self {
            recipient_key,
            resolver,
            replay_guard: Arc::new(Mutex::new(ReplayGuard::default())),
        }
    }

    async fn decode(&self, payload: &[u8], protocol: &str) -> Result<Message> {
        let (message, encrypted) = match Envelope::decode(payload) {
            Ok(envelope) => (envelope.decrypt(&self.recipient_key)?, true),
            Err(_) => (Message::decode(payload)?, false),
        };

        if encrypted && message.message_type == crate::service::MESSAGE_TYPE_BROADCAST {
            return Err(Error::Validation(MaError::BroadcastMustNotBeEncrypted));
        }
        if !encrypted && message.message_type != crate::service::MESSAGE_TYPE_BROADCAST {
            return Err(Error::Validation(MaError::EncryptionRequired));
        }
        if encrypted && !same_base_did(&message.to, &self.recipient_key.did.id())? {
            return Err(Error::Validation(MaError::InvalidRecipient));
        }

        // Identity-publish on /ma/ipfs/0.0.1 carries a full DID document in
        // the payload. Verifying against a resolver-cached document here can
        // deadlock first publication/recovery flows when the cached DID
        // document is stale or invalid. Runtime-side ipfs handlers validate
        // and verify the embedded DID document and then verify the outer
        // message against that document.
        if !skip_resolver_verification(protocol, &message.message_type) {
            let sender_document = self.resolver.resolve(&message.from).await?;
            message.verify_with_document(&sender_document)?;
        }
        self.replay_guard
            .lock()
            .expect("replay guard lock poisoned")
            .check_and_insert(&message.headers())?;
        Ok(message)
    }
}

fn skip_resolver_verification(protocol: &str, message_type: &str) -> bool {
    protocol == crate::service::IPFS_PROTOCOL_ID
        && message_type == crate::service::MESSAGE_TYPE_IDENTITY_PUBLISH_REQUEST
}

fn same_base_did(left: &str, right: &str) -> Result<bool> {
    let (left_base, _) = Did::parse(left)?;
    let (right_base, _) = Did::parse(right)?;
    Ok(left_base == right_base)
}

/// An iroh-backed ma endpoint.
pub struct IrohEndpoint {
    endpoint: Endpoint,
    inbound_security: InboundSecurity,
    protocols: Vec<String>,
    inboxes: BTreeMap<String, Inbox<Message>>,
    router: Option<Router>,
    /// Cached open connections keyed by (`endpoint_id`, protocol).
    ///
    /// Keeping a `Connection` clone alive prevents iroh from sending
    /// `APPLICATION_CLOSE` when a `Channel` is dropped after sending,
    /// which would otherwise race with the receiver's `accept_bi()` loop.
    ///
    /// Shared with `InboxProtocolHandler` so that inbound connections from
    /// NAT-ed peers (e.g. browser wasm) are cached and reused for replies.
    connection_cache: Arc<Mutex<HashMap<(String, String), Connection>>>,
    /// Per-`(endpoint_id, protocol)` mutex that serialises concurrent fresh-connection
    /// attempts to the *same* peer+protocol pair.
    ///
    /// Using one lock per key (rather than a single global lock) means a hung or slow
    /// connection attempt to one peer can never block connections to a different peer.
    connect_locks: ConnectLocks,
}

/// Insert one relay URL into an iroh relay map.
fn insert_relay(relay_map: &RelayMap, raw_url: &str) -> Result<()> {
    let url: RelayUrl = raw_url
        .trim()
        .parse()
        .map_err(|e| Error::Transport(format!("invalid relay URL '{raw_url}': {e}")))?;
    relay_map.insert(url.clone(), Arc::new(RelayConfig::from(url)));
    Ok(())
}

/// Build the iroh relay mode from the bundled relay and configured extra relay
/// URLs.
///
/// [`DEFAULT_RELAY_URL`] and the configured URLs are added to iroh's default
/// relay map, so the default relays stay available as fallbacks. iroh probes
/// every configured relay and selects the lowest-latency healthy one as its
/// home relay; the remaining entries are used when the home relay becomes
/// unreachable.
fn relay_mode_from_urls(relay_urls: &[String]) -> Result<RelayMode> {
    let relay_map: RelayMap = iroh::endpoint::default_relay_mode().relay_map();
    insert_relay(&relay_map, DEFAULT_RELAY_URL)?;
    for raw_url in relay_urls {
        insert_relay(&relay_map, raw_url)?;
    }
    debug!(
        bundled = DEFAULT_RELAY_URL,
        extra = ?relay_urls,
        "extending the default relay map"
    );
    Ok(RelayMode::Custom(relay_map))
}

impl IrohEndpoint {
    /// Create an endpoint from raw 32-byte secret key material.
    ///
    /// When `ipv6` is `false` the endpoint binds an IPv4-only socket
    /// (`0.0.0.0:0`). This suppresses the `NetworkUnreachable` warnings that
    /// appear on hosts without a working IPv6 stack.
    ///
    /// [`DEFAULT_RELAY_URL`] and `relay_urls` are added to iroh's default relay
    /// map. An empty slice still includes the bundled relay and iroh's default
    /// relays.
    pub async fn new(
        secret_bytes: [u8; 32],
        recipient_key: EncryptionKey,
        resolver: Arc<dyn DidDocumentResolver>,
        ipv6: bool,
        relay_urls: &[String],
    ) -> Result<Self> {
        let secret = SecretKey::from_bytes(&secret_bytes);
        let relay_mode = relay_mode_from_urls(relay_urls)?;
        let endpoint = if ipv6 {
            Endpoint::builder(presets::N0)
                .relay_mode(relay_mode)
                .secret_key(secret)
                .bind()
                .await
                .map_err(|e| Error::Transport(format!("endpoint bind failed: {e}")))?
        } else {
            #[cfg(not(target_arch = "wasm32"))]
            let ep = Endpoint::builder(presets::N0)
                .relay_mode(relay_mode)
                .secret_key(secret)
                .clear_ip_transports()
                .bind_addr("0.0.0.0:0")
                .map_err(|e| Error::Transport(format!("endpoint bind_addr failed: {e}")))?
                .bind()
                .await
                .map_err(|e| Error::Transport(format!("endpoint bind failed: {e}")))?;
            #[cfg(target_arch = "wasm32")]
            let ep = Endpoint::builder(presets::N0)
                .relay_mode(relay_mode)
                .secret_key(secret)
                .bind()
                .await
                .map_err(|e| Error::Transport(format!("endpoint bind failed: {e}")))?;
            ep
        };
        endpoint.online().await;

        debug!(
            endpoint_id = %endpoint.id(),
            "iroh endpoint online"
        );

        Ok(Self {
            endpoint,
            inbound_security: InboundSecurity::new(recipient_key, resolver),
            protocols: Vec::new(),
            inboxes: BTreeMap::new(),
            router: None,
            connection_cache: Arc::new(Mutex::new(HashMap::new())),
            connect_locks: Mutex::new(HashMap::new()),
        })
    }

    /// Access the underlying iroh endpoint (for Router setup, etc.).
    pub fn inner(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Consume self and return the underlying iroh endpoint.
    pub fn into_inner(self) -> Endpoint {
        self.endpoint
    }

    /// The endpoint's typed iroh identifier.
    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// Open a persistent write-only [`Channel`] to a remote endpoint.
    ///
    /// # Errors
    /// Returns an error if target parsing, connection, or stream opening fails.
    pub async fn open(&self, target: &str, protocol: &str) -> Result<Channel> {
        let addr = self.resolve_addr(target)?;
        self.open_addr(addr, protocol).await
    }

    async fn open_addr(&self, addr: EndpointAddr, protocol: &str) -> Result<Channel> {
        let connection = self
            .endpoint
            .connect(addr, protocol.as_bytes())
            .await
            .map_err(|e| Error::Transport(format!("connect failed: {e}")))?;
        let (send, mut recv) = connection
            .open_bi()
            .await
            .map_err(|e| Error::Transport(format!("open_bi failed: {e}")))?;
        let _ = recv.stop(0u32.into());
        Ok(Channel::new(connection, send))
    }

    /// Try to reuse a cached connection for `cache_key`, if one exists.
    ///
    /// Returns `Some(Channel)` if a working cached connection was found and
    /// `open_bi` succeeded, or `None` if the entry was absent, already closed,
    /// or stale (in which case the entry is evicted so the caller can reconnect).
    async fn try_cached_channel(
        &self,
        cache_key: &(String, String),
        endpoint_id: &str,
        protocol: &str,
        label: &str,
    ) -> Option<Channel> {
        let conn = self
            .connection_cache
            .lock()
            .unwrap()
            .get(cache_key)
            .cloned()?;

        if conn.close_reason().is_some() {
            debug!(
                endpoint_id,
                protocol, "cached connection already closed{}, evicting", label
            );
            self.evict_if_closed(cache_key);
            return None;
        }

        match conn.open_bi().await {
            Ok((send, mut recv)) => {
                let _ = recv.stop(0u32.into());
                debug!(endpoint_id, protocol, "reusing cached connection{}", label);
                Some(Channel::new(conn, send))
            }
            Err(err) => {
                debug!(
                    endpoint_id,
                    protocol,
                    error = %err,
                    "cached connection stale{}, reconnecting",
                    label,
                );
                self.evict_if_closed(cache_key);
                None
            }
        }
    }

    /// Spawn a per-connection `accept_bi()` loop on an **outbound** connection
    /// so that streams the remote opens on it reach the correct inbox.
    ///
    /// The iroh `Router` only watches connections from `endpoint.accept()`
    /// (connections the remote dialled into us).  When we dial out first and
    /// the remote caches and reuses *our* connection to send its next message
    /// (exactly what a NAT-ed browser peer does), the Router never sees those
    /// streams — without this loop they are silently discarded and the peer's
    /// messages black-hole.  Mirrors the wasm loop in [`get_or_connect`] and
    /// the inbound path in [`InboxProtocolHandler::accept`].
    ///
    /// The loop exits when the connection closes (`accept_bi` fails).
    #[cfg(not(target_arch = "wasm32"))]
    fn spawn_outbound_accept_loop(&self, connection: &Connection, protocol: &str) {
        let normalized = normalize_protocol(protocol);
        let Some(inbox) = self.inboxes.get(&normalized) else {
            // No local service registered for this protocol — nothing could
            // consume inbound streams, so don't spawn a loop.
            return;
        };
        let inbox = inbox.clone();
        let inbound_security = self.inbound_security.clone();
        let conn = connection.clone();
        tokio::spawn(async move {
            loop {
                let (mut send, mut recv) = match conn.accept_bi().await {
                    Ok(streams) => streams,
                    Err(err) => {
                        debug!(
                            protocol = %normalized,
                            remote = %conn.remote_id(),
                            error = %err,
                            "outbound connection closed; accept loop ended"
                        );
                        break;
                    }
                };
                let inbox = inbox.clone();
                let inbound_security = inbound_security.clone();
                let proto = normalized.clone();
                let remote = conn.remote_id();
                tokio::spawn(async move {
                    let payload = match timeout(
                        DEFAULT_INBOUND_READ_TIMEOUT,
                        recv.read_to_end(DEFAULT_MAX_INBOUND_MESSAGE_SIZE),
                    )
                    .await
                    {
                        Ok(Ok(payload)) => payload,
                        Ok(Err(err)) => {
                            warn!(
                                protocol = %proto,
                                remote = %remote,
                                error = %err,
                                "failed to read inbound stream on outbound connection"
                            );
                            let _ = send.finish();
                            return;
                        }
                        Err(_elapsed) => {
                            warn!(
                                protocol = %proto,
                                remote = %remote,
                                "inbound stream read on outbound connection timed out — dropping stream"
                            );
                            let _ = send.finish();
                            return;
                        }
                    };

                    let _ = send.finish();

                    let message = match inbound_security.decode(&payload, &proto).await {
                        Ok(message) => message,
                        Err(err) => {
                            warn!(
                                protocol = %proto,
                                remote = %remote,
                                error = %err,
                                "invalid inbound message payload on outbound connection"
                            );
                            return;
                        }
                    };

                    inbox.push(now_secs(), message.exp, message);
                });
            }
        });
    }

    /// Evict the cache entry for `cache_key` only if the current entry is
    /// already closed.
    ///
    /// This prevents a TOCTOU race in [`try_cached_channel`]: the connection is
    /// cloned under one lock acquisition and the eviction requires a second one.
    /// In the window between the two, a concurrent slow-path task may have
    /// already evicted the stale entry and inserted a fresh, live connection.
    /// A blind `remove(key)` would then delete that fresh connection, forcing
    /// yet another reconnect on the next call.
    ///
    /// By re-checking `close_reason()` inside the lock we ensure we only evict
    /// an entry that is still dead.  If another task has already replaced it
    /// with a live connection (`close_reason() == None`), we leave it alone;
    /// the slow-path reconnect that follows will overwrite the bad entry anyway.
    fn evict_if_closed(&self, cache_key: &(String, String)) {
        let mut cache = self.connection_cache.lock().unwrap();
        if cache
            .get(cache_key)
            .is_some_and(|c| c.close_reason().is_some())
        {
            cache.remove(cache_key);
        }
    }

    /// Like [`open_addr`] but reuses a cached connection when available.
    ///
    /// The cache stores a `Connection` clone.  Because iroh `Connection` is an
    /// `Arc`-backed handle, keeping one clone in the cache prevents the QUIC
    /// connection from being torn down when the `Channel` returned to the
    /// caller is later dropped.  This eliminates the race between the sender
    /// dropping its connection handle and the receiver's `accept_bi()` loop.
    ///
    /// If the cached connection is stale (remote restarted, idle timeout, etc.)
    /// `open_bi()` will return an error; in that case the entry is evicted and
    /// a fresh connection is established and cached in its place.
    async fn open_addr_cached(
        &self,
        endpoint_id: &str,
        addr: EndpointAddr,
        protocol: &str,
    ) -> Result<Channel> {
        let cache_key = (endpoint_id.to_string(), protocol.to_string());

        // Fast path: try to reuse an existing open connection (no async lock needed).
        if let Some(channel) = self
            .try_cached_channel(&cache_key, endpoint_id, protocol, "")
            .await
        {
            return Ok(channel);
        }

        // Slow path: serialise concurrent fresh-connection attempts *per key*.
        // Tasks blocked here will re-check the cache below and reuse the
        // connection established by whoever went first.
        // Using a per-key lock means a hung connect() to one peer can never
        // block connections to a different peer or a different protocol.
        let peer_lock = {
            let mut locks = self.connect_locks.lock().unwrap();
            locks
                .entry(cache_key.clone())
                .or_insert_with(|| Arc::new(AsyncMutex::new(())))
                .clone()
        };
        let _connect_guard = peer_lock.lock().await;

        // Re-check after acquiring the lock — another task may have just
        // connected and cached the result while we were waiting.
        if let Some(channel) = self
            .try_cached_channel(&cache_key, endpoint_id, protocol, " (post-lock)")
            .await
        {
            return Ok(channel);
        }

        // Establish a fresh connection and cache a clone.
        let connection = self
            .endpoint
            .connect(addr, protocol.as_bytes())
            .await
            .map_err(|e| Error::Transport(format!("connect failed: {e}")))?;
        let (send, mut recv) = connection
            .open_bi()
            .await
            .map_err(|e| Error::Transport(format!("open_bi failed: {e}")))?;
        let _ = recv.stop(0u32.into());

        self.connection_cache
            .lock()
            .unwrap()
            .insert(cache_key, connection.clone());

        // The remote may cache and reuse this connection for its own sends;
        // service those streams so they are not black-holed (the Router only
        // watches inbound connections).
        #[cfg(not(target_arch = "wasm32"))]
        self.spawn_outbound_accept_loop(&connection, protocol);

        Ok(Channel::new(connection, send))
    }

    /// Shut down the endpoint.
    pub async fn close(&mut self) {
        // Gracefully close all cached connections before shutting down.
        let connections: Vec<Connection> = self
            .connection_cache
            .lock()
            .unwrap()
            .drain()
            .map(|(_, conn)| conn)
            .collect();
        for conn in connections {
            conn.close(0u32.into(), b"done");
        }

        // Close the underlying endpoint first. This sends CONNECTION_CLOSE to
        // all peers — including inbound connections managed by the router —
        // causing every accept_bi() to return an error and break out of the
        // accept loop. Without this, router.shutdown() waits forever for
        // accept() tasks that are blocked on accept_bi() waiting for the next
        // inbound stream from a peer that may never open one.
        self.endpoint.close().await;

        if let Some(router) = self.router.take() {
            let _ = router.shutdown().await;
        }
    }

    /// Start the inbound router for all registered services.
    pub fn start_router(&mut self) {
        if self.router.is_some() {
            return;
        }

        let mut builder = Router::builder(self.endpoint.clone());
        for protocol in &self.protocols {
            if let Some(inbox) = self.inboxes.get(protocol) {
                let handler = InboxProtocolHandler::new(
                    protocol.clone(),
                    inbox.clone(),
                    Arc::clone(&self.connection_cache),
                    self.inbound_security.clone(),
                );
                builder = builder.accept(protocol.as_bytes(), handler);
            }
        }

        self.router = Some(builder.spawn());
    }

    /// Remove a registered service protocol.
    ///
    /// Returns `true` when a service existed and was removed.
    /// If the router is already running, it is reloaded so ALPN handlers
    /// match the updated service set.
    pub fn remove_service(&mut self, protocol: &str) -> bool {
        let normalized = normalize_protocol(protocol);
        let removed = self.inboxes.remove(&normalized).is_some();
        if !removed {
            return false;
        }

        self.protocols.retain(|p| p != &normalized);
        self.reload_router_if_running();
        true
    }

    fn reload_router_if_running(&mut self) {
        if self.router.is_none() {
            return;
        }

        // Dropping `Router` aborts the old accept loop quickly; we then spawn
        // a new one with an updated protocol map.
        self.router.take();
        self.start_router();
    }

    /// Get an existing cached connection to `endpoint_id`/`protocol`, or establish a
    /// new one.
    ///
    /// Unlike [`open_addr_cached`] this does **not** open a bi-directional stream on the
    /// connection.  Use this when you want to warm up the connection for future sends
    /// without causing the accepting side to block on an idle stream.
    #[allow(clippy::too_many_lines)]
    async fn get_or_connect(
        &self,
        endpoint_id: &str,
        addr: EndpointAddr,
        protocol: &str,
    ) -> Result<Connection> {
        let cache_key = (endpoint_id.to_string(), protocol.to_string());

        // Fast path: reuse live cached connection.
        // NOTE: The MutexGuard must be dropped before calling evict_if_closed
        // (which also locks connection_cache). Using a `let` statement rather
        // than `if let` ensures the guard is released at the semicolon and not
        // extended to the end of the block by Rust's temporary-lifetime rules.
        let maybe_conn = self
            .connection_cache
            .lock()
            .unwrap()
            .get(&cache_key)
            .cloned();
        if let Some(conn) = maybe_conn {
            if conn.close_reason().is_none() {
                debug!(endpoint_id, protocol, "reusing cached connection");
                return Ok(conn);
            }
            self.evict_if_closed(&cache_key);
        }

        // Slow path: serialise concurrent fresh-connection attempts per key.
        let peer_lock = {
            let mut locks = self.connect_locks.lock().unwrap();
            locks
                .entry(cache_key.clone())
                .or_insert_with(|| Arc::new(AsyncMutex::new(())))
                .clone()
        };
        let _connect_guard = peer_lock.lock().await;

        // Re-check after acquiring the lock.
        // Same MutexGuard-lifetime fix as the fast path above.
        let maybe_conn_post = self
            .connection_cache
            .lock()
            .unwrap()
            .get(&cache_key)
            .cloned();
        if let Some(conn) = maybe_conn_post {
            if conn.close_reason().is_none() {
                debug!(
                    endpoint_id,
                    protocol, "reusing cached connection (post-lock)"
                );
                return Ok(conn);
            }
            self.evict_if_closed(&cache_key);
        }

        // Establish a fresh connection and cache it.
        let connection = self
            .endpoint
            .connect(addr, protocol.as_bytes())
            .await
            .map_err(|e| Error::Transport(format!("connect failed: {e}")))?;

        self.connection_cache
            .lock()
            .unwrap()
            .insert(cache_key, connection.clone());

        // The iroh Router only watches connections from endpoint.accept().
        // When the remote reuses our outbound connection to send its next
        // message (NAT-ed browser peers do exactly this), the Router never
        // sees those streams — service them here so they reach the inbox.
        #[cfg(not(target_arch = "wasm32"))]
        self.spawn_outbound_accept_loop(&connection, protocol);

        // In WASM the iroh Router only watches connections from endpoint.accept()
        // (connections the remote dialled into us). When the remote reuses our
        // outbound connection to open a reply stream, the Router never sees it.
        // Spawn a per-connection accept_bi() loop so those reply streams reach
        // the correct inbox regardless of which connection path the remote uses.
        #[cfg(target_arch = "wasm32")]
        {
            let normalized = normalize_protocol(protocol);
            if let Some(inbox) = self.inboxes.get(&normalized) {
                let inbox_clone = inbox.clone();
                let inbound_security = self.inbound_security.clone();
                let conn_clone = connection.clone();
                let proto_label = normalized.clone();
                wasm_bindgen_futures::spawn_local(async move {
                    loop {
                        match conn_clone.accept_bi().await {
                            Ok((mut send, mut recv)) => {
                                let inbox = inbox_clone.clone();
                                let inbound_security = inbound_security.clone();
                                let label = proto_label.clone();
                                wasm_bindgen_futures::spawn_local(async move {
                                    web_sys::console::info_1(
                                        &format!("[iroh] reply stream on outbound conn: protocol={label}").into(),
                                    );
                                    let payload = match recv
                                        .read_to_end(DEFAULT_MAX_INBOUND_MESSAGE_SIZE)
                                        .await
                                    {
                                        Ok(p) => p,
                                        Err(e) => {
                                            web_sys::console::warn_1(
                                                &format!(
                                                    "[iroh] outbound reply stream read error: {e}"
                                                )
                                                .into(),
                                            );
                                            let _ = send.finish();
                                            return;
                                        }
                                    };
                                    let _ = send.finish();
                                    let message = match inbound_security
                                        .decode(&payload, &label)
                                        .await
                                    {
                                        Ok(m) => m,
                                        Err(e) => {
                                            web_sys::console::warn_1(
                                                &format!("[iroh] outbound reply decode error: {e}")
                                                    .into(),
                                            );
                                            return;
                                        }
                                    };
                                    web_sys::console::info_1(
                                        &format!("[iroh] outbound reply push: protocol={label} msg_id={}", message.id).into(),
                                    );
                                    inbox.push(now_secs(), message.exp, message);
                                });
                            }
                            Err(_) => break,
                        }
                    }
                });
            }
        }

        Ok(connection)
    }

    fn resolve_addr(&self, endpoint_id: &str) -> Result<EndpointAddr> {
        let target_id: EndpointId = endpoint_id
            .trim()
            .parse()
            .map_err(|e| Error::Transport(format!("invalid endpoint id: {e}")))?;

        let mut addr = EndpointAddr::new(target_id);

        // Add the local home relay URL as a routing hint.
        // Address lookup without a relay hint can be slow in wasm_browser, so the
        // hint gives the connect a relay path immediately. iroh still runs address
        // lookup in parallel and adds the peer's advertised home relay, which is
        // what makes mixed relay maps (custom plus default) work.
        if let Some(relay_url) = self.endpoint.addr().relay_urls().next() {
            addr = addr.with_relay_url(relay_url.clone());
        }
        Ok(addr)
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl MaEndpoint for IrohEndpoint {
    fn id(&self) -> String {
        self.endpoint.id().to_string()
    }

    fn service(&mut self, protocol: &str) -> Inbox<Message> {
        let normalized = normalize_protocol(protocol);
        if !self.protocols.contains(&normalized) {
            self.protocols.push(normalized.clone());
        }
        if let Some(existing) = self.inboxes.get(&normalized) {
            return existing.clone();
        }

        let inbox = Inbox::new(DEFAULT_INBOX_CAPACITY);
        self.inboxes.insert(normalized, inbox.clone());
        if self.router.is_some() {
            self.reload_router_if_running();
        } else {
            self.start_router();
        }
        inbox
    }

    fn services(&self) -> Vec<String> {
        let id = self.endpoint.id().to_string();
        self.protocols
            .iter()
            .map(|proto| transport_string(&id, proto))
            .collect()
    }

    async fn connect_outbox(
        &self,
        doc: &Document,
        endpoint_id: &str,
        did: &str,
        protocol: &str,
    ) -> Result<Outbox> {
        if endpoint_id == self.id() {
            let normalized = normalize_protocol(protocol);
            let inbox = self
                .inboxes
                .get(&normalized)
                .ok_or_else(|| Error::NoInboxTransport(format!("no local inbox for {protocol}")))?;
            return Ok(Outbox::from_transport(
                LoopbackWire {
                    inbox: inbox.clone(),
                },
                doc.clone(),
                true,
                did.to_string(),
                protocol.to_string(),
            ));
        }
        let addr = self.resolve_addr(endpoint_id)?;
        // Use get_or_connect rather than open_addr_cached so that no bi-directional
        // stream is opened proactively.  Opening a stream here would cause the
        // accepting side's read_to_end() to block until the stream is finished,
        // which only happens when the Outbox is dropped — leading to accept-handler
        // timeouts when the Outbox is held idle between sends.
        let connection = self.get_or_connect(endpoint_id, addr, protocol).await?;
        Ok(Outbox::from_transport(
            CachedChannel { connection },
            doc.clone(),
            false,
            did.to_string(),
            protocol.to_string(),
        ))
    }

    async fn send_broadcast_to(
        &self,
        target: &str,
        protocol: &str,
        message: &Message,
    ) -> Result<()> {
        message.headers().validate()?;
        if message.message_type != crate::service::MESSAGE_TYPE_BROADCAST {
            return Err(Error::Validation(crate::MaError::InvalidMessageType));
        }
        if target == self.id() {
            let normalized = normalize_protocol(protocol);
            let inbox = self
                .inboxes
                .get(&normalized)
                .ok_or_else(|| Error::NoInboxTransport(format!("no local inbox for {protocol}")))?;
            inbox.push(now_secs(), message.exp, message.clone());
            return Ok(());
        }
        let cbor = message.encode()?;
        let addr = self.resolve_addr(target)?;
        let mut channel = self.open_addr_cached(target, addr, protocol).await?;
        channel.send(&cbor).await?;
        Ok(())
    }

    async fn close(&mut self) {
        IrohEndpoint::close(self).await;
    }
}

/// Delivers a message directly into a local [`Inbox`] without going through
/// the iroh transport layer.
///
/// iroh rejects QUIC connections where the target is the sender's own endpoint
/// ID. For self-addressed messages we bypass the network entirely and push
/// straight into the registered inbox — which is both correct per Hewitt's
/// actor model and more efficient than a loopback network hop.
#[derive(Debug)]
struct LoopbackWire {
    inbox: Inbox<Message>,
}

#[async_trait]
impl OutboxWire for LoopbackWire {
    async fn send_payload(&mut self, payload: &[u8]) -> Result<()> {
        let message = Message::decode(payload)?;
        message.headers().validate()?;
        self.inbox.push(now_secs(), message.exp, message);
        Ok(())
    }

    fn close_box(self: Box<Self>) {}
}

/// A write handle backed by a persistent cached [`Connection`].
///
/// Unlike [`Channel`], `CachedChannel` opens a **new** bi-directional stream
/// for every message and finishes it immediately after sending.  This prevents
/// the accepting side's `read_to_end()` from waiting indefinitely on an idle
/// stream while the outbox is held between sends, which would otherwise cause
/// the iroh Router to time out the accept handler.
#[derive(Debug)]
struct CachedChannel {
    connection: Connection,
}

#[async_trait]
impl OutboxWire for CachedChannel {
    async fn send_payload(&mut self, payload: &[u8]) -> Result<()> {
        let (mut send, mut recv): (SendStream, _) = self
            .connection
            .open_bi()
            .await
            .map_err(|e| Error::Transport(format!("open_bi failed: {e}")))?;
        // Explicitly stop the recv half immediately — we never read from it.
        // This sends STOP_SENDING to the remote rather than relying on Drop.
        let _ = recv.stop(0u32.into());
        send.write_all(payload)
            .await
            .map_err(|e| Error::Transport(format!("channel write failed: {e}")))?;
        send.flush()
            .await
            .map_err(|e| Error::Transport(format!("channel flush failed: {e}")))?;
        let _ = send.finish();
        Ok(())
    }

    /// The underlying connection is owned by the endpoint's connection cache,
    /// not by this handle.  Dropping this clone does not close the connection;
    /// the cache clone keeps it alive until `IrohEndpoint::close()` is called.
    fn close_box(self: Box<Self>) {}
}

#[derive(Debug, Clone)]
struct InboxProtocolHandler {
    protocol: String,
    inbox: Inbox<Message>,
    max_message_size: usize,
    /// Shared with `IrohEndpoint` — inbound connections are inserted here so
    /// the outbound send path can reuse them for replies to NAT-ed peers.
    connection_cache: Arc<Mutex<HashMap<(String, String), Connection>>>,
    inbound_security: InboundSecurity,
}

impl InboxProtocolHandler {
    fn new(
        protocol: String,
        inbox: Inbox<Message>,
        connection_cache: Arc<Mutex<HashMap<(String, String), Connection>>>,
        inbound_security: InboundSecurity,
    ) -> Self {
        Self {
            protocol,
            inbox,
            max_message_size: DEFAULT_MAX_INBOUND_MESSAGE_SIZE,
            connection_cache,
            inbound_security,
        }
    }
}

impl ProtocolHandler for InboxProtocolHandler {
    #[allow(clippy::too_many_lines)]
    async fn accept(&self, connection: Connection) -> std::result::Result<(), AcceptError> {
        // Cache this inbound connection so the outbound send path can reuse it
        // for replies without needing to open a new connection back through NAT.
        let cache_key = (connection.remote_id().to_string(), self.protocol.clone());
        self.connection_cache
            .lock()
            .unwrap()
            .insert(cache_key.clone(), connection.clone());

        loop {
            let (mut send, mut recv) = match connection.accept_bi().await {
                Ok(streams) => streams,
                Err(err) => {
                    debug!(
                        protocol = %self.protocol,
                        remote = %connection.remote_id(),
                        error = %err,
                        "inbound connection closed"
                    );
                    #[cfg(target_arch = "wasm32")]
                    web_sys::console::warn_1(
                        &format!(
                            "[iroh] accept_bi closed: protocol={} remote={} err={}",
                            self.protocol,
                            connection.remote_id(),
                            err
                        )
                        .into(),
                    );
                    break;
                }
            };

            // stream cannot block `accept_bi()` from picking up the next stream
            // on the same connection.
            let handler = self.clone();
            let remote_id = connection.remote_id();

            #[cfg(not(target_arch = "wasm32"))]
            tokio::spawn(async move {
                let payload = match timeout(
                    DEFAULT_INBOUND_READ_TIMEOUT,
                    recv.read_to_end(handler.max_message_size),
                )
                .await
                {
                    Ok(Ok(payload)) => payload,
                    Ok(Err(err)) => {
                        warn!(
                            protocol = %handler.protocol,
                            remote = %remote_id,
                            error = %err,
                            "failed to read inbound stream"
                        );
                        let _ = send.finish();
                        return;
                    }
                    Err(_elapsed) => {
                        warn!(
                            protocol = %handler.protocol,
                            remote = %remote_id,
                            "inbound stream read timed out — dropping stream"
                        );
                        let _ = send.finish();
                        return;
                    }
                };

                let _ = send.finish();

                let message = match handler
                    .inbound_security
                    .decode(&payload, &handler.protocol)
                    .await
                {
                    Ok(message) => message,
                    Err(err) => {
                        warn!(
                            protocol = %handler.protocol,
                            remote = %remote_id,
                            error = %err,
                            "invalid inbound message payload"
                        );
                        return;
                    }
                };

                handler.inbox.push(now_secs(), message.exp, message);
            });

            #[cfg(target_arch = "wasm32")]
            wasm_bindgen_futures::spawn_local(async move {
                web_sys::console::info_1(
                    &format!(
                        "[iroh] inbound stream: protocol={} remote={}",
                        handler.protocol, remote_id
                    )
                    .into(),
                );
                let payload = match recv.read_to_end(handler.max_message_size).await {
                    Ok(payload) => payload,
                    Err(err) => {
                        web_sys::console::warn_1(
                            &format!("[iroh] failed to read inbound stream: protocol={} remote={} err={}", handler.protocol, remote_id, err).into(),
                        );
                        let _ = send.finish();
                        return;
                    }
                };

                let _ = send.finish();

                let message = match handler
                    .inbound_security
                    .decode(&payload, &handler.protocol)
                    .await
                {
                    Ok(message) => message,
                    Err(err) => {
                        web_sys::console::warn_1(
                            &format!("[iroh] invalid inbound message payload: protocol={} remote={} err={}", handler.protocol, remote_id, err).into(),
                        );
                        return;
                    }
                };

                web_sys::console::debug_1(
                    &format!(
                        "[iroh] inbox push: protocol={} msg_id={}",
                        handler.protocol, message.id
                    )
                    .into(),
                );

                handler.inbox.push(now_secs(), message.exp, message);
            });
        }

        // Connection closed — evict from cache so stale entries don't block
        // future reconnects from the same peer.
        self.connection_cache.lock().unwrap().remove(&cache_key);

        Ok(())
    }
}

fn normalize_protocol(input: &str) -> String {
    let protocol = input.trim();
    if protocol.is_empty() {
        return String::new();
    }

    format!("/{}", protocol.trim_start_matches('/'))
}

fn now_secs() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        return (js_sys::Date::now() / 1000.0).floor() as u64;
    }

    #[cfg(not(target_arch = "wasm32"))]
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX epoch")
        .as_secs()
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]
fn message_created_at_secs(created_at: f64) -> u64 {
    if !created_at.is_finite() || created_at <= 0.0 {
        0
    } else if created_at >= u64::MAX as f64 {
        u64::MAX
    } else {
        created_at.floor() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::{relay_mode_from_urls, skip_resolver_verification, InboundSecurity, IrohEndpoint};
    use crate::{
        generate_identity_from_secret, Did, DidDocumentResolver, Document, EncryptionKey, MaError,
        Message, SigningKey,
    };
    use async_trait::async_trait;
    use iroh::RelayMode;
    use std::sync::Arc;

    struct RejectResolver;

    struct FixedResolver(Document);

    #[async_trait]
    impl DidDocumentResolver for RejectResolver {
        async fn resolve(&self, did: &str) -> crate::error::Result<Document> {
            Err(crate::Error::Resolution {
                did: did.to_string(),
                detail: "unexpected test resolution".to_string(),
            })
        }
    }

    #[async_trait]
    impl DidDocumentResolver for FixedResolver {
        async fn resolve(&self, did: &str) -> crate::error::Result<Document> {
            let (identifier, _) = Did::parse(did)?;
            if format!("{}{}", crate::DID_PREFIX, identifier) == self.0.id {
                Ok(self.0.clone())
            } else {
                Err(crate::Error::Resolution {
                    did: did.to_string(),
                    detail: "unknown test DID".to_string(),
                })
            }
        }
    }

    fn identity(secret: [u8; 32]) -> (Document, SigningKey, EncryptionKey) {
        let identity = generate_identity_from_secret(secret).expect("identity");
        let signing_did =
            Did::new_url(&identity.subject_url.ipns, Some("sign")).expect("signing DID");
        let encryption_did =
            Did::new_url(&identity.subject_url.ipns, Some("enc")).expect("encryption DID");
        let signing_bytes = hex::decode(identity.signing_private_key_hex)
            .expect("signing key hex")
            .try_into()
            .expect("signing key length");
        let encryption_bytes = hex::decode(identity.encryption_private_key_hex)
            .expect("encryption key hex")
            .try_into()
            .expect("encryption key length");
        let signing_key =
            SigningKey::from_private_key_bytes(signing_did, signing_bytes).expect("signing key");
        let encryption_key =
            EncryptionKey::from_private_key_bytes(encryption_did, encryption_bytes)
                .expect("encryption key");
        (identity.document, signing_key, encryption_key)
    }

    #[test]
    fn skip_resolver_verification_only_for_identity_publish_on_ipfs_protocol() {
        assert!(skip_resolver_verification(
            crate::service::IPFS_PROTOCOL_ID,
            crate::service::MESSAGE_TYPE_IDENTITY_PUBLISH_REQUEST,
        ));
        assert!(!skip_resolver_verification(
            crate::service::IPFS_PROTOCOL_ID,
            crate::service::MESSAGE_TYPE_IPFS_REQUEST,
        ));
        assert!(!skip_resolver_verification(
            crate::service::INBOX_PROTOCOL_ID,
            crate::service::MESSAGE_TYPE_IDENTITY_PUBLISH_REQUEST,
        ));
    }

    fn inbound_fixture() -> (InboundSecurity, Document, SigningKey, Document) {
        let (sender_document, sender_signing, _) = identity([1; 32]);
        let (recipient_document, _, recipient_encryption) = identity([2; 32]);
        let resolver = Arc::new(FixedResolver(sender_document.clone()));
        (
            InboundSecurity::new(recipient_encryption, resolver),
            sender_document,
            sender_signing,
            recipient_document,
        )
    }

    fn point_to_point_message(
        sender: &Document,
        signing_key: &SigningKey,
        recipient: &Document,
    ) -> Message {
        Message::new(
            sender.id.clone(),
            format!("{}#inbox", recipient.id),
            crate::service::MESSAGE_TYPE_MESSAGE,
            "text/plain",
            b"secret",
            signing_key,
        )
        .expect("message")
    }

    #[tokio::test]
    async fn inbound_envelope_is_decrypted_and_verified() {
        let (security, sender, signing_key, recipient) = inbound_fixture();
        let message = point_to_point_message(&sender, &signing_key, &recipient);
        let payload = message
            .enclose_for(&recipient)
            .expect("envelope")
            .encode()
            .expect("envelope CBOR");

        let opened = security
            .decode(&payload, crate::service::INBOX_PROTOCOL_ID)
            .await
            .expect("authenticated message");

        assert_eq!(opened, message);
    }

    #[tokio::test]
    async fn inbound_raw_point_to_point_message_is_rejected() {
        let (security, sender, signing_key, recipient) = inbound_fixture();
        let message = point_to_point_message(&sender, &signing_key, &recipient);
        let payload = message.encode().expect("message CBOR");

        let error = security
            .decode(&payload, crate::service::INBOX_PROTOCOL_ID)
            .await
            .expect_err("raw message rejected");

        assert!(matches!(
            error,
            crate::Error::Validation(MaError::EncryptionRequired)
        ));
    }

    #[tokio::test]
    async fn inbound_raw_broadcast_is_verified() {
        let (security, sender, signing_key, _) = inbound_fixture();
        let broadcast = Message::new(
            sender.id.clone(),
            String::new(),
            crate::service::MESSAGE_TYPE_BROADCAST,
            "text/plain",
            b"public",
            &signing_key,
        )
        .expect("broadcast");
        let payload = broadcast.encode().expect("broadcast CBOR");

        let opened = security
            .decode(&payload, crate::service::INBOX_PROTOCOL_ID)
            .await
            .expect("verified broadcast");

        assert_eq!(opened, broadcast);
    }

    #[tokio::test]
    async fn inbound_encrypted_broadcast_is_rejected() {
        let (security, sender, signing_key, recipient) = inbound_fixture();
        let broadcast = Message::new(
            sender.id.clone(),
            String::new(),
            crate::service::MESSAGE_TYPE_BROADCAST,
            "text/plain",
            b"public",
            &signing_key,
        )
        .expect("broadcast");
        let payload = broadcast
            .enclose_for(&recipient)
            .expect("envelope")
            .encode()
            .expect("envelope CBOR");

        let error = security
            .decode(&payload, crate::service::INBOX_PROTOCOL_ID)
            .await
            .expect_err("encrypted broadcast rejected");

        assert!(matches!(
            error,
            crate::Error::Validation(MaError::BroadcastMustNotBeEncrypted)
        ));
    }

    #[tokio::test]
    async fn inbound_invalid_signature_is_rejected_before_replay_commit() {
        let (security, sender, signing_key, recipient) = inbound_fixture();
        let mut message = point_to_point_message(&sender, &signing_key, &recipient);
        message.content = b"tampered".to_vec();
        let envelope = message.enclose_for(&recipient).expect("envelope");
        let payload = envelope.encode().expect("envelope CBOR");

        let error = security
            .decode(&payload, crate::service::INBOX_PROTOCOL_ID)
            .await
            .expect_err("invalid signature rejected");

        assert!(matches!(
            error,
            crate::Error::Validation(MaError::InvalidMessageSignature)
        ));
    }

    #[tokio::test]
    async fn inbound_replay_is_rejected_after_authentication() {
        let (security, sender, signing_key, recipient) = inbound_fixture();
        let message = point_to_point_message(&sender, &signing_key, &recipient);
        let payload = message
            .enclose_for(&recipient)
            .expect("envelope")
            .encode()
            .expect("envelope CBOR");

        security
            .decode(&payload, crate::service::INBOX_PROTOCOL_ID)
            .await
            .expect("first delivery");
        let error = security
            .decode(&payload, crate::service::INBOX_PROTOCOL_ID)
            .await
            .expect_err("replay rejected");

        assert!(matches!(
            error,
            crate::Error::Validation(MaError::ReplayDetected)
        ));
    }

    fn test_doc() -> Document {
        let did = Did::new_url(
            "k51qzi5uqu5dj9807pbuod1pplf0vxh8m4lfy3ewl9qbm2s8dsf9ugdf9gedhr",
            None::<String>,
        )
        .expect("valid did");
        Document::new(&did, &did)
    }

    #[test]
    fn empty_relay_urls_include_the_bundled_relay() {
        let mode = relay_mode_from_urls(&[]).expect("default relay mode");
        let RelayMode::Custom(map) = mode else {
            panic!("expected a custom relay map");
        };
        assert!(map.contains(
            &crate::constants::DEFAULT_RELAY_URL
                .parse()
                .expect("bundled relay")
        ));
        assert_eq!(
            map.len(),
            iroh::endpoint::default_relay_mode().relay_map().len() + 1
        );
    }

    #[test]
    fn custom_relay_urls_extend_the_default_relay_map() {
        let mode = relay_mode_from_urls(&["https://relay.example".to_string()])
            .expect("custom relay mode");
        let RelayMode::Custom(map) = mode else {
            panic!("expected a custom relay map");
        };
        assert!(map.contains(
            &crate::constants::DEFAULT_RELAY_URL
                .parse()
                .expect("bundled relay")
        ));
        assert!(map.contains(&"https://relay.example".parse().expect("relay URL")));
        assert_eq!(
            map.len(),
            iroh::endpoint::default_relay_mode().relay_map().len() + 2
        );
    }

    #[test]
    fn configured_bundled_relay_does_not_duplicate_the_entry() {
        let mode = relay_mode_from_urls(&[crate::constants::DEFAULT_RELAY_URL.to_string()])
            .expect("custom relay mode");
        let RelayMode::Custom(map) = mode else {
            panic!("expected a custom relay map");
        };
        assert_eq!(
            map.len(),
            iroh::endpoint::default_relay_mode().relay_map().len() + 1
        );
    }

    #[test]
    fn invalid_relay_url_is_rejected() {
        let error = relay_mode_from_urls(&["not a relay".to_string()]).expect_err("invalid URL");
        assert!(matches!(error, crate::Error::Transport(_)));
    }

    // ─── IrohEndpoint service/router lifecycle tests ─────────────────────────

    fn test_secret() -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[0] = 42;
        bytes
    }

    async fn test_endpoint(secret: [u8; 32], ipv6: bool) -> IrohEndpoint {
        test_endpoint_with_resolver(secret, Arc::new(RejectResolver), ipv6).await
    }

    async fn test_endpoint_with_resolver(
        secret: [u8; 32],
        resolver: Arc<dyn DidDocumentResolver>,
        ipv6: bool,
    ) -> IrohEndpoint {
        let did = Did::new_url(
            "k51qzi5uqu5dj9807pbuod1pplf0vxh8m4lfy3ewl9qbm2s8dsf9ugdf9gedhr",
            Some("enc"),
        )
        .expect("valid encryption DID");
        let key = EncryptionKey::generate(did).expect("encryption key");
        IrohEndpoint::new(secret, key, resolver, ipv6, &[])
            .await
            .expect("test endpoint")
    }

    fn test_broadcast() -> (Message, Document) {
        let (document, signing_key, _) = identity([3; 32]);
        let message = Message::new(
            document.id.clone(),
            String::new(),
            crate::service::MESSAGE_TYPE_BROADCAST,
            "application/octet-stream",
            b"test",
            &signing_key,
        )
        .expect("message");
        (message, document)
    }

    // Requires network (iroh endpoint bind); run with `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "requires iroh network runtime"]
    async fn service_returns_shared_inbox() {
        use crate::endpoint::MaEndpoint;

        let mut endpoint = test_endpoint(test_secret(), true).await;
        let inbox_a = endpoint.service("/ma/inbox/0.0.1");
        let inbox_b = endpoint.service("/ma/inbox/0.0.1");

        // Both clones point to the same underlying queue.
        inbox_a.push(0, 0, test_broadcast().0);
        assert_eq!(inbox_b.len(), 1, "cloned inbox should share the same queue");

        endpoint.close().await;
    }

    #[tokio::test]
    #[ignore = "requires iroh network runtime"]
    async fn service_auto_starts_router() {
        use crate::endpoint::MaEndpoint;

        let mut endpoint = test_endpoint(test_secret(), true).await;
        assert!(endpoint.router.is_none(), "router should start stopped");

        endpoint.service("/ma/inbox/0.0.1");

        assert!(
            endpoint.router.is_some(),
            "router should auto-start on first service registration"
        );

        endpoint.close().await;
    }

    #[tokio::test]
    #[ignore = "requires iroh network runtime"]
    async fn remove_service_updates_protocol_list() {
        use crate::endpoint::MaEndpoint;

        let mut endpoint = test_endpoint(test_secret(), true).await;
        let _inbox = endpoint.service("/ma/custom/1.0");
        assert!(endpoint
            .services()
            .iter()
            .any(|s| s.contains("/ma/custom/1.0")));

        let removed = endpoint.remove_service("/ma/custom/1.0");
        assert!(
            removed,
            "remove_service should return true for registered protocol"
        );
        assert!(
            endpoint
                .services()
                .iter()
                .all(|s| !s.contains("/ma/custom/1.0")),
            "protocol should be absent from services after removal"
        );

        endpoint.close().await;
    }

    #[tokio::test]
    #[ignore = "requires iroh network runtime"]
    async fn service_after_start_router_triggers_reload() {
        use crate::endpoint::MaEndpoint;

        let mut endpoint = test_endpoint(test_secret(), true).await;
        endpoint.service("/ma/inbox/0.0.1");
        endpoint.start_router();
        assert!(
            endpoint.router.is_some(),
            "router should be running after start_router"
        );

        // Adding a new service while router is running should transparently reload.
        endpoint.service("/ma/custom/1.0");
        assert!(
            endpoint.router.is_some(),
            "router should still be running after service addition"
        );
        assert!(
            endpoint
                .services()
                .iter()
                .any(|s| s.contains("/ma/custom/1.0")),
            "new service should appear in services() after hot-add"
        );

        endpoint.close().await;
    }

    // Reproduces the "runtime stops receiving RPC after dialling out" bug:
    // A dials B (A's connection is cached on both sides), then B *reuses* the
    // cached inbound connection to send back to A.  Without the outbound
    // accept loop, A's Router never sees B's stream and the message
    // black-holes.  With the fix it must arrive in A's inbox.
    #[tokio::test]
    #[ignore = "requires iroh network runtime"]
    async fn outbound_connection_receives_reply_streams() {
        use crate::endpoint::MaEndpoint;

        let mut secret_a = test_secret();
        secret_a[1] = 1;
        let mut secret_b = test_secret();
        secret_b[1] = 2;

        let (broadcast, sender_document) = test_broadcast();
        let resolver: Arc<dyn DidDocumentResolver> = Arc::new(FixedResolver(sender_document));
        let mut a = test_endpoint_with_resolver(secret_a, Arc::clone(&resolver), true).await;
        let mut b = test_endpoint_with_resolver(secret_b, resolver, true).await;
        let a_inbox = a.service("/ma/inbox/0.0.1");
        let _b_inbox = b.service("/ma/inbox/0.0.1");

        // A dials B (as the runtime does when delivering a reply to a peer
        // that never dialled it first).
        a.send_broadcast_to(&b.id(), "/ma/inbox/0.0.1", &broadcast)
            .await
            .expect("A -> B send failed");

        // Give B's accept handler time to cache the inbound connection.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(
            b.connection_cache
                .lock()
                .unwrap()
                .contains_key(&(a.id(), "/ma/inbox/0.0.1".to_string())),
            "B should have cached the inbound connection from A"
        );

        // B sends to A — the cache fast path reuses the inbound
        // connection A dialled up, exercising A's outbound accept loop.
        b.send_broadcast_to(&a.id(), "/ma/inbox/0.0.1", &broadcast)
            .await
            .expect("B -> A send failed");

        // The message must arrive in A's inbox.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if !a_inbox.is_empty() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "BUG: message sent over A's outbound connection never reached A's inbox"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }

        a.close().await;
        b.close().await;
    }

    // ─── Pure unit tests (no network) ────────────────────────────────────────

    #[test]
    fn normalize_protocol_adds_leading_slash() {
        use super::normalize_protocol;
        assert_eq!(normalize_protocol("ma/inbox/0.0.1"), "/ma/inbox/0.0.1");
    }

    #[test]
    fn normalize_protocol_preserves_existing_leading_slash() {
        use super::normalize_protocol;
        assert_eq!(normalize_protocol("/ma/inbox/0.0.1"), "/ma/inbox/0.0.1");
    }

    #[test]
    fn normalize_protocol_strips_multiple_leading_slashes() {
        use super::normalize_protocol;
        assert_eq!(normalize_protocol("///ma/custom/1.0"), "/ma/custom/1.0");
    }

    #[test]
    fn normalize_protocol_empty_string_stays_empty() {
        use super::normalize_protocol;
        assert_eq!(normalize_protocol(""), "");
    }

    #[test]
    fn normalize_protocol_whitespace_only_stays_empty() {
        use super::normalize_protocol;
        assert_eq!(normalize_protocol("   "), "");
    }

    #[test]
    fn message_created_at_secs_floors_fractional_value() {
        use super::message_created_at_secs;
        assert_eq!(message_created_at_secs(1_000_000.9), 1_000_000);
    }

    #[test]
    fn message_created_at_secs_zero_returns_zero() {
        use super::message_created_at_secs;
        assert_eq!(message_created_at_secs(0.0), 0);
    }

    #[test]
    fn message_created_at_secs_negative_returns_zero() {
        use super::message_created_at_secs;
        assert_eq!(message_created_at_secs(-1.0), 0);
    }

    #[test]
    fn message_created_at_secs_nan_returns_zero() {
        use super::message_created_at_secs;
        assert_eq!(message_created_at_secs(f64::NAN), 0);
    }

    #[test]
    fn message_created_at_secs_infinity_returns_zero() {
        use super::message_created_at_secs;
        // +Infinity is not finite → falls into the 0 branch.
        assert_eq!(message_created_at_secs(f64::INFINITY), 0);
    }

    #[test]
    fn message_created_at_secs_u64_max_returns_u64_max() {
        use super::message_created_at_secs;
        assert_eq!(message_created_at_secs(u64::MAX as f64), u64::MAX);
    }
}
