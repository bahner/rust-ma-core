use std::sync::OnceLock;

pub const NAME: &str = "ma";
pub const PROPER_NAME: &str = "間";
pub const VERSION: &str = "0.1.0";

#[must_use]
pub fn rendezvous() -> String {
    format!("/{NAME}/{VERSION}")
}

static BLAKE3_CONTENT_LABEL: OnceLock<String> = OnceLock::new();

pub fn blake3_content_label() -> &'static str {
    BLAKE3_CONTENT_LABEL.get_or_init(rendezvous).as_str()
}

pub const BLAKE3_HEADERS_LABEL: &str = NAME;
pub const BLAKE3_SUM_SIZE: usize = 32;

/// Bundled iroh relay added to every endpoint's relay map.
///
/// It joins iroh's default relay map alongside any configured `relay_urls`.
/// iroh probes every relay and picks the lowest-latency healthy one as its
/// home relay, keeping the others as automatic fallbacks.
pub const DEFAULT_RELAY_URL: &str = "https://iroh-relay.xn--nf5a.link";

/// Bundled IPFS HTTP gateway base URL used by browser clients.
///
/// Callers append `/ipfs/<cid>` or `/ipns/<name>`. The value is the base URL
/// without a trailing slash.
pub const DEFAULT_IPFS_GATEWAY_URL: &str = "https://ipfs.xn--nf5a.link";
