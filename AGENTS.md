# rust-ma-core — Agent Notes

`ma-core` is the shared Rust library for all 間 endpoints. It compiles to
both native and `wasm32-unknown-unknown`. No binary is produced here.

---

## Agent rules

- **When working inside this repo, edit freely** — especially when the user
  has asked you to fix a build error, test failure, or bug. No extra approval
  is needed for changes scoped to `ma-core`.
- **When working in another repo, do not change `ma-core` unasked.**
  `ma-core` is a shared dependency used by multiple downstream crates
  (`ma-runtime`, `ma-agent`, etc.). Unannounced changes made while fixing
  something elsewhere break all consumers silently. If a fix requires a
  `ma-core` change, explain why and ask the user first.
- Write DRY, KISS code: avoid duplicated logic and prefer the simplest
  implementation that meets the requirement.

---

## Crate structure

```text
src/
  lib.rs              — public API re-exports; feature-gated carefully
  acl/mod.rs          — AclMap, Permissions, check_op, normalize_principal
  config/
    mod.rs            — Config (native + wasm), BrowserIdentityExport
    cli.rs            — MaArgs (native only)
    logging.rs        — tracing-subscriber setup (native)
    logging_wasm.rs   — console logging (wasm)
    secrets.rs        — SecretBundle: keygen, encrypt/decrypt, build_document
  constants.rs        — shared string constants
  cose.rs             — COSE_Sign1 object signing/verification, VerifiedCose
  did.rs              — Did, DID_PREFIX
  doc.rs              — Document, MaExtension, Proof, VerificationMethod
  endpoint.rs         — MaEndpoint trait, DEFAULT_DELIVERY_PROTOCOL_ID
  error.rs            — Error, MaError, Result
  identity.rs         — GeneratedIdentity, generate_identity*, key file helpers
  inbox.rs            — Inbox<T>: bounded TTL-aware FIFO queue
  interfaces.rs       — DidPublisher, IpfsPublisher traits
  ipfs/
    mod.rs            — public re-exports for ipfs sub-modules
    resolver.rs       — DidDocumentResolver + IpnsPathResolver traits (the read
                        contract; also implemented by kubo::KuboDidResolver) and
                        parse_document_bytes
    publish.rs        — IdentityPublishRequest, IpfsStoreRequest, IpfsDidPublisher,
                        generate_identity_publish_request, generate_ipfs_store_request,
                        validate_identity_publish_request, validate_ipfs_request
  iroh/               — internal iroh QUIC backend (not public API)
  key.rs              — SigningKey, EncryptionKey
  kubo/               — internal Kubo RPC client (not public API)
  msg.rs              — Message, Envelope, ReplayGuard, Headers
  multiformat.rs      — codec constants (CODEC_*)
  outbox.rs           — Outbox (iroh feature)
  service.rs          — Service trait, protocol ID and message type constants
  transport.rs        — transport string parsing helpers
  ttl_queue.rs        — internal TTL queue backing Inbox
```

---

## Feature flags

| Feature  | Default | Description |
|----------|---------|-------------|
| `iroh`   | yes     | iroh QUIC transport backend |
| `kubo`   | no      | Native Kubo RPC — publish/pin/add (non-wasm only) |
| `acl`    | no      | AclMap, check_cap, CapabilityEntry, capability constants |
| `config` | no      | Config, SecretBundle, MaArgs, BrowserIdentityExport |

`kubo` and the `kubo` sub-module are **always** guarded by
`#[cfg(all(not(target_arch = "wasm32"), feature = "kubo"))]`.

`acl` and `config` are both wasm-safe (no native-only code inside the feature).
The `config` CLI/filesystem helpers inside `config/cli.rs` and `config/logging.rs`
are additionally guarded by `#[cfg(not(target_arch = "wasm32"))]`.

---

## Key design rules

- **`#![forbid(unsafe_code)]`** — no unsafe anywhere.
- **`ma-did` does not exist.** It was merged into this crate. Never add a
  `ma-did` dependency or reintroduce DID primitives in a separate crate.
- `pub use acl::…` re-exports in `lib.rs` **must** be wrapped in
  `#[cfg(feature = "acl")]` — the `acl` module itself is feature-gated and
  will not exist otherwise.
- `Message::new` and `Message::new_with_exp` take `content: &[u8]`.
  Call sites must pass a reference or byte literal, not `.to_vec()`.
- Do not re-export internal kubo helpers (`dag_put`, `import_key`, …) through
  the public API. They live in `src/kubo/` which is `pub(crate)`.
- `IpfsDidPublisher` lives in `src/ipfs/publish.rs` and is the only DID
  publisher — there is no duplicate in `src/kubo/`.
- Kubo RPC is the single IPFS backend: publishing, pinning, key management,
  DID/IPNS resolution and content reads all go through `crate::kubo` (native,
  `kubo` feature). There is deliberately **no HTTP gateway in ma-core** — wasm
  clients supply their own IPFS behind the `DidDocumentResolver` /
  `IpnsPathResolver` traits (ma-operator uses verified-fetch), while native
  clients use Kubo directly or through `ma-runtime`.
- Protocol IDs always include the leading `/`: `/ma/inbox/0.0.1`, etc.

---

## Build commands

```sh
make build    # cargo build --all-features
make check    # cargo check --all-features + --no-default-features + default
make test     # fmt-check + clippy (pedantic, -D warnings) + test + doc
make doc      # cargo doc --all-features --no-deps
make fmt      # cargo fmt
make lint     # clippy + mdl
```

`make test` runs clippy with `--all-targets --all-features -- -W clippy::pedantic -D warnings`.

Wasm profile check:

```sh
cargo check --target wasm32-unknown-unknown --no-default-features --features "iroh,config"
```

---

## ACL

Deny-wins semantics. A `null` value (or absent value) for a principal is an
explicit deny that overrides any wildcard allow.

Permission bits: `r`=4 read, `w`=2 write, `x`=1 execute.

`normalize_principal(did)` strips the fragment from DID-URLs before ACL lookup
so `did:ma:foo#bar` and `did:ma:foo` match the same entry.

---

## Message signing and validation

- Messages are created via `Message::new(from, to, type, content_type, &content, &signing_key)`.
- Replies use `Message::new_reply(...)` so `replyTo` is set before signing;
  never assign `Message::reply_to` after construction.
- `new` defaults TTL to `DEFAULT_MESSAGE_TTL_SECS`; `new_with_exp` takes an
  explicit nanosecond expiry.
- `Envelope` wraps an encrypted `Message` for a specific recipient.
- `ReplayGuard` uses a sliding window (default `DEFAULT_REPLAY_WINDOW_SECS`) to
  reject duplicate envelope IDs.

---

## COSE object signing

`src/cose.rs` defines the portable statement layer shared by `ma-runtime` and
`ma-operator`. It is transport-independent and wasm-safe. ma messages still
authenticate each hop; a `COSE_Sign1` object carries a statement across relays.

- `sign_as(&SigningKey, issuer, data)` signs with the identity's `#sign` key.
  The issuer must share the signing key's base DID. The protected header is
  always `alg = -49` (ML-DSA-65), `kid = <base>#sign`, and
  `content_type = application/cbor`; the object is CBOR tag 18.
- The payload is the deterministic CBOR map `{ "data": bstr, "issuer": text }`.
  `issuer` is the acting entity (e.g. `did:ma:<runtime>#room-a`), not the
  signing runtime. There are no per-entity keys: the host signs, and the
  issuer field is set by the host, never chosen by the guest.
- `verify_with_document(bytes, &Document)` validates and proof-verifies the
  document, requires `kid == <document.id>#sign` to be an assertion method,
  verifies the signature, and requires the issuer to share the kid's base DID.
  It therefore needs no separately authenticated document argument.
- `verify_with_key(bytes, key)` is for a caller that already owns the key. It
  still enforces the `#sign` kid.
- `peek_signer(bytes)` returns the kid without verifying; use it only to pick
  a resolver, never as proof of authorship.
- Only the outer object is verified. A nested `COSE_Sign1` is ordinary `data`
  and the consumer chooses whether to verify it.
- Detached payloads, an unsupported algorithm, a non-`#sign` kid, and a
  duplicate protected-header label are rejected. `coset` itself polices
  duplicate labels per RFC 8152 §14.
- COSE errors use the service-level `Error::Cose`, `Error::CborEncode`, and
  `Error::CborDecode` variants, not `MaError`.

---

## Common pitfalls

- `make test` only checks `--all-features`. Run `make check` separately to
  validate compilation without optional features.
- Doctests in `src/msg.rs` use `b"..."` byte literals (not `.to_vec()`).
- `Config::from_args` requires a `const MA_DEFAULT_SLUG: &str` in the caller's
  crate at compile time.
- A YAML `slug:` is valid and sets the effective runtime slug after the chosen
  config file is loaded. It must not select, redirect, or reload the config
  path; that path is selected first by `--config`, then CLI/environment slug,
  then the compile-time default. CLI/environment slug overrides YAML.
