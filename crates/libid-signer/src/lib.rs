//! Signing backends for libID services.
//!
//! Backends, notaries and deploy tooling sign one of two ways:
//!
//!   * a raw hex private key — for anvil and local rehearsal, where the key is
//!     a well-known test key and secrecy is irrelevant;
//!   * an AWS KMS secp256k1 key — the production path. The private material is
//!     generated inside KMS and cannot be exported, so services call
//!     `kms:Sign` and get a signature back. There is no key in a secret store
//!     to leak, and revoking access is an IAM change rather than a key
//!     rotation.
//!
//! WHY THE ADDRESS IS DISCOVERED, NOT CONFIGURED: a KMS key is identified by an
//! ARN or alias; its Ethereum address is the keccak of the public key, which
//! KMS only reveals via `GetPublicKey`. `AwsSigner::new` performs that call, so
//! constructing the signer is async and can fail on permissions. That is a
//! feature — it fails at startup with a clear AWS error instead of at the first
//! transaction with an opaque one.
//!
//! EIP-2 LOW-S: AWS returns DER-encoded ECDSA signatures and, unlike GCP, does
//! not normalise `s` to the lower half of the curve order. Ethereum rejects
//! high-s signatures as malleable. `AwsSigner` handles the DER decode and the
//! low-s flip; do not reimplement it.

use std::{
    collections::HashMap,
    fmt,
    time::Duration,
};

use alloy::{
    network::EthereumWallet,
    primitives::{
        Address,
        FixedBytes,
        B256,
    },
    signers::{
        aws::AwsSigner,
        local::PrivateKeySigner,
        // Brings `address()` and `set_chain_id()` into scope for both signer
        // types; neither is an inherent method.
        Signer,
    },
};
use aws_config::{
    timeout::TimeoutConfig,
    BehaviorVersion,
    ConfigLoader,
};
use aws_sdk_kms::Client;

/// How long KMS may take to answer one call, its retries included. A healthy
/// one answers well within a second.
const KMS_ANSWER: Duration = Duration::from_secs(15);

/// How long one try of a call may take, so a lost answer leaves time for
/// another try.
const KMS_TRY: Duration = Duration::from_secs(5);

/// The AWS settings KMS is called with. The region comes from the ambient chain
/// (AWS_REGION, profile, IRSA/IMDS).
fn aws() -> ConfigLoader {
    // An explicit behaviour version, so an SDK upgrade cannot silently change
    // retry semantics underneath a deploy. Its own timeouts end with the
    // connect: an answer that never comes would hold the caller for ever.
    aws_config::defaults(BehaviorVersion::latest()).timeout_config(
        TimeoutConfig::builder()
            .operation_timeout(KMS_ANSWER)
            .operation_attempt_timeout(KMS_TRY)
            .build(),
    )
}

/// Errors from signer configuration and construction.
#[derive(Debug, thiserror::Error)]
pub enum SignerError {
    /// A key spec was malformed or ambiguous.
    #[error("signer configuration: {detail}")]
    SignerConfig {
        /// Human-readable failure detail.
        detail: String,
    },
    /// Building or using a signer failed — a malformed local key, or KMS
    /// refusing GetPublicKey/Sign (usually a missing IAM grant).
    #[error("{op}: {detail}")]
    SignerBuild {
        /// The operation that failed.
        op: String,
        /// Human-readable failure detail.
        detail: String,
    },
}

impl SignerError {
    /// This error, said of the entry at `slot` of a signer list.
    fn in_slot(self, slot: usize) -> Self {
        match self {
            Self::SignerConfig { detail } => Self::SignerConfig {
                detail: format!("slot {slot}: {detail}"),
            },
            build @ Self::SignerBuild { .. } => build,
        }
    }
}

/// Result alias for signer construction.
pub type Result<T> = std::result::Result<T, SignerError>;

/// Where a signing key lives. Its `Debug` prints [`SignerSource::describe`],
/// so a key never reaches a debug line.
#[derive(Clone)]
pub enum SignerSource {
    /// Hex-encoded secp256k1 private key, with or without a `0x` prefix.
    PrivateKey(String),
    /// An AWS KMS key id, multi-Region key id (`mrk-…`), alias
    /// (`alias/testnet-notary`) or the ARN of a key or alias.
    /// Region and credentials come from the ambient AWS config chain
    /// (AWS_REGION, profile, IRSA/IMDS) — there is nothing to configure here.
    Kms(String),
}

impl SignerSource {
    /// Classifies a key spec by SHAPE — no prefixes, no configuration.
    ///
    /// The two forms are structurally disjoint: a secp256k1 private key is
    /// exactly 64 hex digits (optionally `0x`-prefixed), and a KMS reference
    /// is a key id (a UUID), a multi-Region key id (`mrk-` and 32 hex
    /// digits), an `alias/` name or a `kms` ARN. Anything else is refused:
    /// a quoted, truncated or mistyped key is still a key, and taken as a KMS
    /// id it would travel to AWS and into every message naming that id.
    ///
    /// A refusal says what is wrong with the spec, at most its length, and
    /// never quotes it.
    ///
    /// Use this everywhere a key is configured, so "switch a component to
    /// KMS" is a config edit, not a code change.
    pub fn from_spec(spec: &str) -> Result<Self> {
        let entry = spec.trim();
        if entry.is_empty() {
            return Err(SignerError::SignerConfig {
                detail: "empty signing key spec".into(),
            });
        }
        let hexish = entry.strip_prefix("0x").unwrap_or(entry);
        if hexish.chars().all(|c| c.is_ascii_hexdigit()) {
            if hexish.len() == 64 {
                return Ok(Self::PrivateKey(entry.to_string()));
            }
            return Err(SignerError::SignerConfig {
                detail: format!(
                    "a hex private key of {} hex digits, expected 64",
                    hexish.len()
                ),
            });
        }
        if Self::is_kms_id(entry) {
            return Ok(Self::Kms(entry.to_string()));
        }
        Err(SignerError::SignerConfig {
            detail: "neither a 64-hex-digit private key nor an AWS KMS key id, \
                     multi-Region key id, alias or ARN"
                .into(),
        })
    }

    /// Whether `id` has the shape of an AWS KMS key reference: a key id
    /// (a UUID), a multi-Region key id, an `alias/` name, or the ARN of a key
    /// or alias in an `aws` partition.
    fn is_kms_id(id: &str) -> bool {
        let named = |name: &str, punctuation: &[char]| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || punctuation.contains(&c))
        };
        let key_id = id.len() == 36
            && id.char_indices().all(|(i, c)| match i {
                8 | 13 | 18 | 23 => c == '-',
                _ => c.is_ascii_hexdigit(),
            });
        let multi_region = id
            .strip_prefix("mrk-")
            .is_some_and(|h| h.len() == 32 && h.chars().all(|c| c.is_ascii_hexdigit()));
        let alias = id
            .strip_prefix("alias/")
            .is_some_and(|name| named(name, &['/', '_', '-']));
        let arn = matches!(
            id.splitn(4, ':').collect::<Vec<_>>()[..],
            ["arn", partition, "kms", rest]
                if partition.starts_with("aws") && named(rest, &['/', '_', '-', ':'])
        );
        key_id || multi_region || alias || arn
    }

    /// Parses a comma-separated list of specs:
    ///
    /// ```text
    /// alias/testnet-wallet-0,alias/testnet-wallet-1
    /// ```
    ///
    /// Each entry goes through [`Self::from_spec`], and a refusal names the
    /// entry by its slot, counted from 0 over the non-empty entries. The only
    /// logic on top is the duplicate guard, which compares keys, so one local
    /// key spelt with and without `0x` or in either case is a repeat. It is
    /// domain-specific and no library provides it:
    /// two pool slots sharing one key share a nonce sequence, silently
    /// reintroducing the contention a wallet pool exists to remove —
    /// surfacing as sporadic "nonce too low" under load rather than a config
    /// error.
    pub fn parse_list(spec: &str) -> Result<Vec<Self>> {
        let mut out = Vec::new();
        let mut slots = HashMap::new();
        for raw in spec.split(',') {
            let entry = raw.trim();
            if entry.is_empty() {
                continue;
            }
            let slot = out.len();
            let source = Self::from_spec(entry).map_err(|e| e.in_slot(slot))?;
            if let Some(first) = slots.insert(source.key(), slot) {
                return Err(SignerError::SignerConfig {
                    detail: format!(
                        "duplicate pool signer: slot {slot} repeats slot {first} — \
                         each slot needs its own key"
                    ),
                });
            }
            out.push(source);
        }
        if out.is_empty() {
            return Err(SignerError::SignerConfig {
                detail: "signer list is set but names no signers".into(),
            });
        }
        Ok(out)
    }

    /// The key this source signs with, in the one form every spec of it
    /// shares: a local key's hex digits in lower case without `0x`, a KMS
    /// reference as given.
    fn key(&self) -> String {
        match self {
            Self::PrivateKey(hex_key) => hex_key
                .strip_prefix("0x")
                .unwrap_or(hex_key)
                .to_ascii_lowercase(),
            Self::Kms(key_id) => key_id.clone(),
        }
    }

    /// A description safe to log. Never contains key material.
    pub fn describe(&self) -> String {
        match self {
            Self::PrivateKey(_) => "local private key".into(),
            Self::Kms(key_id) => format!("AWS KMS {key_id}"),
        }
    }

    /// Builds a wallet and reports the address it signs as.
    ///
    /// `chain_id` is stamped into the signer for EIP-155 replay protection.
    pub async fn build_wallet(
        &self,
        chain_id: Option<u64>,
    ) -> Result<(EthereumWallet, Address)> {
        let managed = self.build_managed(chain_id).await?;
        let address = managed.address();
        Ok((managed.into_wallet(), address))
    }

    /// Builds a [`ManagedSigner`] — the full-capability handle. Prefer this
    /// over `build_wallet` anywhere a component needs to sign digests as well
    /// as transactions.
    pub async fn build_managed(&self, chain_id: Option<u64>) -> Result<ManagedSigner> {
        match self {
            Self::PrivateKey(hex_key) => {
                let raw = hex_key.strip_prefix("0x").unwrap_or(hex_key);
                let bytes = hex::decode(raw).map_err(|_| SignerError::SignerBuild {
                    op: "decode signing key".into(),
                    detail: "not a hex string".into(),
                })?;
                // from_slice panics on a length mismatch, so check first and
                // return a readable error instead of aborting the process.
                if bytes.len() != 32 {
                    return Err(SignerError::SignerBuild {
                        op: "decode signing key".into(),
                        detail: format!("expected 32 bytes, got {}", bytes.len()),
                    });
                }
                let sk: FixedBytes<32> = FixedBytes::from_slice(&bytes);
                let mut signer = PrivateKeySigner::from_bytes(&sk).map_err(|_| {
                    SignerError::SignerBuild {
                        op: "create signer".into(),
                        detail: "not a valid secp256k1 private key".into(),
                    }
                })?;
                if let Some(id) = chain_id {
                    signer.set_chain_id(Some(id));
                }
                Ok(ManagedSigner::Local(signer))
            }
            Self::Kms(key_id) => {
                let client = Client::new(&aws().load().await);

                // Fetch the public key ourselves before handing the client to
                // AwsSigner: a notary serves its uncompressed public key over
                // /info, and AwsSigner does not expose it. A DER-encoded
                // secp256k1 SubjectPublicKeyInfo always ends with the 65-byte
                // uncompressed point (0x04 || X || Y).
                let der = client
                    .get_public_key()
                    .key_id(key_id.clone())
                    .send()
                    .await
                    .map_err(|e| SignerError::SignerBuild {
                        op: format!("kms:GetPublicKey for {key_id}"),
                        detail: format!("{e}"),
                    })?
                    .public_key
                    .ok_or_else(|| SignerError::SignerBuild {
                        op: format!("kms:GetPublicKey for {key_id}"),
                        detail: "response carried no public key".into(),
                    })?;
                let der = der.as_ref();
                if der.len() < 65 || der[der.len() - 65] != 0x04 {
                    return Err(SignerError::SignerBuild {
                        op: format!("parse public key for {key_id}"),
                        detail: format!(
                            "expected DER ending in a 65-byte uncompressed point, got {} bytes",
                            der.len()
                        ),
                    });
                }
                let mut public_key = [0u8; 65];
                public_key.copy_from_slice(&der[der.len() - 65..]);

                // Performs its own GetPublicKey to derive the address; this is
                // where a missing kms:Sign/GetPublicKey grant surfaces, at
                // startup rather than on the first transaction.
                let signer = AwsSigner::new(client, key_id.clone(), chain_id)
                    .await
                    .map_err(|e| SignerError::SignerBuild {
                        op: format!("create KMS signer for {key_id}"),
                        detail: format!("{e}"),
                    })?;
                Ok(ManagedSigner::Kms {
                    signer: Box::new(signer),
                    public_key,
                })
            }
        }
    }
}

impl fmt::Debug for SignerSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.describe())
    }
}

/// A signing identity that works the same whether the key is a local hex key
/// or lives in AWS KMS.
///
/// This is THE abstraction backends, sponsors and notaries share. It exists
/// because those components need more than transaction signing:
///
///   * `sign_claim`  — EIP-191 over a 32-byte digest, the format the on-chain
///     backend-signature and notary-attestation verifiers recover;
///   * `wallet`      — transaction signing (alloy `EthereumWallet`);
///   * `public_key`  — a notary serves its uncompressed key over `/info`;
///   * `raw_key_bytes` — ONLY available for local keys. tlsn's
///     `CryptoProvider::set_secp256k1eth` ingests raw key material, so
///     attestation paths that sign through tlsn cannot use KMS until tlsn
///     accepts a signer trait. Everything else works with either backend.
#[derive(Debug, Clone)]
pub enum ManagedSigner {
    /// In-process key. Anvil, tests, local rehearsal — and tlsn-signing
    /// notaries, until tlsn can sign through a trait.
    Local(PrivateKeySigner),
    /// AWS KMS key. The private material never exists outside the HSM; every
    /// signature is a `kms:Sign` round-trip (~20–50 ms).
    Kms {
        /// Boxed: `AwsSigner` is large, and clippy's `large_enum_variant` is
        /// right that an unboxed variant would bloat every `Local` too.
        signer: Box<AwsSigner>,
        /// Uncompressed SEC1 point (0x04 || X || Y), captured at construction.
        public_key: [u8; 65],
    },
}

impl ManagedSigner {
    /// The Ethereum address this signer signs as.
    pub fn address(&self) -> Address {
        match self {
            Self::Local(s) => s.address(),
            Self::Kms { signer, .. } => signer.address(),
        }
    }

    /// EIP-191 signature over a 32-byte digest: 65 bytes `r || s || v`,
    /// `v ∈ {27, 28}`, low-s.
    ///
    /// Byte-compatible with `libid_crypto::EthClaimSigner` — on-chain
    /// verifiers cannot tell which produced a signature. There is a test
    /// pinning that equivalence.
    pub async fn sign_claim(&self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        // `sign_message` applies the "\x19Ethereum Signed Message:\n32" prefix;
        // alloy's `Signature::as_bytes` emits v as 27/28 and both signer
        // implementations normalise to low-s (for KMS this matters: AWS does
        // NOT normalise server-side, alloy does it client-side).
        let sig = match self {
            Self::Local(s) => s.sign_message(digest).await,
            Self::Kms { signer, .. } => signer.sign_message(digest).await,
        }
        .map_err(|e| SignerError::SignerBuild {
            op: "sign claim digest".into(),
            detail: format!("{e}"),
        })?;
        Ok(sig.as_bytes().to_vec())
    }

    /// Recoverable signature over an ALREADY-HASHED 32-byte digest: 65 bytes
    /// `r || s || v`, `v ∈ {27, 28}`, low-s. No EIP-191 prefix is applied —
    /// the caller chose the hash.
    ///
    /// This is the tlsn attestation format (`Secp256k1EthSigner`): tlsn
    /// keccaks the attestation body itself and signs the bare digest, unlike
    /// the claim path above.
    pub async fn sign_prehash(&self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        let hash = B256::from(*digest);
        let sig = match self {
            Self::Local(s) => s.sign_hash(&hash).await,
            Self::Kms { signer, .. } => signer.sign_hash(&hash).await,
        }
        .map_err(|e| SignerError::SignerBuild {
            op: "sign prehashed digest".into(),
            detail: format!("{e}"),
        })?;
        Ok(sig.as_bytes().to_vec())
    }

    /// A transaction-signing wallet for this identity.
    pub fn wallet(&self) -> EthereumWallet {
        match self {
            Self::Local(s) => EthereumWallet::from(s.clone()),
            Self::Kms { signer, .. } => EthereumWallet::from((**signer).clone()),
        }
    }

    /// Consumes self into a wallet (avoids one clone on the deploy path).
    pub fn into_wallet(self) -> EthereumWallet {
        match self {
            Self::Local(s) => EthereumWallet::from(s),
            Self::Kms { signer, .. } => EthereumWallet::from(*signer),
        }
    }

    /// Uncompressed SEC1 public key (0x04 || X || Y).
    pub fn uncompressed_public_key(&self) -> [u8; 65] {
        match self {
            Self::Local(s) => {
                let point = s.credential().verifying_key().to_encoded_point(false);
                let mut out = [0u8; 65];
                out.copy_from_slice(point.as_bytes());
                out
            }
            Self::Kms { public_key, .. } => *public_key,
        }
    }

    /// Compressed SEC1 public key (33 bytes), the format k256's
    /// `to_sec1_bytes` emits — kept so a notary's `/info` output is
    /// byte-identical across a local→KMS migration.
    pub fn compressed_public_key(&self) -> [u8; 33] {
        let full = self.uncompressed_public_key();
        let mut out = [0u8; 33];
        // Prefix encodes Y's parity; X is bytes 1..33 of the uncompressed form.
        out[0] = 0x02 | (full[64] & 1);
        out[1..].copy_from_slice(&full[1..33]);
        out
    }

    /// Raw private-key bytes — local keys only.
    ///
    /// Exists solely for tlsn's `CryptoProvider::set_secp256k1eth`, which
    /// ingests key material rather than accepting a signer. Returns `None` for
    /// KMS on purpose: callers must fail with a clear message instead of
    /// pretending the export is possible.
    pub fn raw_key_bytes(&self) -> Option<[u8; 32]> {
        match self {
            Self::Local(s) => Some(s.credential().to_bytes().into()),
            Self::Kms { .. } => None,
        }
    }

    /// Safe-to-log description.
    pub fn describe(&self) -> String {
        match self {
            Self::Local(_) => "local private key".into(),
            Self::Kms { signer, .. } => format!("AWS KMS ({:#x})", signer.address()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future,
        sync::{
            atomic::{
                AtomicUsize,
                Ordering,
            },
            Arc,
        },
    };

    use aws_sdk_kms::config::{
        Credentials,
        Region,
    };
    use aws_smithy_runtime_api::client::{
        http::{
            http_client_fn,
            HttpConnector,
            HttpConnectorFuture,
            SharedHttpConnector,
        },
        orchestrator::HttpRequest,
    };
    use tokio::time::{
        timeout,
        Instant,
    };

    use super::*;
    use libid_crypto::{
        EthClaimSigner,
        EthPublicKey,
    };

    /// A KMS that takes each request and never answers; it counts them.
    #[derive(Clone, Debug, Default)]
    struct Silent(Arc<AtomicUsize>);

    impl HttpConnector for Silent {
        fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
            self.0.fetch_add(1, Ordering::Relaxed);
            HttpConnectorFuture::new(future::pending())
        }
    }

    // The canonical anvil account #0 key, used across the local rehearsal
    // scripts. Public test material, not a secret.
    const ANVIL_KEY: &str =
        "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const ANVIL_ADDR: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

    #[test]
    fn spec_detects_by_shape() {
        // 64 hex chars (with or without 0x) is a private key…
        assert!(matches!(SignerSource::from_spec(ANVIL_KEY).unwrap(),
            SignerSource::PrivateKey(k) if k == ANVIL_KEY));
        assert!(matches!(
            SignerSource::from_spec(&format!("0x{ANVIL_KEY}")).unwrap(),
            SignerSource::PrivateKey(_)
        ));
        // …and every real KMS identifier contains a non-hex character.
        for id in [
            "alias/testnet-deployer",
            "bfa1bb3b-53a5-491b-a825-32998fd43a3d",
            "arn:aws:kms:eu-central-1:000000000000:key/abc",
        ] {
            assert!(
                matches!(SignerSource::from_spec(id).unwrap(),
                SignerSource::Kms(k) if k == id),
                "{id}"
            );
        }
    }

    /// A key whose every four-digit run is absent from any message this crate
    /// writes, so [`holds_part`] can tell when one quotes it.
    const MARKER_KEY: &str =
        "9a7f3c1e9a7f3c1e9a7f3c1e9a7f3c1e9a7f3c1e9a7f3c1e9a7f3c1e9a7f3c1e";

    /// Whether `text` quotes any four consecutive characters of `key`.
    fn holds_part(text: &str, key: &str) -> bool {
        let text = text.to_ascii_lowercase();
        let key = key.to_ascii_lowercase();
        key.as_bytes()
            .windows(4)
            .any(|run| text.contains(std::str::from_utf8(run).unwrap()))
    }

    impl SignerError {
        /// Asserts that neither the message nor the debug form quotes `key`.
        fn assert_quotes_nothing_of(&self, key: &str) {
            assert!(!holds_part(&self.to_string(), key), "Display: {self}");
            assert!(!holds_part(&format!("{self:?}"), key), "Debug: {self:?}");
        }
    }

    #[test]
    fn wrong_length_hex_is_refused_by_its_length_alone() {
        for spec in [
            MARKER_KEY[..62].to_string(),
            MARKER_KEY[..40].to_string(),
            format!("0x{}", &MARKER_KEY[..63]),
        ] {
            let err = SignerSource::from_spec(&spec).unwrap_err();
            let digits = spec.trim_start_matches("0x").len();
            assert!(
                err.to_string().contains(&format!("of {digits} hex digits")),
                "{err}"
            );
            err.assert_quotes_nothing_of(&spec);
        }
    }

    #[test]
    fn near_miss_keys_are_refused_not_taken_as_kms_ids() {
        let stray = format!("{}#{}", &MARKER_KEY[..32], &MARKER_KEY[33..]);
        for spec in [
            format!("'{MARKER_KEY}'"),
            format!("\"0x{MARKER_KEY}\""),
            format!("0X{MARKER_KEY}"),
            format!("0x{MARKER_KEY},"),
            format!("{MARKER_KEY};"),
            stray,
        ] {
            let err = SignerSource::from_spec(&spec)
                .expect_err(&format!("accepted a near miss of {} chars", spec.len()));
            assert!(matches!(err, SignerError::SignerConfig { .. }), "{err:?}");
            err.assert_quotes_nothing_of(&spec);
            assert!(!err.to_string().contains('#'), "{err}");
        }
    }

    #[test]
    fn kms_ids_are_taken_only_in_a_kms_shape() {
        for id in [
            "mrk-1234abcd12ab34cd56ef1234567890ab",
            "arn:aws:kms:eu-central-1:000000000000:alias/testnet-deployer",
            "arn:aws-us-gov:kms:us-gov-west-1:000000000000:key/mrk-1234abcd12ab34cd56ef1234567890ab",
        ] {
            assert!(
                matches!(SignerSource::from_spec(id), Ok(SignerSource::Kms(k)) if k == id),
                "{id}"
            );
        }
        for spec in [
            "alias/",
            "alias/two words",
            "mrk-1234",
            "bfa1bb3b-53a5-491b-a825-32998fd43a3",
            "arn:aws:s3:::bucket",
            "arn:other:kms:eu-central-1:000000000000:alias/testnet-deployer",
            "arn:aws:kms:",
            "key/bfa1bb3b-53a5-491b-a825-32998fd43a3d",
        ] {
            assert!(
                matches!(
                    SignerSource::from_spec(spec),
                    Err(SignerError::SignerConfig { .. })
                ),
                "{spec}"
            );
        }
    }

    #[test]
    fn list_names_a_repeated_key_by_its_slots() {
        let err = SignerSource::parse_list(&format!(
            "alias/a,{MARKER_KEY},alias/b, ,{MARKER_KEY}"
        ))
        .unwrap_err();
        assert!(err.to_string().contains("slot 3 repeats slot 1"), "{err}");
        err.assert_quotes_nothing_of(MARKER_KEY);
    }

    #[test]
    fn list_takes_one_key_spelt_two_ways_as_a_repeat() {
        let err = SignerSource::parse_list(&format!(
            "{MARKER_KEY},0x{}",
            MARKER_KEY.to_ascii_uppercase()
        ))
        .unwrap_err();
        assert!(err.to_string().contains("slot 1 repeats slot 0"), "{err}");
        err.assert_quotes_nothing_of(MARKER_KEY);
    }

    #[test]
    fn list_names_a_malformed_entry_by_its_slot() {
        let spec = format!("'{MARKER_KEY}'");
        let err = SignerSource::parse_list(&format!("alias/a,{spec}")).unwrap_err();
        assert!(err.to_string().contains("slot 1:"), "{err}");
        err.assert_quotes_nothing_of(&spec);
    }

    #[test]
    fn source_debug_prints_its_description() {
        let local = SignerSource::PrivateKey(MARKER_KEY.into());
        assert_eq!(format!("{local:?}"), local.describe());
        let kms = SignerSource::Kms("alias/testnet-deployer".into());
        assert_eq!(format!("{kms:?}"), "AWS KMS alias/testnet-deployer");
    }

    #[tokio::test]
    async fn malformed_local_key_fails_to_build_without_its_bytes() {
        let stray = format!("{}#{}", &MARKER_KEY[..32], &MARKER_KEY[33..]);
        for key in [
            stray,
            MARKER_KEY[..63].to_string(),
            "0".repeat(64),
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141".into(),
        ] {
            let err = SignerSource::PrivateKey(key.clone())
                .build_managed(None)
                .await
                .expect_err("built a signer from a malformed key");
            err.assert_quotes_nothing_of(&key);
            assert!(!err.to_string().contains('#'), "{err}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_kms_that_never_answers_fails_the_call() {
        let silent = Silent::default();
        let kms = SharedHttpConnector::new(silent.clone());
        let config = aws()
            .region(Region::new("us-east-1"))
            .credentials_provider(Credentials::new("id", "secret", None, None, "test"))
            .http_client(http_client_fn(move |_, _| kms.clone()))
            .load()
            .await;
        let asked = Instant::now();
        let answer = Client::new(&config)
            .get_public_key()
            .key_id("alias/key")
            .send();
        timeout(KMS_ANSWER * 2, answer)
            .await
            .expect("the call ends by itself")
            .expect_err("nobody answered");
        assert!(asked.elapsed() <= KMS_ANSWER + Duration::from_secs(1));
        assert!(
            silent.0.load(Ordering::Relaxed) > 1,
            "a lost answer is asked for again"
        );
    }

    #[test]
    fn wrong_length_hex_is_rejected_not_sent_to_kms() {
        // A truncated paste of a private key must fail HERE with a message
        // naming the problem, not travel to AWS as a bogus key id.
        let err = SignerSource::from_spec("0xdeadbeef").unwrap_err();
        assert!(format!("{err}").contains("expected 64"), "got: {err}");
        assert!(SignerSource::from_spec("").is_err());
    }

    #[test]
    fn list_rejects_duplicates_and_empty() {
        let err =
            SignerSource::parse_list(&format!("{ANVIL_KEY},{ANVIL_KEY}")).unwrap_err();
        assert!(format!("{err}").contains("duplicate"), "got: {err}");
        assert!(SignerSource::parse_list(" , ,").is_err());
        assert_eq!(
            SignerSource::parse_list(&format!("{ANVIL_KEY},alias/x"))
                .unwrap()
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn private_key_derives_expected_address() {
        let src = SignerSource::from_spec(ANVIL_KEY).unwrap();
        let (_, addr) = src.build_wallet(Some(31337)).await.unwrap();
        assert_eq!(addr.to_string().to_lowercase(), ANVIL_ADDR.to_lowercase());
    }

    #[tokio::test]
    async fn private_key_accepts_0x_prefix() {
        let src = SignerSource::from_spec(&format!("0x{ANVIL_KEY}")).unwrap();
        let (_, addr) = src.build_wallet(Some(31337)).await.unwrap();
        assert_eq!(addr.to_string().to_lowercase(), ANVIL_ADDR.to_lowercase());
    }

    #[test]
    fn describe_never_leaks_key_material() {
        let src = SignerSource::PrivateKey(ANVIL_KEY.into());
        assert!(!src.describe().contains(ANVIL_KEY));
    }

    /// Pins ManagedSigner::sign_claim to the exact bytes
    /// `libid_crypto::EthClaimSigner` produces. Every on-chain verifier
    /// recovers signatures in this format; if the two paths ever diverge —
    /// v encoding, s normalisation, prefix — proofs signed after a KMS
    /// migration would be rejected on-chain with no useful error. This test
    /// is the tripwire.
    #[tokio::test]
    async fn managed_signer_matches_sign_eth_claim() {
        let sk = libid_crypto::hex_to_signing_key(ANVIL_KEY).unwrap();
        let managed = ManagedSigner::Local(PrivateKeySigner::from(sk.clone()));

        for digest in [[0u8; 32], [0xAB; 32], {
            let mut d = [0u8; 32];
            d[31] = 1;
            d
        }] {
            let legacy = sk.sign_eth_claim(&digest).unwrap();
            let via_managed = managed.sign_claim(&digest).await.unwrap();
            assert_eq!(legacy, via_managed, "digest {digest:02x?}");
            assert_eq!(via_managed.len(), 65);
            assert!(matches!(via_managed[64], 27 | 28));
        }
    }

    /// Public key accessors agree with libid-crypto's derivations, and the
    /// compressed form matches k256's `to_sec1_bytes` byte-for-byte.
    #[test]
    fn public_key_accessors_match_k256() {
        let sk = libid_crypto::hex_to_signing_key(ANVIL_KEY).unwrap();
        let managed = ManagedSigner::Local(PrivateKeySigner::from(sk.clone()));

        assert_eq!(
            hex::encode(managed.compressed_public_key()),
            sk.verifying_key().compressed_hex(),
        );
        assert_eq!(
            managed.address().into_array(),
            sk.verifying_key().eth_address(),
        );
        assert_eq!(managed.raw_key_bytes(), Some(sk.to_bytes().into()));
    }
}
