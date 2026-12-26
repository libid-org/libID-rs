//! Contract-agnostic crypto primitives shared across the libID stack.
//!
//! Everything here is generic Ethereum-flavoured cryptography: keccak256,
//! EIP-191 signing and recovery -- the pair a notary signature is made and
//! checked with -- and address helpers. Nothing in this
//! crate knows about any specific contract ABI — the byte layouts a Solidity
//! decoder has to agree with live in `libid-transcript`.

use k256::ecdsa::{
    RecoveryId,
    Signature,
    SigningKey,
    VerifyingKey,
};
use rand::rngs::OsRng;
use tiny_keccak::{
    Hasher,
    Keccak,
};

/// Errors from crypto operations.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A cryptographic operation failed.
    #[error("{op}: {detail}")]
    CryptoFailed {
        /// The operation that failed.
        op: String,
        /// Human-readable failure detail.
        detail: String,
    },
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Generate a new secp256k1 keypair.
pub fn generate_keypair() -> (SigningKey, VerifyingKey) {
    let sk = SigningKey::random(&mut OsRng);
    let vk = *sk.verifying_key();
    (sk, vk)
}

/// Keccak256 hash.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut output = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut output);
    output
}

/// The Ethereum forms of a secp256k1 public key.
pub trait EthPublicKey {
    /// The Ethereum address: the last 20 bytes of keccak256 of the
    /// uncompressed point.
    fn eth_address(&self) -> [u8; 20];

    /// The compressed key (33 bytes), hex-encoded.
    fn compressed_hex(&self) -> String;
}

impl EthPublicKey for VerifyingKey {
    fn eth_address(&self) -> [u8; 20] {
        let uncompressed = self.to_encoded_point(false);
        let hash = keccak256(&uncompressed.as_bytes()[1..]);
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&hash[12..]);
        addr
    }

    fn compressed_hex(&self) -> String {
        hex::encode(self.to_sec1_bytes())
    }
}

/// Signs claims as Ethereum's `personal_sign` does.
pub trait EthClaimSigner {
    /// EIP-191 sign a 32-byte digest. Returns a 65-byte signature: r || s || v.
    fn sign_eth_claim(&self, digest: &[u8; 32]) -> Result<Vec<u8>>;
}

impl EthClaimSigner for SigningKey {
    fn sign_eth_claim(&self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        let mut prefixed = Vec::with_capacity(60);
        prefixed.extend_from_slice(b"\x19Ethereum Signed Message:\n32");
        prefixed.extend_from_slice(digest);
        let eth_hash = keccak256(&prefixed);
        let (sig, recid) = self.sign_prehash_recoverable(&eth_hash).map_err(|e| {
            Error::CryptoFailed {
                op: "EIP-191 sign".into(),
                detail: format!("{e}"),
            }
        })?;
        let mut out = Vec::with_capacity(65);
        out.extend_from_slice(&sig.to_bytes());
        // k256 emits the recovery byte as 0/1; Solidity (and OZ `ECDSA.recover`)
        // expect 27/28. Bake the EVM offset in so on-chain consumers don't need
        // to know which convention the signer used. `recover_eth_claim` strips
        // it back before handing to `k256::RecoveryId::from_byte`.
        out.push(recid.to_byte().wrapping_add(27));
        Ok(out)
    }
}

/// Recover the public key from an EIP-191 signature over a 32-byte digest.
pub fn recover_eth_claim(signature: &[u8], digest: &[u8; 32]) -> Result<VerifyingKey> {
    if signature.len() != 65 {
        return Err(Error::CryptoFailed {
            op: "verify signature".into(),
            detail: "signature must be 65 bytes".into(),
        });
    }
    let sig =
        Signature::from_slice(&signature[..64]).map_err(|e| Error::CryptoFailed {
            op: "parse signature".into(),
            detail: format!("{e}"),
        })?;
    // Solidity-canonical signatures store v as 27/28; strip the offset
    // before parsing into a k256 RecoveryId (which only accepts 0..=3).
    // Accept either convention so we're robust against pre-EVM-offset sigs.
    let v_raw = signature[64];
    let recid_byte = if v_raw >= 27 {
        v_raw.wrapping_sub(27)
    } else {
        v_raw
    };
    let recid = RecoveryId::from_byte(recid_byte).ok_or_else(|| Error::CryptoFailed {
        op: "parse recovery id".into(),
        detail: format!("invalid recovery id byte: {v_raw}"),
    })?;
    let mut prefixed = Vec::with_capacity(60);
    prefixed.extend_from_slice(b"\x19Ethereum Signed Message:\n32");
    prefixed.extend_from_slice(digest);
    let eth_hash = keccak256(&prefixed);
    VerifyingKey::recover_from_prehash(&eth_hash, &sig, recid).map_err(|e| {
        Error::CryptoFailed {
            op: "EIP-191 recover".into(),
            detail: format!("{e}"),
        }
    })
}

/// Parse a hex string (with or without a "0x" prefix) into a secp256k1
/// signing key.
pub fn hex_to_signing_key(hex_str: &str) -> Result<SigningKey> {
    let hex_str = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let bytes = hex::decode(hex_str).map_err(|e| Error::CryptoFailed {
        op: "parse signing key hex".into(),
        detail: format!("{e}"),
    })?;
    SigningKey::from_slice(&bytes).map_err(|e| Error::CryptoFailed {
        op: "parse signing key".into(),
        detail: format!("{e}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The canonical anvil account #0 key. Public test material, not a secret.
    const ANVIL_KEY: &str =
        "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const ANVIL_ADDR: &str = "f39fd6e51aad88f6f4ce6ab8827279cfffb92266";

    #[test]
    fn a_recovered_key_is_not_the_signer_of_another_digest() {
        // Recovery ALWAYS produces a key for a well-formed signature -- it
        // cannot fail its way to safety. What makes it a check is comparing
        // the result against a key the caller already trusts, which is what
        // `NotaryService` does on chain with its trusted set. This is the case
        // that comparison exists for.
        let (sk, vk) = generate_keypair();
        let signed = keccak256(b"the record the notary saw");
        let sig = sk.sign_eth_claim(&signed).unwrap();

        let other = recover_eth_claim(&sig, &keccak256(b"some other record")).unwrap();
        assert_ne!(vk, other, "another digest must not recover the signer");
        // And the signer does come back for the digest it signed, so the
        // assertion above is about the digest and not about recovery failing.
        assert_eq!(vk, recover_eth_claim(&sig, &signed).unwrap());
    }

    #[test]
    fn the_eth_claim_recovery_refuses_what_it_cannot_read() {
        let (sk, _) = generate_keypair();
        let digest = keccak256(b"a claim");
        let sig = sk.sign_eth_claim(&digest).unwrap();

        assert!(recover_eth_claim(&sig[..64], &digest).is_err());
        let mut bad_v = sig;
        // Neither convention: 26 is below the EVM offset and above 0..=3.
        bad_v[64] = 26;
        assert!(recover_eth_claim(&bad_v, &digest).is_err());

        // A readable `v` over sixty-four bytes that are not a signature: `s`
        // must be non-zero and in the lower half of the order.
        let mut zeros = [0u8; 65];
        zeros[64] = 27;
        assert!(recover_eth_claim(&zeros, &digest).is_err());
    }

    #[test]
    fn a_public_key_hexes_as_its_thirty_three_compressed_bytes() {
        let (_, vk) = generate_keypair();
        let hex = vk.compressed_hex();
        assert_eq!(hex.len(), 66, "33 bytes, two characters each");
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
        // The compressed SEC1 form starts 02 or 03, never 04 -- that prefix is
        // the uncompressed point, which is what the address derivation hashes
        // and is a different encoding entirely.
        assert!(hex.starts_with("02") || hex.starts_with("03"), "{hex}");
    }

    #[test]
    fn a_signing_key_refuses_hex_that_is_not_a_key() {
        assert!(hex_to_signing_key("not hex at all").is_err());
        // Well-formed hex of the wrong width.
        assert!(hex_to_signing_key("0xdeadbeef").is_err());
        // Zero is not a valid secp256k1 scalar.
        assert!(hex_to_signing_key(&"00".repeat(32)).is_err());
    }

    #[test]
    fn eth_address_deterministic() {
        let (_, vk) = generate_keypair();
        let addr1 = vk.eth_address();
        let addr2 = vk.eth_address();
        assert_eq!(addr1, addr2);
        assert_ne!(addr1, [0u8; 20]);
    }

    #[test]
    fn anvil_key_derives_known_address() {
        let sk = hex_to_signing_key(ANVIL_KEY).unwrap();
        let addr = sk.verifying_key().eth_address();
        assert_eq!(hex::encode(addr), ANVIL_ADDR);
    }

    #[test]
    fn sign_eth_claim_produces_65_bytes() {
        let (sk, _) = generate_keypair();
        let digest = keccak256(b"test claim");
        let sig = sk.sign_eth_claim(&digest).unwrap();
        assert_eq!(sig.len(), 65);
        assert!(matches!(sig[64], 27 | 28));
    }

    /// EIP-191 known vector: RFC 6979 makes ECDSA deterministic, so the exact
    /// signature bytes for a fixed key + digest are pinned. If this ever
    /// changes — v encoding, s normalisation, prefix — proofs signed by a
    /// newer build would be rejected on-chain with no useful error.
    #[test]
    fn sign_eth_claim_known_vector() {
        let sk = hex_to_signing_key(ANVIL_KEY).unwrap();
        let digest = keccak256(b"libid eip191 vector");
        let sig = sk.sign_eth_claim(&digest).unwrap();
        assert_eq!(
            hex::encode(&sig),
            "d3e3c9a6f434a15ec60ed58d80936c8180142e748ac6af44efa23d21f77671f1\
             244ed128a1a57c5e3a067a30b7c7b6635562b56766cda7819706b21a5108ad20\
             1c",
        );
    }

    #[test]
    fn eth_claim_roundtrip_both_v_conventions() {
        let (sk, vk) = generate_keypair();
        let digest = keccak256(b"claim");
        let mut sig = sk.sign_eth_claim(&digest).unwrap();
        // Canonical 27/28 form recovers…
        assert_eq!(recover_eth_claim(&sig, &digest).unwrap(), vk);
        // …and so does the raw 0/1 form.
        sig[64] = sig[64].wrapping_sub(27);
        assert_eq!(recover_eth_claim(&sig, &digest).unwrap(), vk);
    }

    /// Regression: comment-uid encoding must match Solidity
    /// abi.encodePacked(platform, ":", resourceType, ":", resourceId). The
    /// expected hash is pinned by the Solidity known-vector test.
    #[test]
    fn uid_matches_solidity() {
        let uid = keccak256(b"github:issue_comment:42");
        let expected = hex::decode(
            "6320000930f13d9eea4e06e615a5aac92a38d47b43d11c811cd5dea58cfd392f",
        )
        .unwrap();
        assert_eq!(uid, expected.as_slice(), "uid Rust/Solidity mismatch");
    }

    /// Regression: backend digest known-vector — keccak256(abi.encodePacked(
    /// uid, revealed, timestamp)). The expected hash is pinned by the
    /// Solidity known-vector test.
    #[test]
    fn packed_backend_digest_matches_solidity() {
        let uid = keccak256(b"github:issue_comment:42");
        let revealed = b"hello";
        let timestamp: u64 = 1000;

        let mut preimage = Vec::new();
        preimage.extend_from_slice(&uid);
        preimage.extend_from_slice(revealed);
        let mut ts_bytes = [0u8; 32];
        ts_bytes[24..].copy_from_slice(&timestamp.to_be_bytes());
        preimage.extend_from_slice(&ts_bytes);
        let digest = keccak256(&preimage);

        let expected = hex::decode(
            "37a9e3d754ccbc2f90ffb54751c1cc858827f1e6af5d7f541d03c1c070712764",
        )
        .unwrap();
        assert_eq!(
            digest,
            expected.as_slice(),
            "backend digest Rust/Solidity mismatch"
        );
    }
}
