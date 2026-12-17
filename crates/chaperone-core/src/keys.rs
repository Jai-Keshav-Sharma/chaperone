//! Purpose-bound key derivation (flows/06 review-3 P1-6): one root secret is
//! split into independent keys per purpose via HKDF-SHA256 (RFC 5869).
//! Labels in use: `"requestState"` (gateway MRTR) and `"webhook"` (escalation
//! notifications). HMACs never use the root secret directly — one root to
//! rotate, independent purpose keys.

use hkdf::Hkdf;
use sha2::Sha256;

/// Derive a 32-byte purpose-bound key from `root_secret` using the HKDF-SHA256
/// `info` label `purpose` (no explicit salt — RFC 5869 default of HashLen
/// zeros). Deterministic: the same root + purpose always yields the same key.
pub fn derive_purpose_key(root_secret: &str, purpose: &str) -> [u8; 32] {
    let hkdf = Hkdf::<Sha256>::new(None, root_secret.as_bytes());
    let mut key = [0u8; 32];
    hkdf.expand(purpose.as_bytes(), &mut key)
        .expect("32 bytes is within the HKDF-SHA256 output limit");
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    /// Golden vectors from an independent RFC 5869 HKDF-SHA256 implementation
    /// (Python hmac/hashlib; root "test-root-secret", default all-zero salt,
    /// info = purpose).
    #[test]
    fn hkdf_sha256_golden_vectors() {
        assert_eq!(
            hex(&derive_purpose_key("test-root-secret", "requestState")),
            "0e18fb6dceae0703b06416cf8d40eead64d96280a9518f392d39138b6f9dfd96"
        );
        assert_eq!(
            hex(&derive_purpose_key("test-root-secret", "webhook")),
            "eee55baca5e01fc1e3811eb8d9d83946c416b2f9fdbb8e10df7b9e8a38328cbb"
        );
    }

    #[test]
    fn purposes_are_independent() {
        let root = "root-secret";
        let rs = derive_purpose_key(root, "requestState");
        let wh = derive_purpose_key(root, "webhook");
        assert_ne!(rs, wh, "distinct labels -> distinct keys");
        assert_eq!(
            rs,
            derive_purpose_key(root, "requestState"),
            "deterministic"
        );
        assert_ne!(
            derive_purpose_key("other-root", "requestState"),
            rs,
            "different roots -> different keys"
        );
    }
}
