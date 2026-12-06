use anyhow::{Result, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const KEY_DERIVATION_INFO: &[u8] = b"cert-provider-p256-key-v1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

const ADJECTIVES: &[&str] = &[
    "amber", "brisk", "calm", "clear", "crisp", "daring", "eager", "fair", "gentle", "happy",
    "keen", "lively", "merry", "noble", "polite", "quiet", "rapid", "steady", "sunny", "swift",
    "tidy", "warm", "wise", "young", "bold", "bright", "cool", "fresh", "kind", "neat", "proud",
    "silver",
];

const NOUNS: &[&str] = &[
    "badger", "beaver", "bison", "cedar", "crane", "dolphin", "eagle", "falcon", "finch", "fox",
    "gazelle", "heron", "ibex", "jay", "kestrel", "lark", "lynx", "maple", "marten", "otter",
    "owl", "panda", "pelican", "pine", "puffin", "raven", "robin", "salmon", "seal", "sparrow",
    "swan", "wren",
];

/// Generates a 256-bit secret token encoded as unpadded base64url (43 chars).
pub fn generate_secret_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn hash_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Constant-time comparison of two secret strings by comparing their SHA-256 digests,
/// preventing length-oracle timing leaks.
pub fn constant_time_secret_eq(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    ha.ct_eq(&hb).into()
}

/// Constant-time comparison of two 32-byte digests.
pub fn constant_time_hash_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.ct_eq(b).into()
}

pub fn generate_subdomain_slug() -> String {
    let mut bytes = [0u8; 4];
    OsRng.fill_bytes(&mut bytes);
    let adj = ADJECTIVES[(bytes[0] as usize) % ADJECTIVES.len()];
    let noun = NOUNS[(bytes[1] as usize) % NOUNS.len()];
    format!("{adj}-{noun}-{:02x}{:02x}", bytes[2], bytes[3])
}

/// Encrypts a PEM private key using HKDF-SHA256(token) + ChaCha20-Poly1305.
/// Output format: `salt (16B) || nonce (12B) || ciphertext_with_tag`.
pub fn encrypt_private_key(token: &str, subdomain: &str, key_pem: &str) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let derived_key = derive_aead_key(token, &salt)?;
    let cipher = ChaCha20Poly1305::new((&derived_key).into());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: key_pem.as_bytes(),
                aad: subdomain.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("AEAD encryption failed"))?;

    let mut out = Vec::with_capacity(SALT_LEN + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn decrypt_private_key(token: &str, subdomain: &str, blob: &[u8]) -> Result<String> {
    if blob.len() <= SALT_LEN + NONCE_LEN {
        bail!("encrypted key blob is truncated");
    }
    let (salt, rest) = blob.split_at(SALT_LEN);
    let (nonce_bytes, ciphertext) = rest.split_at(NONCE_LEN);

    let derived_key = derive_aead_key(token, salt)?;
    let cipher = ChaCha20Poly1305::new((&derived_key).into());
    let nonce = Nonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: subdomain.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("failed to decrypt private key"))?;

    String::from_utf8(plaintext).map_err(|e| anyhow::anyhow!("invalid UTF-8 key PEM: {e}"))
}

fn derive_aead_key(token: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), token.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(KEY_DERIVATION_INFO, &mut okm)
        .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;
    Ok(okm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_key_encryption() {
        let token = generate_secret_token();
        assert_eq!(token.len(), 43);
        let pem = "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n";
        let blob = encrypt_private_key(&token, "quiet-otter-1234", pem).unwrap();
        let dec = decrypt_private_key(&token, "quiet-otter-1234", &blob).unwrap();
        assert_eq!(dec, pem);

        let wrong_token = generate_secret_token();
        assert!(decrypt_private_key(&wrong_token, "quiet-otter-1234", &blob).is_err());
        assert!(decrypt_private_key(&token, "other-slug-1234", &blob).is_err());
    }
}
