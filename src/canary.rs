//! Watermarked fake secrets. Every key embeds a 10-byte core:
//!   owner(4) | kind(1) | HMAC(secret, owner|kind)[..5]
//! so any key that comes back — in a header, query or body — can be verified
//! without storing anything, and traced to whoever was handed it.
//!
//! The keys are shaped like the real thing so they survive offline checks:
//! right prefixes, lengths and alphabets, and a valid checksum on the GitHub token.

use crate::util::{b32, b64, base62, crc32, ct_eq, hmac, unb32};

pub const KIND_AWS: u8 = 1;
pub const KIND_STRIPE: u8 = 2;
pub const KIND_GITHUB: u8 = 3;
pub const KIND_API: u8 = 4;
pub const KIND_PASSWORD: u8 = 5;

const STRIPE_PREFIX: &str = "sk_live_51";
const PASSWORD_PREFIX: &str = "Rk7";

pub fn kind_name(k: u8) -> &'static str {
    match k {
        KIND_AWS => "aws_access_key",
        KIND_STRIPE => "stripe_secret",
        KIND_GITHUB => "github_token",
        KIND_API => "internal_api_token",
        KIND_PASSWORD => "decoy_admin_password",
        _ => "unknown",
    }
}

fn core(secret: &[u8], owner: [u8; 4], kind: u8) -> [u8; 10] {
    let tag = hmac(secret, &[b"canary", &owner, &[kind]]);
    let mut c = [0u8; 10];
    c[..4].copy_from_slice(&owner);
    c[4] = kind;
    c[5..].copy_from_slice(&tag[..5]);
    c
}

/// Alphanumeric filler derived from the core, so the same owner always sees the same key.
fn filler(secret: &[u8], core: &[u8], n: usize) -> String {
    const ALPH: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(n);
    let mut ctr = 0u8;
    while out.len() < n {
        for b in hmac(secret, &[b"fill", core, &[ctr]]) {
            if out.len() == n {
                break;
            }
            out.push(ALPH[(b as usize) % ALPH.len()] as char);
        }
        ctr = ctr.wrapping_add(1);
    }
    out
}

/// The core as 16 base-32 characters in mixed case, so it doesn't stand out
/// as a run of lower-case letters. Decoding ignores case.
fn mixed(secret: &[u8], core: &[u8; 10]) -> String {
    let bits = hmac(secret, &[b"case", core]);
    b32(core).chars().enumerate().map(|(i, ch)| if bits[i] & 1 == 0 { ch.to_ascii_lowercase() } else { ch }).collect()
}

pub struct Minted {
    pub aws_key_id: String,
    pub aws_secret: String,
    pub stripe: String,
    pub github: String,
    pub api_token: String,
    pub admin_password: String,
}

pub fn mint_all(secret: &[u8], owner: [u8; 4], api_prefix: &str) -> Minted {
    let aws = core(secret, owner, KIND_AWS);
    let stripe = core(secret, owner, KIND_STRIPE);
    let gh = core(secret, owner, KIND_GITHUB);
    let api = core(secret, owner, KIND_API);
    let pw = core(secret, owner, KIND_PASSWORD);
    // GitHub classic token: 30 characters, then a 6-character base-62 CRC-32 of those 30
    let gh_body = format!("{}{}", mixed(secret, &gh), filler(secret, &gh, 14));
    Minted {
        // AWS: "AKIA" + 16 upper-case base-32 characters; secret is 40 base-64 characters
        aws_key_id: format!("AKIA{}", b32(&aws)),
        aws_secret: b64(&hmac(secret, &[b"awssecret", &aws])[..30]),
        // Stripe live secret key: "sk_live_51" + 97 alphanumerics
        stripe: format!("{STRIPE_PREFIX}{}{}", mixed(secret, &stripe), filler(secret, &stripe, 81)),
        github: format!("ghp_{gh_body}{}", base62(crc32(gh_body.as_bytes()) as u64, 6)),
        api_token: format!("{api_prefix}{}{}", mixed(secret, &api), filler(secret, &api, 24)),
        admin_password: format!("{PASSWORD_PREFIX}{}", mixed(secret, &pw)),
    }
}

pub struct Reuse {
    pub owner: [u8; 4],
    pub kind: u8,
}

/// Scan text for any of our canaries and verify the watermark.
pub fn find(secret: &[u8], text: &str, api_prefix: &str) -> Option<Reuse> {
    find_kind(secret, text, api_prefix, None)
}

/// Like `find`, but only accepts one kind of key.
pub fn find_kind(secret: &[u8], text: &str, api_prefix: &str, want: Option<u8>) -> Option<Reuse> {
    let bytes = text.as_bytes();
    for prefix in ["AKIA", STRIPE_PREFIX, "ghp_", api_prefix, PASSWORD_PREFIX] {
        let mut from = 0;
        while let Some(p) = text[from..].find(prefix) {
            let start = from + p + prefix.len();
            from = from + p + 1;
            let Some(enc) = bytes.get(start..start + 16) else { break };
            let Some(raw) = std::str::from_utf8(enc).ok().and_then(unb32) else { continue };
            if raw.len() != 10 || want.map(|k| k != raw[4]).unwrap_or(false) {
                continue;
            }
            let owner = [raw[0], raw[1], raw[2], raw[3]];
            if ct_eq(&core(secret, owner, raw[4])[5..], &raw[5..]) {
                return Some(Reuse { owner, kind: raw[4] });
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    const S: &[u8] = b"0123456789abcdef0123456789abcdef";

    #[test]
    fn roundtrip() {
        let m = mint_all(S, [1, 2, 3, 4], "ops_tok_");
        for (k, kind) in [(&m.aws_key_id, KIND_AWS), (&m.stripe, KIND_STRIPE), (&m.github, KIND_GITHUB), (&m.api_token, KIND_API), (&m.admin_password, KIND_PASSWORD)] {
            let r = find(S, &format!("Authorization: Bearer {k}\n"), "ops_tok_").expect("found");
            assert_eq!((r.owner, r.kind), ([1, 2, 3, 4], kind));
        }
        assert!(find(b"another-secret-another-secret-xx", &m.aws_key_id, "ops_tok_").is_none());
        assert!(find(S, "AKIAIOSFODNN7EXAMPLE", "ops_tok_").is_none());
        assert!(find(S, "AKIA", "ops_tok_").is_none());
        // a decoy prefix earlier in the text must not hide a real hit
        assert!(find(S, &format!("AKIAAAAAAAAAAAAAAAAA {}", m.aws_key_id), "ops_tok_").is_some());
        // kind filter, and form-encoded passwords
        assert!(find_kind(S, &m.github, "ops_tok_", Some(KIND_API)).is_none());
        assert!(find_kind(S, &format!("log=admin&pwd={}&x=1", m.admin_password), "ops_tok_", Some(KIND_PASSWORD)).is_some());
    }

    #[test]
    fn shapes_pass_offline_checks() {
        let m = mint_all(S, [9, 8, 7, 6], "ops_tok_");
        // AWS: AKIA + 16 of A-Z2-7; 40-character secret
        assert_eq!(m.aws_key_id.len(), 20);
        assert!(m.aws_key_id[4..].bytes().all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)));
        assert_eq!(m.aws_secret.len(), 40);
        // GitHub: ghp_ + 36 base-62; the last 6 are the CRC-32 of the first 30
        let body = &m.github[4..];
        assert_eq!(body.len(), 36);
        assert!(body.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert_eq!(&body[30..], base62(crc32(&body.as_bytes()[..30]) as u64, 6));
        // Stripe: sk_live_51 + 97 alphanumerics
        assert_eq!(m.stripe.len(), 107);
        assert!(m.stripe[8..].bytes().all(|b| b.is_ascii_alphanumeric()));
        // not a tell-tale run of lower case
        assert!(m.stripe[10..26].bytes().any(|b| b.is_ascii_uppercase()) && m.stripe[10..26].bytes().any(|b| b.is_ascii_lowercase()));
    }
}
