//! Watermarked fake secrets. Every key embeds a 10-byte core:
//!   sid(4) | kind(1) | HMAC(secret, sid|kind)[..5]
//! so any key that comes back — in a header, query or body — can be verified
//! without storing anything, and traced to the client that was handed it.

use crate::util::{b32, b64, ct_eq, hmac, unb32};

pub const KIND_AWS: u8 = 1;
pub const KIND_STRIPE: u8 = 2;
pub const KIND_GITHUB: u8 = 3;
pub const KIND_API: u8 = 4;

pub fn kind_name(k: u8) -> &'static str {
    match k {
        KIND_AWS => "aws_access_key",
        KIND_STRIPE => "stripe_secret",
        KIND_GITHUB => "github_token",
        KIND_API => "internal_api_token",
        _ => "unknown",
    }
}

fn core(secret: &[u8], sid4: [u8; 4], kind: u8) -> [u8; 10] {
    let tag = hmac(secret, &[b"canary", &sid4, &[kind]]);
    let mut c = [0u8; 10];
    c[..4].copy_from_slice(&sid4);
    c[4] = kind;
    c[5..].copy_from_slice(&tag[..5]);
    c
}

/// Alphanumeric filler derived from the core, so a client always sees the same key.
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

pub struct Minted {
    pub aws_key_id: String,
    pub aws_secret: String,
    pub stripe: String,
    pub github: String,
    pub api_token: String,
}

pub fn mint_all(secret: &[u8], sid4: [u8; 4], api_prefix: &str) -> Minted {
    let aws = core(secret, sid4, KIND_AWS);
    let stripe = core(secret, sid4, KIND_STRIPE);
    let gh = core(secret, sid4, KIND_GITHUB);
    let api = core(secret, sid4, KIND_API);
    Minted {
        aws_key_id: format!("AKIA{}", b32(&aws)),
        aws_secret: b64(&hmac(secret, &[b"awssecret", &aws])[..30]),
        stripe: format!("sk_live_{}{}", b32(&stripe).to_lowercase(), filler(secret, &stripe, 16)),
        github: format!("ghp_{}{}", b32(&gh).to_lowercase(), filler(secret, &gh, 20)),
        api_token: format!("{api_prefix}{}{}", b32(&api).to_lowercase(), filler(secret, &api, 24)),
    }
}

pub struct Reuse {
    pub sid4: [u8; 4],
    pub kind: u8,
}

/// Scan text for any of our canaries and verify the watermark.
pub fn find(secret: &[u8], text: &str, api_prefix: &str) -> Option<Reuse> {
    let bytes = text.as_bytes();
    for prefix in ["AKIA", "sk_live_", "ghp_", api_prefix] {
        let mut from = 0;
        while let Some(p) = text[from..].find(prefix) {
            let start = from + p + prefix.len();
            from = from + p + 1;
            let Some(enc) = bytes.get(start..start + 16) else { break };
            let Some(raw) = std::str::from_utf8(enc).ok().and_then(unb32) else { continue };
            if raw.len() != 10 {
                continue;
            }
            let sid4 = [raw[0], raw[1], raw[2], raw[3]];
            if ct_eq(&core(secret, sid4, raw[4])[5..], &raw[5..]) {
                return Some(Reuse { sid4, kind: raw[4] });
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let s = b"0123456789abcdef0123456789abcdef";
        let m = mint_all(s, [1, 2, 3, 4], "ops_tok_");
        for (k, kind) in [(&m.aws_key_id, KIND_AWS), (&m.stripe, KIND_STRIPE), (&m.github, KIND_GITHUB), (&m.api_token, KIND_API)] {
            let r = find(s, &format!("Authorization: Bearer {k}\n"), "ops_tok_").expect("found");
            assert_eq!((r.sid4, r.kind), ([1, 2, 3, 4], kind));
        }
        assert!(find(b"another-secret-another-secret-xx", &m.aws_key_id, "ops_tok_").is_none());
        assert!(find(s, "AKIAIOSFODNN7EXAMPLE", "ops_tok_").is_none());
        assert!(find(s, "AKIA", "ops_tok_").is_none());
        // a decoy prefix earlier in the text must not hide a real hit
        assert!(find(s, &format!("AKIAAAAAAAAAAAAAAAAA {}", m.aws_key_id), "ops_tok_").is_some());
    }
}
