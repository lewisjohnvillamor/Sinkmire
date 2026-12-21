//! Watermarked fake secrets. Every key embeds a 10-byte core:
//!   owner(4) | kind(1) | HMAC(secret, owner|kind)[..5]
//! so any key that comes back — in a header, query or body — can be verified
//! without storing anything, and traced to whoever was handed it.
//!
//! The keys are shaped like the real thing so they survive offline checks:
//! right prefixes, lengths and alphabets, and a valid checksum on the GitHub token.
//!
//! The core is XORed with a per-kind mask before it is written, so the keys
//! handed to one client share no visible characters (the owner bytes would
//! otherwise start every key with the same run). Keys from before the mask
//! (Sinkmire 0.8.2 and older) are still recognised.

use crate::util::{b32, b64, base62, crc32, ct_eq, hmac, unb32};

pub const KIND_AWS: u8 = 1;
pub const KIND_STRIPE: u8 = 2;
pub const KIND_GITHUB: u8 = 3;
pub const KIND_API: u8 = 4;
pub const KIND_PASSWORD: u8 = 5;

const STRIPE_PREFIX: &str = "sk_live_51";
/// The prefix of planted passwords before 0.8.3; the same on every install.
const LEGACY_PASSWORD_PREFIX: &str = "Rk7";

/// The planted password's 3-character prefix: fixed per install, different between installs.
fn password_prefix(secret: &[u8]) -> String {
    let h = hmac(secret, &[b"pwprefix"]);
    const UP: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LO: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    format!("{}{}{}", UP[h[0] as usize % UP.len()] as char, LO[h[1] as usize % LO.len()] as char, (b'2' + h[2] % 8) as char)
}

/// Hide the core: XOR with a mask that depends on the install and the kind of key.
fn masked(secret: &[u8], core: &[u8; 10]) -> [u8; 10] {
    let m = hmac(secret, &[b"mask", &[core[4]]]);
    let mut out = *core;
    for (o, k) in out.iter_mut().zip(m) {
        *o ^= k;
    }
    out
}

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
    b32(&masked(secret, core)).chars().enumerate().map(|(i, ch)| if bits[i] & 1 == 0 { ch.to_ascii_lowercase() } else { ch }).collect()
}

#[derive(Clone)]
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
        aws_key_id: format!("AKIA{}", b32(&masked(secret, &aws))),
        aws_secret: b64(&hmac(secret, &[b"awssecret", &aws])[..30]),
        // Stripe live secret key: "sk_live_51" + 97 alphanumerics
        stripe: format!("{STRIPE_PREFIX}{}{}", mixed(secret, &stripe), filler(secret, &stripe, 81)),
        github: format!("ghp_{gh_body}{}", base62(crc32(gh_body.as_bytes()) as u64, 6)),
        api_token: format!("{api_prefix}{}{}", mixed(secret, &api), filler(secret, &api, 24)),
        admin_password: format!("{}{}", password_prefix(secret), mixed(secret, &pw)),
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
    let pw_prefix = password_prefix(secret);
    // which kind of key each prefix carries (None: the API prefix is chosen by the config)
    let prefixes: [(&str, Option<u8>); 6] = [("AKIA", Some(KIND_AWS)), (STRIPE_PREFIX, Some(KIND_STRIPE)), ("ghp_", Some(KIND_GITHUB)),
        (api_prefix, Some(KIND_API)), (pw_prefix.as_str(), Some(KIND_PASSWORD)), (LEGACY_PASSWORD_PREFIX, Some(KIND_PASSWORD))];
    for (prefix, kind) in prefixes {
        if prefix.is_empty() {
            continue;
        }
        let mut from = 0;
        while let Some(p) = text[from..].find(prefix) {
            let start = from + p + prefix.len();
            from = from + p + 1;
            let Some(enc) = bytes.get(start..start + 16) else { break };
            let Some(raw) = std::str::from_utf8(enc).ok().and_then(unb32) else { continue };
            let Ok(raw) = <[u8; 10]>::try_from(raw.as_slice()) else { continue };
            // masked (current) first, then as written by older versions
            let unmasked = kind.map(|k| {
                let m = hmac(secret, &[b"mask", &[k]]);
                let mut c = raw;
                for (o, x) in c.iter_mut().zip(m) {
                    *o ^= x;
                }
                c
            });
            for c in unmasked.into_iter().chain([raw]) {
                if want.is_some_and(|k| k != c[4]) {
                    continue;
                }
                let owner = [c[0], c[1], c[2], c[3]];
                if ct_eq(&core(secret, owner, c[4])[5..], &c[5..]) {
                    return Some(Reuse { owner, kind: c[4] });
                }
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
    fn one_clients_keys_share_no_visible_run() {
        let m = mint_all(S, [1, 2, 3, 4], "ops_tok_");
        let aws = m.aws_key_id[4..11].to_ascii_lowercase();
        for k in [&m.stripe[10..], &m.github[4..], &m.api_token[8..], &m.admin_password[3..]] {
            assert!(!k.to_ascii_lowercase().contains(&aws), "{k} repeats {aws}");
        }
        // the password prefix differs between installs and is not the old fixed one
        assert_ne!(password_prefix(S), password_prefix(b"another-secret-another-secret-xx"));
        assert!(m.admin_password.starts_with(&password_prefix(S)));
    }

    #[test]
    fn keys_from_older_versions_still_match() {
        let owner = [5, 6, 7, 8];
        let aws = core(S, owner, KIND_AWS);
        let old_aws = format!("AKIA{}", b32(&aws));
        let pw = core(S, owner, KIND_PASSWORD);
        let old_pw = format!("Rk7{}", b32(&pw).to_ascii_lowercase());
        assert_eq!(find(S, &old_aws, "ops_tok_").map(|r| (r.owner, r.kind)), Some((owner, KIND_AWS)));
        assert_eq!(find_kind(S, &format!("pwd={old_pw}"), "ops_tok_", Some(KIND_PASSWORD)).map(|r| r.owner), Some(owner));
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
