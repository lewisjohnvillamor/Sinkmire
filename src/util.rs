//! Everything a crate would normally provide, written out by hand so the
//! binary has no third-party code in it: SHA-256, HMAC, hex/base32/base64,
//! a tiny JSON writer, a small PRNG and RFC 3339 timestamps.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ---------- SHA-256 (FIPS 180-4) ----------
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// SHA-1, only to reproduce ETags that web frameworks compute with it (Express).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 80];
        for t in 0..16 {
            w[t] = u32::from_be_bytes([block[4 * t], block[4 * t + 1], block[4 * t + 2], block[4 * t + 3]]);
        }
        for t in 16..80 {
            w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (t, wt) in w.iter().enumerate() {
            let (f, k) = match t {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wt);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, x) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut s = Sha256::new();
    s.update(data);
    s.finish()
}

/// SHA-256 written to hash in place: no copies of the input, no allocation.
#[derive(Clone)]
pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    fill: usize,
    len: u64,
}

impl Sha256 {
    pub fn new() -> Sha256 {
        Sha256 { h: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19], buf: [0; 64], fill: 0, len: 0 }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len += data.len() as u64;
        if self.fill > 0 {
            let n = (64 - self.fill).min(data.len());
            self.buf[self.fill..self.fill + n].copy_from_slice(&data[..n]);
            self.fill += n;
            data = &data[n..];
            if self.fill < 64 {
                return;
            }
            let block = self.buf;
            compress(&mut self.h, &block);
            self.fill = 0;
        }
        let (blocks, rest) = data.as_chunks::<64>();
        for b in blocks {
            compress(&mut self.h, b);
        }
        self.buf[..rest.len()].copy_from_slice(rest);
        self.fill = rest.len();
    }

    pub fn finish(mut self) -> [u8; 32] {
        let bits = self.len.wrapping_mul(8);
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let zeros = (119 - self.fill) % 64; // bytes of padding so that fill + 1 + zeros ≡ 56 (mod 64)
        pad[1 + zeros..9 + zeros].copy_from_slice(&bits.to_be_bytes());
        let total = 9 + zeros;
        let keep = self.len;
        self.update(&pad[..total]);
        self.len = keep;
        let mut out = [0u8; 32];
        for (i, v) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
        }
        out
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Sha256::new()
    }
}

fn compress(h: &mut [u32; 8], chunk: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
        *x = x.wrapping_add(y);
    }
}

thread_local! {
    /// The HMAC key states after the padded key block, for the last key used
    /// (nearly always the install secret): saves two of the four compressions
    /// of a short HMAC.
    static HMAC_KEY: std::cell::RefCell<Option<(Vec<u8>, Sha256, Sha256)>> = const { std::cell::RefCell::new(None) };
}

/// HMAC-SHA256 over the concatenation of `parts`.
pub fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let (mut inner, mut outer) = HMAC_KEY.with(|c| {
        let mut c = c.borrow_mut();
        if let Some((k, i, o)) = c.as_ref() {
            if k.as_slice() == key {
                return (i.clone(), o.clone());
            }
        }
        let mut k = [0u8; 64];
        if key.len() > 64 {
            k[..32].copy_from_slice(&sha256(key));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let (mut i, mut o) = (Sha256::new(), Sha256::new());
        i.update(&k.map(|b| b ^ 0x36));
        o.update(&k.map(|b| b ^ 0x5c));
        *c = Some((key.to_vec(), i.clone(), o.clone()));
        (i, o)
    });
    for p in parts {
        inner.update(p);
    }
    outer.update(&inner.finish());
    outer.finish()
}

/// Constant-time equality.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ---------- encodings ----------
pub fn hex(b: &[u8]) -> String {
    const H: &[u8] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

const B32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn b32(data: &[u8]) -> String {
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn unb32(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in s.bytes() {
        let v = match c.to_ascii_uppercase() {
            c @ b'A'..=b'Z' => c - b'A',
            c @ b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

pub fn b64(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(A[(n >> 18) as usize & 63] as char);
        out.push(A[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { A[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { A[n as usize & 63] as char } else { '=' });
    }
    out
}

/// CRC-32 (IEEE 802.3), as used in GitHub token checksums.
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

/// Base-62 (0-9 A-Z a-z), left-padded with zeros to `width`.
pub fn base62(mut n: u64, width: usize) -> String {
    const A: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut out = Vec::new();
    while n > 0 {
        out.push(A[(n % 62) as usize]);
        n /= 62;
    }
    while out.len() < width {
        out.push(b'0');
    }
    out.reverse();
    String::from_utf8(out).unwrap()
}

// ---------- randomness ----------
/// OS randomness, for secrets.
pub fn urandom(n: usize) -> Vec<u8> {
    use std::io::Read;
    let mut b = vec![0u8; n];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).expect("cannot read /dev/urandom");
    b
}

/// Small deterministic PRNG (xorshift64*). Used for decoy content and jitter,
/// never for secrets.
pub struct Rng(u64);

impl Rng {
    pub fn seeded(seed: &[u8; 32], salt: u64) -> Rng {
        let mut s = u64::from_le_bytes(seed[..8].try_into().unwrap()) ^ salt.wrapping_mul(0x9E3779B97F4A7C15);
        s ^= u64::from_le_bytes(seed[8..16].try_into().unwrap()).rotate_left(17);
        Rng(if s == 0 { 0x2545F4914F6CDD1D } else { s })
    }
    pub fn jitter() -> Rng {
        let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(1);
        let a = &t as *const u64 as u64; // stack address adds per-thread variation
        Rng((t ^ a.rotate_left(32)) | 1)
    }
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
    /// lo..hi (hi exclusive)
    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        if hi <= lo { lo } else { lo + self.next() % (hi - lo) }
    }
    pub fn chance(&mut self, pct: u64) -> bool {
        self.range(0, 100) < pct
    }
    pub fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.range(0, items.len() as u64) as usize]
    }
    pub fn word(&mut self, n: usize) -> String {
        const A: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        (0..n).map(|_| A[self.range(0, A.len() as u64) as usize] as char).collect()
    }
}

// ---------- time ----------
/// RFC 3339 UTC timestamp, e.g. 2026-12-20T11:53:14Z
pub fn ts() -> String {
    rfc3339(now())
}

pub fn rfc3339(secs: u64) -> String {
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // civil-from-days (Howard Hinnant)
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// HTTP date, e.g. Sun, 20 Dec 2026 11:53:14 GMT
pub fn http_date(secs: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let iso = rfc3339(secs); // YYYY-MM-DDTHH:MM:SSZ
    let month: usize = iso[5..7].parse().unwrap_or(1);
    format!("{}, {} {} {} {} GMT", DAYS[((secs / 86_400) % 7) as usize], &iso[8..10], MONTHS[month - 1], &iso[0..4], &iso[11..19])
}

// ---------- JSON writer ----------
#[derive(Clone, Debug, PartialEq)]
pub enum J {
    Null,
    B(bool),
    N(i64),
    S(String),
    /// already-valid JSON, inserted verbatim
    Raw(String),
    A(Vec<J>),
    O(Vec<(String, J)>),
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    depth: u32,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn eat(&mut self, c: u8) -> bool {
        self.ws();
        if self.b.get(self.i) == Some(&c) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn value(&mut self) -> Option<J> {
        self.ws();
        self.depth += 1;
        if self.depth > 64 {
            return None;
        }
        let v = match *self.b.get(self.i)? {
            b'{' => {
                self.i += 1;
                let mut kv = Vec::new();
                if !self.eat(b'}') {
                    loop {
                        self.ws();
                        let k = self.string()?;
                        if !self.eat(b':') {
                            return None;
                        }
                        kv.push((k, self.value()?));
                        if self.eat(b',') {
                            continue;
                        }
                        if self.eat(b'}') {
                            break;
                        }
                        return None;
                    }
                }
                J::O(kv)
            }
            b'[' => {
                self.i += 1;
                let mut a = Vec::new();
                if !self.eat(b']') {
                    loop {
                        a.push(self.value()?);
                        if self.eat(b',') {
                            continue;
                        }
                        if self.eat(b']') {
                            break;
                        }
                        return None;
                    }
                }
                J::A(a)
            }
            b'"' => J::S(self.string()?),
            b't' if self.b[self.i..].starts_with(b"true") => {
                self.i += 4;
                J::B(true)
            }
            b'f' if self.b[self.i..].starts_with(b"false") => {
                self.i += 5;
                J::B(false)
            }
            b'n' if self.b[self.i..].starts_with(b"null") => {
                self.i += 4;
                J::Null
            }
            b'-' | b'0'..=b'9' => {
                let start = self.i;
                while self.i < self.b.len() && matches!(self.b[self.i], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') {
                    self.i += 1;
                }
                let t = std::str::from_utf8(&self.b[start..self.i]).ok()?;
                match t.parse::<i64>() {
                    Ok(n) => J::N(n),
                    Err(_) => {
                        t.parse::<f64>().ok()?;
                        J::Raw(t.to_string())
                    }
                }
            }
            _ => return None,
        };
        self.depth -= 1;
        Some(v)
    }
    fn string(&mut self) -> Option<String> {
        if self.b.get(self.i) != Some(&b'"') {
            return None;
        }
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let c = *self.b.get(self.i)?;
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = *self.b.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'u' => {
                            let h = std::str::from_utf8(self.b.get(self.i..self.i + 4)?).ok()?;
                            self.i += 4;
                            let cp = u32::from_str_radix(h, 16).ok()?;
                            let ch = char::from_u32(cp).unwrap_or('\u{fffd}');
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        other => out.push(other),
                    }
                }
                _ => out.push(c),
            }
        }
        String::from_utf8(out).ok()
    }
}

macro_rules! jfrom {
    ($($t:ty => $e:expr),*) => { $(impl From<$t> for J { fn from(v: $t) -> J { let f: fn($t) -> J = $e; f(v) } })* };
}
jfrom!(&str => |v| J::S(v.to_string()), String => J::S, &String => |v| J::S(v.clone()), bool => J::B,
       i64 => J::N, u64 => |v| J::N(v as i64), u32 => |v| J::N(v as i64), usize => |v| J::N(v as i64), Vec<J> => J::A);

#[macro_export]
macro_rules! obj {
    ($($k:expr => $v:expr),* $(,)?) => { $crate::util::J::O(vec![$(($k.to_string(), $crate::util::J::from($v))),*]) };
}
#[macro_export]
macro_rules! arr {
    ($($v:expr),* $(,)?) => { $crate::util::J::A(vec![$($crate::util::J::from($v)),*]) };
}

pub fn json_esc(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

impl J {
    /// Parse JSON (numbers that aren't integers are kept as written). Depth and
    /// size are bounded; anything malformed is None.
    pub fn parse(src: &str) -> Option<J> {
        if src.len() > 1024 * 1024 {
            return None;
        }
        let mut p = Parser { b: src.as_bytes(), i: 0, depth: 0 };
        let v = p.value()?;
        p.ws();
        (p.i == p.b.len()).then_some(v)
    }

    pub fn get(&self, key: &str) -> Option<&J> {
        match self {
            J::O(kv) => kv.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Set (or add) a key of an object.
    pub fn set(&mut self, key: &str, v: J) {
        if let J::O(kv) = self {
            match kv.iter_mut().find(|(k, _)| k == key) {
                Some(slot) => slot.1 = v,
                None => kv.push((key.to_string(), v)),
            }
        }
    }

    /// The value as text: strings as they are, numbers in decimal.
    pub fn text(&self) -> Option<String> {
        match self {
            J::S(s) => Some(s.clone()),
            J::N(n) => Some(n.to_string()),
            J::Raw(r) => Some(r.clone()),
            _ => None,
        }
    }

    pub fn dump(&self) -> String {
        let mut s = String::new();
        self.write(&mut s, None, 0);
        s
    }
    pub fn pretty(&self) -> String {
        let mut s = String::new();
        self.write(&mut s, Some(2), 0);
        s
    }
    fn write(&self, out: &mut String, indent: Option<usize>, depth: usize) {
        let nl = |out: &mut String, d: usize| {
            if let Some(n) = indent {
                out.push('\n');
                out.push_str(&" ".repeat(n * d));
            }
        };
        match self {
            J::Null => out.push_str("null"),
            J::B(b) => out.push_str(if *b { "true" } else { "false" }),
            J::N(n) => out.push_str(&n.to_string()),
            J::S(s) => json_esc(s, out),
            J::Raw(r) => out.push_str(r),
            J::A(v) => {
                out.push('[');
                for (i, x) in v.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    nl(out, depth + 1);
                    x.write(out, indent, depth + 1);
                }
                if !v.is_empty() {
                    nl(out, depth);
                }
                out.push(']');
            }
            J::O(v) => {
                out.push('{');
                for (i, (k, x)) in v.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    nl(out, depth + 1);
                    json_esc(k, out);
                    out.push(':');
                    if indent.is_some() {
                        out.push(' ');
                    }
                    x.write(out, indent, depth + 1);
                }
                if !v.is_empty() {
                    nl(out, depth);
                }
                out.push('}');
            }
        }
    }
}

/// Pull one top-level-ish field out of a JSON text without a parser: returns
/// the raw value (strings keep their quotes). Good enough for reading the
/// `id`/`method` of a JSON-RPC call sent to a decoy.
pub fn json_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\"");
    let mut from = 0;
    while let Some(p) = text[from..].find(&pat) {
        let after = from + p + pat.len();
        let rest = text[after..].trim_start();
        if let Some(v) = rest.strip_prefix(':') {
            let v = v.trim_start();
            let end = if v.starts_with('"') {
                let b = v.as_bytes();
                let mut i = 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                (i + 1).min(v.len())
            } else {
                v.find(|c: char| c == ',' || c == '}' || c == ']' || c.is_whitespace()).unwrap_or(v.len())
            };
            return v.get(..end);
        }
        from = after;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sha256_matches_one_shot_at_every_boundary() {
        // reference: the straightforward padded-copy version this replaced
        fn reference(data: &[u8]) -> [u8; 32] {
            let mut msg = data.to_vec();
            msg.push(0x80);
            while msg.len() % 64 != 56 {
                msg.push(0);
            }
            msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
            let mut h = Sha256::new().h;
            for c in msg.chunks(64) {
                compress(&mut h, c.try_into().unwrap());
            }
            let mut out = [0u8; 32];
            for (i, v) in h.iter().enumerate() {
                out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
            }
            out
        }
        let data: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
        for n in 0..300 {
            assert_eq!(sha256(&data[..n]), reference(&data[..n]), "length {n}");
            // fed in uneven pieces
            let mut s = Sha256::new();
            for piece in data[..n].chunks(1 + n % 13) {
                s.update(piece);
            }
            assert_eq!(s.finish(), reference(&data[..n]), "pieces, length {n}");
        }
        // the cached key state must not leak between keys
        let a = hmac(b"key-one", &[b"x"]);
        let b = hmac(b"key-two", &[b"x"]);
        assert_ne!(a, b);
        assert_eq!(hmac(b"key-one", &[b"x"]), a);
    }

    #[test]
    fn json_parser_survives_garbage() {
        let mut r = Rng::jitter();
        let pieces = ["{", "}", "[", "]", "\"", "\\", ":", ",", "1", "-", "e", "true", "nul", "\\u12", "a", " ", "\u{e9}"];
        for _ in 0..20_000 {
            let n = r.range(0, 40) as usize;
            let s: String = (0..n).map(|_| pieces[r.range(0, pieces.len() as u64) as usize]).collect();
            if let Some(j) = J::parse(&s) {
                assert!(J::parse(&j.dump()).is_some(), "{s}");
            }
        }
    }

    #[test]
    fn json_round_trip() {
        let src = r#"{"id": 42, "name": "Mug \"big\"", "tags": ["a", "b"], "price": 9.5, "ok": true, "none": null, "u": "\u00e9"}"#;
        let j = J::parse(src).unwrap();
        assert_eq!(j.get("id"), Some(&J::N(42)));
        assert_eq!(j.get("u").and_then(J::text).as_deref(), Some("é"));
        assert_eq!(J::parse(&j.dump()).unwrap().dump(), j.dump());
        assert!(J::parse("{\"a\":}").is_none());
        assert!(J::parse(&"[".repeat(100)).is_none());
        assert!(J::parse("[1,2] x").is_none());
    }

    #[test]
    fn sha_vectors() {
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        // multi-block (1,000 x 'a'), value from Python hashlib
        assert_eq!(hex(&sha256(&[b'a'; 1000])), "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3");
    }
    #[test]
    fn hmac_rfc4231() {
        assert_eq!(hex(&hmac(b"Jefe", &[b"what do ya want ", b"for nothing?"])), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assert_eq!(hex(&hmac(&[0x0b; 20], &[b"Hi There"])), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        // key longer than the block size (RFC 4231 case 6)
        assert_eq!(hex(&hmac(&[0xaa; 131], &[b"Test Using Larger Than Block-Size Key - Hash Key First"])), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    }
    #[test]
    fn encodings() {
        let d = [1u8, 2, 3, 4, 5, 250, 251, 252, 253, 254];
        assert_eq!(b32(&d).len(), 16);
        assert_eq!(unb32(&b32(&d)).unwrap(), d);
        assert_eq!(b32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(b64(b"foobar"), "Zm9vYmFy");
        assert_eq!(b64(b"fo"), "Zm8=");
        assert_eq!(hex(&d), "0102030405fafbfcfdfe");
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(base62(0, 6), "000000");
        assert_eq!(base62(61, 1), "z");
        assert_eq!(base62(62 * 62 + 1, 6), "000101");
        assert_eq!(http_date(1_797_767_594), "Sun, 20 Dec 2026 11:53:14 GMT");
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    }
    #[test]
    fn time_and_json() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_797_767_594), "2026-12-20T11:53:14Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        let j = obj! { "a" => 1u64, "b" => "x\"y\n", "c" => arr![true, "z"] };
        assert_eq!(j.dump(), r#"{"a":1,"b":"x\"y\n","c":[true,"z"]}"#);
        assert_eq!(json_field(r#"{"jsonrpc":"2.0","id": 7,"method":"tools/list"}"#, "id"), Some("7"));
        assert_eq!(json_field(r#"{"params":{"name":"get_secret"}}"#, "name"), Some("\"get_secret\""));
    }
}
