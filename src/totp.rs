//! Two-step verification codes (RFC 6238: SHA-1, 6 digits, 30 seconds), as every authenticator app expects.
use crate::auth::{random_bytes, same};
use hmac::{Hmac, KeyInit, Mac};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use qrcodegen::{QrCode, QrCodeEcc};
use sha1::Sha1;

const STEP: i64 = 30;
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// 160 random bits in base32.
pub fn new_secret() -> String {
    random_bytes::<32>().iter().map(|b| ALPHABET[(b % 32) as usize] as char).collect()
}

/// `None` unless this is a secret that `new_secret` could have made.
fn decode(secret: &str) -> Option<Vec<u8>> {
    if secret.len() != 32 {
        return None;
    }
    let (mut out, mut acc, mut bits) = (Vec::with_capacity(20), 0u32, 0);
    for c in secret.bytes() {
        acc = acc << 5 | ALPHABET.iter().position(|a| *a == c)? as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn code_at(key: &[u8], step: i64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("any key length works");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[19] & 15) as usize;
    let n = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    format!("{:06}", n % 1_000_000)
}

/// The time step that `code` belongs to. Clocks may be off by one step either way.
pub fn check(secret: &str, code: &str, now: i64) -> Option<i64> {
    let key = decode(secret)?;
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let step = now / STEP;
    (step - 1..=step + 1).find(|s| same(&code_at(&key, *s), &code))
}

pub fn uri(user: &str, secret: &str) -> String {
    format!("otpauth://totp/filebrowser-rs:{}?secret={secret}&issuer=filebrowser-rs", utf8_percent_encode(user, NON_ALPHANUMERIC))
}

/// Side length and SVG path of a QR code, including the quiet border that scanners need.
pub fn qr(text: &str) -> Option<(i32, String)> {
    const BORDER: i32 = 4;
    let q = QrCode::encode_text(text, QrCodeEcc::Medium).ok()?;
    let mut path = String::new();
    for y in 0..q.size() {
        for x in (0..q.size()).filter(|x| q.get_module(*x, y)) {
            path += &format!("M{} {}h1v1h-1z", x + BORDER, y + BORDER);
        }
    }
    Some((q.size() + 2 * BORDER, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_rfc_6238() {
        // The RFC's test key, "12345678901234567890"; it lists 8 digits, of which these are the last 6.
        let s = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(decode(s).unwrap(), b"12345678901234567890");
        for (t, code) in [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")] {
            assert_eq!(check(s, code, t), Some(t / 30), "{t}");
        }
        assert_eq!(check(s, "287 082", 59 + 30), Some(1));
        assert_eq!(check(s, "287082", 59 + 60), None);
        for bad in ["", "28708", "2870820", "abcdef"] {
            assert_eq!(check(s, bad, 59), None);
        }
    }

    #[test]
    fn secrets() {
        let s = new_secret();
        assert_eq!(decode(&s).unwrap().len(), 20);
        assert_ne!(s, new_secret());
        assert!(decode("short").is_none() && decode(&s.to_lowercase().replace(char::is_numeric, "a")).is_none());
        assert!(qr(&uri(&"用户".repeat(10), &s)).is_some());
    }
}
