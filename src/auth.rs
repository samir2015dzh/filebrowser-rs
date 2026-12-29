use crate::error::{Result, bad, err};
use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::http::{HeaderMap, StatusCode, header};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

pub const SESSION_DAYS: i64 = 30;
pub const COOKIE: &str = "fbrs";
pub const MIN_PASSWORD: usize = 8;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    getrandom::fill(&mut b).expect("system random source");
    b
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// 128 random bits, hex.
pub fn random_token() -> String {
    hex(&random_bytes::<16>())
}

pub fn sha256(s: &str) -> String {
    hex(&Sha256::digest(s.as_bytes()))
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn argon() -> Argon2<'static> {
    // OWASP's minimum: 19 MiB, 2 passes. The memory is only held while a password is checked.
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(19 * 1024, 2, 1, None).expect("valid parameters"))
}

/// One hash at a time, so parallel requests cannot multiply the 19 MiB.
static ONE: Mutex<()> = Mutex::new(());

pub fn hash(password: &str) -> Result<String> {
    if password.chars().count() < MIN_PASSWORD {
        return bad(format!("密码至少 {MIN_PASSWORD} 位"));
    }
    let _one = ONE.lock();
    Ok(argon().hash_password(password.as_bytes()).expect("hash password").to_string())
}

/// `None` still does the work, so timing does not reveal whether an account exists.
pub fn verify(password: &str, hash: Option<&str>) -> bool {
    static DUMMY: LazyLock<String> = LazyLock::new(|| self::hash("no such user").expect("long enough"));
    let known = hash.is_some();
    let hash = hash.unwrap_or_else(|| &DUMMY);
    let _one = ONE.lock();
    PasswordHash::new(hash).is_ok_and(|h| argon().verify_password(password.as_bytes(), &h).is_ok()) && known
}

/// Cookie value proving that a share's password was entered. Changing the password voids it.
pub fn share_proof(secret: &str, token: &str, hash: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("any key length works");
    mac.update(format!("{token}\n{hash}").as_bytes());
    hex(&mac.finalize().into_bytes())
}

pub fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|c| {
        let (k, v) = c.trim().split_once('=')?;
        (k == name).then(|| v.to_owned())
    })
}

/// `max_age` of 0 deletes the cookie.
pub fn set_cookie(headers: &HeaderMap, name: &str, value: &str, max_age: i64) -> String {
    let https = headers.get("x-forwarded-proto").is_some_and(|v| v == "https");
    format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{}", if https { "; Secure" } else { "" })
}

/// Slows down guessing: after 5 failures a key is locked for a while.
#[derive(Default)]
pub struct Throttle(Mutex<HashMap<String, (u32, Instant)>>);

const TRIES: u32 = 5;
pub const PASSWORD_LOCK: Duration = Duration::from_secs(60);
/// Codes are short, so guessing them has to be slower.
pub const CODE_LOCK: Duration = Duration::from_secs(15 * 60);

impl Throttle {
    /// Counts an attempt before the secret is checked, so parallel guesses cannot slip through.
    pub fn attempt(&self, key: &str, lock: Duration) -> Result<()> {
        let mut m = self.0.lock().unwrap();
        if m.len() > 1000 {
            m.retain(|_, (_, t)| t.elapsed() < CODE_LOCK);
        }
        let e = m.entry(key.into()).or_insert((0, Instant::now()));
        if e.1.elapsed() >= lock {
            *e = (0, Instant::now());
        }
        if e.0 >= TRIES {
            return err(StatusCode::TOO_MANY_REQUESTS, format!("尝试次数过多，请 {} 分钟后再试", lock.as_secs() / 60));
        }
        *e = (e.0 + 1, Instant::now());
        Ok(())
    }

    pub fn clear(&self, key: &str) {
        self.0.lock().unwrap().remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords() {
        let h = hash("correct horse").unwrap();
        assert!(verify("correct horse", Some(&h)));
        assert!(!verify("wrong", Some(&h)));
        assert!(!verify("no such user", None));
        assert!(hash("short").is_err());
    }

    #[test]
    fn throttle_locks_and_clears() {
        let t = Throttle::default();
        (0..TRIES).for_each(|_| t.attempt("a", PASSWORD_LOCK).unwrap());
        assert!(t.attempt("a", PASSWORD_LOCK).is_err());
        assert!(t.attempt("b", PASSWORD_LOCK).is_ok());
        t.clear("a");
        assert!(t.attempt("a", PASSWORD_LOCK).is_ok());
    }
}
