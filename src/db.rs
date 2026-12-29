use crate::auth::now;
use crate::error::Result;
use rusqlite::{Connection, OptionalExtension, Params, Row, params};
use serde::Serialize;
use std::path::Path;
use std::sync::Mutex;

pub struct Db(Mutex<Connection>);

#[derive(Serialize, Clone)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub admin: bool,
    /// Whether two-step verification is on.
    pub totp: bool,
}

#[derive(Serialize, Clone)]
pub struct Share {
    pub token: String,
    pub path: String,
    #[serde(skip)]
    pub hash: Option<String>,
    pub has_password: bool,
    pub expires: Option<i64>,
    pub upload: bool,
    pub created: i64,
}

#[derive(Serialize)]
pub struct Ban {
    pub ip: String,
    pub created: i64,
    pub until: i64,
}

const USER: &str = "SELECT u.id, u.name, u.admin, u.totp IS NOT NULL, u.hash FROM users u";
fn user(r: &Row) -> rusqlite::Result<User> {
    Ok(User { id: r.get(0)?, name: r.get(1)?, admin: r.get(2)?, totp: r.get(3)? })
}

const SHARE: &str = "SELECT token, path, hash, expires, upload, created FROM shares";
fn share(r: &Row) -> rusqlite::Result<Share> {
    let hash: Option<String> = r.get(2)?;
    let has_password = hash.is_some();
    Ok(Share { token: r.get(0)?, path: r.get(1)?, hash, has_password, expires: r.get(3)?, upload: r.get(4)?, created: r.get(5)? })
}

/// Matches user ?1 unless that is the only admin.
const NOT_LAST_ADMIN: &str = "id = ?1 AND NOT (admin AND (SELECT count(*) FROM users WHERE admin) = 1)";

impl Db {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let c = Connection::open(path)?;
        c.busy_timeout(std::time::Duration::from_secs(5))?;
        c.execute_batch(
            "PRAGMA cache_size = -256; PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS users(
               id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, hash TEXT NOT NULL, admin INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS sessions(
               token TEXT PRIMARY KEY, user INTEGER NOT NULL REFERENCES users ON DELETE CASCADE, expires INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS shares(
               token TEXT PRIMARY KEY, path TEXT NOT NULL, hash TEXT, expires INTEGER,
               upload INTEGER NOT NULL, created INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS bans(ip TEXT PRIMARY KEY, created INTEGER NOT NULL, until INTEGER NOT NULL);",
        )?;
        // Added after 0.1.0. `totp_step` is the last step a code was accepted for, so that none works twice.
        for (name, kind) in [("totp", "TEXT"), ("totp_step", "INTEGER NOT NULL DEFAULT 0")] {
            if !c.prepare("SELECT 1 FROM pragma_table_info('users') WHERE name = ?1")?.exists([name])? {
                c.execute_batch(&format!("ALTER TABLE users ADD COLUMN {name} {kind}"))?;
            }
        }
        Ok(Self(Mutex::new(c)))
    }

    /// Runs one statement and returns how many rows it changed.
    fn run(&self, sql: &str, p: impl Params) -> Result<usize> {
        Ok(self.0.lock().unwrap().prepare_cached(sql)?.execute(p)?)
    }

    fn one<T>(&self, sql: &str, p: impl Params, f: fn(&Row) -> rusqlite::Result<T>) -> Result<Option<T>> {
        Ok(self.0.lock().unwrap().prepare_cached(sql)?.query_row(p, f).optional()?)
    }

    fn all<T>(&self, sql: &str, p: impl Params, f: fn(&Row) -> rusqlite::Result<T>) -> Result<Vec<T>> {
        Ok(self.0.lock().unwrap().prepare_cached(sql)?.query_map(p, f)?.collect::<rusqlite::Result<_>>()?)
    }

    /// Server secret, created on first use.
    pub fn secret(&self) -> Result<String> {
        self.run("INSERT OR IGNORE INTO meta VALUES('secret', ?1)", [crate::auth::hex(&crate::auth::random_bytes::<32>())])?;
        Ok(self.one("SELECT value FROM meta WHERE key = 'secret'", [], |r| r.get(0))?.unwrap_or_default())
    }

    pub fn users(&self) -> Result<Vec<User>> {
        self.all(&format!("{USER} ORDER BY name"), [], user)
    }

    /// False if the name is taken.
    pub fn add_user(&self, name: &str, hash: &str, admin: bool) -> Result<bool> {
        Ok(self.run("INSERT OR IGNORE INTO users(name, hash, admin) VALUES(?1, ?2, ?3)", params![name, hash, admin])? > 0)
    }

    /// False if this is the last admin.
    pub fn delete_user(&self, id: i64) -> Result<bool> {
        Ok(self.run(&format!("DELETE FROM users WHERE {NOT_LAST_ADMIN}"), [id])? > 0)
    }

    /// False if this would leave no admin.
    pub fn set_admin(&self, id: i64, admin: bool) -> Result<bool> {
        Ok(self.run(&format!("UPDATE users SET admin = ?2 WHERE {NOT_LAST_ADMIN} OR id = ?1 AND ?2"), params![id, admin])? > 0)
    }

    /// False if the name is taken.
    pub fn rename_user(&self, id: i64, name: &str) -> Result<bool> {
        Ok(self.run("UPDATE OR IGNORE users SET name = ?2 WHERE id = ?1", params![id, name])? > 0)
    }

    /// A user and their password hash.
    pub fn credentials(&self, name: &str) -> Result<Option<(User, String)>> {
        self.one(&format!("{USER} WHERE u.name = ?1"), [name], |r| Ok((user(r)?, r.get(4)?)))
    }

    pub fn totp(&self, id: i64) -> Result<Option<String>> {
        Ok(self.one("SELECT totp FROM users WHERE id = ?1", [id], |r| r.get(0))?.flatten())
    }

    /// Turns two-step verification on or off, and signs the user out everywhere except in session `keep`.
    pub fn set_totp(&self, id: i64, secret: Option<&str>, step: i64, keep: &str) -> Result<()> {
        self.run("UPDATE users SET totp = ?2, totp_step = ?3 WHERE id = ?1", params![id, secret, step])?;
        self.run("DELETE FROM sessions WHERE user = ?1 AND token <> ?2", params![id, keep])?;
        Ok(())
    }

    /// False if a code for this step or a later one was already used.
    pub fn use_totp(&self, id: i64, step: i64) -> Result<bool> {
        Ok(self.run("UPDATE users SET totp_step = ?2 WHERE id = ?1 AND totp_step < ?2", [id, step])? > 0)
    }

    /// Also signs the user out everywhere. False if there is no such user.
    pub fn set_password(&self, name: &str, hash: &str) -> Result<bool> {
        let known = self.run("UPDATE users SET hash = ?2 WHERE name = ?1", [name, hash])? > 0;
        self.run("DELETE FROM sessions WHERE user = (SELECT id FROM users WHERE name = ?1)", [name])?;
        Ok(known)
    }

    pub fn add_session(&self, token_hash: &str, user: i64, expires: i64) -> Result<()> {
        self.run("DELETE FROM sessions WHERE expires < ?1", [now()])?;
        self.run("INSERT INTO sessions VALUES(?1, ?2, ?3)", params![token_hash, user, expires]).map(drop)
    }

    pub fn session(&self, token_hash: &str) -> Result<Option<User>> {
        self.one(
            &format!("{USER} JOIN sessions s ON u.id = s.user WHERE s.token = ?1 AND s.expires > ?2"),
            params![token_hash, now()],
            user,
        )
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<()> {
        self.run("DELETE FROM sessions WHERE token = ?1", [token_hash]).map(drop)
    }

    pub fn ban(&self, ip: &str, until: i64) -> Result<()> {
        self.run("DELETE FROM bans WHERE until <= ?1", [now()])?;
        self.run("INSERT OR REPLACE INTO bans VALUES(?1, ?2, ?3)", params![ip, now(), until]).map(drop)
    }

    /// When the ban on `ip` ends, if there is one.
    pub fn banned(&self, ip: &str) -> Result<Option<i64>> {
        self.one("SELECT until FROM bans WHERE ip = ?1 AND until > ?2", params![ip, now()], |r| r.get(0))
    }

    pub fn bans(&self) -> Result<Vec<Ban>> {
        let sql = "SELECT ip, created, until FROM bans WHERE until > ?1 ORDER BY created DESC LIMIT 500";
        self.all(sql, [now()], |r| Ok(Ban { ip: r.get(0)?, created: r.get(1)?, until: r.get(2)? }))
    }

    /// Lifts one ban, or all. Returns how many there were.
    pub fn unban(&self, ip: Option<&str>) -> Result<usize> {
        self.run("DELETE FROM bans WHERE ?1 IS NULL OR ip = ?1", [ip])
    }

    pub fn shares(&self) -> Result<Vec<Share>> {
        self.all(&format!("{SHARE} ORDER BY created DESC"), [], share)
    }

    /// A share that has not expired.
    pub fn share(&self, token: &str) -> Result<Option<Share>> {
        self.one(&format!("{SHARE} WHERE token = ?1 AND (expires IS NULL OR expires > ?2)"), params![token, now()], share)
    }

    pub fn add_share(&self, s: &Share) -> Result<()> {
        let sql = "INSERT INTO shares(token, path, hash, expires, upload, created) VALUES(?1, ?2, ?3, ?4, ?5, ?6)";
        self.run(sql, params![s.token, s.path, s.hash, s.expires, s.upload, s.created]).map(drop)
    }

    pub fn delete_share(&self, token: &str) -> Result<()> {
        self.run("DELETE FROM shares WHERE token = ?1", [token]).map(drop)
    }

    /// Shares follow a renamed or moved item, including shares of things inside it.
    pub fn move_shares(&self, from: &str, to: &str) -> Result<()> {
        let sql =
            "UPDATE shares SET path = ?2 || substr(path, length(?1) + 1) WHERE path = ?1 OR substr(path, 1, length(?1) + 1) = ?1 || '/'";
        self.run(sql, [from, to]).map(drop)
    }

    /// Shares of a deleted item go too; a later file at the same path must not become public.
    pub fn delete_shares_under(&self, path: &str) -> Result<()> {
        self.run("DELETE FROM shares WHERE path = ?1 OR substr(path, 1, length(?1) + 1) = ?1 || '/'", [path]).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_follow_moves_and_deletes() {
        let d = Db::open(Path::new(":memory:")).unwrap();
        for (t, p) in [("1", "/剧/a"), ("2", "/剧/a/b"), ("3", "/剧/ab")] {
            let s = Share { token: t.into(), path: p.into(), hash: None, has_password: false, expires: None, upload: false, created: 0 };
            d.add_share(&s).unwrap();
        }
        d.move_shares("/剧/a", "/新").unwrap();
        let path = |t: &str| d.share(t).unwrap().map(|s| s.path);
        assert_eq!((path("1").unwrap(), path("2").unwrap(), path("3").unwrap()), ("/新".into(), "/新/b".into(), "/剧/ab".into()));
        d.delete_shares_under("/新").unwrap();
        assert_eq!(d.shares().unwrap().len(), 1);
    }

    #[test]
    fn sessions_end_with_password_change_and_user() {
        let d = Db::open(Path::new(":memory:")).unwrap();
        assert!(d.add_user("a", "h", true).unwrap());
        assert!(!d.add_user("a", "h", true).unwrap());
        let id = d.users().unwrap()[0].id;
        d.add_session("s", id, now() + 9).unwrap();
        assert!(d.session("s").unwrap().is_some());
        d.set_password("a", "x").unwrap();
        assert!(d.session("s").unwrap().is_none());
        d.add_session("old", id, now() - 1).unwrap();
        assert!(d.session("old").unwrap().is_none());
        d.add_session("s2", id, now() + 9).unwrap();
        assert!(!d.delete_user(id).unwrap() && !d.set_admin(id, false).unwrap());
        d.add_user("b", "h", true).unwrap();
        assert!(d.delete_user(id).unwrap());
        assert!(d.session("s2").unwrap().is_none());
    }

    #[test]
    fn bans_expire_and_lift() {
        let d = Db::open(Path::new(":memory:")).unwrap();
        d.ban("1.1.1.1", now() + 9).unwrap();
        d.ban("2.2.2.2", now() + 9).unwrap();
        d.ban("3.3.3.3", now() - 1).unwrap();
        assert!(d.banned("1.1.1.1").unwrap().is_some() && d.banned("3.3.3.3").unwrap().is_none());
        assert_eq!(d.unban(Some("1.1.1.1")).unwrap(), 1);
        assert!(d.banned("1.1.1.1").unwrap().is_none());
        assert_eq!(d.bans().unwrap().len(), 1);
        d.unban(None).unwrap();
        assert!(d.bans().unwrap().is_empty());
    }

    #[test]
    fn upgrades_and_totp() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("app.db");
        // The 0.1.0 table.
        let old = "CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, hash TEXT NOT NULL, admin INTEGER NOT NULL);
                   INSERT INTO users VALUES(1, 'admin', 'h', 1); PRAGMA user_version = 1;";
        Connection::open(&p).unwrap().execute_batch(old).unwrap();
        drop(Db::open(&p).unwrap());
        let d = Db::open(&p).unwrap();
        assert!(!d.users().unwrap()[0].totp);
        d.add_session("here", 1, now() + 9).unwrap();
        d.add_session("there", 1, now() + 9).unwrap();
        d.set_totp(1, Some("S"), 5, "here").unwrap();
        assert!(d.session("here").unwrap().unwrap().totp);
        assert!(d.session("there").unwrap().is_none());
        assert!(!d.use_totp(1, 5).unwrap() && d.use_totp(1, 6).unwrap() && !d.use_totp(1, 6).unwrap());
        d.add_user("b", "h", false).unwrap();
        assert!(!d.rename_user(1, "b").unwrap() && d.rename_user(1, "我").unwrap());
    }
}
