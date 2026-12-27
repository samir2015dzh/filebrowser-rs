use crate::auth::now;
use crate::error::Result;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

pub struct Db(Mutex<Connection>);

#[derive(Serialize, Clone, Debug)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub admin: bool,
    /// Whether two-step verification is on.
    pub totp: bool,
}

#[derive(Serialize, Clone, Debug)]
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

fn share(r: &Row) -> rusqlite::Result<Share> {
    let hash: Option<String> = r.get(2)?;
    Ok(Share {
        token: r.get(0)?,
        path: r.get(1)?,
        has_password: hash.is_some(),
        hash,
        expires: r.get(3)?,
        upload: r.get(4)?,
        created: r.get(5)?,
    })
}

fn user(r: &Row) -> rusqlite::Result<User> {
    Ok(User { id: r.get(0)?, name: r.get(1)?, admin: r.get(2)?, totp: r.get(3)? })
}

fn last_admin(c: &Connection, id: i64) -> rusqlite::Result<bool> {
    let sql = "SELECT admin AND (SELECT count(*) FROM users WHERE admin) = 1 FROM users WHERE id = ?1";
    Ok(c.query_row(sql, [id], |r| r.get(0)).optional()?.unwrap_or(false))
}

const SHARE: &str = "SELECT token, path, hash, expires, upload, created FROM shares";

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
            let known: bool = c.query_row("SELECT count(*) > 0 FROM pragma_table_info('users') WHERE name = ?1", [name], |r| r.get(0))?;
            if !known {
                c.execute_batch(&format!("ALTER TABLE users ADD COLUMN {name} {kind}"))?;
            }
        }
        Ok(Self(Mutex::new(c)))
    }

    fn c(&self) -> MutexGuard<'_, Connection> {
        self.0.lock().unwrap()
    }

    /// Server secret, created on first use.
    pub fn secret(&self) -> Result<String> {
        let c = self.c();
        let fresh = crate::auth::hex(&crate::auth::random_bytes::<32>());
        c.execute("INSERT OR IGNORE INTO meta VALUES('secret', ?1)", [fresh])?;
        Ok(c.query_row("SELECT value FROM meta WHERE key = 'secret'", [], |r| r.get(0))?)
    }

    pub fn users(&self) -> Result<Vec<User>> {
        let c = self.c();
        let mut q = c.prepare("SELECT id, name, admin, totp IS NOT NULL FROM users ORDER BY name")?;
        Ok(q.query_map([], user)?.collect::<rusqlite::Result<_>>()?)
    }

    /// False if the name is taken.
    pub fn add_user(&self, name: &str, hash: &str, admin: bool) -> Result<bool> {
        Ok(self.c().execute("INSERT OR IGNORE INTO users(name, hash, admin) VALUES(?1, ?2, ?3)", params![name, hash, admin])? > 0)
    }

    /// False if this is the last admin.
    pub fn delete_user(&self, id: i64) -> Result<bool> {
        let c = self.c();
        let last = last_admin(&c, id)?;
        if !last {
            c.execute("DELETE FROM users WHERE id = ?1", [id])?;
        }
        Ok(!last)
    }

    /// False if this would leave no admin.
    pub fn set_admin(&self, id: i64, admin: bool) -> Result<bool> {
        let c = self.c();
        let last = !admin && last_admin(&c, id)?;
        if !last {
            c.execute("UPDATE users SET admin = ?2 WHERE id = ?1", params![id, admin])?;
        }
        Ok(!last)
    }

    /// False if the name is taken.
    pub fn rename_user(&self, id: i64, name: &str) -> Result<bool> {
        Ok(self.c().execute("UPDATE OR IGNORE users SET name = ?2 WHERE id = ?1", params![id, name])? > 0)
    }

    pub fn credentials(&self, name: &str) -> Result<Option<(User, String)>> {
        let sql = "SELECT id, name, admin, totp IS NOT NULL, hash FROM users WHERE name = ?1";
        Ok(self.c().query_row(sql, [name], |r| Ok((user(r)?, r.get(4)?))).optional()?)
    }

    pub fn totp(&self, id: i64) -> Result<Option<String>> {
        Ok(self.c().query_row("SELECT totp FROM users WHERE id = ?1", [id], |r| r.get(0)).optional()?.flatten())
    }

    /// Turns two-step verification on or off, and signs the user out everywhere except in session `keep`.
    pub fn set_totp(&self, id: i64, secret: Option<&str>, step: i64, keep: &str) -> Result<()> {
        let c = self.c();
        c.execute("UPDATE users SET totp = ?2, totp_step = ?3 WHERE id = ?1", params![id, secret, step])?;
        c.execute("DELETE FROM sessions WHERE user = ?1 AND token <> ?2", params![id, keep])?;
        Ok(())
    }

    /// False if a code for this step or a later one was already used.
    pub fn use_totp(&self, id: i64, step: i64) -> Result<bool> {
        Ok(self.c().execute("UPDATE users SET totp_step = ?2 WHERE id = ?1 AND totp_step < ?2", [id, step])? > 0)
    }

    /// Also signs the user out everywhere. False if there is no such user.
    pub fn set_password(&self, name: &str, hash: &str) -> Result<bool> {
        let c = self.c();
        c.execute("DELETE FROM sessions WHERE user = (SELECT id FROM users WHERE name = ?1)", [name])?;
        Ok(c.execute("UPDATE users SET hash = ?2 WHERE name = ?1", [name, hash])? > 0)
    }

    pub fn add_session(&self, token_hash: &str, user: i64, expires: i64) -> Result<()> {
        let c = self.c();
        c.execute("DELETE FROM sessions WHERE expires < ?1", [now()])?;
        c.execute("INSERT INTO sessions VALUES(?1, ?2, ?3)", params![token_hash, user, expires])?;
        Ok(())
    }

    pub fn session(&self, token_hash: &str) -> Result<Option<User>> {
        let sql = "SELECT u.id, u.name, u.admin, u.totp IS NOT NULL FROM sessions s JOIN users u ON u.id = s.user
                   WHERE s.token = ?1 AND s.expires > ?2";
        Ok(self.c().query_row(sql, params![token_hash, now()], user).optional()?)
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<()> {
        self.c().execute("DELETE FROM sessions WHERE token = ?1", [token_hash])?;
        Ok(())
    }

    pub fn ban(&self, ip: &str, until: i64) -> Result<()> {
        let c = self.c();
        c.execute("DELETE FROM bans WHERE until <= ?1", [now()])?;
        c.execute("INSERT OR REPLACE INTO bans VALUES(?1, ?2, ?3)", params![ip, now(), until])?;
        Ok(())
    }

    /// When the ban on `ip` ends, if there is one.
    pub fn banned(&self, ip: &str) -> Result<Option<i64>> {
        Ok(self.c().query_row("SELECT until FROM bans WHERE ip = ?1 AND until > ?2", params![ip, now()], |r| r.get(0)).optional()?)
    }

    pub fn bans(&self) -> Result<Vec<Ban>> {
        let c = self.c();
        let mut q = c.prepare("SELECT ip, created, until FROM bans WHERE until > ?1 ORDER BY created DESC LIMIT 500")?;
        Ok(q.query_map([now()], |r| Ok(Ban { ip: r.get(0)?, created: r.get(1)?, until: r.get(2)? }))?.collect::<rusqlite::Result<_>>()?)
    }

    /// Lifts one ban, or all. Returns how many there were.
    pub fn unban(&self, ip: Option<&str>) -> Result<usize> {
        Ok(self.c().execute("DELETE FROM bans WHERE ?1 IS NULL OR ip = ?1", [ip])?)
    }

    pub fn shares(&self) -> Result<Vec<Share>> {
        let c = self.c();
        let mut q = c.prepare(&format!("{SHARE} ORDER BY created DESC"))?;
        Ok(q.query_map([], share)?.collect::<rusqlite::Result<_>>()?)
    }

    pub fn share(&self, token: &str) -> Result<Option<Share>> {
        Ok(self.c().query_row(&format!("{SHARE} WHERE token = ?1"), [token], share).optional()?)
    }

    pub fn add_share(&self, s: &Share) -> Result<()> {
        self.c().execute(
            "INSERT INTO shares(token, path, hash, expires, upload, created) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![s.token, s.path, s.hash, s.expires, s.upload, s.created],
        )?;
        Ok(())
    }

    pub fn delete_share(&self, token: &str) -> Result<()> {
        self.c().execute("DELETE FROM shares WHERE token = ?1", [token])?;
        Ok(())
    }

    /// Shares follow a renamed or moved item, including shares of things inside it.
    pub fn move_shares(&self, from: &str, to: &str) -> Result<()> {
        self.c().execute(
            "UPDATE shares SET path = ?2 || substr(path, length(?1) + 1)
             WHERE path = ?1 OR substr(path, 1, length(?1) + 1) = ?1 || '/'",
            [from, to],
        )?;
        Ok(())
    }

    /// Shares of a deleted item go too; a later file at the same path must not become public.
    pub fn delete_shares_under(&self, path: &str) -> Result<()> {
        self.c().execute("DELETE FROM shares WHERE path = ?1 OR substr(path, 1, length(?1) + 1) = ?1 || '/'", [path])?;
        Ok(())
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
