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
    Ok(User { id: r.get(0)?, name: r.get(1)?, admin: r.get(2)? })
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
             PRAGMA user_version = 1;",
        )?;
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
        let mut q = c.prepare("SELECT id, name, admin FROM users ORDER BY name")?;
        Ok(q.query_map([], user)?.collect::<rusqlite::Result<_>>()?)
    }

    /// False if the name is taken.
    pub fn add_user(&self, name: &str, hash: &str, admin: bool) -> Result<bool> {
        Ok(self.c().execute("INSERT OR IGNORE INTO users(name, hash, admin) VALUES(?1, ?2, ?3)", params![name, hash, admin])? > 0)
    }

    pub fn delete_user(&self, id: i64) -> Result<()> {
        self.c().execute("DELETE FROM users WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn credentials(&self, name: &str) -> Result<Option<(User, String)>> {
        let sql = "SELECT id, name, admin, hash FROM users WHERE name = ?1";
        Ok(self.c().query_row(sql, [name], |r| Ok((user(r)?, r.get(3)?))).optional()?)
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
        let sql = "SELECT u.id, u.name, u.admin FROM sessions s JOIN users u ON u.id = s.user WHERE s.token = ?1 AND s.expires > ?2";
        Ok(self.c().query_row(sql, params![token_hash, now()], user).optional()?)
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<()> {
        self.c().execute("DELETE FROM sessions WHERE token = ?1", [token_hash])?;
        Ok(())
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
        d.delete_user(id).unwrap();
        assert!(d.session("s2").unwrap().is_none());
    }
}
