//! Resumable uploads. A file is sent in parts that are appended to a hidden partial file next to
//! its destination. That file's name follows from what is being uploaded, and its length is the
//! progress, so nothing else has to be stored: an upload survives a lost connection, a closed
//! browser and a restart of the server.

use crate::auth::{now, sha256};
use crate::cache::WriteBehind;
use crate::error::{Error, Result, bad, err};
use crate::fsops::{self, Conflict, Fs, UPLOAD_PREFIX, display, place};
use crate::transfer::{Sink, set_mtime, write_body};
use axum::body::Body;
use axum::http::StatusCode;
use cap_std::fs::{Dir, MetadataExt, OpenOptions};
use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::io::{self, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::spawn_blocking;

/// Largest part accepted. After a crash at most this much may be missing from the disk although the
/// partial file is longer, because every part is synced before the next one is written.
pub const PART: u64 = 16 << 20;

const REMEMBER: Duration = Duration::from_secs(600);

/// What is being uploaded, and by whom.
pub struct Spec {
    pub scope: String,
    pub path: PathBuf,
    pub size: u64,
    pub mtime: Option<i64>,
    pub conflict: Conflict,
}

pub enum Progress {
    At(u64),
    Done(PathBuf),
    /// This place only takes whole files.
    Whole,
}

#[derive(Default)]
struct Slot {
    lock: Arc<tokio::sync::Mutex<()>>,
    newest: watch::Sender<u64>,
}

struct Finished {
    id: String,
    attempt: String,
    path: PathBuf,
    at: Instant,
}

pub struct Uploads {
    started: i64,
    slots: Mutex<HashMap<String, Arc<Slot>>>,
    done: Mutex<VecDeque<Finished>>,
}

/// The right to write one partial file. A newer request for the same upload takes it over, since
/// the older one is usually a dead connection that the server has not noticed yet.
struct Turn {
    slot: Arc<Slot>,
    newest: watch::Receiver<u64>,
    mine: u64,
}

impl Turn {
    async fn superseded(&mut self) {
        let mine = self.mine;
        let _ = self.newest.wait_for(|n| *n > mine).await;
    }
}

struct Place {
    parent: PathBuf,
    dir: Dir,
    name: OsString,
    part: OsString,
}

impl Spec {
    /// The same file sent again by the same person to the same place continues the same upload.
    fn id(&self) -> String {
        let s = format!("{}\0{}\0{}\0{}", self.scope, display(&self.path), self.size, self.mtime.unwrap_or(0));
        sha256(&s)[..32].to_owned()
    }

    fn locate(&self, fs: &Fs) -> Result<Place> {
        let (parent, name) = fsops::target(&self.path)?;
        let dir = fs.dir(&parent)?;
        Ok(Place { parent, dir, name, part: format!("{UPLOAD_PREFIX}{}", self.id()).into() })
    }
}

impl Uploads {
    pub fn new() -> Self {
        Self { started: now(), slots: Default::default(), done: Default::default() }
    }

    /// Where an upload went, if the same attempt has finished lately.
    pub fn finished(&self, s: &Spec, attempt: &str) -> Option<PathBuf> {
        let key = (s.id(), attempt);
        let done = self.done.lock().unwrap();
        done.iter().find(|d| (&d.id, &*d.attempt) == (&key.0, key.1) && d.at.elapsed() < REMEMBER).map(|d| d.path.clone())
    }

    pub fn finish(&self, s: &Spec, attempt: &str, path: &Path) {
        if attempt.is_empty() || attempt.len() > 64 {
            return;
        }
        let mut d = self.done.lock().unwrap();
        d.push_front(Finished { id: s.id(), attempt: attempt.into(), path: path.into(), at: Instant::now() });
        d.truncate(200);
    }

    async fn turn(&self, id: &str) -> (Turn, tokio::sync::OwnedMutexGuard<()>) {
        let slot = {
            let mut m = self.slots.lock().unwrap();
            // A write can outlive its request, so the lock has to be unused as well.
            m.retain(|_, s| Arc::strong_count(s) > 1 || Arc::strong_count(&s.lock) > 1);
            m.entry(id.into()).or_default().clone()
        };
        let mut mine = 0;
        slot.newest.send_modify(|n| {
            *n += 1;
            mine = *n;
        });
        let turn = Turn { newest: slot.newest.subscribe(), slot, mine };
        let guard = turn.slot.lock.clone().lock_owned().await;
        (turn, guard)
    }

    /// Checks that the upload can work and tells where to continue.
    pub fn start(&self, fs: &Fs, s: &Spec) -> Result<Progress> {
        let (parent, _) = fsops::target(&s.path)?;
        fs.mkdir_all(&parent)?;
        let p = s.locate(fs)?;
        fsops::check_conflict(&p.dir, &p.name, s.conflict)?;
        let parts = fsops::appendable(&p.dir);
        let at = match p.dir.symlink_metadata(&p.part) {
            _ if !parts => 0,
            Ok(m) if m.ctime() <= self.started => m.len().saturating_sub(PART),
            Ok(m) => m.len(),
            Err(_) => 0,
        };
        let at = at.min(s.size);
        if fs.free_space(&parent).is_ok_and(|(free, total)| total > 0 && s.size - at > free) {
            return err(StatusCode::INSUFFICIENT_STORAGE, "磁盘空间不足");
        }
        Ok(if parts { Progress::At(at) } else { Progress::Whole })
    }

    /// Writes one part at `offset`. Whatever the partial file holds beyond that is replaced.
    pub async fn part(&self, fs: &Fs, s: &Spec, attempt: &str, offset: u64, body: Body) -> Result<Progress> {
        let id = s.id();
        let (mut turn, guard) = self.turn(&id).await;
        let p = s.locate(fs)?;
        let file = p.dir.open_with(&p.part, OpenOptions::new().write(true).create(true))?.into_std();
        let len = file.metadata()?.len();
        if offset > len || offset > s.size {
            return Ok(Progress::At(len.min(s.size)));
        }
        if len == 0 {
            fsops::adopt(&p.dir, &p.part);
        }
        // The guard travels with the file, so a write that outlives this request still holds it.
        let sink = spawn_blocking(move || {
            let mut file = file;
            if len > 0 {
                file.sync_data()?;
            }
            file.set_len(offset)?;
            file.seek(SeekFrom::Start(offset))?;
            Ok::<_, io::Error>(Sink { file, pos: offset, behind: WriteBehind::at(offset), _guard: Some(guard) })
        })
        .await??;
        let end = s.size.min(offset + PART);
        let sink = tokio::select! {
            biased;
            _ = turn.superseded() => return err(StatusCode::CONFLICT, "上传已在另一个连接中继续"),
            r = write_body(sink, body, end) => r?,
        };
        if sink.pos < s.size {
            return Ok(Progress::At(sink.pos));
        }
        let placed = place(&p.dir, &p.part, &p.dir, &p.name, s.conflict)?;
        set_mtime(&sink.file, s.mtime);
        let path = fsops::join(&p.parent, &placed);
        self.finish(s, attempt, &path);
        Ok(Progress::Done(path))
    }

    pub async fn cancel(&self, fs: &Fs, s: &Spec) -> Result<()> {
        let id = s.id();
        let _turn = self.turn(&id).await;
        match s.locate(fs) {
            Ok(p) => match p.dir.remove_file(&p.part) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
                _ => Ok(()),
            },
            Err(Error(StatusCode::NOT_FOUND, _)) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// The size is needed to tell when a resumable upload is complete.
pub fn size(q: Option<u64>) -> Result<u64> {
    q.map_or_else(|| bad("缺少文件大小"), Ok)
}
