//! Uploads. A file is sent in one or more parts that are appended to a hidden partial file next to
//! its destination. That file's name follows from what is being uploaded, and its length is the
//! progress, so nothing else has to be stored: an upload survives a lost connection, a closed
//! browser and a restart of the server.

use crate::auth::{now, sha256};
use crate::cache::WriteBehind;
use crate::error::{Error, Result, err};
use crate::fsops::{self, Conflict, Fs, PART_PREFIX, UPLOAD_PREFIX, display, place};
use axum::body::{BodyDataStream, Bytes};
use axum::http::StatusCode;
use cap_std::fs::{Dir, MetadataExt, OpenOptions};
use futures_util::StreamExt;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::ops::ControlFlow::{Break, Continue};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{OwnedMutexGuard, watch};
use tokio::task::spawn_blocking;

/// After a crash, at most this much may be missing from the disk although the partial file is
/// longer: `WriteBehind` waits for the disk before it gets further ahead.
const UNSURE: u64 = 16 << 20;
/// Size of a file sent whole without saying how long it is.
pub const UNKNOWN: u64 = u64::MAX;
/// How long a lost reply can be asked for again.
const REMEMBER: Duration = Duration::from_secs(600);

/// What is being uploaded, where to, and by whom.
#[derive(Clone)]
pub struct Spec {
    pub fs: Fs,
    pub scope: String,
    pub path: PathBuf,
    pub size: u64,
    pub mtime: Option<i64>,
    pub conflict: Conflict,
    /// Made up by the client for each upload and repeated when it retries, so that a retry finds out
    /// if the upload had succeeded but the reply was lost.
    pub attempt: String,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Progress {
    /// Continue here.
    Offset(u64),
    /// Complete; this is its path, as the client writes it.
    Path(String),
    /// This place only takes whole files.
    Whole(bool),
}

#[derive(Default)]
struct Slot {
    lock: Arc<tokio::sync::Mutex<()>>,
    newest: watch::Sender<u64>,
}

struct Finished {
    id: String,
    attempt: String,
    path: String,
    at: Instant,
}

pub struct Uploads {
    started: i64,
    slots: Mutex<HashMap<String, Arc<Slot>>>,
    done: Arc<Mutex<VecDeque<Finished>>>,
}

/// The right to write one partial file. A newer request for the same upload takes it over, since
/// the older one is usually a dead connection that the server has not noticed yet.
struct Turn {
    slot: Arc<Slot>,
    mine: u64,
}

impl Turn {
    async fn superseded(&self) {
        let _ = self.slot.newest.subscribe().wait_for(|n| *n > self.mine).await;
    }
}

struct Place {
    parent: PathBuf,
    dir: Dir,
    name: OsString,
    part: OsString,
}

/// A partial file being written.
struct Sink {
    at: Place,
    file: File,
    pos: u64,
    behind: WriteBehind,
    /// Remove the partial file if it is not completed.
    discard: bool,
    /// Travels with the file, so a write that outlives its request still keeps others out.
    _guard: OwnedMutexGuard<()>,
}

impl Sink {
    fn append(&mut self, batch: &[Bytes], end: u64) -> Result<()> {
        for b in batch {
            self.pos += b.len() as u64;
            if self.pos > end {
                return err(StatusCode::BAD_REQUEST, "数据超出文件大小");
            }
            self.file.write_all(b)?;
        }
        self.behind.advance(&self.file, self.pos);
        Ok(())
    }

    /// Gives the complete file its name, and returns its path.
    fn place(&mut self, s: &Spec) -> Result<String> {
        if let Some(ms) = s.mtime.filter(|m| *m > 0) {
            let _ = self.file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_millis(ms as u64));
        }
        let name = place(&self.at.dir, &self.at.part, &self.at.dir, &self.at.name, s.conflict)?;
        self.discard = false;
        Ok(display(&fsops::join(&self.at.parent, &name)))
    }
}

impl Drop for Sink {
    fn drop(&mut self) {
        if self.discard {
            let _ = self.at.dir.remove_file(&self.at.part);
        }
    }
}

impl Spec {
    /// The same file sent again by the same person to the same place continues the same upload.
    fn id(&self) -> String {
        sha256(&format!("{}\0{}\0{}\0{}", self.scope, display(&self.path), self.size, self.mtime.unwrap_or(0)))[..32].to_owned()
    }

    /// A file that is sent whole is never continued, so what is left of it after a crash need not be
    /// kept: it gets the name of an ordinary partial file.
    fn locate(&self, whole: bool) -> Result<Place> {
        let (parent, name) = fsops::target(&self.path)?;
        let dir = self.fs.dir(&parent)?;
        Ok(Place { parent, dir, name, part: format!("{}{}", if whole { PART_PREFIX } else { UPLOAD_PREFIX }, self.id()).into() })
    }

    /// Creates missing directories and refuses what could not be completed later.
    fn prepare(&self, whole: bool) -> Result<Place> {
        self.fs.mkdir_all(&fsops::target(&self.path)?.0)?;
        let p = self.locate(whole)?;
        fsops::check_conflict(&p.dir, &p.name, self.conflict)?;
        Ok(p)
    }

    /// Opens the partial file at `offset`, dropping what it holds beyond that. If it is not that long
    /// yet, returns its length instead.
    fn open(&self, offset: u64, whole: bool, guard: OwnedMutexGuard<()>) -> Result<std::result::Result<Sink, u64>> {
        let at = self.prepare(whole)?;
        let mut file = at.dir.open_with(&at.part, OpenOptions::new().write(true).create(true))?.into_std();
        let len = file.metadata()?.len();
        if offset > len.min(self.size) {
            return Ok(Err(len.min(self.size)));
        }
        if len == 0 {
            fsops::adopt(&at.dir, &at.part);
        } else {
            file.sync_data()?;
            file.set_len(offset)?;
            file.seek(SeekFrom::Start(offset))?;
        }
        Ok(Ok(Sink { at, file, pos: offset, behind: WriteBehind::at(offset), discard: whole, _guard: guard }))
    }
}

impl Uploads {
    pub fn new() -> Self {
        Self { started: now(), slots: Default::default(), done: Default::default() }
    }

    /// Where an upload went, if the same attempt has finished lately.
    fn finished(&self, s: &Spec) -> Option<Progress> {
        let id = s.id();
        let done = self.done.lock().unwrap();
        let same = done.iter().find(|d| d.id == id && d.attempt == s.attempt && d.at.elapsed() < REMEMBER);
        same.map(|d| Progress::Path(d.path.clone()))
    }

    async fn turn(&self, id: String) -> (Turn, OwnedMutexGuard<()>) {
        let slot = {
            let mut m = self.slots.lock().unwrap();
            // A write can outlive its request, so the lock has to be unused as well.
            m.retain(|_, s| Arc::strong_count(s) > 1 || Arc::strong_count(&s.lock) > 1);
            m.entry(id).or_default().clone()
        };
        let mut mine = 0;
        slot.newest.send_modify(|n| {
            *n += 1;
            mine = *n;
        });
        let guard = slot.lock.clone().lock_owned().await;
        (Turn { slot, mine }, guard)
    }

    /// Checks that the upload can work and tells where to continue.
    pub fn start(&self, s: &Spec) -> Result<Progress> {
        if let Some(p) = self.finished(s) {
            return Ok(p);
        }
        let p = s.prepare(false)?;
        let parts = fsops::appendable(&p.dir);
        let at = match p.dir.symlink_metadata(&p.part) {
            Ok(m) if parts && m.ctime() <= self.started => m.len().saturating_sub(UNSURE),
            Ok(m) if parts => m.len(),
            _ => 0,
        };
        let at = at.min(s.size);
        if s.fs.free_space(&p.parent).is_ok_and(|(free, total)| total > 0 && s.size - at > free) {
            return err(StatusCode::INSUFFICIENT_STORAGE, "磁盘空间不足");
        }
        Ok(if parts { Progress::Offset(at) } else { Progress::Whole(true) })
    }

    /// Writes a request body at `offset`, and completes the file once all of it is there. `whole`
    /// says that this body is the entire file, so there is no point in keeping a part of it.
    pub async fn write(&self, s: Spec, offset: u64, whole: bool, body: &mut BodyDataStream) -> Result<Progress> {
        let (turn, guard) = self.turn(s.id()).await;
        // The request before this one may have finished in the meantime.
        if let Some(p) = self.finished(&s) {
            return Ok(p);
        }
        let s = Arc::new(s);
        let (mut guard, mut sink) = (Some(guard), None);
        loop {
            let (batch, last) = tokio::select! {
                biased;
                _ = turn.superseded() => return err(StatusCode::CONFLICT, "上传已在另一个连接中继续"),
                r = read(body) => r?,
            };
            // A small file is opened, written and put in place in one go.
            let (spec, new, open, done) = (s.clone(), guard.take(), sink.take(), self.done.clone());
            let step = spawn_blocking(move || {
                let mut sink = match (open, new) {
                    (Some(sink), _) => sink,
                    (None, guard) => match spec.open(offset, whole, guard.expect("opened once"))? {
                        Ok(sink) => sink,
                        Err(len) => return Ok(Break(Progress::Offset(len))),
                    },
                };
                sink.append(&batch, spec.size)?;
                if !last {
                    return Ok(Continue(sink));
                }
                sink.behind.finish(&sink.file)?;
                if spec.size != UNKNOWN && sink.pos < spec.size {
                    return Ok(Break(Progress::Offset(sink.pos)));
                }
                let path = sink.place(&spec)?;
                // Noted before `sink` lets the next request in, which may be a retry of this one.
                if !spec.attempt.is_empty() && spec.attempt.len() <= 64 {
                    let mut done = done.lock().unwrap();
                    done.push_front(Finished { id: spec.id(), attempt: spec.attempt.clone(), path: path.clone(), at: Instant::now() });
                    done.truncate(200);
                }
                Ok::<_, Error>(Break(Progress::Path(path)))
            });
            match step.await?? {
                Continue(more) => sink = Some(more),
                Break(progress) => return Ok(progress),
            }
        }
    }

    /// Stops the upload and removes what has arrived.
    pub fn cancel(&self, s: &Spec) -> Result<()> {
        let _turn = tokio::runtime::Handle::current().block_on(self.turn(s.id()));
        s.locate(false)
            .and_then(|p| Ok(p.dir.remove_file(&p.part)?))
            .or_else(|e| if e.0 == StatusCode::NOT_FOUND { Ok(()) } else { Err(e) })
    }
}

/// Reads about 1 MiB of a request body, and tells whether that was the end of it.
async fn read(body: &mut BodyDataStream) -> Result<(Vec<Bytes>, bool)> {
    let (mut batch, mut size) = (Vec::new(), 0);
    while size < 1 << 20 {
        match body.next().await {
            Some(Ok(b)) => {
                size += b.len();
                batch.push(b);
            }
            Some(Err(_)) => return err(StatusCode::BAD_REQUEST, "上传中断"),
            None => return Ok((batch, true)),
        }
    }
    Ok((batch, false))
}
