//! File name index for search.
//!
//! A scan only reads directories. It never stats or opens files, so the kernel creates no inode or
//! dentry objects for them and reads none of their data. A rescan stats each known directory and
//! re-reads it only if its mtime changed.

use crate::cache;
use crate::fsops::{Fs, PART_PREFIX, display, readable, remove_orphan};
use rustix::fs::{AtFlags, FileType};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAGIC: &str = "fbrs-index-1";
const ROOT: u32 = 0;
const UNREAD: i64 = i64::MIN;

#[derive(Serialize, Deserialize, Default)]
struct Node {
    parent: u32,
    name: Box<str>,
    /// Nanoseconds, or `UNREAD` when it must be read again.
    mtime: i64,
    /// Names of everything that is not a directory, joined with '/'.
    files: Box<str>,
    dirs: Box<[u32]>,
}

#[derive(Serialize, Deserialize)]
struct Tree {
    nodes: Vec<Option<Node>>,
    free: Vec<u32>,
}

#[derive(Serialize)]
pub struct Hit {
    pub dir: String,
    pub name: String,
    pub is_dir: bool,
}

#[derive(Serialize, Clone, Default)]
pub struct Status {
    pub scanning: bool,
    pub files: usize,
    pub dirs: usize,
    pub last_scan: Option<u64>,
    pub last_scan_ms: u64,
    /// Directories read (not just checked) by the last scan.
    pub last_read: usize,
    pub errors: usize,
    /// The directory being looked at, so that a scan stuck on a slow mount can be traced.
    pub at: Option<String>,
}

/// Longer than this for one directory is worth a line in the log.
const SLOW: Duration = Duration::from_secs(5);

enum Cmd {
    Scan,
    Refresh(PathBuf),
}

pub struct Index {
    tree: RwLock<Tree>,
    status: Mutex<Status>,
    at: Mutex<PathBuf>,
    queued: AtomicBool,
    tx: Sender<Cmd>,
    started: i64,
}

impl Tree {
    fn new() -> Self {
        let root = Node { mtime: UNREAD, ..Default::default() };
        Self { nodes: vec![Some(root)], free: vec![] }
    }

    fn get(&self, id: u32) -> Option<&Node> {
        self.nodes.get(id as usize)?.as_ref()
    }

    fn path(&self, mut id: u32) -> Option<PathBuf> {
        let mut parts = Vec::new();
        while id != ROOT {
            let n = self.get(id)?;
            parts.push(&*n.name);
            id = n.parent;
        }
        let mut p = PathBuf::new();
        parts.iter().rev().for_each(|s| p.push(s));
        Some(if p.as_os_str().is_empty() { ".".into() } else { p })
    }

    /// The node for `path`, or the deepest known ancestor.
    fn find(&self, path: &Path) -> u32 {
        let mut id = ROOT;
        for part in path.iter().filter(|p| *p != ".") {
            let next = self.get(id).and_then(|n| n.dirs.iter().copied().find(|d| self.get(*d).is_some_and(|c| part == &*c.name)));
            match next {
                Some(n) => id = n,
                None => break,
            }
        }
        id
    }

    fn add(&mut self, node: Node) -> u32 {
        if let Some(id) = self.free.pop() {
            self.nodes[id as usize] = Some(node);
            return id;
        }
        self.nodes.push(Some(node));
        (self.nodes.len() - 1) as u32
    }

    fn drop_subtree(&mut self, id: u32) {
        let mut stack = vec![id];
        while let Some(id) = stack.pop() {
            if let Some(n) = self.nodes[id as usize].take() {
                stack.extend(n.dirs.iter());
                self.free.push(id);
            }
        }
    }

    /// Stores a fresh listing and returns the directories that were not known before.
    fn apply(&mut self, id: u32, mtime: i64, files: String, dirs: Vec<String>) -> Vec<u32> {
        let Some(node) = self.get(id) else { return vec![] };
        let mut old: HashMap<Box<str>, u32> = node.dirs.iter().filter_map(|d| Some((self.get(*d)?.name.clone(), *d))).collect();
        let mut fresh = Vec::new();
        let mut all = Vec::with_capacity(dirs.len());
        for name in dirs {
            let child = old.remove(name.as_str()).unwrap_or_else(|| {
                let c = self.add(Node { parent: id, name: name.into(), mtime: UNREAD, ..Default::default() });
                fresh.push(c);
                c
            });
            all.push(child);
        }
        old.into_values().for_each(|gone| self.drop_subtree(gone));
        let node = self.nodes[id as usize].as_mut().unwrap();
        node.mtime = mtime;
        node.files = files.into();
        node.dirs = all.into();
        fresh
    }

    fn counts(&self) -> (usize, usize) {
        let live = self.nodes.iter().flatten();
        let files = live.clone().filter(|n| !n.files.is_empty()).map(|n| n.files.split('/').count()).sum();
        (files, live.count() - 1)
    }

    /// Every id must point at a live node whose parent points back; a damaged snapshot must not
    /// panic or loop later.
    fn valid(&self) -> bool {
        let live = self.nodes.iter().flatten().count();
        let mut seen = HashSet::from([ROOT]);
        let mut stack = vec![ROOT];
        while let Some(id) = stack.pop() {
            let Some(n) = self.get(id) else { return false };
            for d in &n.dirs {
                if !seen.insert(*d) || self.get(*d).is_none_or(|c| c.parent != id) {
                    return false;
                }
                stack.push(*d);
            }
        }
        seen.len() == live && self.free.iter().all(|f| (*f as usize) < self.nodes.len() && self.get(*f).is_none())
    }
}

fn fold(s: &str, out: &mut String) {
    out.clear();
    if s.is_ascii() {
        out.push_str(s);
        out.make_ascii_lowercase();
    } else {
        out.extend(s.chars().flat_map(char::to_lowercase));
    }
}

struct Listing {
    files: String,
    dirs: Vec<String>,
    /// Unfinished uploads or copies.
    parts: Vec<String>,
}

/// `exclude` holds names, and paths that start with '/'.
fn read_names(dir: &cap_std::fs::Dir, path: &Path, exclude: &HashSet<String>) -> io::Result<Listing> {
    let paths = exclude.iter().any(|e| e.starts_with('/'));
    let excluded = |name: &str| exclude.contains(name) || paths && exclude.contains(&display(&crate::fsops::join(path, name.as_ref())));
    let mut files = String::new();
    let mut dirs = Vec::new();
    let mut parts = Vec::new();
    for e in rustix::fs::Dir::new(readable(dir)?)? {
        let e = e?;
        // Names that are not UTF-8 cannot be addressed through the API, so they are not indexed.
        let Ok(name) = e.file_name().to_str() else { continue };
        if name.starts_with(PART_PREFIX) {
            parts.push(name.to_owned());
            continue;
        }
        if name == "." || name == ".." || excluded(name) {
            continue;
        }
        let mut kind = e.file_type();
        if kind == FileType::Unknown {
            // Some network file systems do not report types; only there is a stat needed.
            let Ok(st) = rustix::fs::statat(dir, e.file_name(), AtFlags::SYMLINK_NOFOLLOW) else { continue };
            kind = FileType::from_raw_mode(st.st_mode);
        }
        if kind == FileType::Directory {
            dirs.push(name.to_owned());
        } else {
            if !files.is_empty() {
                files.push('/');
            }
            files.push_str(name);
        }
    }
    Ok(Listing { files, dirs, parts })
}

fn now_ns() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as i64)
}

impl Index {
    /// Loads the snapshot, if any, and starts the worker thread. `every` of `None` disables
    /// periodic scans.
    pub fn start(fs: Fs, root: &Path, file: PathBuf, exclude: Vec<String>, every: Option<Duration>) -> Arc<Self> {
        let key = format!("{MAGIC} {} {}", root.display(), exclude.join("/"));
        let tree = load(&file, &key).unwrap_or_else(Tree::new);
        let (files, dirs) = tree.counts();
        let (tx, rx) = channel();
        let status = Status { files, dirs, ..Default::default() };
        let me = Arc::new(Self {
            tree: RwLock::new(tree),
            status: Mutex::new(status),
            at: Default::default(),
            queued: AtomicBool::new(false),
            tx,
            started: crate::auth::now(),
        });
        let worker = me.clone();
        let exclude = exclude.into_iter().collect();
        std::thread::Builder::new()
            .name("index".into())
            .spawn(move || worker.run(&fs, &exclude, rx, every, &file, &key))
            .expect("spawn index thread");
        me.rescan();
        me
    }

    pub fn rescan(&self) {
        if !self.queued.swap(true, Ordering::SeqCst) {
            let _ = self.tx.send(Cmd::Scan);
        }
    }

    /// Re-reads one directory after the app changed it.
    pub fn refresh(&self, dir: &Path) {
        let _ = self.tx.send(Cmd::Refresh(dir.to_owned()));
    }

    pub fn status(&self) -> Status {
        let mut s = self.status.lock().unwrap().clone();
        s.at = s.scanning.then(|| display(&self.at.lock().unwrap()));
        s
    }

    fn run(&self, fs: &Fs, exclude: &HashSet<String>, rx: Receiver<Cmd>, every: Option<Duration>, file: &Path, key: &str) {
        let mut next = every.map(|e| Instant::now() + e);
        let mut dirty = false;
        loop {
            let scan_wait = next.map_or(Duration::MAX, |n| n.saturating_duration_since(Instant::now()));
            // Changes made in the app are saved once things have been quiet for a while.
            let wait = if dirty { scan_wait.min(Duration::from_secs(30)) } else { scan_wait };
            let cmd = if wait == Duration::MAX { rx.recv().map_err(|_| RecvTimeoutError::Disconnected) } else { rx.recv_timeout(wait) };
            match cmd {
                Ok(Cmd::Refresh(dir)) => {
                    let id = self.tree.read().unwrap().find(&dir);
                    dirty |= self.walk(fs, exclude, id, false).0 > 0;
                    let (files, dirs) = self.tree.read().unwrap().counts();
                    let mut s = self.status.lock().unwrap();
                    (s.files, s.dirs) = (files, dirs);
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => return,
                Err(RecvTimeoutError::Timeout) if next.is_none_or(|n| Instant::now() < n) => {
                    self.save(file, key);
                    dirty = false;
                    continue;
                }
                Ok(Cmd::Scan) | Err(RecvTimeoutError::Timeout) => {}
            }
            self.queued.store(false, Ordering::SeqCst);
            self.status.lock().unwrap().scanning = true;
            let start = Instant::now();
            let (read, errors) = self.walk(fs, exclude, ROOT, true);
            if read > 0 || dirty {
                self.save(file, key);
                dirty = false;
            }
            let (files, dirs) = self.tree.read().unwrap().counts();
            let ms = start.elapsed().as_millis() as u64;
            // A first scan frees many temporary strings; hand that memory back.
            #[cfg(target_env = "gnu")]
            unsafe {
                libc::malloc_trim(0);
            }
            *self.status.lock().unwrap() = Status {
                scanning: false,
                files,
                dirs,
                last_scan: Some(now_ns() as u64 / 1_000_000_000),
                last_scan_ms: ms,
                last_read: read,
                errors,
                at: None,
            };
            eprintln!("index: {files} files, {dirs} dirs, read {read} dirs, {errors} errors, {ms} ms");
            next = every.map(|e| Instant::now() + e);
        }
    }

    /// Brings `start` up to date. A full walk also checks everything below it; otherwise only
    /// directories that are new to the index are followed.
    fn walk(&self, fs: &Fs, exclude: &HashSet<String>, start: u32, full: bool) -> (usize, usize) {
        let (mut read, mut errors, mut slow) = (0, 0, 0);
        let mut stack = vec![start];
        while let Some(id) = stack.pop() {
            let (path, known) = {
                let t = self.tree.read().unwrap();
                let (Some(p), Some(n)) = (t.path(id), t.get(id)) else { continue };
                (p, n.mtime)
            };
            self.at.lock().unwrap().clone_from(&path);
            let begun = Instant::now();
            let listed = (|| {
                let dir = fs.dir(&path)?;
                let st = rustix::fs::fstat(&dir)?;
                let mtime = st.st_mtime as i64 * 1_000_000_000 + st.st_mtime_nsec as i64;
                if full && mtime == known {
                    return Ok(None);
                }
                // A change in the same clock tick as this read would not move mtime again.
                let mut settled = now_ns() - mtime > 2_000_000_000;
                let list = read_names(&dir, &path, exclude)?;
                for p in &list.parts {
                    // Look again next time in case this process dies before finishing it.
                    settled &= remove_orphan(&dir, p.as_ref(), self.started);
                }
                Ok::<_, io::Error>(Some((if settled { mtime } else { UNREAD }, list)))
            })();
            if begun.elapsed() > SLOW && slow < 5 {
                slow += 1;
                let s = begun.elapsed().as_secs();
                eprintln!("index: {} took {s} s; add it to FB_EXCLUDE if it does not need to be searchable", display(&path));
            }
            match listed {
                Ok(None) => stack.extend(self.tree.read().unwrap().get(id).into_iter().flat_map(|n| n.dirs.iter())),
                Ok(Some((mtime, l))) => {
                    read += 1;
                    let mut t = self.tree.write().unwrap();
                    let fresh = t.apply(id, mtime, l.files, l.dirs);
                    if full {
                        stack.extend(t.get(id).into_iter().flat_map(|n| n.dirs.iter()));
                    } else {
                        stack.extend(fresh);
                    }
                }
                Err(e) => {
                    // A directory that disappeared goes away with its parent's listing.
                    if e.kind() != io::ErrorKind::NotFound {
                        errors += 1;
                        if errors <= 5 {
                            eprintln!("index: cannot read {}: {e}", display(&path));
                        }
                    } else if !full && id != ROOT {
                        let parent = self.tree.read().unwrap().get(id).map(|n| n.parent);
                        stack.extend(parent);
                    }
                }
            }
        }
        (read, errors)
    }

    fn save(&self, file: &Path, key: &str) {
        let write = || -> io::Result<()> {
            let tmp = file.with_extension("tmp");
            let mut w = BufWriter::new(std::fs::File::create(&tmp)?);
            w = postcard::to_io(&(key, &*self.tree.read().unwrap()), w).map_err(io::Error::other)?;
            w.flush()?;
            cache::WriteBehind::default().finish(w.get_ref())?;
            std::fs::rename(tmp, file)
        };
        if let Err(e) = write() {
            eprintln!("index: cannot save snapshot: {e}");
        }
    }

    /// Every word must appear in the item's name or in a parent directory's name, and at least one
    /// in the item's own name. Returns the hits and whether there were more than `limit`.
    pub fn search(&self, query: &str, limit: usize) -> (Vec<Hit>, bool) {
        let mut terms: Vec<String> = Vec::new();
        for w in query.split_whitespace().take(16) {
            let mut t = String::new();
            fold(w, &mut t);
            terms.push(t);
        }
        if terms.is_empty() {
            return (vec![], false);
        }
        let all = (1u32 << terms.len()) - 1;
        let mut buf = String::new();
        let mut mask = |name: &str| {
            fold(name, &mut buf);
            terms.iter().enumerate().fold(0, |m, (i, t)| m | (u32::from(buf.contains(t.as_str())) << i))
        };
        let tree = self.tree.read().unwrap();
        let mut hits = Vec::new();
        // Items: node and the words already matched by the directories above and including it.
        let mut stack = vec![(ROOT, 0u32)];
        while let Some((id, above)) = stack.pop() {
            let Some(n) = tree.get(id) else { continue };
            let mut dir: Option<String> = None;
            let mut hit = |name: &str, is_dir: bool| {
                let dir = dir.get_or_insert_with(|| display(&tree.path(id).unwrap_or_default()));
                hits.push(Hit { dir: dir.clone(), name: name.into(), is_dir });
                hits.len() > limit
            };
            let mut full = false;
            for d in &n.dirs {
                let Some(c) = tree.get(*d) else { continue };
                let own = mask(&c.name);
                if own != 0 && own | above == all && hit(&c.name, true) {
                    full = true;
                    break;
                }
                stack.push((*d, above | own));
            }
            if !full && !n.files.is_empty() {
                for f in n.files.split('/') {
                    let own = mask(f);
                    if own != 0 && own | above == all && hit(f, false) {
                        full = true;
                        break;
                    }
                }
            }
            if full {
                hits.truncate(limit);
                return (hits, true);
            }
        }
        (hits, false)
    }
}

fn load(file: &Path, key: &str) -> Option<Tree> {
    let bytes = std::fs::read(file).ok()?;
    if let Ok(f) = std::fs::File::open(file) {
        cache::drop_range(&f, 0, 0);
    }
    let (k, tree): (&str, Tree) = postcard::from_bytes(&bytes).ok()?;
    (k == key && tree.valid()).then_some(tree)
}

/// Parent directory of a path, in the form `Index::refresh` takes.
pub fn parent(p: &Path) -> PathBuf {
    match p.parent() {
        Some(u) if !u.as_os_str().is_empty() => u.into(),
        _ => ".".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs as sfs;

    fn until(ix: &Index, what: impl Fn(&Index) -> bool) {
        for _ in 0..500 {
            if what(ix) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out: {}", serde_json::to_string(&ix.status()).unwrap());
    }
    fn idle(ix: &Index) -> bool {
        let s = ix.status();
        !s.scanning && s.last_scan.is_some() && !ix.queued.load(Ordering::SeqCst)
    }
    fn names(ix: &Index, q: &str) -> Vec<String> {
        let mut v: Vec<_> = ix.search(q, 100).0.into_iter().map(|h| format!("{}|{}", h.dir, h.name)).collect();
        v.sort();
        v
    }

    #[test]
    fn scans_searches_refreshes_and_reloads() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("r");
        sfs::create_dir_all(r.join("剧集 Alpha/Season 1")).unwrap();
        sfs::create_dir_all(r.join("@eaDir/junk")).unwrap();
        sfs::write(r.join("剧集 Alpha/Season 1/S01E02 Ünï.mkv"), "").unwrap();
        sfs::write(r.join("top.txt"), "").unwrap();
        // Excluded by path, so the same name elsewhere is not.
        sfs::create_dir_all(r.join("cloud/slow/hidden")).unwrap();
        sfs::create_dir_all(r.join("slow")).unwrap();
        let snap = t.path().join("i.bin");
        let start = || Index::start(Fs::open(&r).unwrap(), &r, snap.clone(), vec!["@eaDir".into(), "/cloud/slow".into()], None);
        let ix = start();
        until(&ix, idle);
        assert_eq!(names(&ix, "alpha s01e02"), ["/剧集 Alpha/Season 1|S01E02 Ünï.mkv"]);
        assert_eq!(names(&ix, "ÜNÏ").len(), 1);
        assert_eq!(names(&ix, "alpha"), ["/|剧集 Alpha"], "children of a match are not all listed");
        assert_eq!(names(&ix, "TOP"), ["/|top.txt"]);
        assert!(
            names(&ix, "junk").is_empty()
                && names(&ix, "hidden").is_empty()
                && names(&ix, "slow") == ["/|slow"]
                && names(&ix, " ").is_empty()
        );
        assert_eq!((ix.status().files, ix.status().dirs), (2, 4));

        sfs::create_dir_all(r.join("new/deep")).unwrap();
        sfs::write(r.join("new/deep/fresh.bin"), "").unwrap();
        ix.refresh(Path::new("."));
        until(&ix, |ix| names(ix, "fresh").len() == 1);
        sfs::remove_dir_all(r.join("new")).unwrap();
        ix.refresh(Path::new("new/deep"));
        until(&ix, |ix| names(ix, "fresh").is_empty());

        // A partial file from a killed process is removed by the next scan.
        let orphan = r.join(format!("{PART_PREFIX}dead"));
        sfs::write(&orphan, "x").unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        let ix = start();
        until(&ix, idle);
        assert!(!orphan.exists());
        assert_eq!(names(&ix, "s01e02").len(), 1);
        sfs::write(&snap, "garbage").unwrap();
        let ix = start();
        until(&ix, idle);
        assert_eq!(names(&ix, "s01e02").len(), 1);
    }

    #[test]
    fn unchanged_directories_are_not_read_again() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("r");
        sfs::create_dir_all(r.join("a/b")).unwrap();
        let old = rustix::fs::Timespec { tv_sec: 1_600_000_000, tv_nsec: 5 };
        let ts = rustix::fs::Timestamps { last_access: old, last_modification: old };
        for d in ["a/b", "a", "."] {
            rustix::fs::futimens(sfs::File::open(r.join(d)).unwrap(), &ts).unwrap();
        }
        let ix = Index::start(Fs::open(&r).unwrap(), &r, t.path().join("i"), vec![], None);
        until(&ix, idle);
        assert_eq!(ix.status().last_read, 3);
        sfs::write(r.join("a/b/x"), "").unwrap();
        ix.rescan();
        until(&ix, |ix| idle(ix) && ix.status().files == 1);
        assert_eq!(ix.status().last_read, 1);
    }

    #[test]
    fn limit_reports_truncation() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("r");
        sfs::create_dir(&r).unwrap();
        (0..5).for_each(|i| sfs::write(r.join(format!("f{i}")), "").unwrap());
        let ix = Index::start(Fs::open(&r).unwrap(), &r, t.path().join("i"), vec![], None);
        until(&ix, idle);
        let (h, more) = ix.search("f", 3);
        assert!(h.len() == 3 && more);
        let (h, more) = ix.search("f", 5);
        assert!(h.len() == 5 && !more);
    }
}
