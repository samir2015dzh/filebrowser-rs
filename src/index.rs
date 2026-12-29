//! File name index for search.
//!
//! A scan only reads directories. It never stats or opens files, so the kernel creates no inode or
//! dentry objects for them and reads none of their data. A rescan stats each known directory and
//! re-reads it only if its mtime changed. Several directories are read at a time, because most of that
//! time is spent waiting for the disk.

use crate::cache;
use crate::fsops::{Fs, PART_PREFIX, display, mtime, readable, remove_orphan};
use regex::bytes::{Regex, RegexBuilder};
use rustix::fs::{AtFlags, FileType};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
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
    /// How many names all `files` hold.
    #[serde(skip)]
    files: usize,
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

/// More seconds than this for one directory are worth a line in the log.
const SLOW: u64 = 5;

/// Directories read at the same time, and in one go before the tree is updated.
const READERS: usize = 8;
const ROUND: usize = 128;

pub struct Index {
    tree: RwLock<Tree>,
    status: Mutex<Status>,
    /// Directories being read, the longest first.
    busy: Mutex<Vec<PathBuf>>,
    slow: AtomicUsize,
    /// A directory to look at again, or `None` for a full scan.
    tx: Sender<Option<PathBuf>>,
    started: i64,
}

/// Applies `f` to every item on up to `threads` threads and returns the results in order.
fn par<T: Sync, R: Send>(threads: usize, items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    if threads.min(items.len()) < 2 {
        return items.iter().map(f).collect();
    }
    let next = AtomicUsize::new(0);
    let work = || {
        let mut out = Vec::new();
        while let i = next.fetch_add(1, Relaxed)
            && let Some(item) = items.get(i)
        {
            out.push((i, f(item)));
        }
        out
    };
    let mut all: Vec<_> = std::thread::scope(|s| {
        let running: Vec<_> = (0..threads.min(items.len())).map(|_| s.spawn(work)).collect();
        running.into_iter().flat_map(|t| t.join().expect("worker thread")).collect()
    });
    all.sort_unstable_by_key(|(i, _)| *i);
    all.into_iter().map(|(_, r)| r).collect()
}

fn count(files: &str) -> usize {
    if files.is_empty() { 0 } else { files.bytes().filter(|b| *b == b'/').count() + 1 }
}

impl Tree {
    fn new() -> Self {
        let root = Node { mtime: UNREAD, ..Default::default() };
        Self { nodes: vec![Some(root)], free: vec![], files: 0 }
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
                self.files -= count(&n.files);
                self.free.push(id);
            }
        }
    }

    /// Stores a fresh listing and returns the directories that were not known before.
    fn apply(&mut self, id: u32, mtime: i64, files: Box<str>, dirs: Vec<Box<str>>) -> Vec<u32> {
        let Some(node) = self.get(id) else { return vec![] };
        let mut old: HashMap<Box<str>, u32> = node.dirs.iter().filter_map(|d| Some((self.get(*d)?.name.clone(), *d))).collect();
        let mut fresh = Vec::new();
        let mut all = Vec::with_capacity(dirs.len());
        for name in dirs {
            let child = old.remove(&name).unwrap_or_else(|| {
                let c = self.add(Node { parent: id, name, mtime: UNREAD, ..Default::default() });
                fresh.push(c);
                c
            });
            all.push(child);
        }
        old.into_values().for_each(|gone| self.drop_subtree(gone));
        let node = self.nodes[id as usize].as_mut().unwrap();
        self.files = self.files + count(&files) - count(&node.files);
        node.mtime = mtime;
        node.files = files;
        node.dirs = all.into();
        fresh
    }

    fn counts(&self) -> (usize, usize) {
        (self.files, self.nodes.len() - self.free.len() - 1)
    }

    /// Every id must point at a live node whose parent points back; a damaged snapshot must not
    /// panic or loop later.
    fn valid(&self) -> bool {
        let live = self.nodes.iter().flatten().count();
        if self.free.len() + live != self.nodes.len() {
            return false;
        }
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
        // Being in `seen` also rules out a free id that is listed twice.
        seen.len() == live && self.free.iter().all(|f| (*f as usize) < self.nodes.len() && seen.insert(*f))
    }
}

struct Listing {
    files: Box<str>,
    dirs: Vec<Box<str>>,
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
            dirs.push(name.into());
        } else {
            if !files.is_empty() {
                files.push('/');
            }
            files.push_str(name);
        }
    }
    Ok(Listing { files: files.into(), dirs, parts })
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
        let status = Status { files, dirs, scanning: true, ..Default::default() };
        let me = Arc::new(Self {
            tree: RwLock::new(tree),
            status: Mutex::new(status),
            busy: Default::default(),
            slow: Default::default(),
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
        self.status.lock().unwrap().scanning = true;
        let _ = self.tx.send(None);
    }

    /// Re-reads one directory after the app changed it.
    pub fn refresh(&self, dir: &Path) {
        let _ = self.tx.send(Some(dir.to_owned()));
    }

    pub fn status(&self) -> Status {
        let mut s = self.status.lock().unwrap().clone();
        s.at = self.busy.lock().unwrap().first().filter(|_| s.scanning).map(|p| display(p));
        s
    }

    fn run(&self, fs: &Fs, exclude: &HashSet<String>, rx: Receiver<Option<PathBuf>>, every: Option<Duration>, file: &Path, key: &str) {
        let after = |wait: Option<Duration>| wait.and_then(|w| Instant::now().checked_add(w));
        let mut next = after(every);
        let mut dirty = false;
        loop {
            let scan_wait = next.map_or(Duration::MAX, |n| n.saturating_duration_since(Instant::now()));
            // Changes made in the app are saved once things have been quiet for a while.
            let first = match rx.recv_timeout(if dirty { scan_wait.min(Duration::from_secs(30)) } else { scan_wait }) {
                Ok(cmd) => Some(cmd),
                Err(RecvTimeoutError::Disconnected) => return,
                Err(RecvTimeoutError::Timeout) => None,
            };
            // Of many changes to a directory, such as a thousand uploads, one look at it is enough.
            if matches!(first, Some(Some(_))) {
                std::thread::sleep(Duration::from_millis(100));
            }
            let waiting: BTreeSet<_> = first.into_iter().chain(rx.try_iter()).collect();
            let scan = waiting.contains(&None) || next.is_some_and(|n| Instant::now() >= n);
            if scan {
                self.status.lock().unwrap().scanning = true;
                let start = Instant::now();
                let (read, errors) = self.walk(fs, exclude, vec![ROOT], true);
                if read > 0 || dirty {
                    self.save(file, key);
                    dirty = false;
                }
                let ms = start.elapsed().as_millis() as u64;
                // A first scan frees many temporary strings; hand that memory back.
                #[cfg(target_env = "gnu")]
                unsafe {
                    libc::malloc_trim(0);
                }
                let (files, dirs) = self.tree.read().unwrap().counts();
                eprintln!("index: {files} files, {dirs} dirs, read {read} dirs, {errors} errors, {ms} ms");
                let last_scan = Some(now_ns() as u64 / 1_000_000_000);
                *self.status.lock().unwrap() =
                    Status { files, dirs, last_scan, last_scan_ms: ms, last_read: read, errors, ..Default::default() };
                next = after(every);
            } else if waiting.is_empty() {
                self.save(file, key);
                dirty = false;
            } else {
                let ids: BTreeSet<_> = {
                    let t = self.tree.read().unwrap();
                    waiting.iter().flatten().map(|d| t.find(d)).collect()
                };
                dirty |= self.walk(fs, exclude, ids.into_iter().collect(), false).0 > 0;
                let mut s = self.status.lock().unwrap();
                (s.files, s.dirs) = self.tree.read().unwrap().counts();
            }
        }
    }

    /// Runs `f`, which looks at the directory `path`, so that a slow one can be noticed.
    fn watch<T>(&self, path: &Path, f: impl FnOnce() -> T) -> T {
        self.busy.lock().unwrap().push(path.to_owned());
        let begun = Instant::now();
        let result = f();
        self.busy.lock().unwrap().retain(|p| p != path);
        let s = begun.elapsed().as_secs();
        if s >= SLOW && self.slow.fetch_add(1, Relaxed) < 5 {
            eprintln!("index: {} took {s} s; add it to FB_EXCLUDE if it does not need to be searchable", display(path));
        }
        result
    }

    /// Brings the directories in `todo` up to date. A full walk also checks everything below them;
    /// otherwise only directories that are new to the index are followed.
    fn walk(&self, fs: &Fs, exclude: &HashSet<String>, mut todo: Vec<u32>, full: bool) -> (usize, usize) {
        let (mut read, mut errors) = (0, 0);
        self.slow.store(0, Relaxed);
        while !todo.is_empty() {
            let mut stale = Vec::new();
            while let Some(id) = todo.pop() {
                let t = self.tree.read().unwrap();
                let (Some(node), Some(path)) = (t.get(id), t.path(id)) else { continue };
                let known = node.mtime;
                drop(t);
                // One system call tells that nothing changed. This is not worth other threads.
                if full && known != UNREAD && self.watch(&path, || fs.mtime(&path)).is_ok_and(|m| m == known) {
                    todo.extend(self.tree.read().unwrap().get(id).into_iter().flat_map(|n| n.dirs.iter()));
                    continue;
                }
                stale.push((id, path));
                if stale.len() == ROUND {
                    break;
                }
            }
            let results = par(READERS, &stale, |(_, path)| self.watch(path, || self.look(fs, exclude, path)));
            let mut t = self.tree.write().unwrap();
            for ((id, path), result) in stale.into_iter().zip(results) {
                // Applying an earlier result of this round may have removed the directory and given its
                // number to another one.
                if t.path(id).as_ref() != Some(&path) {
                    continue;
                }
                match result {
                    Ok((mtime, list)) => {
                        read += 1;
                        let fresh = t.apply(id, mtime, list.files, list.dirs);
                        todo.extend(if full { t.get(id).map_or(vec![], |n| n.dirs.to_vec()) } else { fresh });
                    }
                    // A directory that disappeared goes away with its parent's listing.
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        todo.extend(t.get(id).filter(|_| !full && id != ROOT).map(|n| n.parent));
                    }
                    Err(e) => {
                        errors += 1;
                        if errors <= 5 {
                            eprintln!("index: cannot read {}: {e}", display(&path));
                        }
                    }
                }
            }
        }
        (read, errors)
    }

    /// Reads a directory. Returns the mtime to remember with the names.
    fn look(&self, fs: &Fs, exclude: &HashSet<String>, path: &Path) -> io::Result<(i64, Listing)> {
        let dir = fs.dir(path)?;
        let mtime = mtime(&rustix::fs::fstat(&dir)?);
        // A change in the same clock tick as this read would not move mtime again.
        let mut settled = now_ns() - mtime > 2_000_000_000;
        let list = read_names(&dir, path, exclude)?;
        for p in &list.parts {
            // Look again next time in case this process dies before finishing it.
            settled &= remove_orphan(&dir, p.as_ref(), self.started);
        }
        Ok((if settled { mtime } else { UNREAD }, list))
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
        // A regex compares without regard to case, in place and many bytes at a time. Folding each
        // name first would take most of the time.
        let word = |w: &str| RegexBuilder::new(&regex::escape(w)).case_insensitive(true).build().ok();
        let words: Vec<Regex> = query.split_whitespace().take(16).filter_map(word).collect();
        if words.is_empty() {
            return (vec![], false);
        }
        let all = (1u32 << words.len()) - 1;
        let mask =
            |words: &[Regex], name: &str| words.iter().enumerate().fold(0, |m, (i, w)| m | u32::from(w.is_match(name.as_bytes())) << i);
        let tree = self.tree.read().unwrap();
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
        let chunk = (tree.nodes.len() / threads / 2).max(1024);
        let parts: Vec<(usize, &[Option<Node>])> = tree.nodes.chunks(chunk).enumerate().map(|(i, c)| (i * chunk, c)).collect();
        // Each thread works on its own copy; sharing one would make them wait for each other.
        let own = par(threads, &parts, |(_, part)| {
            let words = words.clone();
            part.iter().map(|n| n.as_ref().map_or(0, |n| mask(&words, &n.name))).collect::<Vec<u32>>()
        })
        .concat();
        // The words found in a directory's own name and in those above it.
        let through = |mut id: u32| {
            let mut m = own[id as usize];
            while id != ROOT {
                id = tree.nodes[id as usize].as_ref().map_or(ROOT, |n| n.parent);
                m |= own[id as usize];
            }
            m
        };
        let mut hits = par(threads, &parts, |(base, part)| {
            let words = words.clone();
            let mut hits = Vec::new();
            for (i, n) in part.iter().enumerate() {
                let Some(n) = n else { continue };
                let id = (base + i) as u32;
                let above = through(id);
                if own[id as usize] != 0 && above == all {
                    hits.push((n.parent, &*n.name, true));
                }
                // Rules out most directories without looking at single names: words that no directory
                // name contains must all be in here somewhere.
                let here = |(_, w): (usize, &Regex)| w.is_match(n.files.as_bytes());
                let mut every = words.iter().enumerate();
                let possible = if above == all { every.any(here) } else { every.filter(|(i, _)| above >> i & 1 == 0).all(here) };
                if possible {
                    let wanted = |f: &&str| Some(mask(&words, f)).is_some_and(|m| m != 0 && m | above == all);
                    let matches = n.files.split('/').filter(wanted);
                    hits.extend(matches.take(limit + 1).map(|f| (id, f, false)));
                }
                if hits.len() > limit {
                    break;
                }
            }
            hits
        })
        .concat();
        let more = hits.len() > limit;
        hits.truncate(limit);
        let hit =
            |(dir, name, is_dir): (u32, &str, bool)| Hit { dir: display(&tree.path(dir).unwrap_or_default()), name: name.into(), is_dir };
        (hits.into_iter().map(hit).collect(), more)
    }
}

fn load(file: &Path, key: &str) -> Option<Tree> {
    let bytes = std::fs::read(file).ok()?;
    if let Ok(f) = std::fs::File::open(file) {
        cache::drop_range(&f, 0, 0);
    }
    let (k, mut tree): (&str, Tree) = postcard::from_bytes(&bytes).ok()?;
    tree.files = tree.nodes.iter().flatten().map(|n| count(&n.files)).sum();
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
        !s.scanning && s.last_scan.is_some()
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
    fn damaged_trees_are_refused() {
        let mut t = Tree::new();
        t.apply(ROOT, 0, "".into(), vec!["a".into(), "b".into(), "c".into()]);
        t.apply(ROOT, 0, "".into(), vec!["a".into()]);
        assert!(t.valid() && t.free.len() == 2);
        t.free[0] = t.free[1];
        assert!(!t.valid(), "a free id listed twice");
        t.free = vec![1];
        assert!(!t.valid(), "a free id in use");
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
        assert!(ix.search("f0/f1", 5).0.is_empty(), "names are matched one by one");
        assert!(ix.search(".", 5).0.is_empty(), "words are not patterns");
    }
}
