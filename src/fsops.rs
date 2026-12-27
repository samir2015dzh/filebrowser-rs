//! All access to the served tree. Paths go through `cap_std::fs::Dir`, which resolves them inside
//! the root (openat2 RESOLVE_BENEATH, with a user-space fallback on old kernels), so neither `..`
//! nor a symlink can reach outside.

use crate::cache;
use crate::error::{Result, bad};
use cap_std::fs::{Dir, DirBuilder, Metadata, MetadataExt, OpenOptions, OpenOptionsExt, PermissionsExt};
use rustix::fs::{AtFlags, Mode, OFlags, RenameFlags};
use serde::Serialize;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, LazyLock};

/// Name prefix of files still being written. They are hidden from listings and the index.
pub const PART_PREFIX: &str = ".fbrs-part-";
/// Partial uploads that can be continued later. They are kept for a while instead of being removed
/// as leftovers.
pub const UPLOAD_PREFIX: &str = ".fbrs-part-up-";
const KEEP_UPLOADS: i64 = 7 * 86400;

#[derive(Clone)]
pub struct Fs {
    root: Arc<Dir>,
}

#[derive(Serialize)]
pub struct Entry {
    pub name: String,
    pub dir: bool,
    pub link: bool,
    pub size: u64,
    pub mtime: i64,
    /// The name is not UTF-8 or the link is broken: shown, but it cannot be opened.
    pub bad: bool,
}

/// Progress and cancellation of a long operation.
pub trait Progress {
    /// Reports copied bytes. False means stop.
    fn bytes(&self, n: u64) -> bool;
}

/// Turns an API path into one relative to the root. The root itself is ".".
pub fn rel(path: &str) -> Result<PathBuf> {
    if path.contains('\0') {
        return bad("路径无效");
    }
    let mut out = PathBuf::new();
    for c in Path::new(path).components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(n) => out.push(n),
            _ => return bad("路径无效"),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    Ok(out)
}

pub fn is_root(p: &Path) -> bool {
    p == Path::new(".")
}

/// "/a/b" form of a relative path.
pub fn display(p: &Path) -> String {
    if is_root(p) { "/".into() } else { format!("/{}", p.to_string_lossy()) }
}

pub fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) || name.len() > 255 {
        return bad("名称无效");
    }
    if name.starts_with(PART_PREFIX) {
        return bad("该名称前缀由系统保留");
    }
    Ok(())
}

pub fn part_name() -> OsString {
    format!("{PART_PREFIX}{}", crate::auth::random_token()).into()
}

/// `Dir` holds an O_PATH descriptor, which cannot be read or changed. This opens a real one.
pub fn readable(dir: &Dir) -> io::Result<OwnedFd> {
    Ok(rustix::fs::openat(dir, ".", OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?)
}

/// Only root may give files away. Without this, everything a container running as root writes would
/// belong to root, and other programs using the same folders could not change it.
static CHOWN: LazyLock<bool> = LazyLock::new(|| rustix::process::geteuid().is_root());

/// Gives a new item the owner of the directory it is in. Best effort: some file systems have no owners.
pub fn adopt(dir: &Dir, name: &OsStr) {
    if *CHOWN && let Ok(m) = dir.dir_metadata() {
        set_owner(dir, name, &m);
    }
}

fn set_owner(dir: &Dir, name: &OsStr, like: &Metadata) {
    if *CHOWN {
        let (u, g) = (rustix::fs::Uid::from_raw(like.uid()), rustix::fs::Gid::from_raw(like.gid()));
        let _ = rustix::fs::chownat(dir, name, Some(u), Some(g), AtFlags::SYMLINK_NOFOLLOW);
    }
}

fn id(m: &Metadata) -> (u64, u64) {
    (m.dev(), m.ino())
}

fn other(msg: &str) -> io::Error {
    io::Error::other(msg)
}

/// "name (n).ext", used when the target exists and the user asked to keep both.
pub fn numbered(name: &OsStr, n: u32) -> OsString {
    let p = Path::new(name);
    let mut out = p.file_stem().unwrap_or(name).to_os_string();
    out.push(format!(" ({n})"));
    if let Some(ext) = p.extension() {
        out.push(".");
        out.push(ext);
    }
    out
}

/// Renames without replacing an existing target. Some FUSE and network file systems lack
/// RENAME_NOREPLACE; there it checks first.
fn rename_new(from: &Dir, a: &OsStr, to: &Dir, b: &OsStr) -> io::Result<()> {
    match rustix::fs::renameat_with(from, a, to, b, RenameFlags::NOREPLACE) {
        Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOSYS | rustix::io::Errno::OPNOTSUPP) => {
            if to.symlink_metadata(b).is_ok() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            Ok(rustix::fs::renameat(from, a, to, b)?)
        }
        r => Ok(r?),
    }
}

#[derive(Clone, Copy, PartialEq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Conflict {
    Fail,
    Rename,
    Overwrite,
}

/// Whether a file here can be written in several goes. Mounts of cloud storage may send a file off
/// each time it is closed, so of the FUSE file systems only those known to be backed by a local disk
/// count.
pub fn appendable(dir: &Dir) -> bool {
    use std::os::fd::AsRawFd;
    let kind = || {
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", dir.as_raw_fd())).ok()?;
        let id = info.lines().find_map(|l| l.strip_prefix("mnt_id:"))?.trim().to_owned();
        let mounts = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
        mount_type(&mounts, &id).map(str::to_owned)
    };
    kind().is_none_or(|k| !k.starts_with("fuse") || matches!(&*k, "fuseblk" | "fuse.mergerfs" | "fuse.shfs"))
}

fn mount_type<'a>(mountinfo: &'a str, id: &str) -> Option<&'a str> {
    let line = mountinfo.lines().find(|l| l.split(' ').next() == Some(id))?;
    line.split_once(" - ")?.1.split(' ').next()
}

/// Splits a new file's path into directory and name, checking every part of it.
pub fn target(path: &Path) -> Result<(PathBuf, OsString)> {
    let Some(name) = path.file_name() else { return bad("缺少文件名") };
    path.iter().try_for_each(|p| check_name(&p.to_string_lossy()))?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    Ok((parent.into(), name.into()))
}

/// Finds out before an upload what `place` would refuse after it.
pub fn check_conflict(dir: &Dir, name: &OsStr, conflict: Conflict) -> io::Result<()> {
    match (dir.symlink_metadata(name), conflict) {
        (Ok(_), Conflict::Fail) => Err(io::ErrorKind::AlreadyExists.into()),
        (Ok(m), Conflict::Overwrite) if m.is_dir() => Err(other("不能覆盖已有的目录")),
        _ => Ok(()),
    }
}

/// Moves a finished item to its final name, honouring the conflict policy. Returns that name.
pub fn place(from: &Dir, tmp: &OsStr, to: &Dir, name: &OsStr, conflict: Conflict) -> io::Result<OsString> {
    if conflict == Conflict::Overwrite {
        if let Ok(old) = to.symlink_metadata(name)
            && (old.is_dir() || from.symlink_metadata(tmp)?.is_dir())
        {
            return Err(other("不能覆盖已有的目录"));
        }
        rustix::fs::renameat(from, tmp, to, name)?;
        return Ok(name.into());
    }
    let mut target = name.to_os_string();
    for n in 1..=999 {
        match rename_new(from, tmp, to, &target) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && conflict == Conflict::Rename => {
                target = numbered(name, n);
            }
            r => return r.map(|_| target),
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

impl Fs {
    pub fn open(root: &Path) -> io::Result<Self> {
        Ok(Self { root: Arc::new(Dir::open_ambient_dir(root, cap_std::ambient_authority())?) })
    }

    /// A file system rooted at a subdirectory; nothing above it is reachable.
    pub fn sub(&self, p: &Path) -> io::Result<Self> {
        Ok(Self { root: Arc::new(self.dir(p)?) })
    }

    pub fn dir(&self, p: &Path) -> io::Result<Dir> {
        self.root.open_dir(p)
    }

    /// Opens the parent directory of `p` and returns it with the final name.
    pub fn parent(&self, p: &Path) -> io::Result<(Dir, OsString)> {
        let name = p.file_name().ok_or_else(|| other("不能对根目录执行此操作"))?;
        let up = p.parent().filter(|u| !u.as_os_str().is_empty()).unwrap_or(Path::new("."));
        Ok((self.dir(up)?, name.into()))
    }

    pub fn metadata(&self, p: &Path) -> io::Result<Metadata> {
        self.root.metadata(p)
    }

    pub fn list(&self, p: &Path) -> io::Result<Vec<Entry>> {
        let dir = self.dir(p)?;
        let mut out = Vec::new();
        for e in dir.entries()? {
            let raw = e?.file_name();
            let name = raw.to_string_lossy().into_owned();
            if name.starts_with(PART_PREFIX) {
                continue;
            }
            // An entry can vanish between readdir and stat.
            let Ok(own) = dir.symlink_metadata(&raw) else { continue };
            let link = own.is_symlink();
            let target = if link { dir.metadata(&raw).ok() } else { None };
            let broken = link && target.is_none();
            let m = target.unwrap_or(own);
            out.push(Entry {
                bad: broken || raw.to_str().is_none() || !(m.is_dir() || m.is_file()),
                name,
                dir: m.is_dir(),
                link,
                size: if m.is_file() { m.len() } else { 0 },
                mtime: m.mtime(),
            });
        }
        Ok(out)
    }

    /// Opens a regular file for reading.
    pub fn read(&self, p: &Path) -> io::Result<(File, Metadata)> {
        read_in(&self.root, p.as_os_str())
    }

    pub fn mkdir(&self, p: &Path) -> io::Result<()> {
        let (dir, name) = self.parent(p)?;
        dir.create_dir(&name)?;
        adopt(&dir, &name);
        Ok(())
    }

    pub fn mkdir_all(&self, p: &Path) -> io::Result<()> {
        let mut at = PathBuf::new();
        for part in p.iter().filter(|p| *p != ".") {
            at.push(part);
            match self.mkdir(&at) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }

    pub fn rename(&self, p: &Path, name: &str) -> io::Result<()> {
        let (dir, old) = self.parent(p)?;
        not_a_mount(&dir, &old)?;
        rename_new(&dir, &old, &dir, OsStr::new(name))
    }

    pub fn delete(&self, p: &Path, job: &dyn Progress) -> io::Result<()> {
        let (dir, name) = self.parent(p)?;
        not_a_mount(&dir, &name)?;
        remove_tree(&dir, &name, job)
    }

    /// Bytes in a tree, for progress. Unreadable parts count as zero.
    pub fn size(&self, p: &Path) -> u64 {
        self.parent(p).map(|(d, n)| tree_size(&d, &n)).unwrap_or(0)
    }

    /// Copies or moves `src` into the directory `dst`. Returns the new path. Data is written under a
    /// temporary name first, so an interrupted copy never looks complete.
    pub fn transfer(&self, src: &Path, dst: &Path, mv: bool, conflict: Conflict, job: &dyn Progress) -> io::Result<PathBuf> {
        let (from, name) = self.parent(src)?;
        let to = self.dir(dst)?;
        let meta = from.symlink_metadata(&name)?;
        if meta.is_dir() && self.inside(&to, id(&meta))? {
            return Err(other("不能把目录放进它自己里面"));
        }
        let same_dir = id(&from.dir_metadata()?) == id(&to.dir_metadata()?);
        if same_dir && (mv || conflict == Conflict::Overwrite) {
            return Err(other("源和目标是同一个位置"));
        }
        // Fail before copying gigabytes, not after.
        if let Ok(old) = to.symlink_metadata(&name) {
            match conflict {
                Conflict::Fail => return Err(io::ErrorKind::AlreadyExists.into()),
                Conflict::Overwrite if old.is_dir() || meta.is_dir() => return Err(other("不能覆盖已有的目录")),
                Conflict::Overwrite if id(&old) == id(&meta) => return Err(other("源和目标是同一个文件")),
                _ => {}
            }
        }
        if mv {
            not_a_mount(&from, &name)?;
            match place(&from, &name, &to, &name, conflict) {
                Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {}
                r => return r.map(|n| join(dst, &n)),
            }
        }
        let tmp = part_name();
        let sync = || if meta.is_dir() || meta.len() < cache::SMALL { Ok(rustix::fs::syncfs(readable(&to)?)?) } else { Ok(()) };
        let done = copy_tree(&from, &name, &to, &tmp, job).and_then(|_| sync()).and_then(|_| place(&to, &tmp, &to, &name, conflict));
        let placed = match done {
            Ok(n) => n,
            Err(e) => {
                let _ = remove_tree(&to, &tmp, &NoCancel);
                return Err(e);
            }
        };
        if mv {
            remove_tree(&from, &name, &NoCancel)
                .map_err(|e| other(&format!("已复制到目标，但删除源文件失败：{}", crate::error::io_message(&e).1)))?;
        }
        Ok(join(dst, &placed))
    }

    /// Whether `dir` is the directory `id_` or below it, by walking up to the root.
    fn inside(&self, dir: &Dir, id_: (u64, u64)) -> io::Result<bool> {
        let root = id(&self.root.dir_metadata()?);
        let mut cur = dir.try_clone()?;
        loop {
            let me = id(&cur.dir_metadata()?);
            if me == id_ {
                return Ok(true);
            }
            if me == root {
                return Ok(false);
            }
            let up = rustix::fs::openat(&cur, "..", OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?;
            cur = Dir::from_std_file(File::from(up));
            if id(&cur.dir_metadata()?) == me {
                return Ok(false);
            }
        }
    }

    pub fn free_space(&self, p: &Path) -> io::Result<(u64, u64)> {
        let s = rustix::fs::fstatvfs(&self.dir(p)?)?;
        Ok((s.f_bavail * s.f_frsize, s.f_blocks * s.f_frsize))
    }
}

pub fn join(dir: &Path, name: &OsStr) -> PathBuf {
    if is_root(dir) { PathBuf::from(name) } else { dir.join(name) }
}

struct NoCancel;
impl Progress for NoCancel {
    fn bytes(&self, _: u64) -> bool {
        true
    }
}

/// Deleting or renaming a mount point would empty a whole disk before failing.
fn not_a_mount(dir: &Dir, name: &OsStr) -> io::Result<()> {
    let m = dir.symlink_metadata(name)?;
    if m.is_dir() && m.dev() != dir.dir_metadata()?.dev() {
        return Err(other("这是一个挂载点，不能删除、改名或移动"));
    }
    Ok(())
}

pub fn read_in(dir: &Dir, name: &OsStr) -> io::Result<(File, Metadata)> {
    // O_NONBLOCK: opening a named pipe must not hang.
    let f = dir.open_with(name, OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK))?;
    let m = f.metadata()?;
    if m.is_dir() {
        return Err(io::ErrorKind::IsADirectory.into());
    }
    if !m.is_file() {
        return Err(other("不是普通文件"));
    }
    Ok((f.into_std(), m))
}

pub fn create_in(dir: &Dir, name: &OsStr) -> io::Result<File> {
    Ok(dir.open_with(name, OpenOptions::new().write(true).create_new(true))?.into_std())
}

/// Removes a partial file or directory left behind by an earlier process. Returns false if it may
/// belong to this one, or is an upload that may still be continued.
pub fn remove_orphan(dir: &Dir, name: &OsStr, started: i64) -> bool {
    let upload = name.to_string_lossy().starts_with(UPLOAD_PREFIX);
    let before = if upload { crate::auth::now() - KEEP_UPLOADS } else { started };
    dir.symlink_metadata(name).is_ok_and(|m| m.ctime() < before) && remove_tree(dir, name, &NoCancel).is_ok()
}

fn tree_size(dir: &Dir, name: &OsStr) -> u64 {
    let Ok(m) = dir.symlink_metadata(name) else { return 0 };
    if m.is_file() {
        return m.len();
    }
    if !m.is_dir() {
        return 0;
    }
    let Ok(d) = dir.open_dir(name) else { return 0 };
    let Ok(it) = d.entries() else { return 0 };
    it.flatten().map(|e| tree_size(&d, &e.file_name())).sum()
}

fn remove_tree(dir: &Dir, name: &OsStr, job: &dyn Progress) -> io::Result<()> {
    if !job.bytes(0) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    if !dir.symlink_metadata(name)?.is_dir() {
        return dir.remove_file(name);
    }
    let d = dir.open_dir(name)?;
    if d.dir_metadata()?.dev() != dir.dir_metadata()?.dev() {
        return Err(other("目录里有挂载点，已停止删除"));
    }
    // Collected first: removing while iterating may skip entries.
    let names = d.entries()?.map(|e| e.map(|e| e.file_name())).collect::<io::Result<Vec<_>>>()?;
    for n in names {
        remove_tree(&d, &n, job)?;
    }
    dir.remove_dir(name)
}

fn copy_tree(from: &Dir, name: &OsStr, to: &Dir, new: &OsStr, job: &dyn Progress) -> io::Result<()> {
    let m = from.symlink_metadata(name)?;
    let times = rustix::fs::Timestamps {
        last_access: rustix::fs::Timespec { tv_sec: m.atime(), tv_nsec: m.atime_nsec() as _ },
        last_modification: rustix::fs::Timespec { tv_sec: m.mtime(), tv_nsec: m.mtime_nsec() as _ },
    };
    let mode = Mode::from_raw_mode(m.permissions().mode() & 0o777);
    if m.is_symlink() {
        let target = rustix::fs::readlinkat(from, name, Vec::new())?;
        rustix::fs::symlinkat(&target, to, new)?;
        set_owner(to, new, &m);
        let _ = rustix::fs::utimensat(to, new, &times, AtFlags::SYMLINK_NOFOLLOW);
    } else if m.is_dir() {
        let src = from.open_dir(name)?;
        to.create_dir_with(new, &DirBuilder::new())?;
        let dst = to.open_dir(new)?;
        for e in src.entries()? {
            let n = e?.file_name();
            if !n.to_string_lossy().starts_with(PART_PREFIX) {
                copy_tree(&src, &n, &dst, &n, job)?;
            }
        }
        // Not every file system stores owners, modes and times (exFAT, SMB); the data is what matters.
        set_owner(to, new, &m);
        let dst = readable(&dst)?;
        let _ = rustix::fs::fchmod(&dst, mode);
        let _ = rustix::fs::futimens(&dst, &times);
    } else if m.is_file() {
        let (src, _) = read_in(from, name)?;
        let mut dst = create_in(to, new)?;
        cache::copy(src, &mut dst, |n| job.bytes(n))?;
        set_owner(to, new, &m);
        let _ = rustix::fs::fchmod(&dst, mode);
        let _ = rustix::fs::futimens(&dst, &times);
    } else {
        return Err(other(&format!("不支持复制特殊文件：{}", name.to_string_lossy())));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn setup() -> (tempfile::TempDir, Fs) {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("root");
        fs::create_dir_all(r.join("a/b")).unwrap();
        fs::create_dir(r.join("dst")).unwrap();
        fs::write(r.join("a/b/f.txt"), "hello").unwrap();
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_500_000_000);
        File::open(r.join("a/b")).unwrap().set_modified(old).unwrap();
        fs::set_permissions(r.join("a/b"), std::os::unix::fs::PermissionsExt::from_mode(0o750)).unwrap();
        fs::write(t.path().join("secret"), "x").unwrap();
        std::os::unix::fs::symlink("../secret", r.join("out")).unwrap();
        std::os::unix::fs::symlink("/etc", r.join("etc")).unwrap();
        std::os::unix::fs::symlink("../a", r.join("dst/loop")).unwrap();
        let f = Fs::open(&r).unwrap();
        (t, f)
    }
    fn p(s: &str) -> PathBuf {
        rel(s).unwrap()
    }

    #[test]
    fn cannot_leave_root() {
        let (_t, f) = setup();
        assert!(rel("/a/../../x").is_err());
        assert!(f.read(&p("/out")).is_err());
        assert!(f.list(&p("/etc")).is_err());
        assert!(f.read(&p("/etc/passwd")).is_err());
        let e = f.list(&p("/")).unwrap();
        assert!(e.iter().find(|e| e.name == "out").unwrap().bad);
        let sub = f.sub(&p("/dst")).unwrap();
        assert!(sub.list(&p("/loop")).is_err(), "a share must not follow links out of itself");
    }

    #[test]
    fn copy_move_and_conflicts() {
        let (t, f) = setup();
        let r = t.path().join("root");
        assert_eq!(f.transfer(&p("/a"), &p("/dst"), false, Conflict::Fail, &NoCancel).unwrap(), p("/dst/a"));
        assert_eq!(fs::read(r.join("dst/a/b/f.txt")).unwrap(), b"hello");
        for f in ["a", "a/b", "a/b/f.txt"] {
            let (x, y) = (fs::metadata(r.join(f)).unwrap(), fs::metadata(r.join("dst").join(f)).unwrap());
            assert_eq!((x.modified().unwrap(), x.permissions()), (y.modified().unwrap(), y.permissions()), "{f}");
        }
        let e = f.transfer(&p("/a"), &p("/dst"), false, Conflict::Fail, &NoCancel).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(f.transfer(&p("/a"), &p("/dst"), true, Conflict::Rename, &NoCancel).unwrap(), p("/dst/a (1)"));
        assert!(!r.join("a").exists());
        fs::write(r.join("f.txt"), "new").unwrap();
        f.transfer(&p("/f.txt"), &p("/dst/a/b"), true, Conflict::Overwrite, &NoCancel).unwrap();
        assert_eq!(fs::read(r.join("dst/a/b/f.txt")).unwrap(), b"new");
        // Same directory: duplicate is fine, overwriting itself is not.
        assert_eq!(f.transfer(&p("/dst/a/b/f.txt"), &p("/dst/a/b"), false, Conflict::Rename, &NoCancel).unwrap(), p("/dst/a/b/f (1).txt"));
        assert!(f.transfer(&p("/dst/a/b/f.txt"), &p("/dst/a/b"), false, Conflict::Overwrite, &NoCancel).is_err());
    }

    #[test]
    fn no_copy_into_itself_even_through_a_link() {
        let (t, f) = setup();
        assert!(f.transfer(&p("/a"), &p("/a/b"), false, Conflict::Fail, &NoCancel).is_err());
        assert!(f.transfer(&p("/a"), &p("/dst/loop/b"), false, Conflict::Fail, &NoCancel).is_err());
        assert_eq!(fs::read_dir(t.path().join("root/a/b")).unwrap().count(), 1);
    }

    #[test]
    fn owners() {
        if !*CHOWN {
            return;
        }
        let (t, f) = setup();
        let r = t.path().join("root");
        let own = |p: &str| {
            let m = fs::symlink_metadata(r.join(p)).unwrap();
            (std::os::unix::fs::MetadataExt::uid(&m), std::os::unix::fs::MetadataExt::gid(&m))
        };
        fs::create_dir(r.join("mine")).unwrap();
        std::os::unix::fs::chown(r.join("mine"), Some(1234), Some(1235)).unwrap();
        f.mkdir_all(Path::new("mine/x/y")).unwrap();
        f.mkdir_all(Path::new("mine/x")).unwrap();
        assert_eq!((own("mine/x"), own("mine/x/y")), ((1234, 1235), (1234, 1235)));
        fs::write(r.join("mine/x/f"), "1").unwrap();
        std::os::unix::fs::chown(r.join("mine/x/f"), Some(77), Some(78)).unwrap();
        fs::create_dir(r.join("copy")).unwrap();
        f.transfer(Path::new("mine/x"), Path::new("copy"), false, Conflict::Fail, &NoCancel).unwrap();
        assert_eq!((own("copy"), own("copy/x"), own("copy/x/f")), ((0, 0), (1234, 1235), (77, 78)));
    }

    #[test]
    fn failed_copy_leaves_nothing() {
        struct Stop;
        impl Progress for Stop {
            fn bytes(&self, n: u64) -> bool {
                n == 0
            }
        }
        let (t, f) = setup();
        assert!(f.transfer(&p("/a"), &p("/dst"), false, Conflict::Fail, &Stop).is_err());
        assert_eq!(fs::read_dir(t.path().join("root/dst")).unwrap().count(), 1);
        assert!(t.path().join("root/a/b/f.txt").exists());
    }

    #[test]
    fn delete_does_not_follow_links_or_touch_root() {
        let (t, f) = setup();
        f.delete(&p("/dst"), &NoCancel).unwrap();
        assert!(t.path().join("root/a/b/f.txt").exists());
        f.delete(&p("/out"), &NoCancel).unwrap();
        assert!(t.path().join("secret").exists());
        assert!(f.delete(&p("/"), &NoCancel).is_err());
    }

    #[test]
    fn rename_never_replaces() {
        let (_t, f) = setup();
        assert_eq!(f.rename(&p("/a"), "dst").unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        f.rename(&p("/a"), "c").unwrap();
        assert!(f.metadata(&p("/c/b/f.txt")).is_ok());
    }

    #[test]
    fn mount_types() {
        let m = "36 35 98:0 / /mnt rw shared:1 - ext4 /dev/sda1 rw\n40 36 0:50 / /mnt/cd2 rw - fuse.CloudFS CloudFS rw\n";
        assert_eq!(mount_type(m, "40"), Some("fuse.CloudFS"));
        assert_eq!(mount_type(m, "36"), Some("ext4"));
        assert_eq!(mount_type(m, "4"), None);
    }

    #[test]
    fn unfinished_uploads_are_kept_for_a_while() {
        let t = tempfile::tempdir().unwrap();
        let d = Dir::open_ambient_dir(t.path(), cap_std::ambient_authority()).unwrap();
        let (old, new) = (format!("{PART_PREFIX}x"), format!("{UPLOAD_PREFIX}x"));
        d.write(&old, "").unwrap();
        d.write(&new, "").unwrap();
        let later = crate::auth::now() + 10;
        assert!(remove_orphan(&d, old.as_ref(), later) && !d.exists(&old));
        assert!(!remove_orphan(&d, new.as_ref(), later) && d.exists(&new));
    }
}
