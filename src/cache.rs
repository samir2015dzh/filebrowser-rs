//! Sequential file I/O that does not leave a trail in the kernel page cache.
//!
//! Reading or writing a 50 GB movie normally leaves gigabytes of page cache charged to the
//! container. Everything here is touched once, so pages are dropped as soon as they are used.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;

/// How much may stay cached behind the current position.
const WINDOW: u64 = 8 << 20;
/// `copy` leaves files below this size to be synced together by its caller: one flush per file makes
/// copying many small files very slow.
pub const SMALL: u64 = 1 << 20;

/// Drops clean pages in the range; `len == 0` means "to the end of the file". Best effort.
pub fn drop_range(f: &File, off: u64, len: u64) {
    unsafe { libc::posix_fadvise(f.as_raw_fd(), off as _, len as _, libc::POSIX_FADV_DONTNEED) };
}

fn flush_range(f: &File, off: u64, len: u64, flags: u32) {
    unsafe { libc::sync_file_range(f.as_raw_fd(), off as _, len as _, flags) };
}

/// Reader that evicts what it has already returned.
pub struct Uncached {
    file: File,
    pos: u64,
    dropped: u64,
}

impl Uncached {
    /// `file` must already be positioned at `pos`.
    pub fn new(file: File, pos: u64) -> Self {
        Self { file, pos, dropped: pos & !4095 }
    }
}

impl Read for Uncached {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(buf)?;
        self.pos += n as u64;
        if self.pos - self.dropped >= WINDOW {
            drop_range(&self.file, self.dropped, self.pos - self.dropped);
            self.dropped = self.pos & !4095;
        }
        Ok(n)
    }
}

impl Drop for Uncached {
    fn drop(&mut self) {
        // To the end of the file: this also evicts pages that read-ahead fetched past `pos`.
        drop_range(&self.file, self.dropped, 0);
    }
}

/// Keeps a file that is being written sequentially out of the page cache. Dirty pages cannot be
/// dropped, so each window is sent to disk first and evicted once the next one is full.
#[derive(Default)]
pub struct WriteBehind {
    started: u64,
    dropped: u64,
}

impl WriteBehind {
    /// For a file that is continued at `pos`.
    pub fn at(pos: u64) -> Self {
        Self { started: pos, dropped: pos }
    }

    pub fn advance(&mut self, f: &File, pos: u64) {
        if pos - self.started < WINDOW {
            return;
        }
        flush_range(f, self.started, pos - self.started, libc::SYNC_FILE_RANGE_WRITE);
        if self.started > self.dropped {
            let (off, len) = (self.dropped, self.started - self.dropped);
            flush_range(f, off, len, libc::SYNC_FILE_RANGE_WAIT_BEFORE | libc::SYNC_FILE_RANGE_WRITE | libc::SYNC_FILE_RANGE_WAIT_AFTER);
            drop_range(f, off, len);
            self.dropped = self.started;
        }
        self.started = pos;
    }

    /// Makes the data durable, then evicts the rest.
    pub fn finish(&self, f: &File) -> io::Result<()> {
        f.sync_data()?;
        drop_range(f, 0, 0);
        Ok(())
    }
}

/// Copies all of `src` to `dst`, calling `progress` with each chunk size. `progress` returns false
/// to cancel.
pub fn copy(src: File, dst: &mut File, progress: &dyn Fn(u64) -> bool) -> io::Result<()> {
    const CHUNK: usize = 8 << 20;
    let mut behind = WriteBehind::default();
    let mut pos = 0u64;
    let cancelled = || io::Error::new(io::ErrorKind::Interrupted, "cancelled");
    // Reflinks on btrfs/xfs, in-kernel copy elsewhere. Falls back below when it copies nothing:
    // unsupported pairs fail, and some special files report 0 bytes.
    loop {
        let n = unsafe { libc::copy_file_range(src.as_raw_fd(), std::ptr::null_mut(), dst.as_raw_fd(), std::ptr::null_mut(), CHUNK, 0) };
        if n < 0 && pos > 0 {
            return Err(io::Error::last_os_error());
        }
        if n <= 0 {
            break;
        }
        drop_range(&src, pos, n as u64);
        pos += n as u64;
        behind.advance(dst, pos);
        if !progress(n as u64) {
            return Err(cancelled());
        }
    }
    let mut reader = Uncached::new(src, pos);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n])?;
        pos += n as u64;
        behind.advance(dst, pos);
        if !progress(n as u64) {
            return Err(cancelled());
        }
    }
    if pos < SMALL {
        flush_range(dst, 0, 0, libc::SYNC_FILE_RANGE_WRITE);
        return Ok(());
    }
    behind.finish(dst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_is_exact_and_cancellable() {
        let dir = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..20_000_000u32).map(|i| (i % 251) as u8).collect();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::write(&a, &data).unwrap();
        let seen = std::cell::Cell::new(0);
        copy(File::open(&a).unwrap(), &mut File::create(&b).unwrap(), &|n| {
            seen.set(seen.get() + n);
            true
        })
        .unwrap();
        assert_eq!(seen.get(), data.len() as u64);
        assert!(std::fs::read(&b).unwrap() == data);
        assert!(copy(File::open(&a).unwrap(), &mut File::create(&b).unwrap(), &|_| false).is_err());
    }

    #[test]
    fn reader_returns_everything() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a");
        let data: Vec<u8> = (0..18_000_001u32).map(|i| (i % 253) as u8).collect();
        std::fs::write(&p, &data).unwrap();
        let mut out = Vec::new();
        Uncached::new(File::open(&p).unwrap(), 0).read_to_end(&mut out).unwrap();
        assert!(out == data);
    }
}
