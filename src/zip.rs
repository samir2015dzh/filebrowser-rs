//! Streaming ZIP writer. Entries are stored, not compressed: media does not compress, and this
//! needs no memory or temporary file. ZIP64 records are written where sizes require them.

use crate::cache::Uncached;
use crate::fsops::{PART_PREFIX, read_in};
use cap_std::fs::{Dir, MetadataExt};
use std::ffi::OsStr;
use std::io::{self, Read, Write};

const MAX32: u64 = 0xFFFF_FFFF;

struct Record {
    name: String,
    crc: u32,
    size: u64,
    offset: u64,
    time: u32,
    dir: bool,
}

pub struct Zip<W> {
    out: W,
    pos: u64,
    records: Vec<Record>,
}

/// DOS date and time in UTC, packed as time | date << 16.
fn dos_time(unix: i64) -> u32 {
    // 1980-01-01 to 2107-12-31, the range the format can hold.
    let t = unix.clamp(315_532_800, 4_354_819_198);
    let (days, secs) = (t.div_euclid(86400), t.rem_euclid(86400) as u32);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = (yoe + era * 400 + i64::from(m <= 2)) as u32;
    let time = ((secs / 3600) << 11) | ((secs / 60 % 60) << 5) | (secs % 60 / 2);
    let date = ((y - 1980) << 9) | (m << 5) | d;
    time | (date << 16)
}

impl<W: Write> Zip<W> {
    pub fn new(out: W) -> Self {
        Self { out, pos: 0, records: vec![] }
    }

    fn put(&mut self, b: &[u8]) -> io::Result<()> {
        self.pos += b.len() as u64;
        self.out.write_all(b)
    }

    fn entry(&mut self, name: String, dir: bool, size: u64, mtime: i64, mut data: impl Read) -> io::Result<()> {
        if name.len() > 0xFFFF {
            return Err(io::ErrorKind::InvalidFilename.into());
        }
        let offset = self.pos;
        let time = dos_time(mtime);
        let big = size >= MAX32;
        let mut h = Vec::with_capacity(64 + name.len());
        h.extend(0x0403_4b50u32.to_le_bytes());
        h.extend((if big { 45u16 } else { 20 }).to_le_bytes());
        // UTF-8 names; for files the CRC follows the data.
        h.extend((if dir { 0x0800u16 } else { 0x0808 }).to_le_bytes());
        h.extend(0u16.to_le_bytes());
        h.extend(time.to_le_bytes());
        h.extend(0u32.to_le_bytes());
        let short = if big { u32::MAX } else { size as u32 };
        h.extend(short.to_le_bytes());
        h.extend(short.to_le_bytes());
        h.extend((name.len() as u16).to_le_bytes());
        h.extend((if big { 20u16 } else { 0 }).to_le_bytes());
        h.extend(name.as_bytes());
        if big {
            h.extend(1u16.to_le_bytes());
            h.extend(16u16.to_le_bytes());
            h.extend(size.to_le_bytes());
            h.extend(size.to_le_bytes());
        }
        self.put(&h)?;
        let mut crc = crc32fast::Hasher::new();
        if !dir {
            let mut buf = vec![0u8; 256 << 10];
            let mut left = size;
            while left > 0 {
                let want = left.min(buf.len() as u64) as usize;
                let n = data.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(io::Error::other("文件在打包时变短了"));
                }
                crc.update(&buf[..n]);
                self.put(&buf[..n])?;
                left -= n as u64;
            }
        }
        let crc = crc.finalize();
        if !dir {
            let mut d = Vec::with_capacity(24);
            d.extend(0x0807_4b50u32.to_le_bytes());
            d.extend(crc.to_le_bytes());
            if big {
                d.extend(size.to_le_bytes());
                d.extend(size.to_le_bytes());
            } else {
                d.extend((size as u32).to_le_bytes());
                d.extend((size as u32).to_le_bytes());
            }
            self.put(&d)?;
        }
        self.records.push(Record { name, crc, size, offset, time, dir });
        Ok(())
    }

    /// Adds a file or a whole directory. Symlinks and special files are left out.
    pub fn add(&mut self, parent: &Dir, name: &OsStr, prefix: &str) -> io::Result<()> {
        let m = parent.symlink_metadata(name)?;
        let label = format!("{prefix}{}", name.to_string_lossy());
        if m.is_file() {
            let (f, m) = read_in(parent, name)?;
            return self.entry(label, false, m.len(), m.mtime(), Uncached::new(f, 0));
        }
        if !m.is_dir() {
            return Ok(());
        }
        let label = label + "/";
        self.entry(label.clone(), true, 0, m.mtime(), io::empty())?;
        let d = parent.open_dir(name)?;
        let mut names = d.entries()?.map(|e| e.map(|e| e.file_name())).collect::<io::Result<Vec<_>>>()?;
        names.retain(|n| !n.to_string_lossy().starts_with(PART_PREFIX));
        names.sort();
        names.iter().try_for_each(|n| self.add(&d, n, &label))
    }

    pub fn finish(mut self) -> io::Result<()> {
        let start = self.pos;
        let records = std::mem::take(&mut self.records);
        for r in &records {
            let mut extra = Vec::new();
            let mut clip = |v: u64| {
                if v >= MAX32 {
                    extra.extend(v.to_le_bytes());
                    u32::MAX
                } else {
                    v as u32
                }
            };
            let (size, packed, offset) = (clip(r.size), clip(r.size), clip(r.offset));
            let extra_len = if extra.is_empty() { 0 } else { extra.len() as u16 + 4 };
            let mut h = Vec::with_capacity(80 + r.name.len());
            h.extend(0x0201_4b50u32.to_le_bytes());
            // Made on Unix, so the mode below is honoured.
            h.extend((3u16 << 8 | 45).to_le_bytes());
            h.extend((if extra_len > 0 { 45u16 } else { 20 }).to_le_bytes());
            h.extend((if r.dir { 0x0800u16 } else { 0x0808 }).to_le_bytes());
            h.extend(0u16.to_le_bytes());
            h.extend(r.time.to_le_bytes());
            h.extend(r.crc.to_le_bytes());
            h.extend(packed.to_le_bytes());
            h.extend(size.to_le_bytes());
            h.extend((r.name.len() as u16).to_le_bytes());
            h.extend(extra_len.to_le_bytes());
            h.extend([0u8; 6]);
            let mode: u32 = if r.dir { 0o040755 << 16 | 0x10 } else { 0o100644 << 16 };
            h.extend(mode.to_le_bytes());
            h.extend(offset.to_le_bytes());
            h.extend(r.name.as_bytes());
            if extra_len > 0 {
                h.extend(1u16.to_le_bytes());
                h.extend((extra.len() as u16).to_le_bytes());
                h.extend(&extra);
            }
            self.put(&h)?;
        }
        let (count, size) = (records.len() as u64, self.pos - start);
        if count >= 0xFFFF || size >= MAX32 || start >= MAX32 {
            let at = self.pos;
            let mut e = Vec::with_capacity(76);
            e.extend(0x0606_4b50u32.to_le_bytes());
            e.extend(44u64.to_le_bytes());
            e.extend((3u16 << 8 | 45).to_le_bytes());
            e.extend(45u16.to_le_bytes());
            e.extend([0u8; 8]);
            for v in [count, count, size, start] {
                e.extend(v.to_le_bytes());
            }
            e.extend(0x0706_4b50u32.to_le_bytes());
            e.extend(0u32.to_le_bytes());
            e.extend(at.to_le_bytes());
            e.extend(1u32.to_le_bytes());
            self.put(&e)?;
        }
        let mut e = Vec::with_capacity(22);
        e.extend(0x0605_4b50u32.to_le_bytes());
        e.extend([0u8; 4]);
        let n = count.min(0xFFFF) as u16;
        e.extend(n.to_le_bytes());
        e.extend(n.to_le_bytes());
        e.extend((size.min(MAX32) as u32).to_le_bytes());
        e.extend((start.min(MAX32) as u32).to_le_bytes());
        e.extend(0u16.to_le_bytes());
        self.put(&e)?;
        self.out.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(dos_time(0), 0x0021_0000); // clamped to 1980-01-01 00:00:00
        // 2024-02-29 12:34:56
        assert_eq!(dos_time(1_709_210_096), ((44 << 9 | 2 << 5 | 29) << 16) | 12 << 11 | 34 << 5 | 28);
    }

    /// Python reads the archive back; skipped where it is not installed.
    #[test]
    fn python_can_read_it() {
        let t = tempfile::tempdir().unwrap();
        let src = t.path().join("src/目录/空");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(t.path().join("src/目录/文件.txt"), "你好").unwrap();
        // Sparse: exercises ZIP64 sizes and offsets without using the disk for the source.
        std::fs::File::create(t.path().join("src/目录/big")).unwrap().set_len(MAX32 + 10).unwrap();
        std::fs::write(t.path().join("src/目录/文件z"), "after").unwrap();
        let parent = Dir::open_ambient_dir(t.path().join("src"), cap_std::ambient_authority()).unwrap();
        let script = "import sys,zipfile\nz=zipfile.ZipFile(sys.argv[1])\nprint(z.namelist(), z.read('目录/文件.txt').decode(), z.getinfo('目录/big').file_size, z.read('目录/文件z').decode())";
        let out = t.path().join("o.zip");
        let mut z = Zip::new(std::fs::File::create(&out).unwrap());
        z.add(&parent, "目录".as_ref(), "").unwrap();
        z.finish().unwrap();
        let Ok(r) = std::process::Command::new("python3").args(["-c", script]).arg(&out).env("PYTHONUTF8", "1").output() else { return };
        assert_eq!(
            String::from_utf8_lossy(&r.stdout).trim(),
            format!("['目录/', '目录/big', '目录/文件.txt', '目录/文件z', '目录/空/'] 你好 {} after", MAX32 + 10),
            "{}",
            String::from_utf8_lossy(&r.stderr)
        );
    }
}
