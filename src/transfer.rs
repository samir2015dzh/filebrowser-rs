//! HTTP bodies: ranged downloads, streamed ZIP archives and uploads.

use crate::cache::{Uncached, WriteBehind};
use crate::error::{Error, Result, err};
use crate::fsops::{self, Conflict, Fs, part_name, place};
use crate::zip::Zip;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use cap_std::fs::{Dir, Metadata, MetadataExt};
use futures_util::StreamExt;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::spawn_blocking;

const CHUNK: usize = 256 << 10;

/// Always a download: files are untrusted, and showing HTML or SVG from this origin would let them
/// act as the signed-in user.
fn attachment(name: &str) -> HeaderValue {
    let v = format!("attachment; filename*=UTF-8''{}", utf8_percent_encode(name, NON_ALPHANUMERIC));
    HeaderValue::from_str(&v).expect("percent-encoded value is ASCII")
}

/// Parses a single byte range into start and length. `None`: ignore the header and send everything.
fn range(h: &str, len: u64) -> Option<std::result::Result<(u64, u64), ()>> {
    let spec = h.strip_prefix("bytes=")?;
    let (a, b) = spec.split_once('-')?;
    let (start, end) = match (a.trim(), b.trim()) {
        ("", n) => (len.saturating_sub(n.parse().ok()?), len),
        (a, "") => (a.parse().ok()?, len),
        (a, b) => (a.parse().ok()?, b.parse::<u64>().ok()?.saturating_add(1).min(len)),
    };
    Some(if start < end { Ok((start, end - start)) } else { Err(()) })
}

pub async fn send_file(headers: &HeaderMap, mut file: File, meta: Metadata, name: &str) -> Result<Response> {
    let len = meta.len();
    let etag = format!("\"{:x}-{:x}-{:x}\"", meta.mtime(), meta.mtime_nsec(), len);
    let get = |k| headers.get(k).and_then(|v: &HeaderValue| v.to_str().ok());
    let mut res = Response::builder()
        .header(header::ETAG, &etag)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CACHE_CONTROL, "private, no-cache")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_DISPOSITION, attachment(name))
        .header(header::CONTENT_TYPE, mime_guess::from_path(name).first_or_octet_stream().essence_str());
    if get(header::IF_NONE_MATCH) == Some(&etag) {
        return Ok(res.status(StatusCode::NOT_MODIFIED).body(Body::empty()).unwrap());
    }
    // A range made against an older version of the file must not be combined with this one.
    let fresh = get(header::IF_RANGE).is_none_or(|v| v == etag);
    let (start, count) = match get(header::RANGE).filter(|_| fresh).and_then(|h| range(h, len)) {
        None => (0, len),
        Some(Ok((start, count))) => {
            res =
                res.status(StatusCode::PARTIAL_CONTENT).header(header::CONTENT_RANGE, format!("bytes {start}-{}/{len}", start + count - 1));
            (start, count)
        }
        Some(Err(())) => {
            let r = res.status(StatusCode::RANGE_NOT_SATISFIABLE).header(header::CONTENT_RANGE, format!("bytes */{len}"));
            return Ok(r.body(Body::empty()).unwrap());
        }
    };
    file.seek(SeekFrom::Start(start))?;
    let state = Some((Uncached::new(file, start), count));
    let body = futures_util::stream::unfold(state, |state| async {
        let (mut r, left) = state?;
        if left == 0 {
            return None;
        }
        let read = spawn_blocking(move || {
            let mut buf = vec![0; left.min(CHUNK as u64) as usize];
            let n = r.read(&mut buf)?;
            buf.truncate(n);
            Ok::<_, io::Error>((buf, r))
        })
        .await;
        Some(match read {
            Ok(Ok((buf, _))) if buf.is_empty() => (Err(io::ErrorKind::UnexpectedEof.into()), None),
            Ok(Ok((buf, r))) => {
                let left = left - buf.len() as u64;
                (Ok(Bytes::from(buf)), Some((r, left)))
            }
            Ok(Err(e)) => (Err(e), None),
            Err(e) => (Err(io::Error::other(e)), None),
        })
    });
    Ok(res.header(header::CONTENT_LENGTH, count).body(Body::from_stream(body)).unwrap())
}

struct Pipe {
    tx: mpsc::Sender<io::Result<Bytes>>,
    buf: Vec<u8>,
}

impl Write for Pipe {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(b);
        if self.buf.len() >= CHUNK {
            self.flush()?;
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let b = std::mem::replace(&mut self.buf, Vec::with_capacity(CHUNK));
        self.tx.blocking_send(Ok(b.into())).map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}

/// Each archive holds a thread for as long as the client takes to download it.
static ZIPS: Semaphore = Semaphore::const_new(4);

/// Streams `names` of `dir` as `label`.zip.
pub fn send_zip(dir: Dir, names: Vec<OsString>, label: &str) -> Result<Response> {
    let Ok(permit) = ZIPS.try_acquire() else {
        return err(StatusCode::TOO_MANY_REQUESTS, "同时打包下载的任务太多，请稍后再试");
    };
    let (tx, rx) = mpsc::channel(2);
    spawn_blocking(move || {
        let _permit = permit;
        let mut z = Zip::new(Pipe { tx: tx.clone(), buf: Vec::with_capacity(CHUNK) });
        let r = names.iter().try_for_each(|n| z.add(&dir, n, "")).and_then(|_| z.finish());
        if let Err(e) = r {
            // Breaks the transfer, so the browser reports a failed download instead of a bad archive.
            let _ = tx.blocking_send(Err(e));
        }
    });
    let body = futures_util::stream::unfold(rx, |mut rx| async { rx.recv().await.map(|b| (b, rx)) });
    let headers = [
        (header::CONTENT_TYPE, HeaderValue::from_static("application/zip")),
        (header::CONTENT_DISPOSITION, attachment(&format!("{label}.zip"))),
    ];
    Ok((headers, Body::from_stream(body)).into_response())
}

/// Removes an unfinished upload, including when the client disconnects.
struct Part {
    dir: Dir,
    name: Option<OsString>,
}

impl Drop for Part {
    fn drop(&mut self) {
        if let Some(n) = self.name.take() {
            let _ = self.dir.remove_file(n);
        }
    }
}

pub struct Sink {
    pub file: File,
    pub pos: u64,
    pub behind: WriteBehind,
    /// Held for as long as the file is being written.
    pub _guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

/// Appends a request body and makes it durable. More data than fits before `end` is an error.
pub async fn write_body(mut sink: Sink, body: Body, end: u64) -> Result<Sink> {
    let mut stream = body.into_data_stream();
    let mut done = false;
    let mut expected = sink.pos;
    while !done {
        let (mut batch, mut size) = (Vec::new(), 0);
        while size < 1 << 20 {
            match stream.next().await {
                Some(b) => {
                    let b = b.map_err(|_| Error(StatusCode::BAD_REQUEST, "上传中断".into()))?;
                    size += b.len();
                    batch.push(b);
                }
                None => {
                    done = true;
                    break;
                }
            }
        }
        expected += size as u64;
        if expected > end {
            return err(StatusCode::BAD_REQUEST, "数据超出文件大小");
        }
        sink = spawn_blocking(move || {
            for b in batch {
                sink.file.write_all(&b)?;
                sink.pos += b.len() as u64;
            }
            sink.behind.advance(&sink.file, sink.pos);
            if done {
                sink.behind.finish(&sink.file)?;
            }
            Ok::<_, io::Error>(sink)
        })
        .await??;
    }
    Ok(sink)
}

pub fn set_mtime(file: &File, ms: Option<i64>) {
    if let Some(ms) = ms.filter(|m| *m > 0) {
        let _ = file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_millis(ms as u64));
    }
}

/// Stores a request body as `path` and returns its final path. Missing directories are created.
pub async fn receive(fs: &Fs, path: &Path, conflict: Conflict, mtime: Option<i64>, body: Body) -> Result<PathBuf> {
    let (parent, name) = fsops::target(path)?;
    fs.mkdir_all(&parent)?;
    let dir = fs.dir(&parent)?;
    fsops::check_conflict(&dir, &name, conflict)?;
    let tmp = part_name();
    let sink = Sink { file: fsops::create_in(&dir, &tmp)?, pos: 0, behind: WriteBehind::default(), _guard: None };
    fsops::adopt(&dir, &tmp);
    let mut part = Part { dir, name: Some(tmp.clone()) };
    let sink = write_body(sink, body, u64::MAX).await?;
    set_mtime(&sink.file, mtime);
    let placed = place(&part.dir, &tmp, &part.dir, &name, conflict)?;
    part.name = None;
    Ok(fsops::join(&parent, &placed))
}

#[cfg(test)]
mod tests {
    use super::range;

    #[test]
    fn ranges() {
        assert_eq!(range("bytes=0-9", 100), Some(Ok((0, 10))));
        assert_eq!(range("bytes=90-", 100), Some(Ok((90, 10))));
        assert_eq!(range("bytes=-5", 100), Some(Ok((95, 5))));
        assert_eq!(range("bytes=-500", 100), Some(Ok((0, 100))));
        assert_eq!(range("bytes=50-999", 100), Some(Ok((50, 50))));
        assert_eq!(range("bytes=100-", 100), Some(Err(())));
        assert_eq!(range("bytes=9-2", 100), Some(Err(())));
        assert_eq!(range("bytes=0-1,5-6", 100), None);
        assert_eq!(range("items=0-1", 100), None);
    }
}
