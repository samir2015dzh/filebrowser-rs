//! Files, searching and shares.

use crate::accounts::guest_attempt;
use crate::api::{App, Ctx, Who, done};
use crate::auth::{self, COOKIE};
use crate::db::Share;
use crate::download;
use crate::error::{Result, bad, err};
use crate::fsops::{self, Conflict, Entry, Fs, display, rel};
use crate::index;
use crate::jobs::Job;
use crate::upload::{Progress, Spec, UNKNOWN};
use axum::Json;
use axum::extract::{Path as UrlPath, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use cap_std::fs::MetadataExt;
use futures_util::StreamExt;
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::task::spawn_blocking;

const SEARCH_LIMIT: usize = 300;
type Reply = Result<Json<Value>>;

/// The part of the tree that a request may use.
struct Area {
    fs: Fs,
    /// `fs` as seen from the root.
    base: PathBuf,
    /// Set if this is a share of a single file.
    file: Option<PathBuf>,
}

fn area(c: &Ctx) -> Result<Area> {
    let fs = c.app.fs.clone();
    let Some(s) = &c.share else { return Ok(Area { fs, base: ".".into(), file: None }) };
    let base = rel(&s.path)?;
    if fs.metadata(&base)?.is_dir() {
        Ok(Area { fs: fs.sub(&base)?, base, file: None })
    } else {
        Ok(Area { fs, file: Some(base.clone()), base })
    }
}

impl Area {
    fn dir(self) -> Result<Self> {
        if self.file.is_some() { bad("这个分享不是目录") } else { Ok(self) }
    }
}

fn label(p: &Path) -> String {
    p.file_name().map_or("文件".into(), |n| n.to_string_lossy().into_owned())
}

#[derive(Deserialize)]
pub struct PathArg {
    #[serde(default)]
    path: String,
}

#[derive(Serialize, Default)]
pub struct Listing {
    path: String,
    items: Vec<Entry>,
    /// Free and total disk space, for users only.
    #[serde(skip_serializing_if = "Option::is_none")]
    disk: Option<(u64, u64)>,
    /// The rest is for visitors of a share.
    name: Option<String>,
    upload: bool,
    file: Option<Entry>,
}

pub fn list(c: &Ctx, q: PathArg) -> Result<Json<Listing>> {
    let a = area(c)?;
    let mut l = Listing::default();
    if let Some(p) = &a.file {
        let m = a.fs.metadata(p)?;
        l.file = Some(Entry { size: m.len(), mtime: m.mtime(), ..Default::default() });
    } else {
        let p = rel(&q.path)?;
        l.items = a.fs.list(&p)?;
        if c.share.is_none() {
            l.disk = a.fs.free_space(&p).ok();
        }
        l.path = display(&p);
    }
    if let Some(s) = &c.share {
        l.name = Some(label(Path::new(&s.path)));
        l.upload = s.upload;
    }
    Ok(Json(l))
}

pub fn file(c: &Ctx, q: PathArg) -> Result<Response> {
    let a = area(c)?;
    let p = a.file.map_or_else(|| rel(&q.path), Ok)?;
    let (f, m) = a.fs.read(&p)?;
    download::send_file(&c.headers, f, m, &label(&p))
}

/// `names` is a JSON array of items inside `path`.
#[derive(Deserialize)]
pub struct ZipArg {
    #[serde(default)]
    path: String,
    names: String,
}

pub fn zip(c: &Ctx, q: ZipArg) -> Result<Response> {
    let a = area(c)?.dir()?;
    let Ok(names) = serde_json::from_str::<Vec<String>>(&q.names) else { return bad("参数无效") };
    let p = rel(&q.path)?;
    let dir = a.fs.dir(&p)?;
    for n in &names {
        fsops::check_name(n)?;
        dir.symlink_metadata(n)?;
    }
    let title = match &names[..] {
        [] => return bad("没有选择文件"),
        [one] => one.clone(),
        _ if fsops::is_root(&p) => label(&a.base),
        _ => label(&p),
    };
    download::send_zip(dir, names.into_iter().map(OsString::from).collect(), &title)
}

#[derive(Deserialize)]
pub struct SearchArg {
    q: String,
}

pub fn search(c: &Ctx, q: SearchArg) -> Reply {
    let (items, more) = c.app.index.search(&q.q, SEARCH_LIMIT);
    Ok(Json(json!({ "items": items, "more": more })))
}

// ---- uploads ----

#[derive(Deserialize)]
pub struct UploadArg {
    path: String,
    #[serde(default)]
    conflict: Conflict,
    mtime: Option<i64>,
    /// Without it, the body is the whole file.
    size: Option<u64>,
    #[serde(default)]
    offset: u64,
    /// Keeps the uploads of a share's visitors apart.
    #[serde(default)]
    key: String,
    #[serde(default)]
    attempt: String,
}

fn spec(c: &Ctx, q: UploadArg) -> Result<(Spec, PathBuf)> {
    let Some(size) = q.size else { return bad("缺少文件大小") };
    let mut conflict = q.conflict;
    let scope = match &c.share {
        None => format!("user {}", c.user().id),
        Some(s) if !s.upload => return err(StatusCode::FORBIDDEN, "这个分享不允许上传"),
        Some(s) => {
            // Visitors can add files but never replace one.
            conflict = Conflict::Rename;
            format!("share {} {}", s.token, q.key)
        }
    };
    let a = area(c)?.dir()?;
    let path = rel(&q.path)?;
    let parent = a.base.join(index::parent(&path));
    Ok((Spec { fs: a.fs, scope, path, size, mtime: q.mtime, conflict, attempt: q.attempt }, parent))
}

pub fn start_upload(c: &Ctx, q: UploadArg) -> Result<Json<Progress>> {
    Ok(Json(c.app.uploads.start(&spec(c, q)?.0)?))
}

pub fn cancel_upload(c: &Ctx, q: UploadArg) -> Reply {
    c.app.uploads.cancel(&spec(c, q)?.0)?;
    done()
}

/// Unlike the other handlers this one must not hold a thread: a slow client may take hours.
pub async fn upload(
    State(app): State<Arc<App>>,
    token: Option<UrlPath<String>>,
    Query(mut q): Query<UploadArg>,
    req: Request,
) -> Result<Json<Progress>> {
    let (parts, body) = req.into_parts();
    let length = parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    let offset = q.offset;
    q.size = q.size.or(length).or((offset == 0).then_some(UNKNOWN));
    let whole = offset == 0 && (q.size == length || q.size == Some(UNKNOWN));
    // A task of its own: if the client hangs up while the file gets its name, the index and the memory
    // of finished uploads must still hear of it. Without a client the body ends, and so does the task.
    tokio::spawn(async move {
        let a = app.clone();
        let (spec, parent) = spawn_blocking(move || spec(&Ctx::new(a, &parts, token.map(|t| t.0), Who::Files)?, q)).await??;
        let mut body = body.into_data_stream();
        let progress = app.uploads.write(spec, offset, whole, &mut body).await;
        if matches!(progress, Ok(Progress::Path(_))) {
            app.index.refresh(&parent);
        }
        if length.is_some_and(|l| l <= 16 << 20) {
            // Closing the connection while the browser is still sending would hide the answer from it.
            while let Some(Ok(_)) = body.next().await {}
        }
        progress.map(Json)
    })
    .await?
}

// ---- changes ----

pub fn mkdir(c: &Ctx, b: PathArg) -> Reply {
    let p = rel(&b.path)?;
    fsops::check_name(&label(&p))?;
    c.app.fs.mkdir(&p)?;
    c.app.index.refresh(&index::parent(&p));
    done()
}

#[derive(Deserialize)]
pub struct RenameArg {
    path: String,
    name: String,
}

pub fn rename(c: &Ctx, b: RenameArg) -> Reply {
    let p = rel(&b.path)?;
    fsops::check_name(&b.name)?;
    c.app.fs.rename(&p, &b.name)?;
    let parent = index::parent(&p);
    c.app.db.move_shares(&display(&p), &display(&fsops::join(&parent, b.name.as_ref())))?;
    c.app.index.refresh(&parent);
    done()
}

#[derive(Deserialize)]
pub struct Items {
    paths: Vec<String>,
    /// For copying and moving only.
    to: Option<String>,
    #[serde(default, rename = "move")]
    mv: bool,
    #[serde(default)]
    conflict: Conflict,
}

impl Items {
    fn paths(&self) -> Result<Vec<PathBuf>> {
        if self.paths.is_empty() { bad("没有选择文件") } else { self.paths.iter().map(|p| rel(p)).collect() }
    }
}

fn describe(verb: &str, items: &[PathBuf]) -> String {
    match items {
        [one] => format!("{verb} {}", label(one)),
        many => format!("{verb} {} 等 {} 项", label(&many[0]), many.len()),
    }
}

pub fn transfer(c: &Ctx, b: Items) -> Result<Json<Job>> {
    let items = b.paths()?;
    let Some(to) = &b.to else { return bad("缺少目标目录") };
    let to = rel(to)?;
    let dir = c.app.fs.dir(&to)?;
    if b.conflict == Conflict::Fail {
        // Report every clash before starting, so the user can choose once.
        let clash = items.iter().filter(|p| dir.symlink_metadata(label(p)).is_ok()).count();
        if clash > 0 {
            return err(StatusCode::CONFLICT, format!("目标目录里已有 {clash} 个同名项目"));
        }
    }
    let app = c.app.clone();
    let name = describe(if b.mv { "移动" } else { "复制" }, &items);
    let job = c.app.jobs.run(name, move |job| {
        job.set_total(items.iter().map(|p| app.fs.size(p)).sum());
        let result = items.iter().try_for_each(|p| {
            let new = app.fs.transfer(p, &to, b.mv, b.conflict, &|n| job.advance(n))?;
            if b.mv {
                if let Err(e) = app.db.move_shares(&display(p), &display(&new)) {
                    eprintln!("cannot update shares: {}", e.1);
                }
                app.index.refresh(&index::parent(p));
            }
            Ok(())
        });
        app.index.refresh(&to);
        result
    });
    Ok(Json(job))
}

pub fn delete(c: &Ctx, b: Items) -> Result<Json<Job>> {
    let items = b.paths()?;
    let app = c.app.clone();
    let job = c.app.jobs.run(describe("删除", &items), move |job| {
        items.iter().try_for_each(|p| {
            let result = app.fs.delete(p, &|n| job.advance(n));
            app.index.refresh(&index::parent(p));
            result?;
            if let Err(e) = app.db.delete_shares_under(&display(p)) {
                eprintln!("cannot remove shares: {}", e.1);
            }
            Ok(())
        })
    });
    Ok(Json(job))
}

pub fn jobs(c: &Ctx, _: IgnoredAny) -> Result<Json<Vec<Job>>> {
    Ok(Json(c.app.jobs.list()))
}

#[derive(Deserialize)]
pub struct JobArg {
    id: u64,
}

pub fn cancel_job(c: &Ctx, b: JobArg) -> Reply {
    c.app.jobs.cancel(b.id);
    done()
}

pub fn status(c: &Ctx, _: IgnoredAny) -> Result<Json<index::Status>> {
    Ok(Json(c.app.index.status()))
}

pub fn rescan(c: &Ctx, _: IgnoredAny) -> Reply {
    c.app.index.rescan();
    done()
}

// ---- shares ----

pub fn shares(c: &Ctx, _: IgnoredAny) -> Result<Json<Vec<Share>>> {
    Ok(Json(c.app.db.shares()?))
}

#[derive(Deserialize)]
pub struct ShareArg {
    path: String,
    password: Option<String>,
    days: Option<u32>,
    #[serde(default)]
    upload: bool,
}

pub fn add_share(c: &Ctx, b: ShareArg) -> Result<Json<Share>> {
    let p = rel(&b.path)?;
    if fsops::is_root(&p) {
        return bad("不能分享根目录");
    }
    if !c.app.fs.metadata(&p)?.is_dir() && b.upload {
        return bad("只有目录才能允许上传");
    }
    let hash = b.password.filter(|p| !p.is_empty()).map(|p| auth::hash(&p)).transpose()?;
    let created = auth::now();
    let expires = b.days.filter(|d| *d > 0).map(|d| created + i64::from(d) * 86400);
    let s =
        Share { token: auth::random_token(), path: display(&p), has_password: hash.is_some(), hash, expires, upload: b.upload, created };
    c.app.db.add_share(&s)?;
    Ok(Json(s))
}

#[derive(Deserialize)]
pub struct TokenArg {
    token: String,
}

pub fn delete_share(c: &Ctx, b: TokenArg) -> Reply {
    c.app.db.delete_share(&b.token)?;
    done()
}

fn live(app: &App, token: &str) -> Result<Share> {
    app.db.share(token)?.map_or_else(|| err(StatusCode::NOT_FOUND, "分享不存在或已过期"), Ok)
}

fn share_cookie(token: &str) -> String {
    format!("{COOKIE}_{token}")
}

/// The share, once its password (if any) has been entered.
pub fn open_share(app: &App, headers: &HeaderMap, token: &str) -> Result<Share> {
    let s = live(app, token)?;
    if let Some(h) = &s.hash {
        let proof = auth::cookie(headers, &share_cookie(token)).unwrap_or_default();
        if !auth::same(&proof, &auth::share_proof(&app.secret, token, h)) {
            return err(StatusCode::UNAUTHORIZED, "需要密码");
        }
    }
    Ok(s)
}

#[derive(Deserialize)]
pub struct Password {
    password: String,
}

pub fn enter_share(c: &Ctx, b: Password) -> Result<Response> {
    let s = live(&c.app, c.token.as_deref().unwrap_or_default())?;
    let Some(hash) = s.hash else { return Ok(done()?.into_response()) };
    guest_attempt(c, &format!("share {}", s.token), |passed| {
        if auth::verify(&b.password, Some(&hash)) {
            passed();
            Ok(())
        } else {
            err(StatusCode::UNAUTHORIZED, "密码错误")
        }
    })?;
    let cookie = auth::set_cookie(&c.headers, &share_cookie(&s.token), &auth::share_proof(&c.app.secret, &s.token, &hash), 86400);
    Ok(([(header::SET_COOKIE, cookie)], done()?).into_response())
}
