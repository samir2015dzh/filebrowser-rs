use crate::auth::{self, CODE_LOCK, COOKIE, PASSWORD_LOCK, SESSION_DAYS, Throttle};
use crate::db::{Db, Share, User};
use crate::error::{Error, Result, bad, err};
use crate::fsops::{self, Conflict, Fs, display, rel};
use crate::guard::{Client, Guard};
use crate::index::{self, Index};
use crate::jobs::{Jobs, View};
use crate::upload::{self, Progress, Spec, Uploads};
use crate::{totp, transfer};
use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path as UrlPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::task::spawn_blocking;

const SEARCH_LIMIT: usize = 300;

pub struct App {
    pub fs: Fs,
    pub db: Db,
    pub index: Arc<Index>,
    pub jobs: Jobs,
    pub throttle: Throttle,
    pub uploads: Uploads,
    pub guard: Guard,
    pub secret: String,
}
type Ctx = State<Arc<App>>;
type Ok_ = Result<Json<Value>>;

fn ok() -> Ok_ {
    Ok(Json(json!({ "ok": true })))
}

pub fn router(app: Arc<App>) -> Router {
    let api = Router::new()
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/me", get(me))
        .route("/password", post(change_password))
        .route("/name", post(change_name))
        .route("/2fa/new", post(new_totp))
        .route("/2fa", post(enable_totp).delete(disable_totp))
        .route("/users", get(users).post(add_user).delete(delete_user))
        .route("/users/edit", post(edit_user))
        .route("/bans", get(bans).delete(unban))
        .route("/list", get(list))
        .route("/search", get(search))
        .route("/file", get(file))
        .route("/zip", get(zip))
        .route("/upload", put(upload).layer(DefaultBodyLimit::disable()))
        .route("/upload/part", post(start_upload).put(upload_part).delete(cancel_upload).layer(DefaultBodyLimit::disable()))
        .route("/mkdir", post(mkdir))
        .route("/rename", post(rename))
        .route("/transfer", post(transfer_items))
        .route("/delete", post(delete))
        .route("/jobs", get(jobs))
        .route("/jobs/cancel", post(cancel_job))
        .route("/shares", get(shares).post(add_share).delete(delete_share))
        .route("/status", get(status))
        .route("/rescan", post(rescan))
        .route("/public/{token}", get(public_list))
        .route("/public/{token}/auth", post(public_auth))
        .route("/public/{token}/file", get(public_file))
        .route("/public/{token}/zip", get(public_zip))
        .route("/public/{token}/upload", put(public_upload).layer(DefaultBodyLimit::disable()))
        .route(
            "/public/{token}/upload/part",
            post(public_start_upload).put(public_upload_part).delete(public_cancel_upload).layer(DefaultBodyLimit::disable()),
        )
        .fallback(|| async { err::<()>(StatusCode::NOT_FOUND, "接口不存在") })
        .layer(middleware::from_fn(guard));
    Router::new()
        .nest("/api", api)
        .route("/", get(|h: HeaderMap| async move { page(&h, "text/html; charset=utf-8", include_str!("../web/index.html")) }))
        .route("/s/{token}", get(|h: HeaderMap| async move { page(&h, "text/html; charset=utf-8", include_str!("../web/index.html")) }))
        .route("/app.js", get(|h: HeaderMap| async move { page(&h, "text/javascript; charset=utf-8", include_str!("../web/app.js")) }))
        .route("/style.css", get(|h: HeaderMap| async move { page(&h, "text/css; charset=utf-8", include_str!("../web/style.css")) }))
        .route("/icon.svg", get(|h: HeaderMap| async move { page(&h, "image/svg+xml", include_str!("../web/icon.svg")) }))
        .route("/health", get(|| async { "ok" }))
        .with_state(app)
}

fn page(req: &HeaderMap, mime: &'static str, body: &'static str) -> Response {
    let etag = format!("\"{:08x}\"", crc32fast::hash(body.as_bytes()));
    let fresh = req.get(header::IF_NONE_MATCH).is_some_and(|v| v.as_bytes() == etag.as_bytes());
    let headers = [
        (header::CONTENT_TYPE, HeaderValue::from_static(mime)),
        (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
        (header::ETAG, HeaderValue::from_str(&etag).unwrap()),
        (header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
        (header::REFERRER_POLICY, HeaderValue::from_static("no-referrer")),
        (
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
        ),
    ];
    if fresh { (StatusCode::NOT_MODIFIED, headers).into_response() } else { (headers, body).into_response() }
}

/// Changes need a header that other sites cannot send without a CORS preflight, which is never
/// granted here. That rules out cross-site request forgery.
async fn guard(req: Request, next: Next) -> Response {
    if !matches!(*req.method(), Method::GET | Method::HEAD) && !req.headers().contains_key("x-requested-with") {
        return Error(StatusCode::FORBIDDEN, "缺少 X-Requested-With 请求头".into()).into_response();
    }
    let mut res = next.run(req).await;
    res.headers_mut().entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    res
}

impl FromRequestParts<Arc<App>> for User {
    type Rejection = Error;
    async fn from_request_parts(p: &mut Parts, app: &Arc<App>) -> Result<Self> {
        let user = match auth::cookie(&p.headers, COOKIE) {
            Some(t) => app.db.session(&auth::sha256(&t))?,
            None => None,
        };
        user.ok_or(Error(StatusCode::UNAUTHORIZED, "请先登录".into()))
    }
}

impl FromRequestParts<Arc<App>> for Client {
    type Rejection = Error;
    async fn from_request_parts(p: &mut Parts, app: &Arc<App>) -> Result<Self> {
        let ConnectInfo(peer) = ConnectInfo::<SocketAddr>::from_request_parts(p, app)
            .await
            .map_err(|_| Error(StatusCode::INTERNAL_SERVER_ERROR, "无法识别客户端地址".into()))?;
        Ok(app.guard.client(peer, &p.headers))
    }
}

struct Admin(User);
impl FromRequestParts<Arc<App>> for Admin {
    type Rejection = Error;
    async fn from_request_parts(p: &mut Parts, app: &Arc<App>) -> Result<Self> {
        let u = User::from_request_parts(p, app).await?;
        if u.admin { Ok(Admin(u)) } else { err(StatusCode::FORBIDDEN, "需要管理员权限") }
    }
}

// ---- accounts ----

#[derive(Deserialize)]
struct Credentials {
    name: String,
    password: String,
    #[serde(default)]
    admin: bool,
    #[serde(default)]
    code: String,
}

/// Checks a two-step code. The limit is per user, whatever address the guesses come from.
fn check_code(app: &App, user: i64, secret: &str, code: &str) -> Result<i64> {
    let key = format!("code {user}");
    app.throttle.attempt(&key, CODE_LOCK)?;
    match totp::check(secret, code, auth::now()) {
        Some(step) => {
            app.throttle.clear(&key);
            Ok(step)
        }
        None => bad("验证码不正确。如果一直不对，请检查手机和服务器的时间"),
    }
}

/// Asks for the password again before a sensitive change.
async fn confirm(app: &App, user: &User, password: String) -> Result<()> {
    let key = format!("change {}", user.id);
    app.throttle.attempt(&key, PASSWORD_LOCK)?;
    let hash = app.db.credentials(&user.name)?.map(|c| c.1);
    if !auth::verify(password, hash).await? {
        return bad("当前密码不正确");
    }
    app.throttle.clear(&key);
    Ok(())
}

fn user_name(name: &str) -> Result<&str> {
    let name = name.trim();
    if name.is_empty() || name.len() > 64 { bad("用户名无效") } else { Ok(name) }
}

fn check_ban(app: &App, client: &Client) -> Result<()> {
    match app.db.banned(&client.ip)? {
        Some(until) => {
            let hours = (until - auth::now() + 3599) / 3600;
            err(StatusCode::FORBIDDEN, format!("输错次数过多，你的 IP（{}）已被封禁，约 {hours} 小时后自动解除", client.ip))
        }
        None => Ok(()),
    }
}

fn count_failure(app: &App, client: &Client) -> Result<()> {
    if app.guard.failed(client) {
        app.db.ban(&client.ip, auth::now() + app.guard.hours * 3600)?;
        eprintln!("login: banned {} for {} hours", client.ip, app.guard.hours);
    }
    Ok(())
}

/// Checks a password typed by someone who is not signed in.
async fn verify_guest(app: &App, client: &Client, password: String, hash: Option<String>) -> Result<bool> {
    let ok = auth::verify(password, hash).await?;
    // Again after the wait: of many guesses sent at once, those past the limit must learn nothing.
    check_ban(app, client)?;
    if !ok {
        count_failure(app, client)?;
    }
    Ok(ok)
}

async fn login(State(app): Ctx, client: Client, headers: HeaderMap, Json(c): Json<Credentials>) -> Result<Response> {
    check_ban(&app, &client)?;
    let key = format!("{} {}", client.ip, c.name);
    app.throttle.attempt(&key, PASSWORD_LOCK)?;
    let (user, hash) = app.db.credentials(&c.name)?.unzip();
    if !verify_guest(&app, &client, c.password, hash).await? {
        return err(StatusCode::UNAUTHORIZED, "用户名或密码错误");
    }
    let user = user.expect("verified against its hash");
    app.throttle.clear(&key);
    if let Some(secret) = app.db.totp(user.id)? {
        if c.code.is_empty() {
            return Ok(Json(json!({ "need_code": true })).into_response());
        }
        let step = match check_code(&app, user.id, &secret, &c.code) {
            Err(e) if e.0 == StatusCode::BAD_REQUEST => {
                count_failure(&app, &client)?;
                return Err(e);
            }
            r => r?,
        };
        if !app.db.use_totp(user.id, step)? {
            return bad("这个验证码已经用过，请等下一个");
        }
    }
    let token = auth::random_token();
    let age = SESSION_DAYS * 86400;
    app.db.add_session(&auth::sha256(&token), user.id, auth::now() + age)?;
    Ok(([(header::SET_COOKIE, auth::set_cookie(&headers, COOKIE, &token, age))], Json(user)).into_response())
}

async fn logout(State(app): Ctx, headers: HeaderMap) -> Result<Response> {
    if let Some(t) = auth::cookie(&headers, COOKIE) {
        app.db.delete_session(&auth::sha256(&t))?;
    }
    Ok(([(header::SET_COOKIE, auth::set_cookie(&headers, COOKIE, "", 0))], ok()?).into_response())
}

async fn me(user: User) -> Json<User> {
    Json(user)
}

#[derive(Deserialize)]
struct NewPassword {
    old: String,
    new: String,
}

async fn change_password(State(app): Ctx, user: User, Json(b): Json<NewPassword>) -> Ok_ {
    confirm(&app, &user, b.old).await?;
    app.db.set_password(&user.name, &auth::hash(b.new).await?)?;
    ok()
}

#[derive(Deserialize)]
struct Name {
    name: String,
}

async fn change_name(State(app): Ctx, user: User, Json(b): Json<Name>) -> Ok_ {
    if !app.db.rename_user(user.id, user_name(&b.name)?)? {
        return err(StatusCode::CONFLICT, "用户名已存在");
    }
    ok()
}

/// Only proposes a secret. Nothing changes until a code made from it is sent back.
async fn new_totp(user: User) -> Ok_ {
    let secret = totp::new_secret();
    let uri = totp::uri(&user.name, &secret);
    let (size, path) = totp::qr(&uri).ok_or(Error(StatusCode::INTERNAL_SERVER_ERROR, "无法生成二维码".into()))?;
    Ok(Json(json!({ "secret": secret, "uri": uri, "qr": { "size": size, "path": path } })))
}

#[derive(Deserialize)]
struct Totp {
    password: String,
    code: String,
    #[serde(default)]
    secret: String,
}

fn this_session(headers: &HeaderMap) -> String {
    auth::sha256(&auth::cookie(headers, COOKIE).unwrap_or_default())
}

async fn enable_totp(State(app): Ctx, user: User, headers: HeaderMap, Json(b): Json<Totp>) -> Ok_ {
    if user.totp {
        return bad("两步验证已经开启");
    }
    confirm(&app, &user, b.password).await?;
    let step = check_code(&app, user.id, &b.secret, &b.code)?;
    app.db.set_totp(user.id, Some(&b.secret), step, &this_session(&headers))?;
    ok()
}

async fn disable_totp(State(app): Ctx, user: User, headers: HeaderMap, Json(b): Json<Totp>) -> Ok_ {
    confirm(&app, &user, b.password).await?;
    if let Some(secret) = app.db.totp(user.id)? {
        check_code(&app, user.id, &secret, &b.code)?;
        app.db.set_totp(user.id, None, 0, &this_session(&headers))?;
    }
    ok()
}

async fn users(State(app): Ctx, _: Admin) -> Result<Json<Vec<User>>> {
    Ok(Json(app.db.users()?))
}

async fn add_user(State(app): Ctx, _: Admin, Json(c): Json<Credentials>) -> Ok_ {
    let name = user_name(&c.name)?;
    if !app.db.add_user(name, &auth::hash(c.password).await?, c.admin)? {
        return err(StatusCode::CONFLICT, "用户名已存在");
    }
    ok()
}

#[derive(Deserialize)]
struct Id {
    id: i64,
}

async fn delete_user(State(app): Ctx, Admin(me): Admin, Query(q): Query<Id>) -> Ok_ {
    if q.id == me.id {
        return bad("不能删除当前登录的账号，请先用另一个管理员账号登录");
    }
    if !app.db.delete_user(q.id)? {
        return bad(LAST_ADMIN);
    }
    ok()
}

const LAST_ADMIN: &str = "至少要保留一个管理员";

#[derive(Deserialize)]
struct EditUser {
    id: i64,
    admin: Option<bool>,
    #[serde(default)]
    totp_off: bool,
}

async fn edit_user(State(app): Ctx, Admin(me): Admin, Json(b): Json<EditUser>) -> Ok_ {
    // Otherwise a stolen session could switch off its own second step without a code.
    if b.id == me.id {
        return bad("不能在这里修改当前登录的账号");
    }
    if let Some(admin) = b.admin
        && !app.db.set_admin(b.id, admin)?
    {
        return bad(LAST_ADMIN);
    }
    if b.totp_off {
        app.db.set_totp(b.id, None, 0, "")?;
    }
    ok()
}

/// Also tells how the admin's own address looks from here, to show whether a proxy passes it on.
async fn bans(State(app): Ctx, _: Admin, me: Client) -> Ok_ {
    Ok(Json(json!({
        "bans": app.db.bans()?, "tries": app.guard.tries, "hours": app.guard.hours,
        "me": me.ip, "private": me.private, "untrusted_proxy": me.untrusted_proxy,
    })))
}

#[derive(Deserialize)]
struct IpQ {
    ip: String,
}

async fn unban(State(app): Ctx, _: Admin, Query(q): Query<IpQ>) -> Ok_ {
    app.db.unban(Some(&q.ip))?;
    ok()
}

// ---- files ----

#[derive(Deserialize)]
struct PathQ {
    #[serde(default)]
    path: String,
}

async fn list_json(fs: Fs, p: PathBuf) -> Result<Value> {
    spawn_blocking(move || {
        let items = fs.list(&p)?;
        let (free, total) = fs.free_space(&p).unwrap_or((0, 0));
        Ok(json!({ "path": display(&p), "items": items, "free": free, "total": total }))
    })
    .await?
}

async fn list(State(app): Ctx, _: User, Query(q): Query<PathQ>) -> Ok_ {
    Ok(Json(list_json(app.fs.clone(), rel(&q.path)?).await?))
}

#[derive(Deserialize)]
struct SearchQ {
    q: String,
}

async fn search(State(app): Ctx, _: User, Query(q): Query<SearchQ>) -> Ok_ {
    let ix = app.index.clone();
    let (items, more) = spawn_blocking(move || ix.search(&q.q, SEARCH_LIMIT)).await?;
    Ok(Json(json!({ "items": items, "more": more })))
}

fn label(p: &Path) -> String {
    p.file_name().map_or("文件".into(), |n| n.to_string_lossy().into_owned())
}

async fn send(fs: Fs, headers: HeaderMap, p: PathBuf) -> Result<Response> {
    let name = label(&p);
    let (f, m) = spawn_blocking(move || fs.read(&p)).await??;
    transfer::send_file(&headers, f, m, &name).await
}

async fn file(State(app): Ctx, _: User, headers: HeaderMap, Query(q): Query<PathQ>) -> Result<Response> {
    send(app.fs.clone(), headers, rel(&q.path)?).await
}

/// `names` is a JSON array of items inside `path`.
#[derive(Deserialize)]
struct ZipQ {
    #[serde(default)]
    path: String,
    names: String,
}

fn send_zip(fs: &Fs, q: ZipQ, fallback: &str) -> Result<Response> {
    let Ok(names) = serde_json::from_str::<Vec<String>>(&q.names) else { return bad("参数无效") };
    if names.is_empty() {
        return bad("没有选择文件");
    }
    names.iter().try_for_each(|n| fsops::check_name(n))?;
    let p = rel(&q.path)?;
    let dir = fs.dir(&p)?;
    for n in &names {
        dir.symlink_metadata(n)?;
    }
    let title = match &names[..] {
        [one] => one.clone(),
        _ if fsops::is_root(&p) => fallback.into(),
        _ => label(&p),
    };
    transfer::send_zip(dir, names.into_iter().map(OsString::from).collect(), &title)
}

async fn zip(State(app): Ctx, _: User, Query(q): Query<ZipQ>) -> Result<Response> {
    send_zip(&app.fs, q, "文件")
}

#[derive(Deserialize)]
struct UploadQ {
    path: String,
    #[serde(default = "fail")]
    conflict: Conflict,
    mtime: Option<i64>,
    size: Option<u64>,
    #[serde(default)]
    offset: u64,
    /// Keeps the uploads of a share's visitors apart.
    #[serde(default)]
    key: String,
    /// Made up by the client for each upload and repeated when it retries, so that a retry finds out
    /// if the upload had succeeded but the reply was lost.
    #[serde(default)]
    attempt: String,
}
fn fail() -> Conflict {
    Conflict::Fail
}

/// Where an uploader may write: everywhere, or into a share.
struct Dest {
    fs: Fs,
    /// `fs` as seen from the root.
    base: PathBuf,
    spec: Spec,
}

fn own_dest(app: &App, user: &User, q: &UploadQ) -> Result<Dest> {
    let spec =
        Spec { scope: format!("user {}", user.id), path: rel(&q.path)?, size: q.size.unwrap_or(0), mtime: q.mtime, conflict: q.conflict };
    Ok(Dest { fs: app.fs.clone(), base: ".".into(), spec })
}

fn shared_dest(app: &App, token: &str, headers: &HeaderMap, q: &UploadQ) -> Result<Dest> {
    let s = open_share(app, token, headers)?;
    if !s.upload {
        return err(StatusCode::FORBIDDEN, "这个分享不允许上传");
    }
    // Visitors can add files but never replace one.
    let spec = Spec {
        scope: format!("share {token} {}", q.key),
        path: rel(&q.path)?,
        size: q.size.unwrap_or(0),
        mtime: q.mtime,
        conflict: Conflict::Rename,
    };
    Ok(Dest { fs: shared_dir(app, &s)?, base: rel(&s.path)?, spec })
}

impl Dest {
    fn reply(&self, app: &App, p: Progress) -> Ok_ {
        Ok(Json(match p {
            Progress::At(n) => json!({ "offset": n }),
            Progress::Whole => json!({ "whole": true }),
            Progress::Done(p) => {
                app.index.refresh(&self.base.join(index::parent(&p)));
                json!({ "path": display(&p) })
            }
        }))
    }

    async fn whole(self, app: &App, q: UploadQ, body: Body) -> Ok_ {
        if let Some(p) = app.uploads.finished(&self.spec, &q.attempt) {
            return self.reply(app, Progress::Done(p));
        }
        let p = transfer::receive(&self.fs, &self.spec.path, self.spec.conflict, self.spec.mtime, body).await?;
        app.uploads.finish(&self.spec, &q.attempt, &p);
        self.reply(app, Progress::Done(p))
    }

    fn start(self, app: &App, q: UploadQ) -> Ok_ {
        upload::size(q.size)?;
        let p = match app.uploads.finished(&self.spec, &q.attempt) {
            Some(p) => Progress::Done(p),
            None => app.uploads.start(&self.fs, &self.spec)?,
        };
        self.reply(app, p)
    }

    async fn part(self, app: &App, q: UploadQ, body: Body) -> Ok_ {
        upload::size(q.size)?;
        let p = app.uploads.part(&self.fs, &self.spec, &q.attempt, q.offset, body).await?;
        self.reply(app, p)
    }

    async fn cancel(self, app: &App, q: UploadQ) -> Ok_ {
        upload::size(q.size)?;
        app.uploads.cancel(&self.fs, &self.spec).await?;
        ok()
    }
}

async fn upload(State(app): Ctx, u: User, Query(q): Query<UploadQ>, body: Body) -> Ok_ {
    own_dest(&app, &u, &q)?.whole(&app, q, body).await
}

async fn start_upload(State(app): Ctx, u: User, Query(q): Query<UploadQ>) -> Ok_ {
    own_dest(&app, &u, &q)?.start(&app, q)
}

async fn upload_part(State(app): Ctx, u: User, Query(q): Query<UploadQ>, body: Body) -> Ok_ {
    own_dest(&app, &u, &q)?.part(&app, q, body).await
}

async fn cancel_upload(State(app): Ctx, u: User, Query(q): Query<UploadQ>) -> Ok_ {
    own_dest(&app, &u, &q)?.cancel(&app, q).await
}

async fn mkdir(State(app): Ctx, _: User, Json(q): Json<PathQ>) -> Ok_ {
    let p = rel(&q.path)?;
    fsops::check_name(&label(&p))?;
    app.fs.mkdir(&p)?;
    app.index.refresh(&index::parent(&p));
    ok()
}

#[derive(Deserialize)]
struct RenameB {
    path: String,
    name: String,
}

async fn rename(State(app): Ctx, _: User, Json(b): Json<RenameB>) -> Ok_ {
    let p = rel(&b.path)?;
    fsops::check_name(&b.name)?;
    app.fs.rename(&p, &b.name)?;
    let parent = index::parent(&p);
    app.db.move_shares(&display(&p), &display(&fsops::join(&parent, b.name.as_ref())))?;
    app.index.refresh(&parent);
    ok()
}

#[derive(Deserialize)]
struct TransferB {
    paths: Vec<String>,
    to: String,
    #[serde(rename = "move")]
    mv: bool,
    #[serde(default = "fail")]
    conflict: Conflict,
}

fn paths(raw: &[String]) -> Result<Vec<PathBuf>> {
    if raw.is_empty() {
        return bad("没有选择文件");
    }
    raw.iter().map(|p| rel(p)).collect()
}

fn describe(verb: &str, items: &[PathBuf]) -> String {
    match items {
        [one] => format!("{verb} {}", label(one)),
        many => format!("{verb} {} 等 {} 项", label(&many[0]), many.len()),
    }
}

async fn transfer_items(State(app): Ctx, _: User, Json(b): Json<TransferB>) -> Result<Json<View>> {
    let items = paths(&b.paths)?;
    let to = rel(&b.to)?;
    if b.conflict == Conflict::Fail {
        // Report every clash before starting, so the user can choose once.
        let dir = app.fs.dir(&to)?;
        let clash = items.iter().filter(|p| dir.symlink_metadata(label(p)).is_ok()).count();
        if clash > 0 {
            return err(StatusCode::CONFLICT, format!("目标目录里已有 {clash} 个同名项目"));
        }
    }
    let name = describe(if b.mv { "移动" } else { "复制" }, &items);
    let a = app.clone();
    let view = app.jobs.run(name, move |job| {
        job.set_total(items.iter().map(|p| a.fs.size(p)).sum());
        let mut result = Ok(());
        for p in &items {
            match a.fs.transfer(p, &to, b.mv, b.conflict, job) {
                Ok(new) if b.mv => {
                    if let Err(e) = a.db.move_shares(&display(p), &display(&new)) {
                        eprintln!("cannot update shares: {}", e.1);
                    }
                    a.index.refresh(&index::parent(p));
                }
                Ok(_) => {}
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        a.index.refresh(&to);
        result
    });
    Ok(Json(view.await))
}

#[derive(Deserialize)]
struct PathsB {
    paths: Vec<String>,
}

async fn delete(State(app): Ctx, _: User, Json(b): Json<PathsB>) -> Result<Json<View>> {
    let items = paths(&b.paths)?;
    let a = app.clone();
    let view = app.jobs.run(describe("删除", &items), move |job| {
        for p in &items {
            let r = a.fs.delete(p, job);
            a.index.refresh(&index::parent(p));
            r?;
            if let Err(e) = a.db.delete_shares_under(&display(p)) {
                eprintln!("cannot remove shares: {}", e.1);
            }
        }
        Ok(())
    });
    Ok(Json(view.await))
}

async fn jobs(State(app): Ctx, _: User) -> Json<Vec<View>> {
    Json(app.jobs.list())
}

async fn cancel_job(State(app): Ctx, _: User, Json(b): Json<Id>) -> Ok_ {
    app.jobs.cancel(b.id as u64);
    ok()
}

async fn status(State(app): Ctx, _: User) -> Json<index::Status> {
    Json(app.index.status())
}

async fn rescan(State(app): Ctx, _: User) -> Ok_ {
    app.index.rescan();
    ok()
}

// ---- shares ----

async fn shares(State(app): Ctx, _: User) -> Result<Json<Vec<Share>>> {
    Ok(Json(app.db.shares()?))
}

#[derive(Deserialize)]
struct ShareB {
    path: String,
    password: Option<String>,
    days: Option<u32>,
    #[serde(default)]
    upload: bool,
}

async fn add_share(State(app): Ctx, _: User, Json(b): Json<ShareB>) -> Result<Json<Share>> {
    let p = rel(&b.path)?;
    if fsops::is_root(&p) {
        return bad("不能分享根目录");
    }
    if !app.fs.metadata(&p)?.is_dir() && b.upload {
        return bad("只有目录才能允许上传");
    }
    let hash = match b.password.filter(|p| !p.is_empty()) {
        Some(p) => Some(auth::hash(p).await?),
        None => None,
    };
    let now = auth::now();
    let s = Share {
        token: auth::random_token(),
        path: display(&p),
        has_password: hash.is_some(),
        hash,
        expires: b.days.filter(|d| *d > 0).map(|d| now + i64::from(d) * 86400),
        upload: b.upload,
        created: now,
    };
    app.db.add_share(&s)?;
    Ok(Json(s))
}

#[derive(Deserialize)]
struct TokenQ {
    token: String,
}

async fn delete_share(State(app): Ctx, _: User, Query(q): Query<TokenQ>) -> Ok_ {
    app.db.delete_share(&q.token)?;
    ok()
}

fn live(app: &App, token: &str) -> Result<Share> {
    match app.db.share(token)? {
        Some(s) if s.expires.is_none_or(|e| e > auth::now()) => Ok(s),
        _ => err(StatusCode::NOT_FOUND, "分享不存在或已过期"),
    }
}

fn share_cookie(token: &str) -> String {
    format!("{COOKIE}_{token}")
}

/// The share, once its password (if any) has been entered.
fn open_share(app: &App, token: &str, headers: &HeaderMap) -> Result<Share> {
    let s = live(app, token)?;
    if let Some(h) = &s.hash {
        let proof = auth::cookie(headers, &share_cookie(token)).unwrap_or_default();
        if !auth::same(&proof, &auth::share_proof(&app.secret, token, h)) {
            return err(StatusCode::UNAUTHORIZED, "需要密码");
        }
    }
    Ok(s)
}

/// What a share exposes: a file system rooted at the shared directory, or a single file.
enum Target {
    Dir(Fs),
    File(PathBuf),
}

fn target(app: &App, s: &Share) -> Result<Target> {
    let p = rel(&s.path)?;
    Ok(if app.fs.metadata(&p)?.is_dir() { Target::Dir(app.fs.sub(&p)?) } else { Target::File(p) })
}

fn shared_dir(app: &App, s: &Share) -> Result<Fs> {
    match target(app, s)? {
        Target::Dir(fs) => Ok(fs),
        Target::File(_) => bad("这个分享不是目录"),
    }
}

async fn public_list(State(app): Ctx, UrlPath(token): UrlPath<String>, headers: HeaderMap, Query(q): Query<PathQ>) -> Ok_ {
    let s = open_share(&app, &token, &headers)?;
    let name = label(Path::new(&s.path));
    let mut v = match target(&app, &s)? {
        Target::Dir(fs) => list_json(fs, rel(&q.path)?).await?,
        Target::File(p) => {
            let m = app.fs.metadata(&p)?;
            json!({ "file": { "size": m.len(), "mtime": cap_std::fs::MetadataExt::mtime(&m) } })
        }
    };
    // Disk size is the owner's business.
    v.as_object_mut().unwrap().retain(|k, _| k != "free" && k != "total");
    v["name"] = name.into();
    v["upload"] = s.upload.into();
    v["expires"] = s.expires.into();
    Ok(Json(v))
}

#[derive(Deserialize)]
struct PasswordB {
    password: String,
}

async fn public_auth(
    State(app): Ctx,
    UrlPath(token): UrlPath<String>,
    client: Client,
    headers: HeaderMap,
    Json(b): Json<PasswordB>,
) -> Result<Response> {
    let s = live(&app, &token)?;
    let Some(hash) = s.hash else { return Ok(ok()?.into_response()) };
    check_ban(&app, &client)?;
    let key = format!("{} share {token}", client.ip);
    app.throttle.attempt(&key, PASSWORD_LOCK)?;
    if !verify_guest(&app, &client, b.password, Some(hash.clone())).await? {
        return err(StatusCode::UNAUTHORIZED, "密码错误");
    }
    app.throttle.clear(&key);
    let cookie = auth::set_cookie(&headers, &share_cookie(&token), &auth::share_proof(&app.secret, &token, &hash), 86400);
    Ok(([(header::SET_COOKIE, cookie)], ok()?).into_response())
}

async fn public_file(State(app): Ctx, UrlPath(token): UrlPath<String>, headers: HeaderMap, Query(q): Query<PathQ>) -> Result<Response> {
    let s = open_share(&app, &token, &headers)?;
    match target(&app, &s)? {
        Target::Dir(fs) => send(fs, headers, rel(&q.path)?).await,
        Target::File(p) => send(app.fs.clone(), headers, p).await,
    }
}

async fn public_zip(State(app): Ctx, UrlPath(token): UrlPath<String>, headers: HeaderMap, Query(q): Query<ZipQ>) -> Result<Response> {
    let s = open_share(&app, &token, &headers)?;
    send_zip(&shared_dir(&app, &s)?, q, &label(Path::new(&s.path)))
}

async fn public_upload(State(app): Ctx, UrlPath(t): UrlPath<String>, h: HeaderMap, Query(q): Query<UploadQ>, body: Body) -> Ok_ {
    shared_dest(&app, &t, &h, &q)?.whole(&app, q, body).await
}

async fn public_start_upload(State(app): Ctx, UrlPath(t): UrlPath<String>, h: HeaderMap, Query(q): Query<UploadQ>) -> Ok_ {
    shared_dest(&app, &t, &h, &q)?.start(&app, q)
}

async fn public_upload_part(State(app): Ctx, UrlPath(t): UrlPath<String>, h: HeaderMap, Query(q): Query<UploadQ>, body: Body) -> Ok_ {
    shared_dest(&app, &t, &h, &q)?.part(&app, q, body).await
}

async fn public_cancel_upload(State(app): Ctx, UrlPath(t): UrlPath<String>, h: HeaderMap, Query(q): Query<UploadQ>) -> Ok_ {
    shared_dest(&app, &t, &h, &q)?.cancel(&app, q).await
}
