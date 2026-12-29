//! How requests reach the handlers in `accounts` and `files`.
//!
//! Handlers are plain functions and may block: they run on their own threads. A sleeping disk or a
//! hung network mount then only delays the request that needs it, not the whole server.

use crate::auth::{self, COOKIE, Throttle};
use crate::db::{Db, Share, User};
use crate::error::{Error, Result, err};
use crate::fsops::Fs;
use crate::guard::{Client, Guard};
use crate::index::Index;
use crate::jobs::Jobs;
use crate::upload::Uploads;
use crate::{accounts, files};
use axum::body::to_bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{self, MethodFilter, MethodRouter, get, put};
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::spawn_blocking;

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

#[derive(Clone, Copy, PartialEq)]
pub enum Who {
    /// Signing in: no account needed, so requests are small and handled one at a time.
    Anyone,
    User,
    Admin,
    /// A user or, below /public/{token}, a visitor of that share.
    Files,
}

/// A request that may go on, and who it is from.
pub struct Ctx {
    pub app: Arc<App>,
    pub headers: HeaderMap,
    pub client: Client,
    pub token: Option<String>,
    pub share: Option<Share>,
    user: Option<User>,
}

impl Ctx {
    pub fn new(app: Arc<App>, parts: &Parts, token: Option<String>, who: Who) -> Result<Self> {
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().expect("served with connect info").0;
        let mut c =
            Self { client: app.guard.client(peer, &parts.headers), headers: parts.headers.clone(), app, token, share: None, user: None };
        match (who, &c.token) {
            (Who::Anyone, _) => {}
            (Who::Files, Some(t)) => c.share = Some(files::open_share(&c.app, &c.headers, t)?),
            _ => {
                let session = auth::cookie(&c.headers, COOKIE).map(|t| c.app.db.session(&auth::sha256(&t))).transpose()?.flatten();
                match session {
                    None => return err(StatusCode::UNAUTHORIZED, "请先登录"),
                    Some(u) if who == Who::Admin && !u.admin => return err(StatusCode::FORBIDDEN, "需要管理员权限"),
                    user => c.user = user,
                }
            }
        }
        Ok(c)
    }

    /// Only for handlers that are not open to `Who::Anyone` or visitors.
    pub fn user(&self) -> &User {
        self.user.as_ref().expect("checked in Ctx::new")
    }
}

/// Routes a method to `f`. Its argument comes from the JSON body, or else from the query string.
fn on<T, R>(method: MethodFilter, who: Who, f: fn(&Ctx, T) -> Result<R>) -> MethodRouter<Arc<App>>
where
    T: DeserializeOwned + 'static,
    R: IntoResponse + 'static,
{
    static SIGN_IN: Semaphore = Semaphore::const_new(1);
    routing::on(method, move |State(app): State<Arc<App>>, token: Option<Path<String>>, req: Request| async move {
        let (parts, body) = req.into_parts();
        let (c, parts) = spawn_blocking(move || Ctx::new(app, &parts, token.map(|t| t.0), who).map(|c| (c, parts))).await??;
        // Visitors send nothing but short requests; everything is held in memory.
        let limit = if matches!(who, Who::Anyone | Who::Files) { 4 << 10 } else { 4 << 20 };
        let body = to_bytes(body, limit).await.map_err(|_| Error(StatusCode::PAYLOAD_TOO_LARGE, "请求太大或中断".into()))?;
        let turn = if who == Who::Anyone { SIGN_IN.acquire().await.ok() } else { None };
        spawn_blocking(move || {
            // Held in here, because hanging up ends the request but not the work.
            let _turn = turn;
            let arg = if body.is_empty() {
                Query::try_from_uri(&parts.uri).map(|q| q.0).map_err(|e| e.body_text())
            } else {
                serde_json::from_slice(&body).map_err(|e| e.to_string())
            };
            let arg = arg.map_err(|e| Error(StatusCode::BAD_REQUEST, format!("参数无效：{e}")))?;
            f(&c, arg).map(IntoResponse::into_response)
        })
        .await?
    })
}

pub fn done() -> Result<Json<Value>> {
    Ok(Json(json!({ "ok": true })))
}

pub fn router(app: Arc<App>) -> Router {
    use Who::{Admin, Anyone, Files, User};
    const GET: MethodFilter = MethodFilter::GET;
    const POST: MethodFilter = MethodFilter::POST;
    const DELETE: MethodFilter = MethodFilter::DELETE;

    let shared = Router::new()
        .route("/list", on(GET, Files, files::list))
        .route("/file", on(GET, Files, files::file))
        .route("/zip", on(GET, Files, files::zip))
        .route("/upload", on(POST, Files, files::start_upload))
        .route("/upload", on(DELETE, Files, files::cancel_upload))
        .route("/upload", put(files::upload).layer(DefaultBodyLimit::disable()));
    let api = Router::new()
        .route("/login", on(POST, Anyone, accounts::login))
        .route("/logout", on(POST, Anyone, accounts::logout))
        .route("/me", on(GET, User, accounts::me))
        .route("/password", on(POST, User, accounts::change_password))
        .route("/name", on(POST, User, accounts::change_name))
        .route("/2fa/new", on(POST, User, accounts::new_totp))
        .route("/2fa", on(POST, User, accounts::enable_totp))
        .route("/2fa", on(DELETE, User, accounts::disable_totp))
        .route("/users", on(GET, Admin, accounts::users))
        .route("/users", on(POST, Admin, accounts::add_user))
        .route("/users", on(DELETE, Admin, accounts::delete_user))
        .route("/users/edit", on(POST, Admin, accounts::edit_user))
        .route("/bans", on(GET, Admin, accounts::bans))
        .route("/bans", on(DELETE, Admin, accounts::unban))
        .route("/search", on(GET, User, files::search))
        .route("/mkdir", on(POST, User, files::mkdir))
        .route("/rename", on(POST, User, files::rename))
        .route("/transfer", on(POST, User, files::transfer))
        .route("/delete", on(POST, User, files::delete))
        .route("/jobs", on(GET, User, files::jobs))
        .route("/jobs/cancel", on(POST, User, files::cancel_job))
        .route("/status", on(GET, User, files::status))
        .route("/rescan", on(POST, User, files::rescan))
        .route("/shares", on(GET, User, files::shares))
        .route("/shares", on(POST, User, files::add_share))
        .route("/shares", on(DELETE, User, files::delete_share))
        .route("/public/{token}/auth", on(POST, Anyone, files::enter_share))
        .merge(shared.clone())
        .nest("/public/{token}", shared)
        .fallback(|| async { err::<()>(StatusCode::NOT_FOUND, "接口不存在") })
        .layer(middleware::from_fn(guard));

    let page = |mime: &'static str, body: &'static str| get(move |h: HeaderMap| async move { page(&h, mime, body) });
    let html = page("text/html; charset=utf-8", include_str!("../web/index.html"));
    Router::new()
        .nest("/api", api)
        .route("/", html.clone())
        .route("/s/{token}", html)
        .route("/app.js", page("text/javascript; charset=utf-8", include_str!("../web/app.js")))
        .route("/style.css", page("text/css; charset=utf-8", include_str!("../web/style.css")))
        .route("/icon.svg", page("image/svg+xml", include_str!("../web/icon.svg")))
        .route("/health", get(|| async { "ok" }))
        .with_state(app)
}

fn page(req: &HeaderMap, mime: &'static str, body: &'static str) -> Response {
    let etag = format!("\"{:08x}\"", crc32fast::hash(body.as_bytes()));
    let fresh = req.get(header::IF_NONE_MATCH).is_some_and(|v| v.as_bytes() == etag.as_bytes());
    let headers = [
        (header::CONTENT_TYPE, mime),
        (header::CACHE_CONTROL, "no-cache"),
        (header::ETAG, &etag),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CONTENT_SECURITY_POLICY, "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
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
