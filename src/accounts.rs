//! Signing in, accounts, two-step verification and bans.

use crate::api::{App, Ctx, done};
use crate::auth::{self, CODE_LOCK, COOKIE, PASSWORD_LOCK, SESSION_DAYS};
use crate::db::User;
use crate::error::{Error, Result, bad, err};
use crate::totp;
use axum::Json;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::{Value, json};

type Reply = Result<Json<Value>>;

#[derive(Deserialize)]
pub struct Credentials {
    name: String,
    password: String,
    #[serde(default)]
    admin: bool,
    #[serde(default)]
    code: String,
}

/// Runs `check` for someone who is not signed in. It calls its argument once the password was right,
/// which ends the wait after wrong ones. Wrong answers also count towards a ban of the address;
/// signing in is handled one request at a time, so guesses sent all at once cannot get past that.
pub fn guest_attempt<T>(c: &Ctx, what: &str, check: impl FnOnce(&dyn Fn()) -> Result<T>) -> Result<T> {
    let (app, ip) = (&c.app, &c.client.ip);
    if let Some(until) = app.db.banned(ip)? {
        let hours = (until - auth::now() + 3599) / 3600;
        return err(StatusCode::FORBIDDEN, format!("输错次数过多，你的 IP（{ip}）已被封禁，约 {hours} 小时后自动解除"));
    }
    let key = format!("{ip} {what}");
    app.throttle.attempt(&key, PASSWORD_LOCK)?;
    let result = check(&|| app.throttle.clear(&key));
    if matches!(result, Err(Error(StatusCode::UNAUTHORIZED, _))) && app.guard.failed(&c.client) {
        app.db.ban(ip, auth::now() + app.guard.hours * 3600)?;
        eprintln!("login: banned {ip} for {} hours", app.guard.hours);
    }
    result
}

/// Checks a two-step code. The limit is per user, whatever address the guesses come from.
fn check_code(app: &App, user: i64, secret: &str, code: &str, failure: StatusCode) -> Result<i64> {
    let key = format!("code {user}");
    app.throttle.attempt(&key, CODE_LOCK)?;
    let Some(step) = totp::check(secret, code, auth::now()) else {
        return err(failure, "验证码不正确。如果一直不对，请检查手机和服务器的时间");
    };
    app.throttle.clear(&key);
    Ok(step)
}

/// Asks for the password again before a sensitive change.
fn confirm(c: &Ctx, password: &str) -> Result<()> {
    let key = format!("change {}", c.user().id);
    c.app.throttle.attempt(&key, PASSWORD_LOCK)?;
    let hash = c.app.db.credentials(&c.user().name)?.map(|u| u.1);
    if !auth::verify(password, hash.as_deref()) {
        return bad("当前密码不正确");
    }
    c.app.throttle.clear(&key);
    Ok(())
}

fn user_name(name: &str) -> Result<&str> {
    let name = name.trim();
    if name.is_empty() || name.len() > 64 { bad("用户名无效") } else { Ok(name) }
}

pub fn login(c: &Ctx, b: Credentials) -> Result<Response> {
    let db = &c.app.db;
    // An empty code means the password was right and a code is needed now.
    // Hashed, so that long names do not take up memory.
    let user = guest_attempt(c, &auth::sha256(&b.name), |passed| {
        let (user, hash) = db.credentials(&b.name)?.unzip();
        if !auth::verify(&b.password, hash.as_deref()) {
            return err(StatusCode::UNAUTHORIZED, "用户名或密码错误");
        }
        passed();
        let user = user.expect("verified against its hash");
        match db.totp(user.id)? {
            None => {}
            Some(_) if b.code.is_empty() => return Ok(None),
            Some(secret) => {
                let step = check_code(&c.app, user.id, &secret, &b.code, StatusCode::UNAUTHORIZED)?;
                if !db.use_totp(user.id, step)? {
                    return bad("这个验证码已经用过，请等下一个");
                }
            }
        }
        Ok(Some(user))
    })?;
    let Some(user) = user else { return Ok(Json(json!({ "need_code": true })).into_response()) };
    let (token, age) = (auth::random_token(), SESSION_DAYS * 86400);
    db.add_session(&auth::sha256(&token), user.id, auth::now() + age)?;
    Ok(([(header::SET_COOKIE, auth::set_cookie(&c.headers, COOKIE, &token, age))], Json(user)).into_response())
}

/// The hash under which this request's session is stored.
fn session(c: &Ctx) -> String {
    auth::sha256(&auth::cookie(&c.headers, COOKIE).unwrap_or_default())
}

pub fn logout(c: &Ctx, _: IgnoredAny) -> Result<Response> {
    c.app.db.delete_session(&session(c))?;
    Ok(([(header::SET_COOKIE, auth::set_cookie(&c.headers, COOKIE, "", 0))], done()?).into_response())
}

pub fn me(c: &Ctx, _: IgnoredAny) -> Result<Json<User>> {
    Ok(Json(c.user().clone()))
}

#[derive(Deserialize)]
pub struct NewPassword {
    old: String,
    new: String,
}

pub fn change_password(c: &Ctx, b: NewPassword) -> Reply {
    confirm(c, &b.old)?;
    c.app.db.set_password(&c.user().name, &auth::hash(&b.new)?)?;
    done()
}

#[derive(Deserialize)]
pub struct Name {
    name: String,
}

const TAKEN: &str = "用户名已存在";

pub fn change_name(c: &Ctx, b: Name) -> Reply {
    if c.app.db.rename_user(c.user().id, user_name(&b.name)?)? { done() } else { err(StatusCode::CONFLICT, TAKEN) }
}

/// Only proposes a secret. Nothing changes until a code made from it is sent back.
pub fn new_totp(c: &Ctx, _: IgnoredAny) -> Reply {
    let secret = totp::new_secret();
    let uri = totp::uri(&c.user().name, &secret);
    let (size, path) = totp::qr(&uri).ok_or(Error(StatusCode::INTERNAL_SERVER_ERROR, "无法生成二维码".into()))?;
    Ok(Json(json!({ "secret": secret, "uri": uri, "qr": { "size": size, "path": path } })))
}

#[derive(Deserialize)]
pub struct Totp {
    password: String,
    code: String,
    #[serde(default)]
    secret: String,
}

pub fn enable_totp(c: &Ctx, b: Totp) -> Reply {
    if c.user().totp {
        return bad("两步验证已经开启");
    }
    confirm(c, &b.password)?;
    let step = check_code(&c.app, c.user().id, &b.secret, &b.code, StatusCode::BAD_REQUEST)?;
    c.app.db.set_totp(c.user().id, Some(&b.secret), step, &session(c))?;
    done()
}

pub fn disable_totp(c: &Ctx, b: Totp) -> Reply {
    confirm(c, &b.password)?;
    if let Some(secret) = c.app.db.totp(c.user().id)? {
        check_code(&c.app, c.user().id, &secret, &b.code, StatusCode::BAD_REQUEST)?;
        c.app.db.set_totp(c.user().id, None, 0, &session(c))?;
    }
    done()
}

pub fn users(c: &Ctx, _: IgnoredAny) -> Result<Json<Vec<User>>> {
    Ok(Json(c.app.db.users()?))
}

pub fn add_user(c: &Ctx, b: Credentials) -> Reply {
    let added = c.app.db.add_user(user_name(&b.name)?, &auth::hash(&b.password)?, b.admin)?;
    if added { done() } else { err(StatusCode::CONFLICT, TAKEN) }
}

#[derive(Deserialize)]
pub struct EditUser {
    id: i64,
    admin: Option<bool>,
    #[serde(default)]
    totp_off: bool,
}

const LAST_ADMIN: &str = "账号不存在，或者是最后一个管理员";

pub fn delete_user(c: &Ctx, b: EditUser) -> Reply {
    if b.id == c.user().id {
        return bad("不能删除当前登录的账号，请先用另一个管理员账号登录");
    }
    if c.app.db.delete_user(b.id)? { done() } else { bad(LAST_ADMIN) }
}

pub fn edit_user(c: &Ctx, b: EditUser) -> Reply {
    // Otherwise a stolen session could switch off its own second step without a code.
    if b.id == c.user().id {
        return bad("不能在这里修改当前登录的账号");
    }
    if let Some(admin) = b.admin
        && !c.app.db.set_admin(b.id, admin)?
    {
        return bad(LAST_ADMIN);
    }
    if b.totp_off {
        c.app.db.set_totp(b.id, None, 0, "")?;
    }
    done()
}

/// Also tells how the admin's own address looks from here, to show whether a proxy passes it on.
pub fn bans(c: &Ctx, _: IgnoredAny) -> Reply {
    let (me, guard) = (&c.client, &c.app.guard);
    Ok(Json(json!({
        "bans": c.app.db.bans()?, "tries": guard.tries, "hours": guard.hours,
        "me": me.ip, "private": me.private, "untrusted_proxy": me.untrusted_proxy,
    })))
}

#[derive(Deserialize)]
pub struct Ip {
    ip: String,
}

pub fn unban(c: &Ctx, b: Ip) -> Reply {
    c.app.db.unban(Some(&b.ip))?;
    done()
}
