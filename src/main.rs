mod accounts;
mod api;
mod auth;
mod cache;
mod db;
mod download;
mod error;
mod files;
mod fsops;
mod guard;
mod index;
mod jobs;
mod totp;
mod upload;
mod zip;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

const HELP: &str = "\
用法：
  filebrowser-rs                启动服务
  filebrowser-rs passwd <用户>  重置密码（读取 FB_PASSWORD，未设置则随机生成并打印）
  filebrowser-rs 2fa-off <用户> 关闭两步验证（手机丢失时用）
  filebrowser-rs unban <IP|all> 解除登录封禁
  filebrowser-rs health         健康检查（供 Docker 使用）

环境变量：
  FB_ROOT            要管理的目录，默认 /srv
  FB_DATA            数据目录（账号、分享、索引），默认 /data
  FB_LISTEN          监听地址，默认 0.0.0.0:8080
  FB_ADMIN_USER      首次启动创建的管理员，默认 admin
  FB_ADMIN_PASSWORD  首次启动的管理员密码，未设置则随机生成并打印到日志
  FB_SCAN_MINUTES    定时检查目录变化的间隔，默认 60，0 为关闭
  FB_BAN_TRIES       同一 IP 输错多少次后封禁，默认 10，0 为关闭
  FB_BAN_HOURS       封禁时长（小时），默认 24
  FB_TRUSTED_PROXIES 反向代理的公网地址或网段，逗号分隔；内网地址始终信任
  FB_EXCLUDE         不索引的名称，或以 / 开头的路径，逗号分隔，默认 @eaDir,#recycle,#snapshot,$RECYCLE.BIN,lost+found";

fn env(key: &str, default: &str) -> String {
    std::env::var(key).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.into())
}

fn listen() -> Fallible<SocketAddr> {
    let v = env("FB_LISTEN", "0.0.0.0:8080");
    Ok(v.parse().map_err(|_| format!("FB_LISTEN 无效：{v}"))?)
}

fn open_db() -> Fallible<(PathBuf, db::Db)> {
    let data = PathBuf::from(env("FB_DATA", "/data"));
    std::fs::create_dir_all(&data).map_err(|e| format!("无法创建数据目录 {}：{e}", data.display()))?;
    let db = db::Db::open(&data.join("app.db")).map_err(|e| format!("无法打开数据库（数据目录 {} 可写吗？）：{e}", data.display()))?;
    Ok((data, db))
}

/// The password from `var`, or a random one that the caller must show.
fn password(var: &str) -> Fallible<(String, bool)> {
    let p = env(var, "");
    if p.is_empty() {
        return Ok((auth::random_token(), true));
    }
    if p.chars().count() < auth::MIN_PASSWORD {
        return Err(format!("{var} 至少 {} 位", auth::MIN_PASSWORD).into());
    }
    Ok((p, false))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => serve(),
        ["passwd", user] => passwd(user),
        ["2fa-off", user] => totp_off(user),
        ["unban", ip] => unban(ip),
        ["health"] => health(),
        _ => {
            println!("{HELP}");
            Ok(())
        }
    };
    if let Err(e) = r {
        eprintln!("错误：{e}");
        std::process::exit(1);
    }
}

fn passwd(user: &str) -> Fallible<()> {
    let (_, db) = open_db()?;
    let (pass, random) = password("FB_PASSWORD")?;
    if !db.set_password(user, &auth::hash(&pass).map_err(|e| e.1)?).map_err(|e| e.1)? {
        return Err(format!("没有用户 {user}").into());
    }
    println!("已重置 {user} 的密码{}", if random { format!("：{pass}") } else { String::new() });
    Ok(())
}

fn totp_off(name: &str) -> Fallible<()> {
    let (_, db) = open_db()?;
    let users = db.users().map_err(|e| e.1)?;
    let user = users.iter().find(|u| u.name == name).ok_or(format!("没有用户 {name}"))?;
    db.set_totp(user.id, None, 0, "").map_err(|e| e.1)?;
    println!("已关闭 {name} 的两步验证");
    Ok(())
}

fn unban(ip: &str) -> Fallible<()> {
    let (_, db) = open_db()?;
    let n = db.unban((ip != "all").then_some(ip)).map_err(|e| e.1)?;
    println!("已解除 {n} 个封禁");
    Ok(())
}

fn health() -> Fallible<()> {
    let mut addr = listen()?;
    if addr.ip().is_unspecified() {
        addr.set_ip([127, 0, 0, 1].into());
    }
    let mut s = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    s.write_all(b"GET /health HTTP/1.0\r\n\r\n")?;
    let mut out = String::new();
    s.read_to_string(&mut out)?;
    if out.contains(" 200 ") { Ok(()) } else { Err("服务未就绪".into()) }
}

fn serve() -> Fallible<()> {
    // glibc otherwise keeps a separate heap per thread, which wastes memory here.
    #[cfg(target_env = "gnu")]
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
    }
    let root = PathBuf::from(env("FB_ROOT", "/srv"));
    let fs = fsops::Fs::open(&root).map_err(|e| format!("无法打开 FB_ROOT {}：{e}", root.display()))?;
    let addr = listen()?;
    let minutes: u64 = env("FB_SCAN_MINUTES", "60").parse().map_err(|_| "FB_SCAN_MINUTES 必须是整数")?;
    let tries = env("FB_BAN_TRIES", "10").parse().map_err(|_| "FB_BAN_TRIES 必须是整数")?;
    let hours =
        env("FB_BAN_HOURS", "24").parse().ok().filter(|h| (1..=87600).contains(h)).ok_or("FB_BAN_HOURS 必须是 1 到 87600 的整数")?;
    let guard = guard::Guard::new(&env("FB_TRUSTED_PROXIES", ""), tries, hours).map_err(|e| format!("FB_TRUSTED_PROXIES {e}"))?;
    let exclude = env("FB_EXCLUDE", "@eaDir,#recycle,#snapshot,$RECYCLE.BIN,lost+found");
    let exclude = exclude.split(',').map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect();

    let (data, db) = open_db()?;
    if db.users().map_err(|e| e.1)?.is_empty() {
        let name = env("FB_ADMIN_USER", "admin");
        let (pass, random) = password("FB_ADMIN_PASSWORD")?;
        db.add_user(&name, &auth::hash(&pass).map_err(|e| e.1)?, true).map_err(|e| e.1)?;
        eprintln!("已创建管理员 {name}{}", if random { format!("，密码：{pass}（请登录后修改）") } else { String::new() });
    }
    let secret = db.secret().map_err(|e| e.1)?;
    let every = (minutes > 0).then(|| Duration::from_secs(minutes.saturating_mul(60)));
    let index = index::Index::start(fs.clone(), &root, data.join("index.bin"), exclude, every);
    let app = Arc::new(api::App {
        fs,
        db,
        index,
        jobs: jobs::Jobs::new(),
        throttle: Default::default(),
        uploads: upload::Uploads::new(),
        guard,
        secret,
    });

    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        // Threads exist only while requests need them. The limit is this high because a hung network
        // mount holds one for every request that touches it.
        .max_blocking_threads(256)
        .thread_keep_alive(Duration::from_secs(2))
        .enable_all()
        .build()?
        .block_on(async {
            let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| format!("无法监听 {addr}：{e}"))?;
            eprintln!("filebrowser-rs {} 正在监听 http://{addr}，目录 {}", env!("CARGO_PKG_VERSION"), root.display());
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            let service = api::router(app).into_make_service_with_connect_info::<SocketAddr>();
            // Exit at once: waiting for downloads would run into Docker's kill timeout anyway, and
            // unfinished writes only leave a hidden partial file.
            tokio::select! {
                r = axum::serve(listener, service) => r?,
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            // Skips waiting for blocking jobs.
            std::process::exit(0)
        })
}
