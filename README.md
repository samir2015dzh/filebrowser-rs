# filebrowser-rs

给大媒体库用的网页文件管理器，尽量不占内存。Rust 单文件程序，前端内嵌，没有构建步骤。

功能：浏览、上传（断点续传、含文件夹、拖放）、下载（断点续传、多选打包 zip）、复制、移动、重命名、删除、
按文件名搜索、分享链接（密码、有效期、允许上传）、多账号登录、两步验证（TOTP）。

不做：缩略图、在线播放、转码、WebDAV、按用户限制目录、文件夹总大小。

## 运行

```bash
mkdir -p data && sudo chown 1000:1000 data
docker compose up -d --build
docker logs filebrowser-rs     # 首次启动会打印随机生成的管理员密码
```

打开 `http://服务器:8080`。公网访问请放在 HTTPS 反向代理后面，并转发 `X-Forwarded-Proto`；
反代还要转发 `X-Forwarded-For`，否则认不出攻击者的真实 IP，封禁不会生效。设置页会显示「你当前的 IP」，从外网打开时应该是你的公网 IP。
反代在公网服务器上、或前面还有 CDN 时，把它们的地址填进 `FB_TRUSTED_PROXIES`。

nginx 还要设置 `client_max_body_size 0` 和 `proxy_request_buffering off`，否则大文件传不上去。

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `FB_ROOT` | `/srv` | 要管理的目录 |
| `FB_DATA` | `/data` | 账号、分享和索引 |
| `FB_LISTEN` | `0.0.0.0:8080` | 监听地址 |
| `FB_ADMIN_USER` / `FB_ADMIN_PASSWORD` | `admin` / 随机 | 只在首次启动时使用 |
| `FB_SCAN_MINUTES` | `60` | 定时检查目录变化的间隔，`0` 为关闭 |
| `FB_EXCLUDE` | `@eaDir,#recycle,…` | 不索引的名称，或以 `/` 开头的路径（如 `/网盘/挂载点`），逗号分隔；设置后会替换默认值 |
| `FB_BAN_TRIES` / `FB_BAN_HOURS` | `10` / `24` | 同一 IP 输错多少次后封禁、封多久；`0` 次为关闭 |
| `FB_TRUSTED_PROXIES` | 空 | 反向代理的公网地址或网段，逗号分隔；内网地址始终信任 |

忘记密码：`docker exec filebrowser-rs /filebrowser-rs passwd 用户名`。

手机丢失、收不到验证码：`docker exec filebrowser-rs /filebrowser-rs 2fa-off 用户名`，或让另一个管理员在设置里关闭。

误封了自己：在已登录的设备上到设置里解除，或运行 `docker exec filebrowser-rs /filebrowser-rs unban all`。
内网地址从不封禁，所以反代本身不会被封。

不想用 `admin` 这个名字：登录后在设置里直接修改用户名。也可以新建一个管理员，用它登录后删除 `admin`；
重启不会再次创建 `admin`。

## 为什么省内存

容器的内存占用大多不是进程本身，而是内核替它缓存的东西。这里从三处避免：

- **索引只读目录**（`src/index.rs`）。不对文件做 stat，不打开文件，内核就不会为每个文件建立 inode 和
  dentry 缓存。再次扫描只看目录的修改时间，没变就跳过。
- **传输不留页缓存**（`src/cache.rs`）。下载、上传、复制、打包时，用过的数据随即让内核丢弃。
- **索引放在内存里的紧凑结构**，快照存盘；没有常驻的大数据库文件。

## 设计要点

- 所有路径都经 `cap-std` 在根目录内解析，`..` 和符号链接都出不去；分享以被分享的目录为根，再收紧一层。
- 上传和复制先写到 `.fbrs-part-*`，完成并落盘后才改名，中断不会留下看似完整的文件。
- 超过 8 MiB 的文件分块上传（`src/upload.rs`）。断网时网页自动重试；关掉网页或服务重启后，把同一个文件再传到
  同一位置就会接着传。没传完的部分保留 7 天。云盘一类的 FUSE 挂载不分块，因为它们可能每关闭一次文件就上传一次。
- 挂载点不能删除、移动或改名，避免误清整块硬盘。
- 文件一律以附件形式返回，防止上传的 HTML 或 SVG 在本站执行脚本。
- 分享跟随改名和移动，删除文件时一并删除。（只对在本程序里做的操作有效。）

## 开发

```bash
cargo test
cargo build && python3 tests/e2e.py target/debug/filebrowser-rs
```

## 许可证

[MIT](LICENSE)
