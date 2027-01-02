# 白桦：属于开发者的沟通工具

[![Author: Gavin Zheng](https://img.shields.io/badge/Author-Gavin_Zheng-f2f28d)](https://github.com/GavZheng)
![Language: Rust](https://img.shields.io/badge/Language-Rust-orange)
![Version: 0.1.6](https://img.shields.io/badge/Version-0.1.6-blue)
![License: Apache v2](https://img.shields.io/badge/License-Apache%20v2-green)
![Github Stars](https://img.shields.io/github/stars/Binder-organize/Baihua-Server?style=flat&color=red)
[![Contributor Covenant](https://img.shields.io/badge/Contributor%20Covenant-3.0-4baaaa.svg)](CODE_OF_CONDUCT_zh-CN.md)

[English](../../README.md) | [简体中文](README_zh-CN.md)

白桦是一个由**Rust**编写的，为开发者定制的团队沟通工具，用于帮助开发者快速完成各种任务。

---

## 目录
- [目录](#目录)
- [为什么我们需要白桦](#为什么我们需要白桦)
- [快速启动](#快速启动)
- [第三阶段的运行边界](#第三阶段的运行边界)
- [如何参与白桦的开发](#如何参与白桦的开发)
- [特别致谢](#特别致谢)
- [贡献者](#贡献者)
- [FAQ](#faq)
- [许可证](#许可证)

---

## 为什么我们需要白桦
在今天的开发工作中，我们往往需要频繁切换多个工具和平台：例如，在终端操作 Git、在浏览器查看项目的 Issues、在另一个面板管理 CI/CD，以及使用表格或独立工具跟踪进度……这种碎片化的工作流不仅降低效率，更打断了开发者最宝贵的“心流”状态。

白桦 正是为了终结这种碎片化体验而生。它是一个针对开发者定制的团队沟通工具，深度整合了你日常使用的 Git、GitHub/GitLab、依赖管理、构建系统等工具，将它们统一到一个连贯的工作流中。

---

## 快速启动

### 前置条件

- **Docker**（用于 PostgreSQL 数据库）
- **Rust 1.100.1 工具链**（包含 rustfmt 和 clippy）
- **CMake、C++ 编译器、OpenSSL 开发头文件和 pkg-config**（用于构建 AWS-LC 和 TLS 依赖）
- **Python 3.10+**，并执行 `pip install -r tests/requirements.txt`（用于测试）
- **OpenSSL 3.5 或更高版本**（用于创建隔离测试证书并签署匿名中继策略）

### 开发模式

本发行版仅支持全新安装。请使用空数据库、独立的应用目录（`BAIHUA_DIR`）和新的存储卷。旧版数据库无法原地升级。

```bash
# 1. 配置环境变量
cp .env.example .env
```

在启动服务前，编辑 `.env`，填写 `BAIHUA_MAIL_SENDER_ADDRESS`、`BAIHUA_MAIL_SERVER_ADDRESS` 和 `BAIHUA_VERIFICATION_BASE_URL`。邮件服务如需认证，请配置 `BAIHUA_MAIL_USERNAME` 和 `BAIHUA_MAIL_PASSWORD`。

```bash
# 2. 通过 Docker 启动 PostgreSQL
docker compose -f docker-compose.yml -f compose.development.yml up -d database

# 3. 启动服务端（首次启动自动执行数据库迁移）
cargo run
```

服务端运行在 `http://localhost:2424`，终端中会启动交互式控制台——输入 `help` 查看命令。

如需运行完整的测试套件（编译 + 隔离数据库 + 加密测试邮件服务器 + 服务端 + pytest）：

```bash
python3 tests/run_tests.py
```

使用 `python3 tests/run_tests.py --docker` 在容器内运行服务端。在 macOS 上使用 Colima 时，测试运行器会将临时文件目录放在用户主目录下，以便 Docker 访问绑定挂载。如果手动运行容器并使用其他绑定挂载，请选择与 Colima 虚拟机共享且 `baihua` 用户可写的宿主机目录。

[测试指南](../../tests/README.md)介绍了快速反馈、环境差异、必需用例、维护检查和耗时报告。

### 生产部署

使用 Docker Compose 部署整个服务栈：

```bash
# 1. 准备生产环境变量
cp .env.production.example .env.production
# 然后编辑 .env.production，自动申请证书时需要填写 BAIHUA_ACME_EMAIL。

# 2. 构建并启动所有服务（首次构建可能需要 10-15 分钟）
docker compose --env-file .env.production --profile production up -d --build
```

> 首次构建需要在 Docker 里从零下载并编译所有 Rust 依赖。
> 后续构建耗时取决于哪些构建层仍可使用缓存。
> 如需查看构建进度，去掉 `-d` 参数：`docker compose --env-file .env.production --profile production up --build`。

在 `.env.production` 中配置邮箱验证：设置发信地址、服务器和密码，并检查验证地址与公开域名一致。该文件中的非空邮件配置会覆盖 `config.toml`；邮件密码只从环境读取。生产环境不需要额外的配置文件。

在 `.env.production` 中设置 `BAIHUA_GREET_MESSAGE` 可自定义公开的 `/greet` 问候语。默认值为 `Hello Baihua.`。响应始终包含 `server_identity: "baihua"`，客户端不必依赖问候语识别服务器。

公开部署前，请先检查这些事项：

- 部署主机已经安装 Docker 和 Docker Compose。
- 将 `BAIHUA_DOMAIN` 指向部署主机。
- 允许外部访问 80 和 2424 端口。80 端口用于明文问候、证书验证和其他路径的跳转；客户端通过 2424 端口建立加密连接。
- 将 `POSTGRES_PASSWORD` 和 `POSTGRES_BOOTSTRAP_PASSWORD` 替换为两个不同的强随机值，将 `BAIHUA_SESSION_RETRY_ENCRYPTION_KEY` 替换为强随机值，并生成独立的 `BAIHUA_TRUSTED_PROXY_SECRET`。
- 将 `BAIHUA_ALLOWED_ORIGINS` 设置为允许使用 Cookie 会话和浏览器 WebSocket 连接的精确来源。
- 将自动模式证书管理所需的 `BAIHUA_ACME_EMAIL` 设置为运维联系邮箱。
- 不要将 `.env.production` 提交到版本控制。
- 维护或恢复前备份数据库、头像和文件消息数据卷。

启动后包含数据库、服务端和加密公开入口：

| 服务 | 容器 | 端口 |
|------|------|------|
| **database** | 由 Compose 管理 | 仅内部网络 |
| **server** | 由 Compose 管理 | 仅使用受保护的 Unix 套接字 |
| **reverse proxy** | 由 Compose 管理 | 80 用于明文问候、证书验证和其他路径的跳转；2424 用于加密连接 |

数据库仅在 Compose 内部网络监听 5432 端口。服务端没有主机端口映射；Nginx 通过受保护的共享 Unix 套接字访问服务端。客户端使用 `https://BAIHUA_DOMAIN:2424` 连接，WebSocket 客户端使用 `wss://BAIHUA_DOMAIN:2424/websocket` 连接。80 端口直接提供明文 `/greet`，并用于证书验证及其他路径的跳转。上传的头像保存在 `baihua-account-avatar-data` 卷，文件消息字节保存在 `baihua-account-file-data` 卷，数据库记录保存在 `baihua-account-postgres-data` 卷。

生产环境要求加密传输时，服务端只接受经由已配置的受保护代理套接字并携带匹配代理共享秘密的加密请求。公开的 `/greet` 接口允许任意来源直接明文访问，无需代理身份验证。标准部署和严格后量子账户部署的入口在 80 端口提供该接口，可通过 `BAIHUA_GREETING_PORT` 修改问候端口；匿名中继只提供自己的中继入口，不提供 `/greet`。其他反向代理必须在终止加密连接后将 `X-Forwarded-Proto` 覆盖为 `https`，将 `X-Real-IP` 设置为客户端地址，并发送匹配的代理共享秘密。原有的 `BAIHUA_REQUIRE_ENCRYPTED_TRANSPORT` 开关仍控制这项检查。

严格后量子部署使用[独立的 Compose 文件](../../compose.post-quantum.yml)和[环境变量模板](../../.env.post-quantum.example)，需要自建后量子根证书和兼容客户端。[部署指南](https://binder-organize.github.io/Baihua-Server-Docs/zh-CN/docs/v0.1.5/deployment)说明如何分发证书、授权发信和验收入站连接。

### 数据库凭证

标准部署将 PostgreSQL 初始化管理员与应用账号分开。`POSTGRES_BOOTSTRAP_PASSWORD` 只传给数据库容器，仅在空数据目录初始化时使用。初始化脚本创建 `POSTGRES_USER` 登录角色（`NOSUPERUSER`、`NOCREATEDB`、`NOCREATEROLE`、`NOREPLICATION`、`NOINHERIT`），将 `POSTGRES_DB` 的所有权交给它，并撤销该数据库对 PUBLIC 的默认访问权限。脚本还会拒绝空的应用密码、与初始化密码相同的应用密码，以及把初始化角色作为应用角色的配置。服务端只接收应用账号和密码。标准部署和严格后量子部署的 Compose 文件都设置 `BAIHUA_REQUIRE_DATABASE_ROLE_SEPARATION=true`，因此启动时还会拒绝具有管理权限、角色成员关系或继承权限的连接角色。

初始化脚本只在新的数据目录上运行。仅修改已有数据卷的环境变量不会改变已有角色；在确认权限收紧前，应检查 `current_user`、`pg_roles`、`pg_auth_members` 和数据库所有者。应用角色拥有应用数据库，可以创建基线迁移需要的表、索引、函数和触发器。可使用 `python3 tests/check_database_roles.py` 在一次性环境上验证这些属性。下文的备份与恢复命令通过 `BAIHUA_DB_ROLE` 和 `BAIHUA_DB_PASSWORD` 使用应用角色，而不是初始化账号。

### 浏览器来源

浏览器登录、Cookie 刷新、清除 Cookie 以及 WebSocket 升级共用 `websocket.allowed_origins`。标准部署从 `BAIHUA_ALLOWED_ORIGINS` 读取以逗号分隔的列表，例如 `BAIHUA_ALLOWED_ORIGINS=https://chat.example.com,https://web.example.com:8443`。每一项必须与协议、主机和可选端口精确匹配，不得包含路径、查询字符串、尾部斜杠或通配符。生产环境只接受 `https` 来源。空列表会拒绝所有浏览器来源请求。发送 `Authorization` 且不带 `Origin` 的原生客户端仍可正常使用；任何携带 `Origin` 的 WebSocket 请求始终要接受来源检查。浏览器会话请求还必须携带 `X-Baihua-Session-Request: browser`。会话 Cookie 保持 `Secure`、`HttpOnly`、`SameSite=Strict` 和原有路径限制。

### 部署锁

服务端使用一条专用 PostgreSQL 会话级 advisory lock 连接。与该连接本身（而非业务连接池）的周期探测可以发现锁失效。探测失败或数据库重启时，服务端会用 503 停止接收请求、关闭 WebSocket 连接、停止清理和托管房间转换并退出，让部署系统启动新进程。新进程必须重新取得锁后才能执行迁移和文件校验。`deployment_ownership` 行的行锁和逐行触发器约束数据库写入和文件变更，因此旧进程的事务在接管后无法提交，接管也会等待已在进行的写入完成。启动流程和 `--rewrap-managed-keys` 都使用相同保护。可使用 `python3 tests/check_deployment_lock.py` 在一次性环境上演练失锁、接管和维护互斥。

### 消息权限

普通房间和托管加密房间按接收者当前的历史权限投递消息、编辑、删除、贴纸和表情回应通知。`since_join` 以最近一次加入时间为准。引用目标不可见时，`quote` 只包含 `message_id` 和 `available: false`。回执、实时事件和历史记录共用数据库保存的 `created_at`。生产环境的 WebSocket 数据库及内部错误只返回错误码和通用提示。

### 聊天加密

普通房间可以升级为服务端托管加密；降级为普通房间需要一名现任管理员确认，发起人可以自行确认，双人房间也适用。托管房间的内容和附件在存储时使用 Vault Transit 数据密钥封装进行加密。使用受保护的外部 Vault 代理时，请为账户服务部署添加 [Vault 套接字叠加文件](../../compose.vault.yml)。

新建端到端会话使用独立的匿名中继。[匿名中继的 Compose 部署](../../compose.relay.yml) 提供独立的数据库、源站套接字和公开入口。它需要独立签名的协议准入策略和兼容的客户端实现。[加密与部署指南](https://binder-organize.github.io/Baihua-Server-Docs/zh-CN/docs/v0.1.5/encrypted-chat) 说明队列能力、密文过期和密钥管理。

更换外部 Vault 包装密钥后，停止账户服务，并带上目标密钥版本和常规部署配置运行 `baihua-server --rewrap-managed-keys <version>`。离线执行可以安全重试。

每个数据库和本地文件卷只运行一个服务器实例。文件存储、活动上传跟踪和 WebSocket 连接都只存在于单个服务器进程内。专属的账户数据库部署锁也保护离线维护。多服务器实例需要共享文件存储和分布式协调，当前版本不提供这些能力。

文件上传默认限制为 5 GiB；每个用户的逻辑配额为 50 GiB，每用户最多两个并发上传，等待下一上传分块最长 30 秒。可在 `config.toml` 中通过 `file.max_bytes`、`file.per_user_quota_bytes`、`file.maximum_concurrent_uploads_per_user` 和 `file.upload_idle_timeout_secs` 配置这些值。上传请求不受普通请求超时限制，每个分块都会重置空闲超时。总时限默认为 7200 秒（`file.upload_maximum_duration_secs`）。上传获准开始时需要有效的访问令牌；令牌在传输期间正常过期不会中断已被接受的上传，但完成时账号、设备、会话和房间成员资格必须仍然有效。

容器入口先以 root 身份准备应用目录，然后以 `baihua` 用户运行服务端。如果绑定挂载拒绝更改所有权，只有在 `baihua` 用户仍可写入该挂载目录时，启动才会继续。

### 公开访问

如需公开访问，在 `.env.production` 中将 `BAIHUA_DOMAIN` 设为指向此主机的域名，并允许外部连接端口 80 和 2424。Nginx 会随生产配置自动启动，通过 Certbot 申请并续期证书，直接提供明文 `/greet`，并将其他未加密请求跳转到 2424 端口。服务端默认强制加密；只有确实需要接受未加密请求时，才将 `BAIHUA_REQUIRE_ENCRYPTED_TRANSPORT` 设为 `false`：

```bash
docker compose --env-file .env.production --profile production up -d --build
```

Nginx 负责转发 WebSocket 连接，Certbot 负责管理公开证书，证书状态保存在 `baihua-account-nginx-certificates` 卷。服务端和数据库端口不会暴露到互联网。

如果你已经使用其他反向代理、负载均衡或入口控制器，请从 Compose 部署中移除 `reverse-proxy` 服务，并将受保护的源站套接字卷挂载到现有入口，将流量转发到 `/run/baihua-origin/application.sock`。提供独立的代理共享秘密，并覆盖客户端地址与转发协议请求头。确保该入口提供加密连接并转发 WebSocket 升级请求。

服务端依赖数据库健康检查才启动，并自带 Docker HEALTHCHECK（`GET /greet`）。查看日志：

```bash
docker compose --env-file .env.production --profile production logs -f
```

停止服务并保留数据库记录、上传头像、文件消息字节及证书：

```bash
docker compose --env-file .env.production --profile production down
```


### 标准 Nginx 证书管理

所有部署均从 `deploy/nginx` 构建 Nginx 入口。标准构建增加 Certbot 以管理公开证书；严格后量子和匿名中继共用 Nginx 与 OpenSSL 基础镜像，不包含 Certbot，仍要求分别提供专用私有证书。

自动申请公开证书时，保留 `BAIHUA_CERTIFICATE_MODE=automatic`，将 `BAIHUA_ACME_EMAIL` 设置为运维联系邮箱，并保证公开域名解析到本机且外部可以访问 Nginx 的 80 端口。该设置会自动接受证书颁发机构的条款。首次签发期间 Nginx 提供 `/greet` 和域名验证路径，取得证书后开启加密监听。此后每十二小时检查一次续期，续期成功会重新加载 Nginx。应保留 80 端口以便续期；首次签发失败时每小时重试，检查代理日志、域名解析和端口可达性。

使用外部管理的证书时，设置 `BAIHUA_CERTIFICATE_MODE=provided`。将完整证书链和私钥分别放入 `BAIHUA_CERTIFICATE_VOLUME` 中的 `live/<域名>/fullchain.pem` 和 `live/<域名>/privkey.pem`。证书卷挂载至 `/etc/letsencrypt`，启动前必须已有证书。外部更新证书后运行 `docker compose --env-file .env.production --profile production exec reverse-proxy nginx -s reload -c /run/baihua-nginx.conf`。妥善保护私钥并备份证书卷。

### 仅支持全新安装

请使用新的 Compose 项目、空数据库以及独立的头像、文件和证书卷，从新版生产环境模板重新配置。不要沿用旧版环境文件或原地升级。直接运行服务时也要使用新的应用目录和空数据库。

启动时先校验迁移文件和附件卷的隐藏标记 `.baihua-storage`，再核对数据库中有引用的每个文件是否存在、大小是否一致。检查失败时，服务会在清理前停止。标记只能识别实例，文件大小也无法识别等长损坏。请成套备份和恢复同一时间点的数据。下方命令使用默认卷名，如已自定义，请替换成实际卷名。

启动后检查服务健康状态并查看最近日志。

```bash
docker compose --env-file .env.production --profile production exec -T server curl -fsS --unix-socket /run/baihua-origin/application.sock http://localhost/greet
docker compose --env-file .env.production --profile production logs --tail=100
```

### 备份与恢复生产数据

在维护窗口停止写入，使用仓库和镜像构建目录之外的私有目录保存备份。另行保护 `.env.production`、自定义配置和邮件凭据。托管加密房间还需要恢复 Vault Transit 中的 `baihua` 密钥及备份引用的所有版本。请按 Vault 的备份流程单独保存密钥，并在恢复前确认服务能够使用这些版本。

```bash
umask 077
set -e
backup_directory=$(mktemp -d "$HOME/baihua-backup.XXXXXXXX")
trap 'docker compose --env-file .env.production --profile production start server' EXIT
docker compose --env-file .env.production --profile production stop server
docker compose --env-file .env.production exec -T database sh -c 'PGPASSWORD="$BAIHUA_DB_PASSWORD" pg_dump -U "$BAIHUA_DB_ROLE" -d "$POSTGRES_DB" -Fc' > "$backup_directory/database.dump"
docker run --rm --mount type=volume,src=baihua-account-avatar-data,dst=/avatars,readonly --mount "type=bind,src=$backup_directory,dst=/backups" alpine tar -C /avatars -cf /backups/avatars.tar .
docker run --rm --mount type=volume,src=baihua-account-file-data,dst=/files,readonly --mount "type=bind,src=$backup_directory,dst=/backups" alpine tar -C /files -cf /backups/files.tar .
docker compose --env-file .env.production --profile production start server
trap - EXIT
```

还应将 Nginx 的证书状态备份到同一个目录：

```bash
docker run --rm --mount type=volume,src=baihua-account-nginx-certificates,dst=/certificates,readonly --mount "type=bind,src=$backup_directory,dst=/backups" alpine tar -C /certificates -cf /backups/nginx-certificates.tar .
(cd "$backup_directory" && openssl dgst -sha256 database.dump avatars.tar files.tar nginx-certificates.tar > SHA256SUMS)
```

恢复时使用独立的 Compose 项目、空数据库及全新的数据卷。先在恢复环境的 `.env.production` 中指定四个未使用的卷名和端口，再将下方命令的卷名替换为实际值。使用与备份匹配的服务端镜像和配置。先校验归档，再启动数据库并恢复文件。

```bash
set -e
backup_directory="$HOME/baihua-backup.SELECTED_DIRECTORY"
(cd "$backup_directory" && openssl dgst -sha256 database.dump avatars.tar files.tar nginx-certificates.tar | diff - SHA256SUMS)
docker compose --env-file .env.production up -d --wait database
docker compose --env-file .env.production exec -T database sh -c 'PGPASSWORD="$BAIHUA_DB_PASSWORD" pg_restore --exit-on-error --no-owner -U "$BAIHUA_DB_ROLE" -d "$POSTGRES_DB"' < "$backup_directory/database.dump"
docker run --rm --mount type=volume,src=baihua-account-avatar-data,dst=/avatars --mount "type=bind,src=$backup_directory,dst=/backups,readonly" alpine tar -C /avatars -xf /backups/avatars.tar
docker run --rm --mount type=volume,src=baihua-account-file-data,dst=/files --mount "type=bind,src=$backup_directory,dst=/backups,readonly" alpine tar -C /files -xf /backups/files.tar
docker compose --env-file .env.production --profile production up -d server
```

将证书归档恢复到空的证书卷，然后启动 Nginx。

```bash
docker run --rm --mount type=volume,src=baihua-account-nginx-certificates,dst=/certificates --mount "type=bind,src=$backup_directory,dst=/backups,readonly" alpine tar -C /certificates -xf /backups/nginx-certificates.tar
docker compose --env-file .env.production --profile production up -d reverse-proxy
```

切换流量前，检查服务健康状态、已有账号登录、头像、普通及托管房间的附件和消息历史。验证完成前暂停用户写入。若验证失败，停止恢复实例并将流量切回原实例。切换后新增的写入只存在于新实例，回滚前需单独处理。可运行 `python3 tests/check_recovery.py` 在临时数据库和本地 Transit 测试服务上演练该流程。

### 部署隔离与验证

部署另一套独立实例时，选择不同的 Compose 项目名，并将 `BAIHUA_DATABASE_VOLUME`、`BAIHUA_AVATAR_VOLUME`、`BAIHUA_FILE_VOLUME`、`BAIHUA_CERTIFICATE_VOLUME` 设置为新名称。同时选择未占用的 `BAIHUA_GREETING_PORT` 和 `BAIHUA_PUBLIC_PORT`，或独立的 `BAIHUA_PUBLIC_BIND_ADDRESS`。修改卷名不会迁移其中的数据。

严格后量子部署默认使用项目名 `baihua-post-quantum`。全新安装时通过 `BAIHUA_POST_QUANTUM_PROJECT` 选择尚未使用的项目名，确保使用独立的数据卷。

拉取请求会验证合并候选提交。`commit validation` 工作流也可以通过 Actions 页面或 `gh workflow run check.yml --ref <branch>` 在任意分支上手动启动；手动运行始终执行完整验证策略。推送可以复用过去 24 小时内同一提交或文件树相同的父提交的检查和集成测试结果。每次推送都会重新审计依赖。显式重试会要求重新验证。该工作流运行 Python 测试运行器检查、Rust 单元测试，并使用与生产构建器一致的 Rust 1.100.1 检查所有目标。集成测试包括容器测试套件和本地模拟测试套件，覆盖 Vault、匿名中继和离线密钥重新包装。`python3 tests/check_deployments.py` 还会使用临时项目和可丢弃的数据卷检查全部三个部署文件；它要求预先构建 `baihua-server-integration:latest`、`baihua-entry-integration:latest`（`strict` 目标）和 `baihua-standard-entry-integration:latest`（`standard` 目标）镜像，并需要具备所需算法的 OpenSSL。可通过 `BAIHUA_TEST_SERVER_IMAGE`、`BAIHUA_TEST_ENTRY_IMAGE`、`BAIHUA_TEST_STANDARD_ENTRY_IMAGE` 或 `BAIHUA_TEST_OPENSSL_BINARY` 指定其他测试镜像或可执行文件。在 Linux 上，`tests/openssl_container.sh` 使用入口镜像中的 OpenSSL，仅共享临时目录和主机网络以执行部署探针。

---

## 第三阶段的运行边界

浏览器会话应与账号服务使用同一个 HTTPS 来源。来源白名单不会自动开启跨来源资源共享，标准入口不允许携带凭证的跨来源预检请求。请将网页客户端部署在同一来源下，并在 `BAIHUA_ALLOWED_ORIGINS` 中填写准确的来源。真实浏览器代理验证、隔离故障演练和性能量测命令见主仓库的 [测试指南](../../tests/README.md#stage-three-deployment-and-concurrency-checks)。

每次头像上传都会获得新的媒体地址。客户端应使用最新上传结果或个人资料中的地址；成功替换后，旧文件会被删除。这样旧实例上传失败后的回滚不会覆盖新实例的头像。数据库提交结果不确定时，只有在部署所有权保护下确认没有引用，才会删除新文件；出现核对失败告警时，应先调查，不要直接手工清理文件。

托管历史查询只在单次请求内复用引用目标的文本长度，缓存键包含房间、消息和完整的加密封装。消息可见性仍按接收者检查。下载仍在限速等待后、每个 64 KiB 数据块发送前重新检查权限，没有通过增大数据块或缓存权限来放宽撤权边界。

2026-12-31 的验证通过了本地完整套件（242 项，含离线重新封装校验）、容器完整套件（235 项通过，7 项预期夹具跳过）、部署检查与隔离故障检查。托管引用消息分页在 100 条消息时仍完成 100 次逐消息内容解密，但只共享一次引用文本解密，把 Transit 解密调用从 200 次降到 101 次。初始失败记录、复测结果和两次对照运行见[第三阶段验证结果](../../tests/README.md#stage-three-verification-results)。

---

## 如何参与白桦的开发
白桦是一个开源项目，我们热忱欢迎并高度期待来自全球各地的开发者能够加入并参与到白桦的开发进程中来。
你可以通过以下方式参与白桦的开发：
1. 提交漏洞报告和功能建议：如果你在使用白桦的过程中发现了漏洞或者有任何功能建议，请参阅[白桦安全指南](SECURITY_zh-CN.md)。
2. 贡献代码：如果你有能力并且愿意为白桦贡献代码，请参阅[白桦贡献者指南](CONTRIBUTING_zh-CN.md)文件。

---

## 特别致谢
对以下为白桦做出突出贡献的人员表示真挚地感谢（以首字母为序）：
- [Bob](https://github.com/ChepleBob30)：为白桦的开发做出了非常多非代码的贡献，是白桦的第一位用户。

---

## 贡献者
<a href="https://github.com/Binder-organize/Baihua-Server/contributors">
  <img src="https://contrib.rocks/image?repo=Binder-organize/Baihua-Server" alt="Contributors"/>
</a>

---

## FAQ
**Q1：Gavin 使用什么开发设备？**  
**A1：** MacBook Air M1。

**Q2：更多关于 Gavin 的信息？**  
**A2：** 你可以访问[Gavin的Github主页](https://github.com/GavZheng)。

**Q3：为什么选择Rust？**  
**A3：** Rust凭借其卓越的跨平台能力、内存安全特性和高效执行性能，在综合评估Python/C++/C等候选语言后，被确认为满足项目需求的最佳技术选型。

---

## 许可证
[Apache v2](../../LICENSE), Copyright 2026 Gavin Zheng.
