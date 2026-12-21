# CLAUDE.md

## Token Hub / one-api 部署规范

- 权威部署源是私有仓库 `woolik/one-api` 的 `main` 分支。禁止从上游 `songquanpeng/one-api`、上游 Docker 镜像或手工复制/未跟踪源码部署。
- 生产是二进制部署，不是 Docker：`/opt/one-api/one-api` + systemd `one-api`，本地监听 `3456`，Nginx 对外提供 `https://token-hub.szeastroc.com`。`docker-compose.yml` 只作为防漂移守卫，必须从源码构建 `one-api:local`。
- 修复分支必须先快进/合并进 `main` 并推送，再部署。生产工作树必须保持干净并跟踪 `origin/main`，禁止保留服务器侧手工补丁。
- 标准部署命令是在 `/opt/one-api` 执行 `bash scripts/deploy-token-hub.sh main`。脚本会重置到 `origin/main`、构建默认前端、运行确定性 Go 测试、以 `CGO_ENABLED=1` 构建、备份当前二进制、重启服务、验证就绪，失败则回滚。
- 生产配置与密钥必须保留在 systemd drop-in/environment 文件中，禁止写入仓库或日志。生产使用 MySQL，连接信息由仓库外配置提供。
- 前端是遗留 React 树且无 lockfile，依赖安装必须使用 `npm install --legacy-peer-deps`。部署门禁禁止运行依赖外网的全量 Go 测试。
- 每次部署后必须验证：`GET /api/status` 的 `version` 等于部署提交短 SHA；`POST /api/dongbuddy/sync-account` 传 `{}` 返回 HTTP 401 `invalid ticket`。若返回 404，说明运行二进制不包含 Dongbuddy 路由。
- `git reset --hard` 和 `git clean -fdx` 只允许作为受控部署脚本的一部分。历史二进制、数据库、日志和备份必须放在 `/opt/one-api` 外，否则会被清理。
- Git 统一前生产完整归档为 `/opt/one-api-archive/pre-git-unify-20261221-164727.tar.gz`，SHA256 `9d2b6f276bfc3d39ac15f1d9bbfd6a2875bbcec672738255b769e228c48df26e`。它是历史应急回退；常规回退使用部署脚本创建的二进制备份。
