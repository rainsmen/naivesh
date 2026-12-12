# NaiveProxy 多用户 / 多域名管理面板

这是一个面向生产环境加固与运维自动化的 NaiveProxy（Caddy v2 + `forwardproxy`）Shell 管理脚本，支持多用户、多域名 SNI 精准伪装、自动化 TLS 证书签发与无感续期（含纯 IPv6 / WARP 主机）、多端口复用、HTTP/2 与 HTTP/3 (QUIC) 双协议分享及系统自检。

---

## 核心特性

1. **多域名精准 SNI 伪装与裸 IP 隔离**：通配端口块使用本地自签回退证书隔离裸 IP 及未知 SNI 扫描并直接断开；已知 SNI（大小写无关）先经 `forward_proxy` 鉴权，鉴权失败后按实际 SNI 精准回退至各自配置的伪装后端（支持 `https://` 与本地 `http://` 站点）。
2. **独立路径、低权用户与沙箱加固**：二进制安装至 `/usr/local/bin/caddy-naive`（自动兼容迁移旧版 `/usr/bin/caddy`）；systemd 服务以专用低权用户 `naiveproxy` + `Type=notify` + `ProtectSystem=strict` 等沙箱运行；Caddy Admin API 收口为私有 Unix Socket (`/run/naiveproxy/admin.sock`) 并禁用 `persist_config`，避免 `127.0.0.1:2019` 端口暴露与凭据落盘。
3. **IPv6 / WARP 感知的 ACME 签发与权限自愈**：自动识别纯 IPv6、仅 AAAA 记录及 WARP-IPv4 入站环境启用 `--listen-v6`（过滤 `::ffff:` 与 NAT64 合成地址），默认签发 `ec-256` 证书；通过 `/etc/naiveproxy/acme-hook.sh` 协调 80 端口占用并在续期重载前自动修复证书/配置权限；支持手动证书导入（校验证书与私钥匹配）并精准追踪托管边界，不误删外部服务证书。
4. **多后端防火墙精准记账**：兼容 `ufw`、`firewalld`（同步校验 runtime 与 permanent）、`nftables`（数值输出并精确识别 input 链 drop/reject）与按需启用的 `iptables`/`ip6tables`，同步管理 TCP 与 UDP（HTTP/3），尊重手动防火墙偏好，删端口或卸载时仅撤销脚本添加的规则。
5. **HTTP/2 与 HTTP/3 双协议分享与凭据脱敏**：支持导出全部用户的独立 V2rayN 客户端配置（`/root/naive/v2rayn_<user>.json`）以及 `naive+https://`（H2）与 `naive+quic://`（H3）分享链接和终端二维码；用户列表、状态页及热重载默认不刷屏泄露明文密码。
6. **内核 BBR 与 QUIC UDP 缓冲优化**：菜单【21】一键开启 `BBR + fq` 并将 `net.core.rmem_max`/`wmem_max` 提升至不低于 `7500000`（保留宿主机已有的更大缓冲值），写入 `/etc/sysctl.d/99-naiveproxy-bbr.conf`。
7. **自检诊断与高可靠安装回滚**：内置 `na doctor` / 菜单【22】一键巡检服务、监听、防火墙、证书、DNS 与续期钩子；一键安装失败或被 `Ctrl+C` 中断时自动回滚配置与新增规则；支持非交互 CLI 子命令与可选 `/etc/naiveproxy/upstream.caddy` 扩展。

---

## 组件与依赖包（固定版本 + SHA256 校验）

- **Caddy + forwardproxy 预编译包**：`v2.11.9`（集成 `klzgrad/forwardproxy@naive`，对应版本信息与构建参数见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)），发布在 [GitHub Releases (`caddy-v2.11.9`)](https://github.com/rainsmen/naivesh/releases/tag/caddy-v2.11.9)，**不提交进 Git 仓库**。
- **`acme.sh`**：随仓库存放在 [assets/acme.sh](assets/acme.sh)。
- **查找与校验顺序**：脚本依次查找当前脚本目录下的 `assets/` 与 `/usr/local/share/naiveproxy/assets/`，均不存在或校验未通过时才联网下载并缓存到 `/usr/local/share/naiveproxy/assets/`。所有本地或下载文件均严格比对 `naiveproxy.sh` 内置的 `ASSET_SHA256`（与 [assets/SHA256SUMS](assets/SHA256SUMS) 一致）。

---

## 快速部署

### 方式一：Git 克隆本地运行（推荐）

```bash
git clone https://github.com/rainsmen/naivesh.git /root/naiveproxy
cd /root/naiveproxy
bash naiveproxy.sh
```

### 方式二：远程一键执行

```bash
bash <(curl -Ls https://raw.githubusercontent.com/rainsmen/naivesh/main/naiveproxy.sh)
```

> 若从个人 Fork 仓库或自定义镜像部署，可通过环境变量覆盖地址（如替换了依赖包需同步更新脚本内 `ASSET_SHA256` 与 `assets/SHA256SUMS`）：
> ```bash
> REPO_URL="https://raw.githubusercontent.com/<用户>/<仓库>/<分支>" \
> RELEASE_URL="https://github.com/<用户>/<仓库>/releases/download/caddy-v2.11.9" \
> bash <(curl -Ls https://raw.githubusercontent.com/<用户>/<仓库>/<分支>/naiveproxy.sh)
> ```

---

## 命令行子命令（`na`）

安装后除直接运行 `na` 进入交互菜单外，还支持非交互运维子命令：

```bash
na status          # 查看服务状态、实际监听端口、脱敏用户/域名与 VPS 网络信息
na reload          # 校验并生成 Caddyfile，通过 Unix Socket 无感热重载服务
na share           # 输出所有用户的 H2/H3 节点链接、V2rayN 配置与二维码
na doctor          # 一键自检服务、低权用户、监听端口、防火墙、证书、DNS 与续期钩子
na doctor --fix    # 自检并自动修复文件权限、systemd 服务单元与 ACME 续期钩子
na help            # 查看 CLI 帮助信息
```

---

## 交互式菜单导览

| 编号 | 功能 | 说明 |
|---|---|---|
| **1 / 2** | 一键安装 / 卸载 | 全自动安装、配置、签发证书并启动（失败/中断自动回滚）；卸载时精确清理脚本托管资源 |
| **3 / 4** | 安装内核 / systemd 服务 | 安装预编译 `v2.11.9` 或独立沙箱在线编译最新内核；部署低权 `naiveproxy` systemd 单元 |
| **5 - 7** | 用户管理 | 添加、删除用户，默认脱敏展示用户列表（可按需切换明文），增删后可一键立即重载 |
| **8 - 11** | 域名与证书管理 | 添加/删除域名（同步清理 ACME 任务）、`acme.sh` 自动签发（支持 IPv6）或手动导入证书 |
| **12 - 15** | 配置重载与端口复用 | 生成并通过 `caddy validate` 后无感热重载；启停服务；动态增删多端口复用 |
| **16 - 18** | 状态、分享与日志 | 查看节点状态、导出多用户 H2/H3 分享信息、查看最近日志或 `Ctrl+C` 退出实时追踪 |
| **19 - 20** | 更新脚本 / 内核 | SHA256 对比与语法校验后更新 `/usr/local/bin/naiveproxy.sh`；更新或重装 Caddy 内核 |
| **21 - 22** | BBR 优化 / 系统自检 | 开启 `BBR + fq` 与 QUIC UDP 缓冲；执行 `doctor` 全面巡检并在异常时提示 `--fix` |

---

## 扩展集成与测试 CI

- **自定义上游出口（`upstream.caddy`）**：如需在 `forward_proxy` 块内挂载自定义上游（例如本地 SOCKS5 隧道 `upstream socks5://127.0.0.1:40000`），可创建 `/etc/naiveproxy/upstream.caddy`。脚本生成 `Caddyfile` 时会自动插入 `import /etc/naiveproxy/upstream.caddy`，并在 `sync_runtime_permissions` 与 `acme-hook.sh reload` 中同步维持 `root:naiveproxy 640` 权限。
- **自动化测试与 CI**：内置 [tests/test_naiveproxy.sh](tests/test_naiveproxy.sh)（覆盖输入校验、配置迁移、嵌入式 POSIX `acme-hook.sh`、`caddy validate/fmt` 与多用户/多域名/大小写 SNI/UDP 监听/Unix Socket 热重载实时验证）；[.github/workflows/check.yml](.github/workflows/check.yml) 在每次推送时运行全量 ShellCheck（含 `SC2154`）、Asset SHA256 校验与完整测试套件。

## 许可证

本项目以 [GPL-3.0](LICENSE) 许可证发布。
