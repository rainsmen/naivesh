# 第三方组件说明

本项目分发或引用以下第三方软件，各自遵循其原始许可证：`acme.sh` 位于仓库 `assets/` 目录，预编译 Caddy 二进制发布在 GitHub Releases (`caddy-v2.11.9`)，不提交进 Git 仓库。各组件 SHA256 校验值见 [assets/SHA256SUMS](assets/SHA256SUMS)。

| 文件 / 组件 | 软件 | 版本 / Commit | 许可证 | 上游来源 |
|---|---|---|---|---|
| `assets/acme.sh` | acme.sh | `3.1.4` | GPL-3.0 | https://github.com/acmesh-official/acme.sh |
| `caddy2-naive-linux-amd64.tar.gz` / `caddy2-naive-linux-arm64.tar.gz` | Caddy | `v2.11.9` (Go `go1.26.11`) | Apache-2.0 | https://github.com/caddyserver/caddy |
| 编译内置模块 (`http.handlers.forward_proxy`) | forwardproxy (`naive` 分支) | `v0.0.0-20261022172731-e747854e7874` | Apache-2.0 | https://github.com/klzgrad/forwardproxy |

预编译 Caddy 通过仓库内置 GitHub Actions 工作流 [.github/workflows/build-caddy.yml](.github/workflows/build-caddy.yml) 使用 `xcaddy` 可复现构建，等价命令：

```bash
xcaddy build v2.11.9 --with github.com/caddyserver/forwardproxy@caddy2=github.com/klzgrad/forwardproxy@naive
```

安装后可执行 `caddy-naive build-info` 查看二进制内嵌的完整依赖与版本信息。
