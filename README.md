# cc-env-check

`cc-env-check` 是一个面向 Claude CLI 使用场景的环境自检工具。它的目标不是"优化网络"，而是在你启动 Claude 之前，快速发现那些容易暴露真实环境或导致环境不一致的信号。

零运行时依赖，Python 3.9+ 即可使用。

## 会检查的信号

- **局域网 IP**：TUN 干扰下会跳过 fake-ip 段（198.18.0.0/15），回退到物理接口枚举
- **IPv6 可用性**
- **DNS 服务器**：按平台取 `scutil --dns` / `resolvectl` / PowerShell
- **DNS 污染**：把本地 `getaddrinfo` 结果与 DoH (Cloudflare 1.1.1.1 + Google 8.8.8.8) 对比，发现两边 IP 集合不相交即判定污染
- **Anthropic 端点直连**：对 `api.anthropic.com` / `console.anthropic.com` 做 TCP + TLS 握手 + HTTP HEAD，报告每一跳耗时
- **环境变量代理**（`HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`）
- **系统代理**：`scutil --proxy` (macOS) / 注册表 (Windows)
- **公网出口 IP / 国家 / 地区 / ISP / 时区**：ipapi.co → ipwho.is 回退
- **IPv4 / IPv6 双栈出口对比**：两侧国家不一致会告警
- **代理生效验证**：比较环境变量代理走的出口 IP 与直连出口 IP
- **IP 风险评分与滥用记录**：proxycheck.io + stopforumspam.org
- **Cloudflare 视角出口**：`cdn-cgi/trace` 报告 loc / colo / warp / gateway
- **ASN 类型**：ipwho.is `connection.type`，区分住宅/ISP/机房
- **Spamhaus DROP 高危网段命中**：本地缓存 24h
- **特殊地址识别**：识别 private / loopback / link-local / CGNAT / benchmarking / limited-broadcast / documentation / ULA
- **前缀 / Origin ASN**：RIPEstat `network-info`
- **RIR 归属**：RIPEstat `rir`
- **路由状态**：RIPEstat `routing-status`，看前缀是否宣告、RIS 可见度如何
- **RPKI**：RIPEstat `rpki-validation`
- **Anthropic 地理屏蔽**：出口 IP 位于不支持区域（HK/MO/CN/IR/KP/RU/CU/SY/BY）或 `api.anthropic.com` 返回 HTTP 403 时报 critical
- **本地 CLI 时区 vs 公网时区**：不一致告警

工具会汇总所有信号跑一个规则引擎，输出按严重度排序的 `findings`（critical / error / warning / info），并给出 `purity_verdict` 与 `purity_confidence`。

## 快速开始

```bash
python3 -m checker                          # 表格输出
python3 -m checker --verbose                # 显示 provider / collector 的失败细节
python3 -m checker --yes                    # 跳过首次运行的同意提示
```

安装为本地命令：

```bash
python3 -m pip install -e .
cc-env-check
```

## 命令行参数

| Flag | 说明 |
|------|------|
| `--verbose` | 显示各检查的失败详情（默认只打印汇总） |
| `--check <name>` | 只跑指定检查项；默认 `all` |
| `--target host1,host2` | 在 Anthropic 端点探测列表之外追加自定义主机 |
| `--timeout N` | 单次 HTTP / socket 请求超时秒数，默认 6 |
| `--probe-samples N` | Anthropic 端点探测重复 N 次，N>1 时上报 min/median/max 延迟 |
| `--yes` | 跳过首次运行的第三方服务同意提示 |
| `--output table\|markdown` | 输出格式，默认 table |
| `--watch SECONDS` | 每 N 秒刷新 table 输出（仅 table）；Ctrl+C 退出 |
| `--compare a.json b.json` | 比较两份 JSON 报告并退出 |
| `--history` | 将本次运行摘要追加到本地历史日志 |
| `--history-show N` | 打印最近 N 条历史记录并退出 |
| `--lang zh\|en` | 输出语言；目前仅覆盖表格标题、章节标签；findings 正文仍为中文 |

### `--check` 可选值

`all` / `lan` / `ipv6` / `dns` / `dns-pollution` / `proxy` / `system-proxy` / `public` / `anthropic` / `reputation` / `timezone` / `dual-stack` / `proxy-effective` / `cf-trace` / `asn-type` / `spamhaus` / `special-range` / `network-info` / `rir` / `routing-status` / `rpki` / `purity`

`purity` 是组合检查，等价于 `public` + `reputation` + `cf-trace` + `asn-type` + `spamhaus` + `special-range` + `network-info` + `rir` + `routing-status` + `rpki`，一次性评估出口 IP 的"干净度"。

部分检查依赖其他检查（例如 `reputation` 依赖 `public`、`proxy-effective` 依赖 `public` / `proxy` / `system-proxy`），CLI 会自动补齐。

## 输出说明

表格形如 `标签 | 值 | 解读`，末尾附 Findings 列表、Summary 汇总，以及顶部与底部的 📊 维度状态 / 🤖 AI 可读摘要块（方便直接喂 AI 分析）。`NO_COLOR=1` 或非 TTY 下自动关闭颜色。

## Exit Code

- `0`: Anthropic 端点与公网查询均成功完成，且未检出 critical 级 findings
- `1`: Anthropic 端点检查失败、公网检查失败，或检出任意 critical 级 finding（包含地理屏蔽 / DNS 污染 / Spamhaus DROP / hosting ASN + 高风险等）

受限环境里仍会返回结构化错误而不是崩溃。

## 第三方服务与同意

脚本向以下服务发送请求：

- `ipapi.co` / `ipwho.is`：公网出口 IP / 地区 / ISP / ASN 类型
- `proxycheck.io`：IP 风险评分
- `stopforumspam.org`：滥用记录
- `cloudflare-dns.com` / `dns.google`：DoH DNS 污染对比
- `cloudflare.com/cdn-cgi/trace`：Cloudflare 视角出口信息
- `spamhaus.org/drop`：DROP / EDROP 高危网段列表（本地缓存 24h，位于 `~/.cache/cc-env-check/spamhaus-drop.txt`）
- `stat.ripe.net`：前缀 / ASN / RIR / 路由可见度 / RPKI

首次运行会展示同意提示，标记文件写入 `~/.config/cc-env-check/consent`（遵循 `XDG_CONFIG_HOME`）。`--yes` 跳过。

## 支持平台

- macOS / Linux / Windows

DNS、时区、系统代理的获取方式按平台分别实现。

## 测试

```bash
python3 -m unittest discover -s tests -v
```

仅使用标准库 `unittest`，无第三方测试框架。

## 限制

- 只能检查"当前环境能被看见的信号"，不等于账号安全
- 沙箱、企业网络或权限限制可能阻止 socket / 外网访问
- 外网被阻止时返回结构化错误和非零 exit code，而不是伪造成功
