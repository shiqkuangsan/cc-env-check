# cc-env-check

`cc-env-check` 是一个面向 Claude CLI 使用场景的环境自检工具。它的目标不是“优化网络”，而是在你启动 Claude 之前，快速发现那些容易暴露真实环境或导致环境不一致的信号。

它会重点检查：

- 局域网 IP
- IPv6 是否可用
- DNS 服务器
- 公网出口 IP、地区、ISP、时区
- 代理环境变量
- 出口 IP 的风险与滥用记录
- 本地 CLI 时区和公网时区是否一致

## 为什么要用

很多问题不是出在代理本身，而是出在环境信号不一致：

- 代理出口显示海外，但 DNS 仍然是本地解析
- IPv4 和 IPv6 分别暴露了不同地区
- 本地 CLI 时区和公网所在时区不一致
- 出口 IP 已被标记为代理、机房或高风险地址

这个工具做的事情，就是把这些信号集中拉出来，一次性给你看清楚。

## 特点

- 默认终端表格输出，适合手动检查
- 支持 `--json`，适合脚本化接入
- 支持 `--verbose`，能看到 provider / collector 的失败细节
- 公网查询使用 HTTPS，并支持多 provider 回退
- 风险查询与公网分类解耦，不依赖单一 provider 的判断
- 每个检查项都返回结构化状态：`status` / `value` / `source` / `error`
- 无第三方运行时依赖，使用 Python 3.9+ 即可

## 快速开始

```bash
python3 -m checker
```

安装成本地命令：

```bash
python3 -m pip install -e .
cc-env-check
```

JSON 输出：

```bash
python3 -m checker --json
```

调试输出：

```bash
python3 -m checker --verbose
```

## 输出说明

默认表格模式会展示人读友好的汇总结果。

`--json` 模式会输出结构化数据，主要包含这些字段：

- `local`: 本机侧检查项
- `public_network`: 公网出口信息
- `reputation`: 风险和滥用检查结果
- `timezone`: 时区一致性检查结果
- `warnings`: 当前运行中的告警列表
- `metadata`: 平台、Python 版本、生成时间

## Exit Code

- `0`: 核心公网检查成功完成
- `1`: 核心公网检查失败，例如外网请求被阻止或 provider 全部失败

这意味着即使在受限环境里无法访问外部网络，工具也不会直接崩溃，而是返回结构化错误。

## 支持平台

- macOS
- Linux
- Windows

不同平台的 DNS、时区和系统信息获取方式不同，工具内部会按平台分别处理。

## 第三方接口

脚本会向以下服务发送公网查询请求或公网 IP：

- `ipapi.co`
- `ipwho.is`
- `proxycheck.io`
- `stopforumspam.org`

这些请求用于获取公网网络信息、风险评分和滥用记录。你应当明确这一点后再使用。

## 测试

```bash
python3 -m unittest discover -s tests -v
```

## 限制

- 它只能检查“能被当前环境看见的信号”，不能保证账号一定安全
- 某些沙箱、公司网络或系统权限限制会阻止 socket / 外网访问
- 当外网访问被阻止时，工具会返回错误信息和非零 exit code，而不是给出伪造的成功结果
