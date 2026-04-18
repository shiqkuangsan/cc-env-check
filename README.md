## Claude 运行环境检测工具

用于在启动 Claude CLI 之前做一次环境自检，重点看这些信息是否一致、是否有明显穿帮点：

- 局域网 IP、IPv6、DNS
- 公网出口 IP、地区、ISP、时区
- 代理环境变量
- IP 风险与垃圾滥用记录
- 本地 CLI 时区和公网时区的一致性

## 运行方式

```bash
python3 ip_check.py
```

可选参数：

```bash
python3 ip_check.py --json
python3 ip_check.py --verbose
```

- 默认输出终端表格
- `--json` 输出结构化 JSON，便于脚本或其他工具接入
- `--verbose` 额外打印 provider / collector 的失败细节

## 可靠性改造

当前版本相对早期脚本做了这些调整：

- 去掉运行时自动安装依赖，不再擅自修改用户环境
- 公网信息查询改为 HTTPS，并支持多 provider 回退
- 风险检查独立执行，不再依赖单一 provider 的先验判断
- 每个检查项都返回结构化状态：`status` / `value` / `source` / `error`
- 保留默认表格输出，同时新增 JSON 输出和明确 exit code
- 增加可离线执行的 `unittest` 测试

## 依赖

无第三方运行时依赖，使用 Python 3.9+ 即可。

## 测试

```bash
python3 -m unittest discover -s tests -v
```

## 第三方接口

脚本会向以下外部服务发送你的公网查询请求或公网 IP：

- `ipapi.co`
- `ipwho.is`
- `proxycheck.io`
- `stopforumspam.org`

这些请求用于获取公网地理信息、代理风险和滥用记录。使用前应明确这一点。

## 截图

![截图](./claude-check.png)

## 说明

这个工具只能帮助你检查一部分可见的环境信号，不能保证 Claude 账号一定不会出问题。它的作用是尽量把基础环境做一致，减少明显异常。

## License

This project is licensed under the MIT License.
