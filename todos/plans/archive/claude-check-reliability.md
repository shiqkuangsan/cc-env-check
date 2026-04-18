# Plan: Claude Check Reliability
关联: 无

## 步骤
- [x] 建立文档与实施计划
  - 验收: 设计文档、实施 plan、活跃 plan 都已落盘
- [x] 写失败测试覆盖关键可靠性场景
  - 验收: 至少包含 provider 回退、collector 结构化结果、CLI/renderer 的失败测试
- [x] 重构为分层模块并保持兼容入口
  - 验收: `python ip_check.py` 仍可运行，内部逻辑迁移到包内模块
- [x] 提升可观测性和可靠性
  - 验收: HTTPS provider 回退、独立风险检查、`--json`、`--verbose`、明确 exit code 已实现
- [x] 更新文档并完成验证
  - 验收: README、依赖声明、测试命令、手动运行结果全部更新

## 验收标准
- [x] 不再在运行时自动安装依赖
- [x] 公网信息查询使用 HTTPS 且支持回退
- [x] 失败信息可在结构化结果中查看
- [x] 默认终端表格输出保留
- [x] 新增 JSON 输出和可测试 CLI
- [x] `python3 -m unittest discover -s tests -v` 通过
- [x] `python3 ip_check.py --json` 可运行

## 验证
- [x] `python3 -m unittest discover -s tests -v` 通过
- [x] `python3 ip_check.py --json` 通过
- [x] `python3 ip_check.py` 通过
- [x] 手动测试: 断网或 provider 失败时仍能输出结构化错误/回退信息
