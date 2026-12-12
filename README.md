# 玄狰（Xuan Zheng）

AI 内网告警与终端日志智能研判系统。

**让每一条关联有依据，让每一项研判可追溯。**

## 项目背景与目标

内网安全告警出现后，分析人员需要查阅 Windows 终端日志，核对相关进程及其活动。不同来源的日志格式、字段和标识各异，增加了核验成本。玄狰计划统一组织告警与终端事件，为分析人员提供能回到原始日志的关联证据、查询结果和研判草稿。

V0.1 第一阶段已实现合成 Sysmon Event ID 1 的离线导入、校验、DuckDB 存储和查询。下文完整 MVP 仍为目标，尚未接入真实 EVTX、Chainsaw、Hayabusa 或进程关系分析。

## 运行合成数据演示

在仓库根目录打开 PowerShell。已验证 Windows x64、Python 3.14.7。首次配置时执行以下两行，已有项目虚拟环境可跳过。

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

运行演示和测试，无需激活虚拟环境。

```powershell
.\.venv\Scripts\python.exe .\scripts\run_demo.py
.\.venv\Scripts\python.exe -m pytest -q
```

默认写入本地 `runtime/demo.duckdb`。空库首次新增 6 条，重复运行时新增 0 条、重复 6 条。样本末尾 3 行故意出错，每批分别登记。想复现空库效果可在演示命令末尾加 `--memory`，不改动磁盘库。

请只使用[合成样本](tests/fixtures/sysmon_process_events.jsonl)。不要把真实日志替换到受版本管理的样本路径。详见[字段字典与 SQL 示例](docs/design/sysmon-field-dictionary.md)和[测试记录](docs/test-results.md)。

## 核心技术路线

1. 保存原始 Windows EVTX 文件，登记来源和 SHA-256。
2. 使用 Chainsaw 导出可解析事件，使用 Hayabusa 生成规则检测时间线。通过 Python 适配器将两类数据映射到统一数据模型，写入本地 DuckDB。
3. 结合主机作用域和 Sysmon 进程标识识别进程实例，构建父子关系，并保存支持或反驳关系的证据。
4. 提供进程与事件查询、原始证据定位，并在查询结果可核验后逐步引入 AI 辅助研判和人工复核。

## 第一版 MVP

聚焦离线、单主机的 Sysmon Event ID 1（进程创建事件）。完成 EVTX 导入、进程实例识别、父子关系构建和原始证据回溯。用合成或脱敏样本覆盖 PID 复用、父记录缺失和证据冲突等场景，与基线方法比较精确率、召回率和证据回溯率。

## 核心研发原则

- 保留原始证据、来源及解析版本，分别保存标准化数据和分析结果。
- 通过适配器接入不同来源，分别建模事件、实体、关系和证据。
- 证据不足时保留候选或未决状态，记录冲突证据。
- 让每项关系判断可回溯，并用可复现的对照实验验证研究假设。

## 研发路线

[玄狰技术学习与研发路线](docs/玄狰技术学习与研发路线.md)涵盖工具与论文调研、基础知识学习、统一数据模型、MVP、测试方案、阶段交付物和验收标准。

## 既有项目资料

| 文档 | 内容 |
| --- | --- |
| [项目背景与需求分析](docs/requirements.md) | 使用场景、范围、需求与验收条件 |
| [系统架构设计](docs/architecture.md) | 数据流、核心实体、关联与审计 |
| [早期技术路线](docs/technical-roadmap.md) | 数据导入、规则关联、AI 辅助和验收顺序 |
| [开发任务与进度](docs/progress.md) | 任务、依赖和交付条件 |
| [实验记录](docs/experiment-log.md) | 实验环境、步骤、原始证据和复现记录模板 |
| [测试结果](docs/test-results.md) | 待执行用例与结果记录模板 |

[返回主知识库的实验项目目录](https://tangxiinrui1119.github.io/AI-Windows-Security-Assistant/reader.html?f=project/README.md)
