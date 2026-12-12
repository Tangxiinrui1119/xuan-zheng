# V0.1 合成 Sysmon 进程创建字段字典

本阶段仅接受 UTF-8 无 BOM、每行一个对象的[内部样本](../../tests/fixtures/sysmon_process_events.jsonl)。
顶层 `synthetic` 必须是布尔值 `true`，另有 `System`、`EventData` 两个对象。
第 8 行故意损坏，用于验证错误处理。数据完全虚构。这个标记只声明输入类型，不会自动脱敏。
当前未实现 EVTX、Chainsaw 或 Hayabusa 解析。

## 字段依据

- [Microsoft Sysinternals · Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) 的 Event ID 1 记录进程创建，时间为 UTC，进程 GUID 有助于区分 PID 复用。
- [Windows 事件 System 定义](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-systempropertiestype-complextype) 说明下表前五项。样本把 Provider 的 Name 属性简化为字符串。
- [Microsoft SysmonCommon 事件清单](https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml) 的 SYSMONEVENT_CREATE_PROCESS 定义 EventData 中的进程字段和类型。

下表的必填与缺失策略是玄狰内部约定。事件的 `System.Execution.ProcessID` 表示记录事件的进程，与这里的 `EventData.ProcessId` 含义不同。

| 分组 | 字段 | event 表列 | 含义及输入规则 |
| --- | --- | --- | --- |
| System | Computer | computer | 必填，发生事件的主机名，不作为永久设备身份 |
| System | Channel | channel | 必填，Microsoft-Windows-Sysmon/Operational |
| System | Provider | provider | 必填，Microsoft-Windows-Sysmon |
| System | EventID | event_id | 必填，事件类型，只收 1 |
| System | EventRecordID | event_record_id | 必填，日志记录号，64 位无符号整数 |
| EventData | UtcTime | time_raw, time_utc | 必填，保留原字符串并转换为 TIMESTAMPTZ |
| EventData | ProcessGuid | process_guid | 可空，进程标识，UUID |
| EventData | ProcessId | pid | 必填，新进程 PID，32 位无符号整数 |
| EventData | Image | image | 必填，进程镜像路径，演示仅显示文件名 |
| EventData | CommandLine | command_line | 可空，命令行，可能含敏感值 |
| EventData | ParentProcessGuid | parent_process_guid | 可空，父进程标识线索，UUID |
| EventData | ParentProcessId | parent_pid | 可空，父 PID，32 位无符号整数 |
| EventData | User | user_name | 可空，进程运行账户 |

整数可用 JSON 整数或十进制数字字符串。字符串不允许为空白。可空项缺失或为 null 时写入 SQL NULL，全零 GUID 也按未知处理。无效 GUID 拒收。
时间需精确到秒，可带 1 至 6 位小数。无偏移按 UTC 解释，有 Z 或 ±HH:MM 则换算到 UTC。例如第 2 行的 08:00:02+08:00 对应 00:00:02 UTC。

## 可复核范围

- 第 1、2 行提供父子线索。第 2、3 行复用 PID 2400。第 4 行的父记录缺失。第 1、5 行 GUID 相同但 PID 不同。第 6 行无 GUID。只检查保留这些信息，未判定关系。
- 第 7、8、9 行分别缺 Image、JSON 损坏、PID 为负。每次导入均按批次记录这些错误。详见[预期结果](../../tests/fixtures/expected_results.json)。
- 来源 SHA-256 覆盖 JSONL 的全部原始字节，含换行。每条有效记录由来源哈希与从 1 开始的物理行号共同定位。改名不影响去重，修改内容或换行会产生新来源。同一文件内两行相同内容仍计两次观测。
- `event.raw_json` 保存成功行的原始文本，`import_error.raw_line` 保存失败行字节，均不含行尾分隔符。未保留完整输入文件副本，请保留原文件。哈希不能证明事件真实，也不能用于定位原始 EVTX。

## 查询示例

通过同一行的标准化列和原文核对时间转换，使用 JOIN 把事件关联到输入文件。

```sql
SET TimeZone = 'UTC';
SELECT s.filename, e.line_no, e.time_raw, e.time_utc, e.pid, e.raw_json
FROM event AS e
JOIN source_file AS s ON e.source_sha256 = s.sha256
WHERE e.pid = 2400
ORDER BY e.time_utc, e.line_no;
```
