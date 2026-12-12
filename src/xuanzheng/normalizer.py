"""仅处理项目内部的合成 Sysmon JSONL，不解析 EVTX 或工具导出。"""

import json
import re
from datetime import UTC, datetime
from uuid import UUID


def _text(data: dict, key: str, *, optional: bool = False) -> str | None:
    value = data.get(key)
    if optional and value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} 缺失或不是非空字符串")
    # JSON 转义的孤立代理字符无法存入 DuckDB 的 UTF-8 文本列。
    value.encode("utf-8")
    return value


def _uint(data: dict, key: str, bits: int = 32) -> int:
    value = data.get(key)
    if isinstance(value, str) and re.fullmatch(r"[0-9]+", value):
        value = int(value)
    # Python 中 True == 1，不能让布尔值冒充事件类型或 PID。
    if type(value) is not int or not 0 <= value < 2**bits:
        raise ValueError(f"{key} 必须是 {bits} 位无符号整数")
    return value


def _guid(data: dict, key: str) -> UUID | None:
    value = _text(data, key, optional=True)
    if value is None:
        return None
    try:
        guid = UUID(value)
    except ValueError:
        raise ValueError(f"{key} 格式无效") from None
    # 全零 GUID 不提供可用身份，原值仍可在 raw_json 中看到。
    return guid if guid.int else None


def _utc(value: str) -> datetime:
    pattern = r"\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)?"
    if not re.fullmatch(pattern, value):
        raise ValueError("UtcTime 格式无效")
    try:
        stamp = datetime.fromisoformat(value)
        # 本格式中的无偏移 UtcTime 按 UTC 解释，不使用本机时区。
        if stamp.tzinfo is None:
            return stamp.replace(tzinfo=UTC)
        return stamp.astimezone(UTC)
    except (ValueError, OverflowError):
        raise ValueError("UtcTime 日期或时间无效") from None


def _reject_constant(token: str):
    raise ValueError(f"非法 JSON 常量 {token}")


def normalize(raw_json: str) -> dict:
    try:
        record = json.loads(raw_json, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"非法 JSON（第 {exc.colno} 列）") from None
    if not isinstance(record, dict) or record.get("synthetic") is not True:
        raise ValueError("仅接受标记为 synthetic=true 的合成对象")
    system = record.get("System")
    data = record.get("EventData")
    if not isinstance(system, dict) or not isinstance(data, dict):
        raise ValueError("System 和 EventData 必须是对象")

    provider = _text(system, "Provider")
    channel = _text(system, "Channel")
    event_id = _uint(system, "EventID", 16)
    if provider != "Microsoft-Windows-Sysmon" or channel != "Microsoft-Windows-Sysmon/Operational":
        raise ValueError("Provider 或 Channel 不匹配 Sysmon")
    if event_id != 1:
        raise ValueError("仅处理 EventID 1")

    time_raw = _text(data, "UtcTime")
    return {
        "computer": _text(system, "Computer"),
        "channel": channel,
        "provider": provider,
        "event_id": event_id,
        "event_record_id": _uint(system, "EventRecordID", 64),
        "time_raw": time_raw,
        "time_utc": _utc(time_raw),
        "process_guid": _guid(data, "ProcessGuid"),
        "pid": _uint(data, "ProcessId"),
        "image": _text(data, "Image"),
        "command_line": _text(data, "CommandLine", optional=True),
        "parent_process_guid": _guid(data, "ParentProcessGuid"),
        "parent_pid": _uint(data, "ParentProcessId") if data.get("ParentProcessId") is not None else None,
        "user_name": _text(data, "User", optional=True),
    }
