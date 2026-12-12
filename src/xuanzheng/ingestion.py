"""每次导入对应一个事务。格式错误按行记录，数据库故障则整批回滚。"""

from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from uuid import UUID, uuid4

import duckdb

from .normalizer import normalize

INSERT_EVENT = """
    INSERT INTO event (
        source_sha256, line_no, raw_json, computer, channel, provider,
        event_id, event_record_id, time_raw, time_utc, process_guid, pid,
        image, command_line, parent_process_guid, parent_pid, user_name
    ) VALUES (
        $source_sha256, $line_no, $raw_json, $computer, $channel, $provider,
        $event_id, $event_record_id, $time_raw, $time_utc, $process_guid, $pid,
        $image, $command_line, $parent_process_guid, $parent_pid, $user_name
    )
    ON CONFLICT (source_sha256, line_no) DO NOTHING
    RETURNING line_no
"""


@dataclass(frozen=True)
class ImportResult:
    batch_id: UUID
    sha256: str
    inserted: int
    failed: int
    duplicates: int


def import_jsonl(db: duckdb.DuckDBPyConnection, path: Path) -> ImportResult:
    # 小样本一次读取，哈希与解析使用同一份字节，保留原有换行对哈希的影响。
    content = path.read_bytes()
    digest = sha256(content).hexdigest()
    batch_id = uuid4()
    inserted = duplicates = 0
    errors = []

    db.execute("BEGIN TRANSACTION")
    try:
        db.execute(
            """
            INSERT INTO source_file (sha256, filename, input_type)
            VALUES (?, ?, 'synthetic_sysmon_jsonl') ON CONFLICT (sha256) DO NOTHING
            """,
            [digest, path.name],
        )
        for line_no, line in enumerate(BytesIO(content), start=1):
            raw = line.removesuffix(b"\n").removesuffix(b"\r")
            try:
                text = raw.decode("utf-8")
                fields = normalize(text)
            except (ValueError, RecursionError) as exc:
                # 错误行可能连 UTF-8 都不是，保存字节才能原样核对。
                errors.append((batch_id, line_no, str(exc), raw))
                continue

            fields.update(source_sha256=digest, line_no=line_no, raw_json=text)
            # 只统计数据库实际插入的记录。重复批次仍然重新检查坏行。
            row = db.execute(INSERT_EVENT, fields).fetchone()
            if row is None:
                duplicates += 1
            else:
                inserted += 1

        db.execute(
            """
            INSERT INTO import_batch (
                batch_id, source_sha256, input_name, inserted_count, failed_count, duplicate_count
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            [batch_id, digest, path.name, inserted, len(errors), duplicates],
        )
        if errors:
            db.executemany(
                "INSERT INTO import_error (batch_id, line_no, reason, raw_line) VALUES (?, ?, ?, ?)",
                errors,
            )
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise

    return ImportResult(batch_id, digest, inserted, len(errors), duplicates)
