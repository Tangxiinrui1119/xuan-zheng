import json
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import duckdb
import pytest

from xuanzheng.database import connect_database, list_events
from xuanzheng.ingestion import import_jsonl

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE = FIXTURES / "sysmon_process_events.jsonl"
EXPECTED = json.loads((FIXTURES / "expected_results.json").read_text(encoding="utf-8"))
LINES = SAMPLE.read_bytes().splitlines()


@pytest.fixture
def imported(tmp_path):
    with connect_database(tmp_path / "test.duckdb") as db:
        yield db, import_jsonl(db, SAMPLE)


def test_first_import_and_raw_json(imported):
    db, result = imported
    expected = EXPECTED["first"]
    assert (result.inserted, result.failed, result.duplicates) == (
        expected["inserted"], expected["failed"], expected["duplicates"]
    )
    rows = db.execute("SELECT line_no, raw_json FROM event ORDER BY line_no").fetchall()
    assert len(rows) == expected["inserted"]
    for number, raw in rows:
        assert raw.encode("utf-8") == LINES[number - 1]
    assert db.execute("""
        SELECT computer, event_id, event_record_id, pid, image, command_line, user_name,
               parent_pid, parent_process_guid
        FROM event WHERE line_no = 2
    """).fetchone() == (
        "LAB-01", 1, 102, 2400, r"C:\Demo\notes.exe", "notes.exe", r"LAB\student", 1200,
        db.execute("SELECT process_guid FROM event WHERE line_no = 1").fetchone()[0],
    )


def test_time_and_source_lookup(imported):
    db, result = imported
    digest = sha256(SAMPLE.read_bytes()).hexdigest()
    assert result.sha256 == digest
    row = db.execute("""
        SELECT s.filename, s.input_type, e.line_no, e.time_raw, e.time_utc
        FROM event e JOIN source_file s ON e.source_sha256 = s.sha256
        WHERE s.sha256 = ? AND e.event_record_id = 102
    """, [digest]).fetchone()
    assert row == (
        SAMPLE.name, "synthetic_sysmon_jsonl", 2, "2026-12-01T08:00:02+08:00",
        datetime(2026, 12, 1, 0, 0, 2, tzinfo=UTC),
    )
    events = list_events(db, digest)
    assert [event[-1] for event in events] == EXPECTED["time_order"]
    assert events[0][0] == datetime(2026, 12, 1, 0, 0, 1, 125000, tzinfo=UTC)


def test_repeat_after_reopen_and_rename(tmp_path):
    path = tmp_path / "persist.duckdb"
    with connect_database(path) as db:
        first = import_jsonl(db, SAMPLE)
    with connect_database(path) as db:
        copy = tmp_path / "renamed.jsonl"
        copy.write_bytes(SAMPLE.read_bytes())
        for source in (SAMPLE, copy):
            result = import_jsonl(db, source)
            assert result.batch_id != first.batch_id
            expected = EXPECTED["repeat"]
            assert db.execute("""
                SELECT input_name, inserted_count, failed_count, duplicate_count
                FROM import_batch WHERE batch_id = ?
            """, [result.batch_id]).fetchone() == (
                source.name, expected["inserted"], expected["failed"], expected["duplicates"]
            )
        assert db.execute("SELECT count(*) FROM event").fetchone() == (6,)
        assert db.execute("SELECT count(*) FROM source_file").fetchone() == (1,)
        assert db.execute("SELECT count(*) FROM import_batch").fetchone() == (3,)
        assert db.execute("SELECT count(*) FROM import_error").fetchone() == (9,)


def test_bad_rows_are_traceable(imported):
    db, result = imported
    rows = db.execute("""
        SELECT b.source_sha256, e.line_no, e.reason, e.raw_line
        FROM import_error e JOIN import_batch b USING (batch_id)
        WHERE b.batch_id = ? ORDER BY e.line_no
    """, [result.batch_id]).fetchall()
    assert [str(row[1]) for row in rows] == list(EXPECTED["errors"])
    for digest, number, reason, raw in rows:
        assert digest == result.sha256
        assert EXPECTED["errors"][str(number)] in reason
        assert raw == LINES[number - 1]


def test_pid_reuse_and_guid_conflict_preserve_both_rows(imported):
    db, _ = imported
    rows = db.execute("SELECT line_no, pid, process_guid FROM event ORDER BY line_no").fetchall()
    reused = [(n, guid) for n, pid, guid in rows if pid == 2400]
    assert [n for n, guid in reused] == EXPECTED["scenarios"]["reused_pid"]
    assert len({guid for n, guid in reused}) == 2
    conflict = [(n, pid) for n, pid, guid in rows if guid == rows[0][2]]
    assert [n for n, pid in conflict] == EXPECTED["scenarios"]["conflicting_guid"]
    assert [pid for n, pid in conflict] == [1200, 4500]


def test_missing_fields_are_not_invented(imported):
    db, _ = imported
    assert db.execute("SELECT process_guid FROM event WHERE line_no = 6").fetchone() == (None,)
    parent = db.execute("SELECT parent_process_guid FROM event WHERE line_no = 4").fetchone()[0]
    assert parent is not None
    assert db.execute("SELECT count(*) FROM event WHERE process_guid = ?", [parent]).fetchone() == (0,)


def test_invalid_rows_do_not_hide_later_events(tmp_path):
    source = tmp_path / "mixed.jsonl"
    bad_rows = [b"\xff", b"", b"[]"]
    for key, value in [
        ("UtcTime", "2026-02-30 12:00:00"), ("ProcessGuid", "invalid"),
        ("ProcessId", True), ("ParentProcessId", 2**32), ("EventID", 3),
        ("Provider", "Other"), ("Channel", "Other"), ("EventRecordID", -1),
    ]:
        record = json.loads(LINES[0])
        section = record["System"] if key in record["System"] else record["EventData"]
        section[key] = value
        bad_rows.append(json.dumps(record).encode())
    # 相同内容位于不同物理行，按两个原始观测保留。
    source.write_bytes(b"\r\n".join([*bad_rows, LINES[0], LINES[0]]))
    with connect_database(tmp_path / "mixed.duckdb") as db:
        result = import_jsonl(db, source)
        assert result.failed == len(bad_rows)
        assert result.inserted == 2
        assert db.execute("SELECT raw_line FROM import_error ORDER BY line_no").fetchall() == [
            (raw,) for raw in bad_rows
        ]


def test_database_failure_rolls_back_batch(tmp_path):
    with connect_database(tmp_path / "rollback.duckdb") as db:
        # 仅在临时测试库故意限制 PID 唯一。第三行复用 PID 会触发真实约束错误。
        db.execute("CREATE UNIQUE INDEX test_pid_only ON event(pid)")
        with pytest.raises(duckdb.ConstraintException):
            import_jsonl(db, SAMPLE)
        for table in ("event", "source_file", "import_batch", "import_error"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,)
