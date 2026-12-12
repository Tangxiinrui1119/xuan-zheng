"""连接 DuckDB，初始化四张表并按来源查询事件。"""

from pathlib import Path

import duckdb

SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "schema.sql"


def connect_database(path: Path) -> duckdb.DuckDBPyConnection:
    path.parent.mkdir(parents=True, exist_ok=True)
    db = duckdb.connect(str(path))
    try:
        db.execute("SET TimeZone = 'UTC'")
        db.execute(SCHEMA.read_text(encoding="utf-8"))
    except Exception:
        db.close()
        raise
    return db


def list_events(db: duckdb.DuckDBPyConnection, sha256: str) -> list[tuple]:
    # 时间相同时用行号保证显示顺序可复现。只展示本次文件的记录。
    return db.execute(
        """
        SELECT time_utc, computer, pid, process_guid, image, line_no
        FROM event WHERE source_sha256 = ?
        ORDER BY time_utc, line_no
        """,
        [sha256],
    ).fetchall()
