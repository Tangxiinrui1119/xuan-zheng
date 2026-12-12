"""运行内置合成样本，保留本地数据库以便验证重复导入。"""

import argparse
import sys
from pathlib import Path, PureWindowsPath

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from xuanzheng.database import connect_database, list_events
from xuanzheng.ingestion import import_jsonl


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--memory", action="store_true", help="使用空的内存库，不改变演示文件")
    args = parser.parse_args()
    if sys.platform == "win32" and not sys.stdout.isatty():
        sys.stdout.reconfigure(encoding="utf-8")

    source = ROOT / "tests" / "fixtures" / "sysmon_process_events.jsonl"
    database = Path(":memory:") if args.memory else ROOT / "runtime" / "demo.duckdb"
    with connect_database(database) as db:
        print(f"DuckDB 初始化成功  {database}")
        print(f"合成输入  {source.name}")
        result = import_jsonl(db, source)
        print(f"JSONL SHA-256  {result.sha256}")
        print(f"新增 {result.inserted}  失败 {result.failed}  重复 {result.duplicates}")

        errors = db.execute(
            "SELECT line_no, reason FROM import_error WHERE batch_id = ? ORDER BY line_no",
            [result.batch_id],
        ).fetchall()
        for line_no, reason in errors:
            print(f"  第 {line_no} 行  {reason}")

        events = list_events(db, result.sha256)
        print(f"\n本文件已入库 {len(events)} 条")
        print("UTC 时间                    主机          PID  ProcessGuid                           进程名称")
        for stamp, host, pid, guid, image, _ in events:
            utc = stamp.strftime("%Y-%m-%d %H:%M:%S.%f")
            print(f"{utc}  {host:<10} {pid:>5}  {str(guid or '-'):36}  {PureWindowsPath(image).name}")


if __name__ == "__main__":
    main()
