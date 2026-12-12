import subprocess
import sys
from pathlib import Path

import duckdb
import pytest

from xuanzheng.database import connect_database


def test_create_and_reopen_database(tmp_path):
    path = tmp_path / "subdir" / "case.duckdb"
    for _ in range(2):
        with connect_database(path) as db:
            tables = {name for name, in db.execute("SHOW TABLES").fetchall()}
            assert tables == {"source_file", "import_batch", "event", "import_error"}
    assert path.is_file()


def test_errors_require_a_real_batch(tmp_path):
    with connect_database(tmp_path / "case.duckdb") as db:
        with pytest.raises(duckdb.ConstraintException):
            db.execute("INSERT INTO import_error VALUES (uuid(), 1, 'bad', 'x'::BLOB)")


def test_demo_from_another_directory(tmp_path):
    script = Path(__file__).resolve().parents[1] / "scripts" / "run_demo.py"
    output = subprocess.check_output(
        [sys.executable, str(script), "--memory"], cwd=tmp_path, encoding="utf-8"
    )
    assert "新增 6  失败 3  重复 0" in output
    assert output.index("editor.exe") < output.index("viewer.exe")
    assert "非法 JSON" in output
