"""UI の JavaScript の単体テスト(tests/ui/*.mjs)を、Node 組み込みのテストランナーで実行する。Node が無ければ skip。"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

NODE = shutil.which("node")
TESTS = Path(__file__).resolve().parents[1] / "ui"


@pytest.mark.skipif(NODE is None, reason="node がありません")
def test_javascript_unit_tests_pass() -> None:
    files = sorted(str(p) for p in TESTS.glob("*.test.mjs"))
    assert files
    r = subprocess.run([NODE, "--test", *files], capture_output=True, text=True, timeout=120, check=False)
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-2000:]
    assert "# fail 0" in r.stdout and "# pass 0" not in r.stdout
