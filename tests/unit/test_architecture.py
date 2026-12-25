"""依存ルールの機械検査(設計 v0.1 の「import-linter で検査する」を、追加依存なしで先取りしたもの)。

src/netsentinel/<パッケージ>/ ごとに、import してよい netsentinel 内のパッケージを決めておき、
ソースを AST で読んで違反を検出する。「Capture を差し替えても Analysis は無変更」といった
独立性は、レビューではなく、テストで守る。
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "src" / "netsentinel"

# パッケージ → import してよい netsentinel 内のパッケージ(自分自身は常に可)
ALLOWED: dict[str, set[str]] = {
    "core": set(),  # 共通基盤: 他のどこにも依存しない
    "bpf": {"core"},  # 純粋ロジック(特権・ソケットなし)
    "capture": {"core", "bpf"},  # エンジン。ipc / agent は知らない
    "ipc": {"core"},  # 通信規約。capture / bpf は知らない(エンジンは注入される)
    "agent": {"core", "capture", "ipc"},  # agent プロセスの組み立て(Composition Root)
    "analysis": {"core"},  # 解析。BPF も IPC も pcap も知らない(入力は RawFrame、出力は PacketSummary)
    "pcap": {"core"},  # ファイル入出力。BPF も IPC も知らない(フィルタは関数として注入される)
    "pipeline": {"core"},  # FrameSource → FrameSink。具体的な source / sink を知らない
    "flow": {"core"},  # フロー解析。入力は PacketSummary だけ(パーサも pcap も知らない)
    "stats": {"core", "analysis"},  # 統計。入力は PacketSummary(+ DNS だけ analysis.parse_dns を使う)。pipeline / flow / ipc は知らない
    "detect": {"core", "analysis"},  # 検知。入力は PacketSummary / FlowRecord(DNS の中身だけ analysis.parse_dns)。保存・API・設定ファイルは知らない
    "response": {"core", "ipc"},  # 対応層(core 側): 提案・承認・適用の管理。nftables は触らない(別プロセス responder に頼む)。検知・保存の実装は知らない
    "responder": {"core", "ipc", "response"},  # nftables を操作する特権プロセス。使ってよい response は protocol / safety だけ(下のテストで固定)
    "config": {"core", "detect", "flow", "response", "stats"},  # TOML 設定。設定クラスの定義元(flow / stats)だけを知る。agent は設定ファイルを読まない
    "storage": {"core"},  # 保存層。Repository の実装(メモリ / SQLite / PostgreSQL)・書き込み・保存期間。解析・IPC は知らない
    "api": {"core", "config"},  # 読み取り専用の API(REST + WebSocket)。解析・保存の実装は知らない(Protocol と、Service が渡す関数だけ)
    "service": {"core", "api", "analysis", "bpf", "config", "detect", "flow", "ipc", "pcap", "pipeline", "response", "stats", "storage"},  # 常駐サービスの組み立て(Composition Root)。capture / cli は知らない
    "loadtest": {"config", "core", "detect", "flow", "pipeline", "service", "stats"},  # 負荷試験の道具(合成トラフィックと測定)。解析の実装は service.monitor 経由で使う(設定のプロファイルを測るので config は読む。Step 23)。capture / ipc / storage は知らない
    "cli": {"core", "api", "loadtest", "analysis", "bpf", "config", "detect", "flow", "ipc", "pcap", "pipeline", "response", "service", "stats", "storage"},  # core 側プロセスの組み立て(Composition Root)。capture は使わない
}


def imported_packages(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"{path}: 相対 import は使わない"
            names = [node.module or ""]
        else:
            continue
        for name in names:
            parts = name.split(".")
            if parts[0] == "netsentinel" and len(parts) > 1:
                found.add(parts[1])
    return found


def test_every_package_has_a_declared_rule() -> None:
    """新しいパッケージを足したら、依存ルールも決めること(決め忘れを検出する)。"""
    packages = {p.name for p in SRC.iterdir() if p.is_dir() and not p.name.startswith("__")}
    assert packages == set(ALLOWED), f"ルール未定義: {sorted(packages - set(ALLOWED))}"


@pytest.mark.parametrize("package", sorted(ALLOWED))
def test_package_imports_only_allowed_packages(package: str) -> None:
    allowed = ALLOWED[package] | {package}
    violations = []
    for path in sorted((SRC / package).rglob("*.py")):
        extra = imported_packages(path) - allowed
        if extra:
            violations.append(f"{path.relative_to(SRC)}: {sorted(extra)}")
    assert not violations, "依存ルール違反:\n" + "\n".join(violations)


def test_only_ipc_wire_and_control_know_the_wire_format() -> None:
    """ワイヤ形式(wire.py)を import してよいのは ipc だけ。analysis などに形式が漏れないこと。"""
    leaks = []
    for path in SRC.rglob("*.py"):
        if path.relative_to(SRC).parts[0] == "ipc":
            continue
        if "netsentinel.ipc.wire" in path.read_text(encoding="utf-8"):
            leaks.append(str(path.relative_to(SRC)))
    assert not leaks, f"ipc 以外が wire を参照しています: {leaks}"


def test_core_uses_only_the_standard_library() -> None:
    """core は標準ライブラリだけ(依存を持ち込まない)。"""
    import sys

    stdlib = sys.stdlib_module_names
    bad = []
    for path in sorted((SRC / "core").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = ([a.name for a in node.names] if isinstance(node, ast.Import)
                     else [node.module or ""] if isinstance(node, ast.ImportFrom) else [])
            bad += [f"{path.name}: {n}" for n in names if n.split(".")[0] not in stdlib | {"netsentinel"}]
    assert not bad, bad


def test_agent_does_not_read_configuration_or_storage() -> None:
    """特権プロセス(agent)は、設定ファイルも DB も知らない(攻撃面を小さく保つ)。"""
    for path in sorted((SRC / "agent").rglob("*.py")) + sorted((SRC / "capture").rglob("*.py")) + sorted((SRC / "ipc").rglob("*.py")):
        assert not (imported_packages(path) & {"config", "storage", "service", "api"}), path


def test_responder_is_minimal() -> None:
    """特権プロセス(responder)は、設定ファイル・DB・API・検知・サービスを知らない。core 側の response からも、通信規約と安全判定だけを使う
    (manager / decide / actions などの、判断の部分を持ち込まない = 特権側のコードを小さく保つ)。"""
    for path in sorted((SRC / "responder").rglob("*.py")):
        assert not (imported_packages(path) & {"config", "storage", "service", "api", "detect", "analysis", "capture"}), path
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "netsentinel.response":
                assert {a.name for a in node.names} <= {"protocol", "safety"}, (path, [a.name for a in node.names])
            elif isinstance(node, ast.ImportFrom) and (node.module or "").startswith("netsentinel.response."):
                assert node.module in ("netsentinel.response.protocol", "netsentinel.response.safety"), (path, node.module)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("netsentinel.response") or alias.name in ("netsentinel.response.protocol", "netsentinel.response.safety"), (path, alias.name)


def test_response_never_imports_the_privileged_side() -> None:
    """core 側の response は、nftables を触る responder を import しない(権限を分けた境界が、コードの依存でも保たれる)。"""
    for path in sorted((SRC / "response").rglob("*.py")):
        assert "responder" not in imported_packages(path), path


def test_database_drivers_are_confined_to_storage_sql() -> None:
    """sqlite3 / psycopg を import してよいのは storage/sql.py だけ(PostgreSQL のドライバは、使うときまで読み込まない)。"""
    offenders = []
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""] if isinstance(node, ast.ImportFrom) else []
            if any(n.split(".")[0] in ("sqlite3", "psycopg", "psycopg2") for n in names) and path.relative_to(SRC).as_posix() != "storage/sql.py":
                offenders.append(str(path.relative_to(SRC)))
    assert not offenders, offenders
    tree = ast.parse((SRC / "storage" / "sql.py").read_text(encoding="utf-8"))
    top_level = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    assert not any(getattr(n, "module", "") == "psycopg" or any(a.name == "psycopg" for a in getattr(n, "names", [])) for n in top_level), \
        "psycopg は関数の中で遅延 import すること(標準ライブラリだけでも動くように)"
