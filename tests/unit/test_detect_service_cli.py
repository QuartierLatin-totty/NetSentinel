"""検知を、サービス(`netsentinel run --pcap`)と CLI(`detect pcap` / `detect check-list` / `db alerts` / `db purge`)から通す。"""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from detect_traffic import T0 as DAY0
from detect_traffic import full_day
from storage_helpers import NS

from netsentinel.cli import detect as detect_cmd
from netsentinel.cli import service_cmd
from netsentinel.config import AppConfig, LoggingSection, StorageSection
from netsentinel.core.errors import ConfigError
from netsentinel.detect import BadIpConfig, DetectConfig
from netsentinel.pcap import PcapNgWriter
from netsentinel.service import Service
from netsentinel.storage import SqlRepository, SqliteConnector

EXPECTED = {("port_scan", "vertical"), ("syn_flood", "distributed"), ("dns", "nxdomain_burst"), ("dns", "odd_names"), ("beacon", "tcp"),
            ("bad_ip", "outbound"), ("dns_domain", "dga_suspect")}


@pytest.fixture(scope="module")
def files(tmp_path_factory):
    d = tmp_path_factory.mktemp("det")
    attack, calm = d / "attack.pcapng", d / "calm.pcapng"
    for path, atk in ((attack, True), (calm, False)):
        with PcapNgWriter(path) as w:
            for f in full_day(attacks=atk):
                w.write(f)
    bl = d / "bad.txt"
    bl.write_text("# list\n203.0.113.250\n")
    bl.chmod(0o644)
    return attack, calm, bl


def toml(tmp: Path, bl: Path, extra: str = "", db: Path | None = None) -> Path:
    cfg = f'[logging]\nlevel = "ERROR"\n[detect.bad_ip]\nfiles = ["{bl}"]\n{extra}\n'
    if db is not None:
        cfg += f'[storage]\nbackend = "sqlite"\npath = "{db}"\nflush_interval_s = 0.05\n'
    p = tmp / "ns.toml"
    p.write_text(cfg)
    return p


def run_detect(argv, env=None):
    out = io.StringIO()
    code = detect_cmd.main(argv, env=env or {}, out=out)
    return code, out.getvalue()


# ---------------------------------------------------------------- Service 全体
def test_service_stores_alerts_in_the_database_and_they_survive_for_the_api(files, tmp_path) -> None:
    attack, _, bl = files
    db = tmp_path / "ns.db"
    cfg = AppConfig(logging=LoggingSection(level="ERROR"), storage=StorageSection(backend="sqlite", path=str(db), flush_interval_s=0.05),
                    detect=DetectConfig(bad_ip=BadIpConfig(files=(str(bl),))))
    svc = Service(cfg, pcap=attack, install_signals=False)
    assert svc.run() == 0
    repo = SqlRepository(SqliteConnector(db))
    repo.migrate()
    got = repo.query_alerts()
    assert {(a.detector, a.kind) for a in got} == EXPECTED and len(got) == 9
    assert {a.run_id for a in got} == {repo.runs()[0].run_id}
    assert repo.counts().alerts == 9 and svc.writer.stats().written_alerts == 9 and svc.writer.stats().lost == 0
    assert all(a.ts_ns // NS >= DAY0 for a in got)  # 時刻は通信の時刻(いまの時計ではない)


def test_store_alerts_false_keeps_the_ring_but_writes_nothing(files, tmp_path) -> None:
    attack, _, bl = files
    db = tmp_path / "ns.db"
    cfg = AppConfig(logging=LoggingSection(level="ERROR"), storage=StorageSection(backend="sqlite", path=str(db), flush_interval_s=0.05, store_alerts=False),
                    detect=DetectConfig(bad_ip=BadIpConfig(files=(str(bl),))))
    svc = Service(cfg, pcap=attack, install_signals=False)
    assert svc.run() == 0
    repo = SqlRepository(SqliteConnector(db))
    repo.migrate()
    assert repo.counts().alerts == 0 and svc.monitor.detect.stats().alerts == 9


def test_normal_traffic_through_the_service_stores_no_alert(files, tmp_path) -> None:
    _, calm, bl = files
    db = tmp_path / "ns.db"
    cfg = AppConfig(logging=LoggingSection(level="ERROR"), storage=StorageSection(backend="sqlite", path=str(db), flush_interval_s=0.05))
    assert Service(cfg, pcap=calm, install_signals=False).run() == 0
    repo = SqlRepository(SqliteConnector(db))
    repo.migrate()
    assert repo.counts().alerts == 0 and repo.counts().flows > 0


def test_detection_disabled_service_has_no_engine_and_the_api_context_says_so(files, tmp_path) -> None:
    attack, _, _ = files
    svc = Service(AppConfig(logging=LoggingSection(level="ERROR"), detect=DetectConfig(enabled=False)), pcap=attack, install_signals=False)
    assert svc.run() == 0 and svc.monitor.detect is None


def test_a_missing_or_unsafe_blocklist_fails_at_start_with_a_config_error(files, tmp_path) -> None:
    attack, _, bl = files
    for bad in (tmp_path / "nope.txt",):
        cfg = AppConfig(logging=LoggingSection(level="ERROR"), detect=DetectConfig(bad_ip=BadIpConfig(files=(str(bad),))))
        with pytest.raises(ConfigError):
            Service(cfg, pcap=attack, install_signals=False).run()
    open_bl = tmp_path / "open.txt"
    open_bl.write_text("1.2.3.4\n")
    open_bl.chmod(0o666)
    with pytest.raises(ConfigError):
        Service(AppConfig(logging=LoggingSection(level="ERROR"), detect=DetectConfig(bad_ip=BadIpConfig(files=(str(open_bl),)))),
                pcap=attack, install_signals=False).run()


# ---------------------------------------------------------------- detect pcap
def test_detect_pcap_text_lists_every_attack_and_the_summary(files, tmp_path) -> None:
    attack, _, bl = files
    code, out = run_detect(["pcap", str(attack), "-c", str(toml(tmp_path, bl))])
    assert code == 0
    for needle in ("port_scan/vertical", "syn_flood/distributed", "dns/nxdomain_burst", "dns/odd_names", "beacon/tcp", "bad_ip/outbound"):
        assert needle in out, needle
    assert "アラート 9 件" in out and "停止した検知器 なし" in out
    lines = [ln for ln in out.splitlines() if ln[:4].isdigit()]  # 先頭が日付の行 = アラート
    assert len(lines) == 9 and lines == sorted(lines, key=lambda s: s[:19])  # 時刻順


def test_detect_pcap_json_is_one_valid_object_per_line(files, tmp_path) -> None:
    attack, _, bl = files
    code, out = run_detect(["pcap", str(attack), "-c", str(toml(tmp_path, bl)), "--json"])
    rows = [json.loads(ln) for ln in out.splitlines()]
    assert code == 0 and len(rows) == 9 and {(r["detector"], r["kind"]) for r in rows} == EXPECTED
    assert [r["ts_ns"] for r in rows] == sorted(r["ts_ns"] for r in rows)
    assert all(r["severity_name"] in ("LOW", "MEDIUM", "HIGH") for r in rows)


def test_detect_pcap_on_normal_traffic_finds_nothing(files, tmp_path) -> None:
    _, calm, bl = files
    code, out = run_detect(["pcap", str(calm), "-c", str(toml(tmp_path, bl))])
    assert code == 0 and "アラート 0 件" in out


def test_detect_pcap_uses_the_config_thresholds_and_allowlist(files, tmp_path) -> None:
    attack, _, bl = files
    cfg = toml(tmp_path, bl, '[detect]\nallowlist = ["203.0.113.9", "10.0.0.17"]\n[detect.dns]\nenabled = false\n[detect.dns_domain]\nenabled = false')
    code, out = run_detect(["pcap", str(attack), "-c", str(cfg), "--json"])
    assert {json.loads(ln)["detector"] for ln in out.splitlines()} == {"syn_flood", "bad_ip"} and code == 0
    cfg = toml(tmp_path, bl, "[detect.port_scan]\nmin_ports = 500\n")
    code, out = run_detect(["pcap", str(attack), "-c", str(cfg), "--json"])
    assert "port_scan" not in out  # しきい値を上げると、出なくなる(調整の確認)


def test_detect_pcap_errors(files, tmp_path) -> None:
    attack, _, bl = files
    assert run_detect(["pcap", str(tmp_path / "none.pcap")])[0] == 2
    off = tmp_path / "off.toml"
    off.write_text("[detect]\nenabled = false\n")
    assert run_detect(["pcap", str(attack), "-c", str(off)])[0] == 78
    bad = tmp_path / "bad.toml"
    bad.write_text("[detect.port_scan]\nmin_port = 1\n")
    assert run_detect(["pcap", str(attack), "-c", str(bad)])[0] == 78


def test_netsentinel_dispatches_detect(files, tmp_path, capsys) -> None:
    from netsentinel.cli import netsentinel as entry

    attack, _, bl = files
    assert entry.main(["detect", "pcap", str(attack), "-c", str(toml(tmp_path, bl))]) == 0
    assert "port_scan/vertical" in capsys.readouterr().out


# ---------------------------------------------------------------- detect check-list
def test_check_list_reports_entries_and_skipped_lines(tmp_path) -> None:
    f = tmp_path / "l.txt"
    f.write_text("# c\n1.2.3.4\n10.0.0.0/8 ; x\nnot an ip\n2001:db8::/32\n\n\x1b[31mevil\n")
    f.chmod(0o644)
    code, out = run_detect(["check-list", str(f)])
    assert code == 0 and "3 件" in out and "読めなかった行 2" in out and "\x1b" not in out


def test_check_list_rejects_garbage_missing_and_unsafe_files(tmp_path) -> None:
    g = tmp_path / "g.txt"
    g.write_text("hello\nworld\n")
    g.chmod(0o644)
    assert run_detect(["check-list", str(g)])[0] == 78
    assert run_detect(["check-list", str(tmp_path / "none")])[0] == 78
    w = tmp_path / "w.txt"
    w.write_text("1.2.3.4\n")
    w.chmod(0o666)
    assert run_detect(["check-list", str(w)])[0] == 78
    link = tmp_path / "link.txt"
    link.symlink_to(g)
    assert run_detect(["check-list", str(link)])[0] == 78


# ---------------------------------------------------------------- db alerts / purge / status
@pytest.fixture
def stored(files, tmp_path):
    attack, _, bl = files
    db = tmp_path / "ns.db"
    cfg = toml(tmp_path, bl, db=db)
    assert service_cmd.run_main(["-c", str(cfg), "--pcap", str(attack)], env={}) == 0
    return cfg, db


def run_db(argv, cfg, now_ns):
    out = io.StringIO()
    code = service_cmd.db_main([argv[0], "-c", str(cfg), *argv[1:]], env={}, out=out, clock_ns=lambda: now_ns)
    return code, out.getvalue()


NOW = (DAY0 + 3600) * NS


def test_db_alerts_text_json_and_filters(stored) -> None:
    cfg, _ = stored
    code, out = run_db(["alerts", "--since", "2d"], cfg, NOW)
    assert code == 0 and len(out.splitlines()) == 9 and "beacon/tcp" in out
    code, out = run_db(["alerts", "--since", "2d", "--json", "--detector", "dns"], cfg, NOW)
    assert {json.loads(ln)["kind"] for ln in out.splitlines()} == {"nxdomain_burst", "odd_names"}
    code, out = run_db(["alerts", "--since", "2d", "--json", "--min-severity", "3"], cfg, NOW)
    assert all(json.loads(ln)["severity"] == 3 for ln in out.splitlines()) and out
    code, out = run_db(["alerts", "--since", "2d", "--json", "--addr", "10.0.0.17"], cfg, NOW)
    assert [json.loads(ln)["detector"] for ln in out.splitlines()] == ["beacon"]
    code, out = run_db(["alerts", "--since", "1m"], cfg, NOW + 100_000 * NS)
    assert code == 0 and out.strip() == ""


def test_db_status_shows_the_alert_count_and_purge_removes_old_alerts(stored) -> None:
    cfg, _ = stored
    code, out = run_db(["status"], cfg, NOW)
    assert code == 0 and "アラート: 9" in out
    far = NOW + 400 * 86_400 * NS
    code, out = run_db(["purge", "--alerts-days", "365"], cfg, far)
    assert code == 0
    assert "アラート: 0" in run_db(["status"], cfg, far)[1]
    assert run_db(["alerts", "--since", "800d"], cfg, far)[1].strip() == ""


# ---------------------------------------------------------------- detect eval / --snaplen
def write_cases(d: Path, cases: list[dict]) -> Path:
    p = d / "cases.json"
    p.write_text(json.dumps({"cases": cases}))
    return p


def test_detect_eval_reproduces_the_known_results_and_scores_each_detector(files, tmp_path) -> None:
    """合成の攻撃 6 種(Step 21 の dns_domain を足して 7 件)が全部見つかり、正常な通信では 0 件(Step 13 の基準)。評価コマンドがそれを数字で再現する。"""
    attack, calm, bl = files
    cases = write_cases(tmp_path, [
        {"name": "攻撃", "file": str(attack), "expect": sorted(f"{d}/{k}" for d, k in EXPECTED)},
        {"name": "正常", "file": str(calm), "expect": []}])
    code, out = run_detect(["eval", str(cases), "-c", str(toml(tmp_path, bl)), "--strict", "--json"])
    assert code == 0, out
    res = json.loads(out)
    assert (res["detected"], res["missed"], res["false_positive"]) == (7, 0, 0)
    assert res["kinds"]["dns/odd_names"] == {"detected": 1, "missed": 0, "false_positive": 0, "precision": 1.0, "recall": 1.0}
    assert [c["alerts"] for c in res["cases"]] == [9, 0]


def test_detect_eval_text_reports_misses_and_false_positives_and_strict_fails(files, tmp_path) -> None:
    attack, calm, bl = files
    cases = write_cases(tmp_path, [
        {"name": "期待しすぎ", "file": str(attack), "expect": ["dns/odd_names", "dns/never_happens"]},
        {"name": "正常のはずが", "file": str(attack), "expect": []}])
    code, out = run_detect(["eval", str(cases), "-c", str(toml(tmp_path, bl))])
    assert code == 0  # --strict でなければ、結果を見せるだけ
    assert "見逃し: dns/never_happens" in out and "誤検知: " in out and "NG" in out
    assert "適合率" in out and "再現率" in out
    code, _ = run_detect(["eval", str(cases), "-c", str(toml(tmp_path, bl)), "--strict"])
    assert code == 1


def test_detect_eval_rejects_bad_manifests_and_missing_files(files, tmp_path) -> None:
    attack, _, bl = files
    bad = [
        "not json", '{"cases": []}', '{"cases": [{"file": "a.pcap", "extra": 1}]}', '{"cases": [{"file": "a.pcap", "expect": ["no-slash"]}]}',
        '{"cases": [{"file": "a.pcap", "expect": [1]}]}', '[]']
    for text in bad:
        p = tmp_path / "bad.json"
        p.write_text(text)
        code = detect_cmd.main(["eval", str(p)], env={}, out=io.StringIO())
        assert code == detect_cmd.EX_CONFIG, text
    assert detect_cmd.main(["eval", str(tmp_path / "none.json")], env={}, out=io.StringIO()) == 2
    p = write_cases(tmp_path, [{"file": "missing.pcapng", "expect": []}])
    assert detect_cmd.main(["eval", str(p), "-c", str(toml(tmp_path, bl))], env={}, out=io.StringIO()) == detect_cmd.EX_CONFIG


def test_detect_pcap_snaplen_replays_the_capture_cut_short_and_warns_that_detection_is_blind(tmp_path) -> None:
    """全長で録った長い DNS 名の pcap を --snaplen 256 で流すと、取り逃す。それを警告で知らせる(Step 15)。"""
    from detect_traffic import Day
    from test_detect_dns import long_tunnel_name

    from netsentinel.loadtest.frames import ip4

    day = Day(7)
    for i in range(40):
        day.dns(1 + i * 0.5, ip4(0x0A000510), long_tunnel_name(day.rnd, 250))
    path = tmp_path / "tunnel.pcapng"
    with PcapNgWriter(path) as w:
        for f in day.frames():
            w.write(f)
    cfg = tmp_path / "c.toml"
    cfg.write_text('[logging]\nlevel = "ERROR"\n')
    code, full = run_detect(["pcap", str(path), "-c", str(cfg)])
    assert code == 0 and "dns/odd_names" in full and "警告" not in full
    code, cut = run_detect(["pcap", str(path), "-c", str(cfg), "--snaplen", "256"])
    assert code == 0 and "dns/odd_names" not in cut
    assert "警告: キャプチャが短くて読めなかった入力があります(dns 40 件)" in cut
    code, wide = run_detect(["pcap", str(path), "-c", str(cfg), "--snaplen", "2048"])
    assert "dns/odd_names" in wide and "警告" not in wide
    assert detect_cmd.main(["pcap", str(path), "--snaplen", "5"], env={}, out=io.StringIO()) == detect_cmd.EX_CONFIG


def test_detect_eval_scores_the_behavior_detectors_and_the_config_threshold_applies(files, tmp_path) -> None:
    """Step 17 の検知も、評価コマンドで数字になる。しきい値は設定ファイル([detect.volume])で変えられる。"""
    _, calm, bl = files
    pcap = tmp_path / "behavior.pcapng"
    with PcapNgWriter(pcap) as w:
        for f in full_day(attacks=False, behavior=True):
            w.write(f)
    want = ["fanout/many_peers", "conn_fail/repeated_short", "volume/high_upload", "odd_packets/odd_tcp_flags", "odd_packets/udp_scan"]
    cases = write_cases(tmp_path, [{"name": "挙動の攻撃", "file": str(pcap), "expect": want}, {"name": "正常", "file": str(calm), "expect": []}])
    cfg = toml(tmp_path, bl, extra="[detect.volume]\nmin_bytes_out = 4000000\n")
    code, out = run_detect(["eval", str(cases), "-c", str(cfg), "--strict", "--json"])
    assert code == 0, out
    res = json.loads(out)
    assert (res["detected"], res["missed"], res["false_positive"]) == (5, 0, 0)
    assert [c["alerts"] for c in res["cases"]] == [5, 0]
    code, out = run_detect(["eval", str(cases), "-c", str(toml(tmp_path, bl)), "--json"])  # 既定のしきい値(2 GiB)では、送信量だけが見逃しになる
    assert json.loads(out)["kinds"]["volume/high_upload"]["missed"] == 1
