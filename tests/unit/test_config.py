"""設定(TOML): 既定値、厳密な型、未知のキー、範囲の検査、ファイル権限、秘密の扱い。"""

from __future__ import annotations

import dataclasses
import os
import stat
from dataclasses import fields, is_dataclass
from pathlib import Path

import pytest

from netsentinel.config import (
    AppConfig,
    ENV_CONFIG,
    config_to_dict,
    example_toml,
    find_config_path,
    load_config,
    parse_config,
    read_secret_dsn,
    redact_dsn,
)
from netsentinel.config.loader import MAX_CONFIG_BYTES, _build
from netsentinel.core.errors import ConfigError
from netsentinel.flow import FlowConfig


def test_empty_config_is_all_defaults_and_example_equals_defaults() -> None:
    assert parse_config("") == AppConfig()
    shipped = dataclasses.replace(AppConfig(), storage=dataclasses.replace(AppConfig().storage, backend="sqlite"))
    assert parse_config(example_toml()) == shipped  # 出荷時の設定は、保存先を SQLite にする以外は既定値のまま  # 例と既定値のずれを防ぐ


def test_example_mentions_every_key_of_every_section() -> None:
    """設定項目を足して、例(と説明)を書き忘れると落ちる。"""
    text = example_toml()
    hidden = {"loopback_ifindexes"}

    def walk(obj, prefix):
        for f in fields(obj):
            if f.name in hidden:
                continue
            v = getattr(obj, f.name)
            if is_dataclass(v):
                assert f"[{prefix}{f.name}]" in text or f"[{prefix.rstrip('.')}]" in text, f.name
                walk(v, f"{prefix}{f.name}.")
            else:
                assert f"{f.name} =" in text or f"# {f.name} =" in text, f"{prefix}{f.name}"

    walk(AppConfig(), "")


def test_values_are_applied_with_exact_types() -> None:
    cfg = parse_config('''
[agent]
iface = "eth0"
uids = [0, 1000]
snaplen = 128
bpf_filter = "not port 22"
run_dir = "/tmp/x"
[flow]
max_flows = 500
max_unanswered = 100
tcp_idle_timeout_s = 120        # 整数でも float 欄に書ける
[storage]
backend = "sqlite"
[storage.retention]
flows_days = 7
[health]
silence_s = 0
''')
    assert cfg.agent.iface == "eth0" and cfg.agent.uids == (0, 1000) and cfg.agent.snaplen == 128
    assert cfg.agent.run_dir == Path("/tmp/x") and cfg.agent.bpf_filter == "not port 22"
    assert cfg.flow.max_flows == 500 and cfg.flow.tcp_idle_timeout_s == 120.0 and isinstance(cfg.flow.tcp_idle_timeout_s, float)
    assert cfg.storage.backend == "sqlite" and cfg.storage.retention.flows_days == 7.0
    assert cfg.health.silence_s == 0.0
    assert cfg.stats == AppConfig().stats  # 書かなかったセクションは既定値


@pytest.mark.parametrize("text,needle", [
    ("[agnet]\niface = 'x'", "agnet"),                      # セクション名の綴り間違い
    ("[agent]\nifce = 'x'", "ifce"),                        # キーの綴り間違い
    ("[flow]\nmax_flow = 1", "max_flow"),
    ("[flow]\nloopback_ifindexes = [1]", "loopback_ifindexes"),  # 番号は書かせない([agent] loopback_interfaces を使う)
    ("[storage.retention]\nflow_days = 1", "flow_days"),
    ("bogus = 1", "bogus"),
])
def test_unknown_keys_are_errors_naming_the_key(text: str, needle: str) -> None:
    with pytest.raises(ConfigError) as e:
        parse_config(text)
    assert needle in str(e.value) and "未知のキー" in str(e.value)


@pytest.mark.parametrize("text,needle", [
    ('[flow]\nmax_flows = "100"', "[flow] max_flows"),       # 文字列を数として受け取らない
    ("[flow]\nmax_flows = true", "[flow] max_flows"),         # bool を int として受け取らない
    ("[flow]\nmax_flows = 1.5", "[flow] max_flows"),
    ("[flow]\ntcp_idle_timeout_s = true", "tcp_idle_timeout_s"),
    ('[agent]\niface = 5', "[agent] iface"),
    ('[agent]\nuids = "0"', "[agent] uids"),
    ('[agent]\nuids = ["0"]', "uids[0]"),
    ("[logging]\nlevel = 3", "[logging] level"),
    ('[storage]\nqueue_max = "x"', "[storage] queue_max"),
    ('[storage]\nretention = 3', "[storage.retention]"),
    ('agent = 3', "[agent]"),
    ('[agent]\nrun_dir = ""', "[agent] run_dir"),
])
def test_type_errors_say_which_key(text: str, needle: str) -> None:
    with pytest.raises(ConfigError) as e:
        parse_config(text)
    assert needle in str(e.value)


@pytest.mark.parametrize("text,needle", [
    ("[flow]\nmax_flows = 0", "[flow] max_flows"),
    ("[flow]\nmax_unanswered = 999999999", "max_unanswered"),
    ("[flow]\nsweep_interval_s = 0", "sweep_interval_s"),
    ("[stats]\ntop_buckets = 0", "[stats] top_buckets"),
    ("[health]\ndrop_warn_ratio = 0.5\ndrop_critical_ratio = 0.1", "[health]"),
    ('[logging]\nlevel = "LOUD"', "level"),
    ('[logging]\nformat = "xml"', "format"),
    ("[logging]\nmax_bytes = 10", "max_bytes"),
    ('[storage]\nbackend = "mysql"', "backend"),
    ("[storage]\nbatch_size = 100\nqueue_max = 10", "queue_max"),
    ("[storage.retention]\nflows_days = -1", "保存期間"),
    ("[agent]\nsnaplen = 10", "snaplen"),
    ("[agent]\nreconnect_initial_s = 60\nreconnect_max_s = 30", "reconnect"),
    ("[agent]\nuids = [-1]", "uids"),
    ("[service]\ntick_interval_s = 0", "tick_interval_s"),
])
def test_range_errors_come_from_the_config_classes_with_location(text: str, needle: str) -> None:
    with pytest.raises(ConfigError) as e:
        parse_config(text)
    assert needle in str(e.value)


def test_toml_syntax_error_is_a_config_error_with_source_name() -> None:
    with pytest.raises(ConfigError) as e:
        parse_config("[agent\n", source="my.toml")
    assert "my.toml" in str(e.value) and "構文" in str(e.value)


def test_errors_include_source_file_name() -> None:
    with pytest.raises(ConfigError) as e:
        parse_config("[flow]\nmax_flows = 0", source="/etc/x.toml")
    assert str(e.value).startswith("/etc/x.toml:")


def test_unsupported_field_type_is_detected_for_developers() -> None:
    from dataclasses import dataclass

    @dataclass
    class Bad:
        x: dict = None  # type: ignore[assignment]

    with pytest.raises(ConfigError):
        _build(Bad, {"x": 1}, "bad")


# ---------------------------------------------------------------- ファイル
def write(tmp_path: Path, text: str, mode: int = 0o640, name: str = "c.toml") -> Path:
    p = tmp_path / name
    p.write_text(text)
    p.chmod(mode)
    return p


def test_load_from_file(tmp_path: Path) -> None:
    p = write(tmp_path, '[agent]\niface = "lo"\n')
    assert load_config(p, {}).agent.iface == "lo"


def test_missing_explicit_file_is_an_error_but_no_file_means_defaults(tmp_path: Path) -> None:
    with pytest.raises(ConfigError) as e:
        load_config(tmp_path / "none.toml", {})
    assert "見つかりません" in str(e.value)
    assert load_config(None, {}) == AppConfig()  # 何も指定が無く、既定の場所にも無ければ既定値(/etc に置いていない環境前提)


def test_search_order_explicit_then_env(tmp_path: Path) -> None:
    a, b = write(tmp_path, '[agent]\niface = "a"', name="a.toml"), write(tmp_path, '[agent]\niface = "b"', name="b.toml")
    assert find_config_path(a, {ENV_CONFIG: str(b)}) == a
    assert find_config_path(None, {ENV_CONFIG: str(b)}) == b
    assert load_config(None, {ENV_CONFIG: str(b)}).agent.iface == "b"
    with pytest.raises(ConfigError):
        load_config(None, {ENV_CONFIG: str(tmp_path / "nope.toml")})  # 環境変数で指したファイルが無いのはエラー


def test_world_writable_file_is_refused(tmp_path: Path) -> None:
    p = write(tmp_path, "", mode=0o666)
    with pytest.raises(ConfigError) as e:
        load_config(p, {})
    assert "world-writable" in str(e.value)
    p.chmod(0o644)
    assert load_config(p, {}) == AppConfig()  # 読めるだけ(他人が読める)は許す。秘密は設定に書かない設計


def test_symlink_and_directory_and_huge_file_are_refused(tmp_path: Path) -> None:
    real = write(tmp_path, "")
    link = tmp_path / "link.toml"
    link.symlink_to(real)
    with pytest.raises(ConfigError):
        load_config(link, {})  # O_NOFOLLOW: 設定を差し替えるシンボリックリンクは追わない
    with pytest.raises(ConfigError):
        load_config(tmp_path, {})
    big = write(tmp_path, "# " + "x" * MAX_CONFIG_BYTES, name="big.toml")
    with pytest.raises(ConfigError) as e:
        load_config(big, {})
    assert "大きすぎ" in str(e.value)


def test_non_utf8_file_is_a_config_error(tmp_path: Path) -> None:
    p = tmp_path / "bin.toml"
    p.write_bytes(b"\xff\xfe\x00bad")
    p.chmod(0o600)
    with pytest.raises(ConfigError) as e:
        load_config(p, {})
    assert "UTF-8" in str(e.value)


@pytest.mark.skipif(os.geteuid() == 0, reason="root は権限に関係なく読める")
def test_unreadable_file_is_a_config_error(tmp_path: Path) -> None:
    p = write(tmp_path, "", mode=0o000)
    with pytest.raises(ConfigError) as e:
        load_config(p, {})
    assert "開けません" in str(e.value)


# ---------------------------------------------------------------- 秘密
def test_dsn_from_env_and_file(tmp_path: Path) -> None:
    assert read_secret_dsn("NS_DSN", "", {"NS_DSN": "  postgresql://u:p@h/db "}) == "postgresql://u:p@h/db"
    f = tmp_path / "dsn"
    f.write_text("postgresql://u:pw@h/db\n")
    f.chmod(0o600)
    assert read_secret_dsn("NS_DSN", str(f), {"NS_DSN": "ignored"}) == "postgresql://u:pw@h/db"  # ファイルが優先


def test_dsn_missing_or_empty_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError) as e:
        read_secret_dsn("NS_DSN", "", {})
    assert "NS_DSN" in str(e.value)
    with pytest.raises(ConfigError):
        read_secret_dsn("NS_DSN", "", {"NS_DSN": "   "})
    f = tmp_path / "empty"
    f.write_text("\n")
    f.chmod(0o600)
    with pytest.raises(ConfigError):
        read_secret_dsn("NS_DSN", str(f), {})
    with pytest.raises(ConfigError):
        read_secret_dsn("NS_DSN", str(tmp_path / "nope"), {})


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o660, 0o666, 0o700 | 0o070])
def test_dsn_file_readable_by_others_is_refused(tmp_path: Path, mode: int) -> None:
    f = tmp_path / "dsn"
    f.write_text("postgresql://u:pw@h/db")
    f.chmod(mode)
    with pytest.raises(ConfigError) as e:
        read_secret_dsn("NS_DSN", str(f), {})
    assert "chmod 600" in str(e.value)


def test_dsn_file_owner_only_modes_are_accepted(tmp_path: Path) -> None:
    f = tmp_path / "dsn"
    f.write_text("x://u:p@h/d")
    for mode in (0o600, 0o400):
        f.chmod(mode)
        assert read_secret_dsn("N", str(f), {}) == "x://u:p@h/d"
    link = tmp_path / "l"
    link.symlink_to(f)
    with pytest.raises(ConfigError):
        read_secret_dsn("N", str(link), {})


@pytest.mark.parametrize("dsn,expected", [
    ("postgresql://alice:s3cret@db.example.com:5432/ns", "postgresql://alice:***@db.example.com:5432/ns"),
    ("postgresql://alice:p@ss@db/ns", "postgresql://alice:***@db/ns"),
    ("postgresql://alice@db/ns", "postgresql://alice@db/ns"),     # パスワード無しはそのまま
    ("host=db user=alice password=s3cret dbname=ns", "host=db user=alice password=*** dbname=ns"),
    ("host=db password='se cret' dbname=ns", "host=db password=*** dbname=ns"),
    ("host=db PASSWORD = abc", "host=db PASSWORD = ***"),
    ("host=db dbname=ns", "host=db dbname=ns"),
])
def test_redact_dsn(dsn: str, expected: str) -> None:
    assert redact_dsn(dsn) == expected
    assert "s3cret" not in redact_dsn(dsn)


def test_config_to_dict_is_json_serializable_and_round_trips_keys() -> None:
    import json

    d = config_to_dict(AppConfig())
    json.dumps(d)
    assert d["agent"]["run_dir"] == "/run/netsentinel" and d["agent"]["uids"] == []
    assert d["flow"]["max_flows"] == 50000 and d["flow"]["loopback_ifindexes"] == []
    assert d["storage"]["retention"]["flows_days"] == 30.0


def test_flow_and_stats_sections_use_the_layers_own_classes() -> None:
    cfg = parse_config("[flow]\nmax_flows = 10\nmax_unanswered = 5")
    assert isinstance(cfg.flow, FlowConfig) and cfg.flow.max_flows == 10


def test_default_config_file_modes_do_not_matter_for_group_readable(tmp_path: Path) -> None:
    p = write(tmp_path, "", mode=0o640)
    assert stat.S_IMODE(p.stat().st_mode) == 0o640 and load_config(p, {}) == AppConfig()


# ---------------------------------------------------------------- [detect.*](Step 13)
def test_detect_section_is_applied_with_exact_types_including_nested_tables() -> None:
    cfg = parse_config('''
[detect]
enabled = true
allowlist = ["192.168.1.50", "10.9.0.0/16"]
home_nets = ["192.168.0.0/16"]
recent_max = 50
[detect.port_scan]
min_ports = 30
ignore_ports = [5353]
window_s = 30
[detect.syn_flood]
syn_per_s = 500
[detect.dns]
ignore_suffixes = ["corp.example"]
entropy_bits = 3.8
[detect.beacon]
enabled = false
max_jitter = 0.1
[detect.bad_ip]
files = ["/etc/netsentinel/bad-ips.txt"]
[storage]
store_alerts = false
[storage.retention]
alerts_days = 30
''')
    d = cfg.detect
    assert d.allowlist == ("192.168.1.50", "10.9.0.0/16")
    assert d.home_nets == ("192.168.0.0/16",) and d.recent_max == 50
    assert d.port_scan.min_ports == 30 and d.port_scan.ignore_ports == (5353,) and d.port_scan.window_s == 30.0
    assert isinstance(d.port_scan.window_s, float) and d.syn_flood.syn_per_s == 500
    assert d.dns.ignore_suffixes == ("corp.example",) and d.dns.entropy_bits == 3.8
    assert d.beacon.enabled is False and d.beacon.max_jitter == 0.1
    assert d.bad_ip.files == ("/etc/netsentinel/bad-ips.txt",)
    assert cfg.storage.store_alerts is False and cfg.storage.retention.alerts_days == 30
    assert cfg.detect.port_scan.min_hosts == 15  # 書かなかった項目は既定値のまま


@pytest.mark.parametrize("text,needle", [
    ("[detect]\nenable = true", "enable"),
    ("[detect.portscan]\nmin_ports = 3", "portscan"),
    ("[detect.port_scan]\nmin_port = 3", "min_port"),
    ("[detect.dns]\nnxdomain = 3", "nxdomain"),
    ("[detect.bad_ip]\nfile = ['x']", "file"),
    ("[storage]\nstore_alert = true", "store_alert"),
    ("[storage.retention]\nalert_days = 1", "alert_days"),
])
def test_detect_unknown_keys_are_errors(text: str, needle: str) -> None:
    with pytest.raises(ConfigError) as e:
        parse_config(text)
    assert needle in str(e.value) and "未知のキー" in str(e.value)


@pytest.mark.parametrize("text,needle", [
    ('[detect]\nenabled = "yes"', "[detect] enabled"),
    ("[detect]\nallowlist = \"1.2.3.4\"", "[detect] allowlist"),
    ("[detect]\nallowlist = [1]", "allowlist[0]"),
    ("[detect.port_scan]\nmin_ports = true", "min_ports"),
    ('[detect.port_scan]\nmin_ports = "15"', "min_ports"),
    ("[detect.port_scan]\nignore_ports = 80", "ignore_ports"),
    ("[detect.dns]\nentropy_bits = \"3\"", "entropy_bits"),
    ("[detect.bad_ip]\nfiles = \"/x\"", "files"),
    ("detect = 3", "[detect]"),
    ("[detect]\nport_scan = 3", "[detect.port_scan]"),
])
def test_detect_type_errors_say_which_key(text: str, needle: str) -> None:
    with pytest.raises(ConfigError) as e:
        parse_config(text)
    assert needle in str(e.value)


@pytest.mark.parametrize("text,needle", [
    ('[detect]\nallowlist = ["not-an-ip"]', "allowlist"),
    ('[detect]\nhome_nets = ["10.0.0.0/33"]', "home_nets"),
    ("[detect]\nrecent_max = 0", "recent_max"),
    ("[detect.port_scan]\nmin_ports = 1", "min_ports"),
    ("[detect.port_scan]\nwindow_s = 0", "window_s"),
    ("[detect.port_scan]\nignore_ports = [70000]", "ignore_ports"),
    ("[detect.port_scan]\nmax_events_per_source = 3", "max_events_per_source"),
    ("[detect.syn_flood]\nsyn_per_s = 0", "syn_per_s"),
    ("[detect.dns]\nlong_label_len = 4", "long_label_len"),
    ("[detect.dns]\nmax_name_len = 10", "max_name_len"),
    ("[detect.beacon]\nmin_events = 3", "min_events"),
    ("[detect.beacon]\nmax_jitter = 1.5", "max_jitter"),
    ("[detect.beacon]\nmin_interval_s = 100\nmax_interval_s = 10", "min_interval_s"),
    ('[detect.bad_ip]\nfiles = [""]', "files"),
    ("[detect.bad_ip]\nmax_entries = 0", "max_entries"),
    ("[storage.retention]\nalerts_days = -1", "保存期間"),
])
def test_detect_range_errors_say_where(text: str, needle: str) -> None:
    with pytest.raises(ConfigError) as e:
        parse_config(text)
    msg = str(e.value)
    assert needle in msg and ("detect" in msg or "保存期間" in msg)


def test_detect_defaults_and_example_agree_and_default_is_enabled_and_json_safe() -> None:
    import json

    cfg = parse_config(example_toml())
    assert cfg.detect == AppConfig().detect and cfg.detect.enabled
    d = config_to_dict(cfg)
    json.dumps(d)
    assert d["detect"]["port_scan"]["min_ports"] == 15 and d["detect"]["bad_ip"]["files"] == []


def test_monitoring_snaplen_defaults_to_2048_and_none_still_means_the_agent_default() -> None:
    """既定の 256 では長い DNS 名・TLS が切れる(Step 15)。None を明示すれば、これまでどおり agent の既定にできる。"""
    from netsentinel.config.schema import MONITOR_SNAPLEN, AgentSection

    assert MONITOR_SNAPLEN == 2048 and AgentSection().snaplen == 2048
    assert AgentSection(snaplen=None).snaplen is None
