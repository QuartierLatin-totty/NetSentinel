"""対応の設定([response] / [response.*]): 型・範囲・未知のキー・保存先との組み合わせ。"""

from __future__ import annotations

import pytest

from netsentinel.config import AppConfig, config_to_dict, parse_config
from netsentinel.core.errors import ConfigError
from netsentinel.response.config import ResponseConfig, RuleConfig


def test_defaults_are_safe() -> None:
    c = AppConfig().response
    assert c.mode == "off" and c.ttl_s == 3600 and c.protect == () and c.max_active == 256
    assert c.port_scan.min_severity == 3 and c.bad_ip.min_severity == 2 and c.beacon.enabled


def test_nested_tables_are_applied() -> None:
    cfg = parse_config('''
[storage]
backend = "sqlite"
[response]
mode = "approve"
ttl_s = 900
protect = ["192.0.2.0/24", "2001:db8::1"]
max_active = 10
[response.port_scan]
min_severity = 2
ttl_s = 120
[response.beacon]
enabled = false
''')
    r = cfg.response
    assert (r.mode, r.ttl_s, r.protect, r.max_active) == ("approve", 900, ("192.0.2.0/24", "2001:db8::1"), 10)
    assert r.port_scan == RuleConfig(True, 2, 120) and r.beacon.enabled is False and r.bad_ip == RuleConfig()
    assert r.ttl_for("port_scan") == 120 and r.ttl_for("bad_ip") == 900 and r.ttl_for("dns") == 900 and r.rule("dns") is None
    assert config_to_dict(cfg)["response"]["port_scan"]["ttl_s"] == 120


@pytest.mark.parametrize("text,needle", [
    ('[response]\nmode = "yolo"', "mode"), ('[response]\nmode = 1', "mode"), ('[response]\nttl_s = 5', "ttl_s"), ('[response]\nttl_s = 99999999', "ttl_s"),
    ('[response]\nttl_s = "60"', "ttl_s"), ('[response]\nttl_s = true', "ttl_s"), ('[response]\nmax_active = 0', "max_active"),
    ('[response]\nmax_per_hour = 0', "max_per_hour"), ('[response]\nprotect = ["nope"]', "protect"), ('[response]\nprotect = "10.0.0.0/8"', "protect"),
    ('[response]\nsocket = "relative.sock"', "socket"), ('[response]\nunknown = 1', "未知のキー"), ('[response.port_scan]\nmin_severity = 4', "min_severity"),
    ('[response.port_scan]\nttl_s = 30', "ttl_s"), ('[response.syn_flood]\nenabled = true', "未知のキー"), ('[response.dns]\nenabled = true', "未知のキー"),
    ('[response]\nport_scan = 3', "テーブル"),
])
def test_invalid_response_settings_are_rejected_with_the_key_name(text, needle) -> None:
    with pytest.raises(ConfigError, match=needle):
        parse_config(text)


@pytest.mark.parametrize("backend", ["none", "memory"])
@pytest.mark.parametrize("mode", ["approve", "auto"])
def test_approve_and_auto_require_a_persistent_database(backend, mode) -> None:
    with pytest.raises(ConfigError, match="保存先"):
        parse_config(f'[storage]\nbackend = "{backend}"\n[response]\nmode = "{mode}"')


@pytest.mark.parametrize("backend", ["none", "memory", "sqlite"])
def test_dry_run_and_off_work_with_any_storage(backend) -> None:
    for mode in ("off", "dry_run"):
        assert parse_config(f'[storage]\nbackend = "{backend}"\n[response]\nmode = "{mode}"').response.mode == mode


def test_retention_for_response_records() -> None:
    assert parse_config("[storage.retention]\nresponse_days = 30.0").storage.retention.response_days == 30.0
    with pytest.raises(ConfigError):
        parse_config("[storage.retention]\nresponse_days = -1")


def test_response_config_dataclass_direct() -> None:
    with pytest.raises(ValueError):
        ResponseConfig(mode="auto", socket="/" + "a" * 101)
    assert ResponseConfig(protect=("10.0.0.0/8",)).protect == ("10.0.0.0/8",)
