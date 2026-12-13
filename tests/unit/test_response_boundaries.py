"""対応(Step 14)の境界値の試験: 上限・下限・既定値・安全検査の読み取り器。

変異テストで「境界を 1 ずらしても、どのテストも落ちない」と分かった箇所に、境界の両側(ちょうどの値と、その外)を固定する。
"""

from __future__ import annotations

import ipaddress
import struct
import socket

import pytest
from response_helpers import FACTS, NS, T0

from netsentinel.core.models.response import MAX_TEXT, ActionRecord, clip, normalize_addr
from netsentinel.response import actions, protocol as proto
from netsentinel.response.actions import ActionError
from netsentinel.response.config import MAX_TTL_S, ResponseConfig, RuleConfig
from netsentinel.response.safety import (
    parse_fib_trie,
    parse_if_inet6,
    parse_ipv6_route,
    parse_networks,
    parse_resolv,
    parse_route,
    read_host_facts,
)
from netsentinel.storage import MemoryRepository

WEEK = 7 * 86400


# ---------------------------------------------------------------- 設定
def ok(**kw):
    return ResponseConfig(**kw)


def bad(**kw):
    with pytest.raises(ValueError):
        ResponseConfig(**kw)


def test_defaults_are_pinned() -> None:
    c = ResponseConfig()
    assert (c.mode, c.ttl_s, c.pending_timeout_s, c.max_active, c.max_per_hour, c.protect) == ("off", 3600, 3600, 256, 60, ())
    assert MAX_TTL_S == proto.MAX_TTL_S == WEEK == 604800
    assert (c.port_scan.min_severity, c.bad_ip.min_severity, c.beacon.min_severity) == (3, 2, 2)


def test_config_numeric_ranges_are_inclusive_exactly_at_the_documented_edges() -> None:
    for key, lo, hi in (("ttl_s", 60, WEEK), ("pending_timeout_s", 60, WEEK), ("max_active", 1, 4096), ("max_per_hour", 1, 100_000)):
        ok(**{key: lo}), ok(**{key: hi})
        bad(**{key: lo - 1})
        bad(**{key: hi + 1})


def test_socket_path_rules() -> None:
    ok(socket="/" + "a" * 99)  # ちょうど 100 文字
    bad(socket="/" + "a" * 100)  # 101 文字
    bad(socket="")
    bad(socket="relative/path")
    bad(socket="/run/a\x00b")


def test_rule_config_edges() -> None:
    for sev in (1, 3):
        RuleConfig(min_severity=sev)
    for sev in (0, 4):
        with pytest.raises(ValueError):
            RuleConfig(min_severity=sev)
    for ttl in (0, 60, WEEK):
        RuleConfig(ttl_s=ttl)
    for ttl in (1, 59, WEEK + 1):
        with pytest.raises(ValueError):
            RuleConfig(ttl_s=ttl)


# ---------------------------------------------------------------- 記録(モデル)
def rec(**kw):
    base = dict(id=0, created_ns=1, updated_ns=1, status="pending", direction="in", addr="203.0.113.9", ttl_s=60)
    base.update(kw)
    return ActionRecord(**base)


def test_record_ttl_edges_and_defaults() -> None:
    rec(ttl_s=1), rec(ttl_s=WEEK)
    for ttl in (0, WEEK + 1):
        with pytest.raises(ValueError):
            rec(ttl_s=ttl)
    r = rec()
    assert (r.expires_ns, r.source, r.severity, r.alert_ts_ns, r.reason, r.actor, r.error) == (0, "alert", 0, 0, "", "", "")


def test_normalize_addr_refuses_each_form_on_its_own() -> None:
    for text in ("", " 1.2.3.4", "1.2.3.4 ", "1.2.3.0/24", "fe80::1%eth0", "1.2.3", "x", 5):
        with pytest.raises(ValueError):
            normalize_addr(text)  # type: ignore[arg-type]
    assert normalize_addr("::ffff:8.8.8.8") == "8.8.8.8" and normalize_addr("2001:DB8::0001") == "2001:db8::1"


def test_clip_limits() -> None:
    assert MAX_TEXT == 500
    assert clip("a" * 500) == "a" * 500
    assert clip("a" * 501) == "a" * 499 + "…"
    assert clip("a\x00b") == "ab"


# ---------------------------------------------------------------- プロトコル
def test_message_size_edge_is_exact() -> None:
    assert proto.MAX_MESSAGE_BYTES == 65536 and proto.MAX_REASON == 200
    pad = 65536 - len(proto.encode_request(1, "ping", {"x": ""}))
    big = proto.encode_request(1, "ping", {"x": "a" * pad})
    assert len(big) == 65536  # ちょうど上限: 作れる
    with pytest.raises(Exception):
        proto.encode_request(1, "ping", {"x": "a" * (pad + 1)})  # 1 バイト超えると作れない
    assert proto.decode_request(big).cmd == "ping"  # 受け取る側も、ちょうど上限は通る
    with pytest.raises(proto.RequestError, match="大きすぎ") as e:
        proto.decode_request(big + b" ")  # 1 バイト超えは、中身を読む前に拒否
    assert e.value.code == proto.ErrorCode.BAD_REQUEST


def test_decode_request_accepts_id_zero_but_not_negative() -> None:
    assert proto.decode_request(b'{"v":1,"id":0,"cmd":"ping","args":{}}').id == 0
    with pytest.raises(proto.RequestError):
        proto.decode_request(b'{"v":1,"id":-1,"cmd":"ping","args":{}}')


def test_unknown_command_message_is_clipped_to_40_chars() -> None:
    with pytest.raises(proto.RequestError) as e:
        proto.decode_request(b'{"v":1,"id":1,"cmd":"' + b"z" * 100 + b'","args":{}}')
    assert e.value.code == proto.ErrorCode.UNKNOWN_COMMAND and "z" * 40 in e.value.message and "z" * 41 not in e.value.message


def test_block_args_edges() -> None:
    base = {"dir": "in", "addr": "203.0.113.9", "ttl_s": 1}
    assert proto.parse_block_args(base).ttl_s == 1
    assert proto.parse_block_args({**base, "ttl_s": WEEK}).ttl_s == WEEK
    for ttl in (0, WEEK + 1, True, "5", 1.5):
        with pytest.raises(proto.RequestError):
            proto.parse_block_args({**base, "ttl_s": ttl})
    assert proto.parse_block_args({**base, "reason": "r" * 200}).reason == "r" * 200
    with pytest.raises(proto.RequestError):
        proto.parse_block_args({**base, "reason": "r" * 201})
    assert proto.parse_block_args({**base, "action_id": 0}).action_id == 0
    with pytest.raises(proto.RequestError):
        proto.parse_block_args({**base, "action_id": -1})


def test_addr_argument_length_edge_is_64() -> None:
    assert proto.parse_unblock_args({"dir": "in", "addr": "a" * 64}) == ("in", "a" * 64)  # 形の検査は responder の safety。ここは長さだけ
    for bad_addr in ("a" * 65, "", 5):
        with pytest.raises(proto.RequestError):
            proto.parse_unblock_args({"dir": "in", "addr": bad_addr})


# ---------------------------------------------------------------- 手動の遮断(actions.manual_block)
def mb(repo, cfg, now, addr="203.0.113.9", direction="in", ttl=600, reason="", **kw):
    return actions.manual_block(repo, cfg, FACTS, direction, addr, ttl, reason, "cli:t", now)


def fresh(**cfgkw):
    repo = MemoryRepository()
    repo.migrate()
    return repo, ResponseConfig(mode="approve", **cfgkw)


def test_manual_block_ttl_edges_and_default_reason_and_fields() -> None:
    repo, cfg = fresh()
    assert mb(repo, cfg, T0, "203.0.113.1", ttl=60).ttl_s == 60
    r = mb(repo, cfg, T0, "203.0.113.2", ttl=WEEK)
    assert r.ttl_s == WEEK
    for ttl in (59, WEEK + 1):
        with pytest.raises(ActionError):
            mb(repo, cfg, T0, "203.0.113.3", ttl=ttl)
    assert (r.status, r.source, r.reason, r.actor, r.expires_ns, r.severity, r.alert_ts_ns, r.detector, r.kind, r.error) == \
        ("approved", "manual", "手動の遮断", "cli:t", 0, 0, 0, "", "", "")
    assert mb(repo, cfg, T0, "203.0.113.4", reason="理由あり").reason == "理由あり"


def test_manual_block_duplicate_needs_same_direction_and_same_address() -> None:
    repo, cfg = fresh()
    mb(repo, cfg, T0, "203.0.113.9", "in")
    mb(repo, cfg, T0, "203.0.113.9", "out")  # 同じアドレスでも向きが違えば、別
    mb(repo, cfg, T0, "203.0.113.10", "in")  # 同じ向きでもアドレスが違えば、別
    with pytest.raises(ActionError):
        mb(repo, cfg, T0, "203.0.113.9", "in")


def test_manual_block_max_active_edge() -> None:
    repo, cfg = fresh(max_active=3)
    for i in range(3):
        mb(repo, cfg, T0, f"203.0.113.{i + 1}")  # 3 件目までは入る(上限ちょうど)
    with pytest.raises(ActionError, match="上限"):
        mb(repo, cfg, T0, "203.0.113.50")


def test_manual_block_per_hour_window_edges() -> None:
    repo, cfg = fresh(max_per_hour=2)
    for i in range(2):  # 3599 秒前の 2 件: 数えられる
        repo.insert_action(ActionRecord(0, T0 - 3599 * NS, T0 - 3599 * NS, "applied", "in", f"198.51.100.{i + 1}", 600, T0 + 600 * NS))
    with pytest.raises(ActionError, match="1 時間"):
        mb(repo, cfg, T0, "203.0.113.9")
    repo2, cfg2 = fresh(max_per_hour=2)
    for i in range(2):  # 3601 秒前の 2 件: 窓の外
        repo2.insert_action(ActionRecord(0, T0 - 3601 * NS, T0 - 3601 * NS, "removed", "in", f"198.51.100.{i + 1}", 600, T0 - NS))
    assert mb(repo2, cfg2, T0, "203.0.113.9").status == "approved"


def test_approve_pending_timeout_edge() -> None:
    repo, cfg = fresh(pending_timeout_s=600)
    for age, expect_ok in ((600 * NS, True), (600 * NS + 1, False)):
        a = repo.get_action(repo.insert_action(ActionRecord(0, T0 - age, T0 - age, "pending", "in", f"203.0.113.{1 + int(expect_ok)}", 600)))
        if expect_ok:
            assert actions.approve(repo, cfg, FACTS, a.id, "cli:t", T0).status == "approved"
        else:
            with pytest.raises(ActionError, match="期限"):
                actions.approve(repo, cfg, FACTS, a.id, "cli:t", T0)
            assert repo.get_action(a.id).status == "expired"


def test_record_defaults_to_action_zero() -> None:
    repo, _ = fresh()
    actions.record(repo, T0, "note")
    assert repo.query_audit(0, 10)[0].action_id == 0


def test_refused_manual_block_is_audited_without_an_action_id() -> None:
    repo, cfg = fresh()
    with pytest.raises(ActionError):
        mb(repo, cfg, T0, "127.0.0.1")
    [e] = repo.query_audit(0, 10)
    assert (e.event, e.action_id, e.detail["stage"]) == ("refused", 0, "manual")


# ---------------------------------------------------------------- 安全検査の読み取り器
def test_parse_networks_maps_ipv4_mapped_only_from_prefix_96() -> None:
    assert parse_networks(["::ffff:10.0.0.0/104"]) == (ipaddress.ip_network("10.0.0.0/8"),)
    assert parse_networks(["::ffff:10.1.2.3/128"]) == (ipaddress.ip_network("10.1.2.3/32"),)
    assert parse_networks(["::ffff:0:0/96"]) == (ipaddress.ip_network("0.0.0.0/0"),)  # ちょうど 96: IPv4 全体
    assert parse_networks(["::ffff:0:0/95"])[0].version == 6  # 96 未満は、IPv4 とは見なさない


def test_fib_trie_needs_the_32_host_local_line_after_an_address() -> None:
    text = "|-- 10.0.0.5\n   /32 host LOCAL\n|-- 10.0.0.5\n   /32 host LOCAL\n|-- 10.0.0.9\n   /32 link BROADCAST\n"
    assert parse_fib_trie(text) == ["10.0.0.5"]  # 重複は 1 つ・LOCAL でないものは含めない
    assert parse_fib_trie("/32 host LOCAL\n") == []  # 直前に「|--」が無ければ、アドレスが分からない
    assert parse_fib_trie("|--x\n/32 host LOCAL") == []  # 読めないアドレスは捨てる
    assert parse_fib_trie("|--10.1.1.1\n/32 host LOCAL") == ["10.1.1.1"]  # 「|--」の直後の空白は不要(3 文字を取り除く)
    assert parse_fib_trie("|--  10.1.1.1  \n/32 host LOCAL") == ["10.1.1.1"]


def v6(addr: str) -> str:
    return ipaddress.IPv6Address(addr).packed.hex()


def test_if_inet6_requires_32_hex_digits_and_dedups() -> None:
    line = v6("fd00::5") + " 02 40 00 80 eth0"
    assert parse_if_inet6(line + "\n" + line) == ["fd00::5"]
    assert parse_if_inet6(v6("fd00::5")[:-1] + " 02") == []  # 31 桁
    assert parse_if_inet6(v6("fd00::5") + "0 02") == []  # 33 桁
    assert parse_if_inet6("zz" * 16 + " 02") == []  # 16 進でない(32 桁)
    assert parse_if_inet6(v6("::ffff:10.1.1.1") + " 02") == ["10.1.1.1"]  # 正規化(IPv4 射影は IPv4)
    assert parse_if_inet6("") == []


def route_line(dest: int, gw: int, flags: int) -> str:
    return f"eth0\t{dest:08X}\t{gw:08X}\t{flags:04X}\t0\t0\t0\t00000000"


def test_route_only_default_gateway_routes() -> None:
    gw = struct.unpack("<I", socket.inet_aton("10.0.0.1"))[0]
    head = "Iface\tDestination\tGateway\tFlags"
    assert parse_route("\n".join([head, route_line(0, gw, 3)])) == ["10.0.0.1"]
    assert parse_route("\n".join([head, route_line(0, gw, 3), route_line(0, gw, 3)])) == ["10.0.0.1"]  # 重複は 1 つ
    assert parse_route("\n".join([head, route_line(0, gw, 1)])) == []  # RTF_GATEWAY(2)が無い
    assert parse_route("\n".join([head, route_line(0, gw, 2)])) == ["10.0.0.1"]  # フラグは 2 だけでもよい
    assert parse_route("\n".join([head, route_line(0, 0, 3)])) == []  # ゲートウェイ 0
    assert parse_route("\n".join([head, route_line(1, gw, 3)])) == []  # 既定経路ではない
    assert parse_route(head + "\neth0\t00000000\t0100000A") == []  # 列が足りない(4 列未満)
    assert parse_route(head + "\neth0\t00000000\t0100000A\t0003") == ["10.0.0.1"]  # ちょうど 4 列
    assert parse_route(route_line(0, gw, 3)) == []  # 1 行目は見出しとして読み飛ばす
    assert parse_route(head + "\neth0\tzz\tzz\tzz") == []


def test_ipv6_route_requires_default_route_with_gateway() -> None:
    zero = "0" * 32
    gw = v6("fe80::1")
    ok_line = f"{zero} 00 {zero} 00 {gw} 00000100 00000001 00000000 00000003 eth0"
    assert parse_ipv6_route(ok_line + "\n" + ok_line) == ["fe80::1"]
    assert parse_ipv6_route(ok_line.replace(f" 00 {gw}", f" 00 {zero}")) == []  # ゲートウェイが ::
    assert parse_ipv6_route(ok_line.replace(f"{zero} 00 {zero}", f"{v6('2001:db8::')} 00 {zero}", 1)) == []  # 既定経路ではない
    assert parse_ipv6_route(ok_line.replace(f"{zero} 00 {zero}", f"{zero} 40 {zero}", 1)) == []  # 接頭辞長が 0 でない
    assert parse_ipv6_route(f"{zero} 00 {zero} 00 {gw}") == []  # 列が足りない(6 列未満)
    assert parse_ipv6_route(f"{zero} 00 {zero} 00 {gw} 00000100") == ["fe80::1"]  # ちょうど 6 列
    assert parse_ipv6_route(f"{zero[:-1]} 00 {zero} 00 {gw} 1") == []  # 先頭が 32 桁でない
    assert parse_ipv6_route(f"{zero} 00 {zero} 00 {gw[:-1]} 1") == []  # 5 番目が 32 桁でない
    assert parse_ipv6_route(f"{zero} 00 {zero} 00 {'z' * 32} 1") == []  # 16 進でない


def test_resolv_conf_parsing() -> None:
    assert parse_resolv("nameserver 10.0.0.53\nnameserver 10.0.0.53\nnameserver fe80::1%eth0 # c\nsearch x\n; nameserver 1.1.1.1") == ["10.0.0.53", "fe80::1"]
    assert parse_resolv("nameserver") == []  # 2 語未満
    assert parse_resolv("nameserver 9.9.9.9;comment") == ["9.9.9.9"]
    assert parse_resolv("nameserver x") == [] and parse_resolv("nameservers 9.9.9.9") == []


def test_read_host_facts_file_size_edge_and_unreadable(tmp_path) -> None:
    proc, etc, run = tmp_path / "proc", tmp_path / "etc", tmp_path / "run"
    (proc / "net").mkdir(parents=True)
    etc.mkdir()
    run.mkdir()
    limit = 1 << 20
    f = etc / "resolv.conf"
    line = "nameserver 10.0.0.53\n"
    f.write_text(line + "#" * (limit - len(line) - 1) + "\n")  # ちょうど上限
    assert f.stat().st_size == limit
    facts = read_host_facts(proc, etc, run)
    assert "10.0.0.53" in facts.dns and not [p for p in facts.problems if "resolv.conf" in p]
    f.write_text(line + "#" * (limit - len(line)) + "\n")  # 1 バイト超え
    facts = read_host_facts(proc, etc, run)
    assert any("resolv.conf" in p and "大きすぎ" in p for p in facts.problems) and "10.0.0.53" not in facts.dns
    f.unlink()
    f.mkdir()  # 読めない(ディレクトリ)→ 問題として報告する
    assert any("resolv.conf" in p and "読めません" in p for p in read_host_facts(proc, etc, run).problems)


# ---------------------------------------------------------------- 変異テストの 2 周目で残ったもの
def test_audit_entry_and_request_error_defaults() -> None:
    from netsentinel.core.models.response import AuditEntry

    e = AuditEntry(1, "x")
    assert (e.action_id, e.id) == (0, 0)
    assert proto.RequestError("bad_request", "m").request_id == 0


def test_beacon_with_an_unreadable_end_is_a_bad_alert_not_a_decision() -> None:
    from response_helpers import LOCAL, alert

    from netsentinel.response.decide import SKIP_BAD_ALERT, decide

    local = frozenset({LOCAL})
    for src, dst in ((LOCAL, "garbage"), ("garbage", "198.51.100.7"), ("", "198.51.100.7"), (LOCAL, "")):
        d = decide(alert("beacon", "periodic", src=src, dst=dst), ResponseConfig(mode="dry_run"), local)
        assert d.skip == SKIP_BAD_ALERT and not d.proposals, (src, dst)


def test_if_inet6_ignores_blank_lines_in_the_middle() -> None:
    assert parse_if_inet6("\n" + v6("fd00::5") + " 02\n\n   \n") == ["fd00::5"]


def test_route_flags_are_parsed_as_hex_not_base_17() -> None:
    gw = struct.unpack("<I", socket.inet_aton("10.0.0.1"))[0]
    head = "Iface\tDestination\tGateway\tFlags\n"
    assert parse_route(head + route_line(0, gw, 0x11)) == []  # 0x11 = UP + (予約): ゲートウェイのビットは無い


def test_unreadable_file_message_uses_the_os_reason_only(tmp_path) -> None:
    proc, etc, run = tmp_path / "proc", tmp_path / "etc", tmp_path / "run"
    (proc / "net").mkdir(parents=True)
    etc.mkdir()
    run.mkdir()
    (etc / "resolv.conf").mkdir()
    [msg] = [p for p in read_host_facts(proc, etc, run).problems if "resolv.conf" in p]
    assert "Is a directory" in msg and "[Errno" not in msg
