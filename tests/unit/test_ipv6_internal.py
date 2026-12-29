"""グローバル IPv6 アドレスを持つ内部端末を、内部として扱うこと(R2 の回帰テスト)。

不具合: 「内部」の既定がプライベートアドレス(IPv4 の私用・ULA・リンクローカル)だけだったので、ISP から配られた
グローバル IPv6 を使う LAN の端末は「外部」になり、内部の端末を見る検知(大量接続・定期通信・「初めて」の記録など)が黙って効かなかった。
"""

from __future__ import annotations

import ipaddress
import logging
import os
import struct
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import wait_for
from detect_builders import a, flow
from detect_traffic import full_day
from test_service import start_service

from netsentinel.config import parse_config
from netsentinel.config.schema import AgentSection, AppConfig, ServiceSection
from netsentinel.core.ipv6prefix import parse_if_inet6, parse_onlink_routes, read_global_prefixes
from netsentinel.core.models import Alert, RawFrame
from netsentinel.detect import BadIpConfig, DetectConfig, DetectionEngine, VolumeConfig
from netsentinel.loadtest.bench import GeneratedSource
from netsentinel.pipeline import Pipeline
from netsentinel.service import localnets
from netsentinel.service.analysis import build_analysis
from netsentinel.service.localnets import LocalPrefixWatcher
from netsentinel.service.monitor import Monitor
from netsentinel.service.runner import Service

GUA = "2001:db8:1:0"  # この LAN に配られたことにする /64
GUA_NET = "2001:db8:1::/64"
ULA = "fd00:1:0:0"


# ---------------------------------------------------------------- OS からの読み取り
def _if_line(addr: str, iface: str, plen: int, scope: int = 0, flags: int = 0) -> str:
    return f"{ipaddress.IPv6Address(addr).packed.hex()} 02 {plen:02x} {scope:02x} {flags:02x} {iface:>8}\n"


def _route_line(dest: str, plen: int, iface: str, *, gateway: str = "::", flags: int = 0x1) -> str:
    z = "0" * 32
    return (f"{ipaddress.IPv6Address(dest).packed.hex()} {plen:02x} {z} 00 {ipaddress.IPv6Address(gateway).packed.hex()} "
            f"00000100 00000001 00000000 {flags:08x} {iface:>8}\n")


IF_INET6 = "".join([
    _if_line("2001:db8:1::10", "eth0", 64),
    _if_line("2001:db8:1::abcd:1234", "eth0", 64, flags=0x01),  # 一時アドレス(同じ /64)
    _if_line("fd00:1::10", "eth0", 64),  # ULA: もともと内部
    _if_line("fe80::1", "eth0", 64, scope=0x20),  # リンクローカル: もともと内部
    _if_line("2001:db8:9::10", "eth1", 64),  # 監視していない IF
    _if_line("2001:db8:5::7", "eth0", 128),  # DHCPv6 で配られた 1 個(プレフィックスは経路の方にある)
    _if_line("::1", "lo", 128, scope=0x10),
    "壊れた行\n",
])

ROUTES = "".join([
    _route_line("2001:db8:1::", 64, "eth0"),
    _route_line("2001:db8:5::", 64, "eth0"),  # RA が知らせた on-link プレフィックス
    _route_line("::", 0, "eth0", gateway="fe80::1", flags=0x3),  # 既定経路
    _route_line("2001:db8:7::", 48, "eth0", gateway="fe80::2", flags=0x3),  # ゲートウェイの先は、LAN ではない
    _route_line("2001:db8:8::1", 128, "eth0"),  # ホスト経路
    _route_line("2001:db8:9::", 64, "eth1"),
    _route_line("2000::", 3, "eth0"),  # 広すぎる(全部を内部にしてしまう)
    _route_line("fd00:1::", 64, "eth0"),
    "short line\n",
])


def test_parsers_keep_only_global_prefixes_of_the_monitored_interface() -> None:
    addrs = [str(n) for n in parse_if_inet6(IF_INET6, "eth0")]
    assert addrs == ["2001:db8:1::/64", "2001:db8:1::/64", "2001:db8:5::7/128"]
    routes = [str(n) for n in parse_onlink_routes(ROUTES, "eth0")]
    assert routes == ["2001:db8:1::/64", "2001:db8:5::/64", "2000::/3"]


def test_parsers_on_lines_captured_from_a_real_kernel() -> None:
    """Linux 6.8 の実際の出力(文書用アドレス): SLAAC(RA)・一時アドレス・/128 のアドレス + on-link の経路。"""
    if_inet6 = """\
20010db8000500000000000000000007 03 80 00 80    veth0
20010db80001000034a60cfffef1037d 03 40 00 00    veth0
fe8000000000000034a60cfffef1037d 03 40 20 80    veth0
00000000000000000000000000000001 01 80 10 80       lo
20010db800010000511c2ac036f9651d 03 40 00 01    veth0
"""
    routes = """\
20010db8000100000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000002 00000000 004c0001    veth0
20010db8000500000000000000000007 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001    veth0
20010db8000500000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000001 00000000 00000001    veth0
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001    veth0
20010db80001000034a60cfffef1037d 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000004 00000000 80200001    veth0
ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000004 00000000 00000001    veth0
"""
    assert [str(n) for n in parse_if_inet6(if_inet6, "veth0")] == ["2001:db8:5::7/128", "2001:db8:1::/64", "2001:db8:1::/64"]
    assert [str(n) for n in parse_onlink_routes(routes, "veth0")] == ["2001:db8:1::/64", "2001:db8:5::/64"]


def test_read_global_prefixes_collapses_and_rejects_broad_prefixes(tmp_path: Path) -> None:
    (tmp_path / "net").mkdir()
    (tmp_path / "net/if_inet6").write_text(IF_INET6)
    (tmp_path / "net/ipv6_route").write_text(ROUTES)
    found = read_global_prefixes("eth0", proc_root=tmp_path)
    assert found.prefixes == ("2001:db8:1::/64", "2001:db8:5::/64")
    assert found.too_broad == ("2000::/3",)  # 内部に足さず、知らせる
    assert read_global_prefixes("eth9", proc_root=tmp_path).prefixes == ()


def test_a_host_without_ipv6_has_no_prefixes_and_no_error(tmp_path: Path) -> None:
    (tmp_path / "net").mkdir()
    found = read_global_prefixes("eth0", proc_root=tmp_path)
    assert found.prefixes == () and found.too_broad == ()


# ---------------------------------------------------------------- 検知の結果が、アドレスの種類で変わらないこと
def _v6_address(v4: bytes, lan: str) -> bytes:
    if v4[0] == 10:
        return ipaddress.IPv6Address(f"{lan}::{v4[2]:x}{v4[3]:02x}").packed
    return ipaddress.IPv6Address(int(ipaddress.IPv6Address("2001:db8:eeee::")) + int.from_bytes(v4, "big")).packed


def _v6_text(v4: str, lan: str) -> str:
    return str(ipaddress.IPv6Address(_v6_address(ipaddress.ip_address(v4).packed, lan))) if v4 else ""


def _v6_subject(subject: str, lan: str) -> str:
    """subject がアドレスの検知(dns_domain は問い合わせ元)は、同じように置き換える。"""
    try:
        ipaddress.IPv4Address(subject)
    except ValueError:
        return subject
    return _v6_text(subject, lan)


def to_v6(f: RawFrame, lan: str) -> RawFrame:
    """合成した IPv4 のフレームを、同じ中身の IPv6 にする(10.x は LAN の /64、それ以外は外部の /64)。"""
    d = f.data
    if d[12:14] != b"\x08\x00":
        return f
    ihl = (d[14] & 0x0F) * 4
    total = int.from_bytes(d[16:18], "big")
    proto, src, dst, body = d[23], d[26:30], d[30:34], d[14 + ihl:14 + total]
    if proto == 1:  # ICMP「ポートに到達できない」(v4 3/3)→ ICMPv6(1/4)
        assert body[:2] == b"\x03\x03"
        proto, body = 58, b"\x01\x04" + body[2:]
    head = struct.pack("!IHBB", 6 << 28, len(body), proto, 64) + _v6_address(src, lan) + _v6_address(dst, lan)
    data = d[:12] + b"\x86\xdd" + head + body
    return replace(f, data=data, wire_len=len(data), cap_len=len(data))


def run(frames, cfg: DetectConfig, prefixes: tuple[str, ...] = ()) -> tuple[list[Alert], Monitor]:
    alerts: list[Alert] = []
    m = Monitor("synthetic", wall_clock=False, detect_config=cfg, on_alert=[alerts.append])
    if prefixes:
        m.set_local_networks(prefixes)
    p = Pipeline(GeneratedSource(iter(frames)), [m.make_sink()], overflow="block")
    m.pipeline = p
    p.run()
    m.finish()
    return alerts, m


def keys(alerts: list[Alert]) -> list[tuple]:
    return sorted((x.detector, x.kind, int(x.severity), x.src, x.dst, x.subject, str(x.details.get("direction", "")),
                   str(x.details.get("novelty", ""))) for x in alerts)


@pytest.fixture(scope="module")
def day_config(tmp_path_factory):
    f = tmp_path_factory.mktemp("bl6") / "bad.txt"
    listed = _v6_text("203.0.113.250", GUA)
    f.write_text(f"203.0.113.250\n{listed}\n")
    return DetectConfig(bad_ip=BadIpConfig(files=(str(f),)), volume=VolumeConfig(min_bytes_out=4_000_000))


@pytest.fixture(scope="module")
def v4_day(day_config):
    frames = full_day(attacks=True, behavior=True)
    alerts, _ = run(frames, day_config)
    assert {x.detector for x in alerts} >= {"port_scan", "syn_flood", "dns", "beacon", "bad_ip", "fanout", "conn_fail", "volume", "odd_packets"}
    return frames, alerts


@pytest.mark.parametrize(("lan", "prefixes"), [(ULA, ()), (GUA, (GUA_NET,))], ids=["ula", "global"])
def test_the_same_day_gives_the_same_alerts_over_ipv4_ula_and_global_ipv6(day_config, v4_day, lan, prefixes) -> None:
    frames, v4 = v4_day
    expected = sorted((d, k, s, _v6_text(src, lan), _v6_text(dst, lan), _v6_subject(subject, lan), direction, novelty)
                      for d, k, s, src, dst, subject, direction, novelty in keys(v4))
    alerts, m = run([to_v6(f, lan) for f in frames], day_config, prefixes)
    assert keys(alerts) == expected
    s = m.detect.stats()
    assert s.errors == 0 and s.disabled == ()


# ---------------------------------------------------------------- 「初めて」の記録・相関(API)も同じ範囲を使う
def test_history_records_a_global_lan_host_only_when_its_prefix_is_known() -> None:
    r = flow("2001:db8:1::5", "2001:db8:eeee::7")
    without = DetectionEngine(DetectConfig())
    without.on_flow(r)
    assert without.take_history()[0] == []
    with_prefix = DetectionEngine(DetectConfig())
    with_prefix.set_local_networks((GUA_NET,))
    with_prefix.on_flow(r)
    assert {row.host for row in with_prefix.take_history()[0]} == {"2001:db8:1::5"}


def test_prefixes_learned_later_apply_to_addresses_already_seen() -> None:
    """集計は「内部かどうか」を覚えておく。あとからプレフィックスが分かったら、覚えた答えを捨てる。"""
    from detect_builders import syn

    eng = DetectionEngine(DetectConfig())
    eng.features.add([syn(1.0, "2001:db8:1::5", "2001:db8:eeee::7")])
    assert eng.features.take_dirty() == set()
    eng.set_local_networks((GUA_NET,))
    eng.features.add([syn(2.0, "2001:db8:1::5", "2001:db8:eeee::7")])
    assert eng.features.take_dirty() == {a("2001:db8:1::5")}


def test_the_api_correlation_uses_the_same_internal_range_as_the_engine() -> None:
    eng = DetectionEngine(DetectConfig())
    analysis = build_analysis(DetectConfig(), home=eng.home)
    alert = Alert(1, "port_scan", "vertical", 3, "2001:db8:eeee::9", "2001:db8:1::5", "scan", {})
    assert analysis.incidents([alert])[0].host == "2001:db8:eeee::9"  # まだ、どちらも外部
    eng.set_local_networks((GUA_NET,))  # 動いている間に分かっても、反映される
    assert analysis.incidents([alert])[0].host == "2001:db8:1::5"


def test_local_networks_add_to_the_configured_range_and_keep_it() -> None:
    eng = DetectionEngine(DetectConfig(home_nets=("192.0.2.0/24",)))
    eng.set_local_networks((GUA_NET,))
    assert a("192.0.2.1") in eng.home and a("2001:db8:1::1") in eng.home
    assert a("10.0.0.1") not in eng.home  # home_nets が既定を置き換える扱いは、変えない
    eng.set_local_networks(())
    assert a("2001:db8:1::1") not in eng.home and a("192.0.2.1") in eng.home


# ---------------------------------------------------------------- 範囲に入っていないときの警告
@pytest.fixture
def warnings_of(caplog):
    loggers = [logging.getLogger(n) for n in ("netsentinel", "netsentinel.detect", "netsentinel.service")]
    old = [lg.propagate for lg in loggers]
    for lg in loggers:
        lg.propagate = True
    with caplog.at_level(logging.INFO, logger="netsentinel"):
        yield lambda level=logging.WARNING: [r.getMessage() for r in caplog.records if r.levelno == level and r.name.startswith("netsentinel")]
    for lg, p in zip(loggers, old, strict=True):
        lg.propagate = p


def test_global_ipv6_traffic_with_no_internal_side_warns_once(warnings_of) -> None:
    eng = DetectionEngine(DetectConfig())
    for i in range(5):
        eng.on_flow(flow("2001:db8:1::5", "2001:db8:eeee::7", sport=50000 + i))
    got = [m for m in warnings_of() if "home_nets" in m]
    assert len(got) == 1 and "2001:db8:1::5" in got[0]


@pytest.mark.parametrize(("client", "server", "prefixes"), [
    ("10.0.0.5", "198.51.100.7", ()),
    ("203.0.113.5", "198.51.100.7", ()),  # IPv4 の外部どうしは、これまでどおり黙る
    ("fd00:1::5", "2001:db8:eeee::7", ()),
    ("2001:db8:1::5", "2001:db8:eeee::7", (GUA_NET,)),
    ("2001:db8:1::5", "ff02::fb", ()),  # マルチキャスト
])
def test_no_warning_when_nothing_is_wrong(warnings_of, client, server, prefixes) -> None:
    eng = DetectionEngine(DetectConfig())
    eng.set_local_networks(prefixes)
    eng.on_flow(flow(client, server, proto=17))
    assert [m for m in warnings_of() if "home_nets" in m] == []


# ---------------------------------------------------------------- 監視 IF のプレフィックスを追いかける
class Reader:
    def __init__(self, *results) -> None:
        self.results = list(results)
        self.calls: list[str] = []

    def __call__(self, iface: str) -> localnets.Prefixes:
        self.calls.append(iface)
        r = self.results[0] if len(self.results) == 1 else self.results.pop(0)
        if isinstance(r, Exception):
            raise r
        return r if isinstance(r, localnets.Prefixes) else localnets.Prefixes(tuple(r), ())


def watcher(reader, mode: str = "auto", home: tuple[str, ...] = ()) -> tuple[LocalPrefixWatcher, list]:
    applied: list[tuple[str, ...]] = []
    return LocalPrefixWatcher("eth0", mode, home, applied.append, reader=reader, interval_s=60), applied


def test_watcher_adds_prefixes_by_default_and_follows_changes(warnings_of) -> None:
    reader = Reader([GUA_NET], [GUA_NET], ["2001:db8:2::/64"])
    w, applied = watcher(reader)
    w.refresh(0.0)
    w.refresh(10.0)  # 間隔の前は読まない
    assert applied == [(GUA_NET,)] and reader.calls == ["eth0"]
    w.refresh(61.0)  # 変化なし
    w.refresh(122.0)  # プレフィックスが変わった: 前のものも残す(切り替わりの間の通信・保存済みの記録のため)
    assert applied == [(GUA_NET,), (GUA_NET, "2001:db8:2::/64")]
    info = warnings_of(logging.INFO)
    assert any(GUA_NET in m and "eth0" in m for m in info) and any("2001:db8:2::/64" in m for m in info)
    assert warnings_of() == []


def test_watcher_keeps_a_bounded_number_of_prefixes() -> None:
    nets = [f"2001:db8:{i:x}::/64" for i in range(1, 60, 2)] + [f"2001:db8:{i:x}::/64" for i in range(101, 121, 2)]
    w, applied = watcher(Reader(*[[n] for n in nets]))
    for i in range(len(nets)):
        w.refresh(i * 61.0)
    assert len(applied[-1]) == localnets.MAX_PREFIXES and nets[-1] in applied[-1] and nets[0] not in applied[-1]


def test_watcher_with_explicit_home_nets_does_not_add_but_says_what_is_missing(warnings_of) -> None:
    w, applied = watcher(Reader([GUA_NET]), "auto", ("192.168.0.0/16",))
    w.refresh(0.0)
    w.refresh(61.0)
    assert applied == []
    got = warnings_of()
    assert len(got) == 1 and GUA_NET in got[0] and "home_nets" in got[0]


def test_watcher_is_quiet_when_explicit_home_nets_already_cover_the_prefix(warnings_of) -> None:
    w, applied = watcher(Reader([GUA_NET]), "auto", ("192.168.0.0/16", "2001:db8::/32"))
    w.refresh(0.0)
    assert applied == [] and warnings_of() == []


def test_watcher_always_adds_even_with_explicit_home_nets() -> None:
    w, applied = watcher(Reader([GUA_NET]), "always", ("192.168.0.0/16",))
    w.refresh(0.0)
    assert applied == [(GUA_NET,)]


def test_watcher_off_reads_nothing() -> None:
    reader = Reader([GUA_NET])
    w, applied = watcher(reader, "off")
    w.refresh(0.0)
    assert applied == [] and reader.calls == []


def test_watcher_reports_read_errors_and_broad_prefixes_once_and_keeps_going(warnings_of) -> None:
    w, applied = watcher(Reader(OSError("denied"), OSError("denied"), localnets.Prefixes((GUA_NET,), ("2000::/3",))))
    for i in range(5):
        w.refresh(i * 61.0)
    assert applied == [(GUA_NET,)]
    got = warnings_of()
    assert len(got) == 2 and "denied" in got[0] and "2000::/3" in got[1]


# ---------------------------------------------------------------- 設定
def test_home_ipv6_setting() -> None:
    assert DetectConfig().home_ipv6 == "auto"
    assert parse_config('[detect]\nhome_ipv6 = "off"').detect.home_ipv6 == "off"
    with pytest.raises(Exception, match="home_ipv6"):
        parse_config('[detect]\nhome_ipv6 = "yes"')


# ---------------------------------------------------------------- 常駐サービスへの組み込み
def _service(run_dir: Path, detect: DetectConfig) -> Service:
    agent = AgentSection(run_dir=run_dir, uids=(os.geteuid(),), iface="fake0", reconnect_initial_s=0.05, reconnect_max_s=0.2)
    return Service(AppConfig(agent=agent, detect=detect, service=ServiceSection(tick_interval_s=0.05)), env={}, install_signals=False)


def test_the_live_service_uses_the_prefixes_of_the_monitored_interface(run_dir, monkeypatch) -> None:
    seen: list[str] = []

    def fake(iface: str):
        seen.append(iface)
        return localnets.Prefixes((GUA_NET,), ())

    monkeypatch.setattr(localnets, "read_global_prefixes", fake)
    svc = _service(run_dir, DetectConfig())
    thread, result = start_service(svc)
    try:
        assert wait_for(lambda: svc.monitor is not None and svc.monitor.detect is not None and a("2001:db8:1::5") in svc.monitor.detect.home)
        assert seen == ["fake0"]
    finally:
        svc.request_stop()
        thread.join(15)
    assert result == [0]


def test_replaying_a_pcap_never_looks_at_this_machines_prefixes(tmp_path: Path, monkeypatch) -> None:
    """録画したファイルの LAN は、この機器の LAN ではない。"""
    from netsentinel.pcap import PcapWriter  # noqa: PLC0415

    monkeypatch.setattr(localnets, "read_global_prefixes", lambda iface: pytest.fail("再生なのに読んだ"))
    path = tmp_path / "x.pcap"
    writer = PcapWriter(path)
    for f in full_day(attacks=False)[:50]:
        writer.write(f)
    writer.close()
    svc = Service(AppConfig(detect=DetectConfig()), pcap=path, env={}, install_signals=False)
    assert svc.run() == 0
