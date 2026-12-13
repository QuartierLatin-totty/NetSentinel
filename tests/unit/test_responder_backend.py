"""ファイアウォールの操作: FakeBackend の契約、NftBackend(偽の nft 実行)の呼び方、本物の nft(使えるときだけ。ネットワーク名前空間の中で)。"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import textwrap

import pytest

from netsentinel.responder.backend import BackendError, FakeBackend, NftBackend


class Clk:
    t = 1000.0

    def __call__(self) -> float:
        return self.t


def test_fake_backend_contract() -> None:
    clk = Clk()
    b = FakeBackend(clk)
    b.ensure_ready()
    assert b.add("in", "203.0.113.9", 60) is False and b.add("in", "203.0.113.9", 120) is True  # 入れ直し
    assert b.add("out", "203.0.113.9", 60) is False  # 向きが違えば別の遮断
    assert [(e.direction, e.addr, e.expires_in_s) for e in b.list()] == [("in", "203.0.113.9", 120), ("out", "203.0.113.9", 60)]
    clk.t += 61
    assert [(e.direction, e.expires_in_s) for e in b.list()] == [("in", 59)]  # 期限が来たものは消える
    assert b.remove("in", "203.0.113.9") is True and b.remove("in", "203.0.113.9") is False
    b.add("in", "2001:db8::1", 10)
    assert b.flush() == 1 and b.list() == []


@pytest.mark.parametrize("direction,addr,ttl", [("up", "1.2.3.4", 5), ("in", "1.2.3.0/24", 5), ("in", "1.2.3.4%x", 5), ("in", "nope", 5), ("in", "1.2.3.4", 0)])
def test_backends_validate_their_own_arguments(direction, addr, ttl) -> None:
    calls: list = []
    for b in (FakeBackend(), NftBackend(lambda a, s: calls.append((a, s)) or (0, "", ""))):
        with pytest.raises(ValueError):
            b.add(direction, addr, ttl)
    assert calls == []  # 不正な入力では、nft を呼ばない


def test_fake_backend_failure_injection() -> None:
    b = FakeBackend(fail="boom")
    for fn in (b.ensure_ready, b.list, b.flush, lambda: b.add("in", "1.2.3.4", 5), lambda: b.remove("in", "1.2.3.4")):
        with pytest.raises(BackendError, match="boom"):
            fn()


# ---------------------------------------------------------------- NftBackend: nft の呼び方(偽の runner で)

class FakeNft:
    def __init__(self) -> None:
        self.calls: list[tuple[list[str], str | None]] = []
        self.table: dict | None = None
        self.rc: dict[str, int] = {}

    def __call__(self, args, stdin):
        args = list(args)
        self.calls.append((args, stdin))
        key = " ".join(args[:3])
        if key in self.rc:
            return self.rc[key], "", "boom"
        if args[:4] == ["-j", "list", "table", "inet"]:
            return (0, json.dumps(self.table), "") if self.table is not None else (1, "", "No such file")
        return 0, "{}", ""


def good_table() -> dict:
    items = [{"set": {"name": n}} for n in ("block_in4", "block_in6", "block_out4", "block_out6")] + [{"chain": {"name": "input"}}, {"chain": {"name": "output"}}]
    for chain, field, name in (("input", "saddr", "block_in4"), ("input", "saddr", "block_in6"), ("output", "daddr", "block_out4"), ("output", "daddr", "block_out6")):
        items.append({"rule": {"chain": chain, "expr": [{"match": {"right": f"@{name}"}}, {"counter": {}}, {"drop": None}]}})
    return {"nftables": items}


def test_ensure_ready_creates_the_table_once_atomically() -> None:
    f = FakeNft()
    NftBackend(f).ensure_ready()
    scripts = [s for a, s in f.calls if a == ["-f", "-"]]
    assert len(scripts) == 1
    s = scripts[0]
    assert "add table inet netsentinel" in s and s.count("add set") == 4 and s.count("add rule") == 4 and "flags timeout" in s
    assert "policy accept" in s and "priority -10" in s  # 既定は通す。遮断は set に入れたものだけ
    assert all(line.startswith("add ") for line in s.strip().splitlines())  # 他のテーブルを消す・書き換える文は無い


def test_ensure_ready_keeps_a_healthy_table_and_its_entries() -> None:
    f = FakeNft()
    f.table = good_table()
    NftBackend(f).ensure_ready()
    assert [a for a, _ in f.calls] == [["-j", "list", "table", "inet", "netsentinel"]]  # 何も変えない(再起動しても、有効な遮断は残る)


def test_ensure_ready_rebuilds_a_broken_table_only() -> None:
    f = FakeNft()
    t = good_table()
    t["nftables"] = [i for i in t["nftables"] if "rule" not in i][:5]
    f.table = t
    NftBackend(f).ensure_ready()
    cmds = [a for a, _ in f.calls]
    assert ["delete", "table", "inet", "netsentinel"] in cmds and ["-f", "-"] in cmds
    assert not any(a[:2] == ["flush", "ruleset"] for a in cmds)  # ruleset 全体には触れない


def test_add_uses_argument_lists_and_a_validated_address() -> None:
    f = FakeNft()
    b = NftBackend(f, nft_path="/usr/sbin/nft")
    b.add("out", "2001:db8::5", 90)
    assert ([["delete", "element", "inet", "netsentinel", "block_out6", "{ 2001:db8::5 }"]] == [a for a, s in f.calls if a[0] == "delete"])
    script = [s for a, s in f.calls if a == ["-f", "-"]][0]
    assert script == "add element inet netsentinel block_out6 { 2001:db8::5 timeout 90s }\n"
    b.add("in", "::ffff:203.0.113.9", 5)  # 呼び出し側が正規化し損ねても、set は ipv4 / ipv6 を version で選ぶ
    assert any("block_in6" in s for _, s in f.calls if s)


def test_add_reports_whether_it_replaced_and_errors_become_backend_errors() -> None:
    f = FakeNft()
    b = NftBackend(f)
    assert b.add("in", "203.0.113.9", 5) is True
    f.rc["delete element inet"] = 1
    assert b.add("in", "203.0.113.9", 5) is False
    f.rc["-f - None"] = 1
    f.rc.pop("-f - None")
    err = FakeNft()
    err.rc["-f -"] = 1
    with pytest.raises(BackendError, match="boom"):
        NftBackend(err).add("in", "203.0.113.9", 5)


def test_list_parses_expires_and_ignores_garbage() -> None:
    f = FakeNft()

    def run(args, stdin):
        f.calls.append((list(args), stdin))
        name = args[-1]
        elems = {"block_in4": [{"elem": {"val": "203.0.113.9", "timeout": 60, "expires": 41}}, "198.51.100.1", {"elem": {"val": "bad"}}, 5],
                 "block_out6": [{"elem": {"val": "2001:db8::5", "expires": 7}}]}.get(name, [])
        return 0, json.dumps({"nftables": [{"metainfo": {}}, {"set": {"name": name, "elem": elems}}]}), ""

    got = [(e.direction, e.addr, e.expires_in_s) for e in NftBackend(run).list()]
    assert got == [("in", "198.51.100.1", 0), ("in", "203.0.113.9", 41), ("out", "2001:db8::5", 7)]


def test_nft_output_that_is_not_json_is_a_backend_error() -> None:
    with pytest.raises(BackendError):
        NftBackend(lambda a, s: (0, "not json", "")).list()


def test_close_removes_the_table_only_when_asked() -> None:
    f = FakeNft()
    NftBackend(f).close()
    assert f.calls == []
    NftBackend(f, remove_table_on_close=True).close()
    assert f.calls[-1][0] == ["delete", "table", "inet", "netsentinel"]


def test_subprocess_runner_failures_are_backend_errors(tmp_path) -> None:
    for path, msg in (("/nonexistent/nft", "見つかりません"), (str(tmp_path), "実行できません")):
        with pytest.raises(BackendError, match=msg):
            NftBackend(nft_path=path).list()


# ---------------------------------------------------------------- 本物の nft(ネットワーク名前空間の中。使えなければ skip)

def _netns_ok() -> bool:
    if not shutil.which("nft") or not shutil.which("unshare") or os.geteuid() != 0:
        return False
    return subprocess.run(["unshare", "-n", "nft", "list", "ruleset"], capture_output=True, timeout=20).returncode == 0


REAL = pytest.mark.skipif(not _netns_ok(), reason="root・nft・unshare -n が使える環境でだけ(実機の nftables に触れない名前空間の中で試す)")

SCRIPT = textwrap.dedent('''
    import json, sys
    sys.path.insert(0, {src!r})
    from netsentinel.responder.backend import NftBackend
    b = NftBackend(nft_path={nft!r})
    b.ensure_ready(); b.ensure_ready()
    out = {{}}
    out["add1"] = b.add("in", "203.0.113.7", 120)
    out["add2"] = b.add("in", "203.0.113.7", 300)
    b.add("out", "2001:db8::5", 60)
    out["list"] = [[e.direction, e.addr, e.expires_in_s] for e in b.list()]
    out["rm1"] = b.remove("in", "203.0.113.7")
    out["rm2"] = b.remove("in", "203.0.113.7")
    b.add("in", "198.51.100.1", 60)
    b.ensure_ready()  # 再起動しても、遮断は残る
    out["kept"] = [e.addr for e in b.list()]
    out["flush"] = b.flush()
    out["after"] = b.list()
    print(json.dumps(out))
''')


@REAL
def test_real_nft_backend_end_to_end_in_a_private_netns() -> None:
    src = os.path.join(os.path.dirname(__file__), "..", "..", "src")
    code = SCRIPT.format(src=os.path.abspath(src), nft=shutil.which("nft"))
    r = subprocess.run(["unshare", "-n", sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["add1"] is False and out["add2"] is True and out["rm1"] is True and out["rm2"] is False
    assert [(d, a) for d, a, _ in out["list"]] == [("in", "203.0.113.7"), ("out", "2001:db8::5")]
    assert 250 <= out["list"][0][2] <= 300  # 入れ直した 300 秒が、カーネルの期限として残っている
    assert out["kept"] == ["198.51.100.1", "2001:db8::5"] and out["flush"] == 2 and out["after"] == []


@REAL
def test_real_nft_actually_drops_traffic_in_a_private_netns() -> None:
    """本物のカーネルで、遮断した向きのパケットだけが捨てられることを確かめる(同じ名前空間の lo で、UDP を送り合う)。"""
    src = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "src"))
    code = textwrap.dedent(f'''
        import fcntl, socket, struct, sys
        sys.path.insert(0, {src!r})
        from netsentinel.responder.backend import NftBackend
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)   # lo を上げる(ip コマンドは使わない)
        ifr = struct.pack("16sH14x", b"lo", 0)
        flags = struct.unpack("16sH14x", fcntl.ioctl(s, 0x8913, ifr))[1]
        fcntl.ioctl(s, 0x8914, struct.pack("16sH14x", b"lo", flags | 1))
        b = NftBackend(nft_path={shutil.which("nft")!r}); b.ensure_ready()
        def roundtrip(dst_port):
            rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); rx.bind(("127.0.0.1", dst_port)); rx.settimeout(0.5)
            tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); tx.bind(("127.0.0.1", 0))
            try:
                tx.sendto(b"x", ("127.0.0.1", dst_port)); return rx.recv(10) == b"x"
            except OSError:
                return False
            finally:
                rx.close(); tx.close()
        res = [roundtrip(40001)]
        b.add("out", "127.0.0.1", 30); res.append(roundtrip(40002))   # 送信を遮断: 届かない
        b.remove("out", "127.0.0.1"); res.append(roundtrip(40003))
        b.add("in", "127.0.0.1", 30); res.append(roundtrip(40004))    # 受信を遮断: 届かない
        b.flush(); res.append(roundtrip(40005))
        print(res)
    ''')
    r = subprocess.run(["unshare", "-n", sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip().splitlines()[-1] == "[True, False, True, False, True]"
