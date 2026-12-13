"""負荷試験のシナリオ: 決定的(seed 固定)な合成フレームの列を作る。

どのシナリオも「仮想時間」を持つ: 1 フレームごとに 1/pps 秒ずつ時刻を進める。実時間とは無関係なので、
1 時間分の流れを数十秒で流せる(フロー表の期限切れ・統計の窓の動きは、パケット時刻で決まる)。

  steady     固定数の確立済み TCP フローに、データを巡回して流す(ホットパス。フロー数は増えない)
  churn      短い TCP 接続(SYN→…→FIN)が次々に生まれて終わる(フローの生成・期限切れ・出力)
  syn_flood  送信元を偽装した SYN だけが無限に来る(応答なしフローの上限・追い出し)
  scan       1 つの送信元が、多数のホスト・ポートに SYN(ポートスキャン)
  dns_dga    ランダムな名前の DNS 問い合わせ(上位集計・DNS 統計の上限)
  mixed      上のうち steady / churn / dns_dga / syn_flood を 40:30:20:10 で混ぜる
"""

from __future__ import annotations

import random
from collections.abc import Callable, Iterator

from netsentinel.core.models import Direction, LinkType, RawFrame
from netsentinel.loadtest.frames import ACK, FIN, PSH, SYN, dns_query, ip4, tcp_frame, udp_frame

_NS = 1_000_000_000
_IFINDEX = 2
CLIENT_NET = 0x0A000000  # 10.0.0.0/8
SERVER_NET = 0xC0A80000  # 192.168.0.0/16
PAYLOAD = b"x" * 600


def _frame(ts: int, data: bytes) -> RawFrame:
    return RawFrame(ts_ns=ts, data=data, wire_len=len(data), cap_len=len(data), ifindex=_IFINDEX,
                    link_type=LinkType.ETHERNET, direction=Direction.OTHER, iface="eth0")


def _clock(start_ns: int, pps: int) -> Callable[[], int]:
    step = max(1, _NS // pps)
    state = [start_ns - step]

    def tick() -> int:
        state[0] += step
        return state[0]
    return tick


def steady(count: int, *, pps: int = 2000, flows: int = 1000, seed: int = 1, start_ns: int = 1_700_000_000 * _NS) -> Iterator[RawFrame]:
    rnd, tick = random.Random(seed), _clock(start_ns, pps)
    ends = [(ip4(CLIENT_NET + 1 + i), ip4(SERVER_NET + 1 + i % 50), 20000 + i % 40000, 443) for i in range(flows)]
    for c, s, cp, sp in ends:  # 3 ウェイハンドシェイク(これも count に含める)
        for data in (tcp_frame(c, s, cp, sp, SYN), tcp_frame(s, c, sp, cp, SYN | ACK), tcp_frame(c, s, cp, sp, ACK)):
            if count <= 0:
                return
            yield _frame(tick(), data)
            count -= 1
    i = 0
    while count > 0:
        c, s, cp, sp = ends[rnd.randrange(flows)] if i % 7 else ends[i % flows]
        if rnd.random() < 0.5:
            yield _frame(tick(), tcp_frame(c, s, cp, sp, PSH | ACK, PAYLOAD))
        else:
            yield _frame(tick(), tcp_frame(s, c, sp, cp, ACK))
        count -= 1
        i += 1


def churn(count: int, *, pps: int = 2000, seed: int = 2, start_ns: int = 1_700_000_000 * _NS) -> Iterator[RawFrame]:
    rnd, tick = random.Random(seed), _clock(start_ns, pps)
    n = 0
    while count > 0:
        c, s = ip4(CLIENT_NET + 1 + rnd.randrange(5000)), ip4(SERVER_NET + 1 + rnd.randrange(200))
        cp, sp = 1024 + (n % 60000), rnd.choice((80, 443, 8080))
        n += 1
        for data in (tcp_frame(c, s, cp, sp, SYN), tcp_frame(s, c, sp, cp, SYN | ACK), tcp_frame(c, s, cp, sp, ACK),
                     tcp_frame(c, s, cp, sp, PSH | ACK, PAYLOAD), tcp_frame(s, c, sp, cp, PSH | ACK, PAYLOAD),
                     tcp_frame(c, s, cp, sp, FIN | ACK), tcp_frame(s, c, sp, cp, FIN | ACK), tcp_frame(c, s, cp, sp, ACK)):
            if count <= 0:
                return
            yield _frame(tick(), data)
            count -= 1


def syn_flood(count: int, *, pps: int = 2000, seed: int = 3, start_ns: int = 1_700_000_000 * _NS) -> Iterator[RawFrame]:
    rnd, tick = random.Random(seed), _clock(start_ns, pps)
    victim = ip4(SERVER_NET + 10)
    for _ in range(count):
        yield _frame(tick(), tcp_frame(ip4(rnd.getrandbits(32) | 0x01000000), victim, rnd.randrange(1024, 65536), 443, SYN))


def scan(count: int, *, pps: int = 2000, seed: int = 4,  # noqa: ARG001 - 他のシナリオと引数を揃える
    start_ns: int = 1_700_000_000 * _NS) -> Iterator[RawFrame]:
    tick = _clock(start_ns, pps)
    attacker = ip4(0xCB007101)  # 203.0.113.1(ドキュメント用アドレス)
    for i in range(count):
        yield _frame(tick(), tcp_frame(attacker, ip4(SERVER_NET + (i // 1000) % 250 + 1), 40000 + i % 20000, 1 + (i * 7919) % 65535, SYN))


_ALPHA = "abcdefghijklmnopqrstuvwxyz0123456789"


def dns_dga(count: int, *, pps: int = 2000, seed: int = 5, start_ns: int = 1_700_000_000 * _NS) -> Iterator[RawFrame]:
    rnd, tick = random.Random(seed), _clock(start_ns, pps)
    resolver = ip4(SERVER_NET + 53)
    for i in range(count):
        name = "".join(rnd.choice(_ALPHA) for _ in range(rnd.randrange(8, 20))) + rnd.choice((".com", ".net", ".xyz"))
        yield _frame(tick(), udp_frame(ip4(CLIENT_NET + 1 + i % 20), resolver, 30000 + i % 30000, 53, dns_query(i, name)))


def mixed(count: int, *, pps: int = 2000, seed: int = 6, start_ns: int = 1_700_000_000 * _NS) -> Iterator[RawFrame]:
    """4 つの流れを重み付きで交互に取り出す。時刻はその都度つけ直す(全体で単調増加)。"""
    rnd, tick = random.Random(seed), _clock(start_ns, pps)
    parts = [(steady(count, pps=pps, seed=seed), 40), (churn(count, pps=pps, seed=seed + 1), 30),
             (dns_dga(count, pps=pps, seed=seed + 2), 20), (syn_flood(count, pps=pps, seed=seed + 3), 10)]
    weights = [w for _, w in parts]
    iters = [it for it, _ in parts]
    for _ in range(count):
        frame = next(rnd.choices(iters, weights)[0])
        yield _frame(tick(), frame.data)


SCENARIOS: dict[str, Callable[..., Iterator[RawFrame]]] = {
    "steady": steady, "churn": churn, "syn_flood": syn_flood, "scan": scan, "dns_dga": dns_dga, "mixed": mixed,
}
