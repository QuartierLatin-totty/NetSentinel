"""検知の統合テスト用: 「ふつうの家庭 LAN の 25 分」と、その上に重ねる攻撃を、本物のフレーム(Ethernet / IP / TCP / UDP / DNS)で作る。
パーサ・フロー表・統計・検知を、実際と同じ経路で通す。決定的(seed 固定)。"""

from __future__ import annotations

import random

import analysis_builders as ab
import dns_builders as dnsb

from netsentinel.core.models import Direction, LinkType, RawFrame
from netsentinel.loadtest.frames import ACK, FIN, PSH, RST, SYN, ip4, tcp_frame, udp_frame

NS = 1_000_000_000
T0 = 1_700_000_000
LAN = 0x0A000000  # 10.0.0.0
SERVERS = [0xC6336400 + i for i in range(1, 31)]  # 198.51.100.1〜30
RESOLVER = ip4(LAN + 1)
ATTACKER = ip4(0xCB007109)  # 203.0.113.9
LISTED = ip4(0xCB0071FA)  # 203.0.113.250(悪性 IP の一覧に載せる)
C2 = ip4(0xC63364C8)  # 198.51.100.200
NAMES = ["www.example.com", "mail.example.org", "cdn.example.net", "api.example.com", "update.example.org", "img.example.com", "login.example.net",
         "static.example.com", "video.example.org", "ocsp.example.net", "time.example.com", "maps.example.org", "chat.example.com", "files.example.net"]


class Day:
    def __init__(self, seed: int = 1) -> None:
        self.rnd = random.Random(seed)
        self.out: list[tuple[float, bytes, Direction]] = []

    def add(self, t: float, data: bytes, d: Direction = Direction.OTHER) -> None:
        self.out.append((t, data, d))

    # ---- 部品
    def tls_like(self, t: float, client: bytes, server: bytes, sport: int, dport: int = 443, *, up: int = 300, down: int = 1400) -> None:
        self.add(t, tcp_frame(client, server, sport, dport, SYN))
        self.add(t + 0.01, tcp_frame(server, client, dport, sport, SYN | ACK))
        self.add(t + 0.02, tcp_frame(client, server, sport, dport, ACK))
        self.add(t + 0.03, tcp_frame(client, server, sport, dport, PSH | ACK, b"c" * up))
        self.add(t + 0.05, tcp_frame(server, client, dport, sport, PSH | ACK, b"s" * down))
        self.add(t + 0.06, tcp_frame(client, server, sport, dport, FIN | ACK))
        self.add(t + 0.07, tcp_frame(server, client, dport, sport, FIN | ACK))
        self.add(t + 0.08, tcp_frame(client, server, sport, dport, ACK))

    def dns(self, t: float, client: bytes, qname: str, *, rcode: int = 0, resolver: bytes = RESOLVER, sport: int | None = None) -> None:
        sport = sport or self.rnd.randrange(20000, 60000)
        self.add(t, udp_frame(client, resolver, sport, 53, dnsb.simple_query(qname)))
        resp = dnsb.header(0xBEEF, qr=1, rcode=rcode, qd=1) + dnsb.question(dnsb.name(qname))
        self.add(t + 0.02, udp_frame(resolver, client, 53, sport, resp))

    # ---- ふつうの 1 日
    def normal(self, seconds: int = 1500, clients: int = 20) -> None:
        rnd = self.rnd
        for c in range(clients):
            client = ip4(LAN + 2 + c)
            t = rnd.uniform(0, 20)
            while t < seconds:
                self.tls_like(t, client, ip4(rnd.choice(SERVERS)), rnd.randrange(20000, 60000))
                if rnd.random() < 0.7:
                    self.dns(t - 0.1, client, rnd.choice(NAMES))
                if rnd.random() < 0.03:
                    self.dns(t + 0.5, client, rnd.choice(NAMES) + ".localdomain", rcode=3)  # 検索ドメインの展開などで、ときどき NXDOMAIN
                t += rnd.expovariate(1 / 15)
        t = 5.0
        while t < seconds:  # NTP: 周期的だが、もともとそういうもの
            self.add(t, udp_frame(ip4(LAN + 2), ip4(0xC6336478), 123, 123, b"n" * 48))
            self.add(t + 0.03, udp_frame(ip4(0xC6336478), ip4(LAN + 2), 123, 123, b"n" * 48))
            t += 64

    # ---- 攻撃
    def port_scan(self, t: float, ports: int = 200, rate: float = 10.0) -> None:
        victim = ip4(LAN + 2)
        for i in range(ports):
            self.add(t + i / rate, tcp_frame(ATTACKER, victim, 40000 + i, 1 + i, SYN))
            if i % 2:
                self.add(t + i / rate + 0.001, tcp_frame(victim, ATTACKER, 1 + i, 40000 + i, RST | ACK))  # 閉じているポート

    def syn_flood(self, t: float, seconds: int = 8, rate: int = 600) -> None:
        victim = ip4(LAN + 3)
        for i in range(seconds * rate):
            self.add(t + i / rate, tcp_frame(ip4(self.rnd.getrandbits(32) | 0x0B000000), victim, self.rnd.randrange(1024, 65535), 80, SYN))

    def dga(self, t: float, count: int = 80, client: bytes = ip4(LAN + 15)) -> None:
        for i in range(count):
            name = "".join(self.rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(self.rnd.randrange(10, 18))) + ".xyz"
            self.dns(t + i * 0.5, client, name, rcode=3)

    def dns_tunnel(self, t: float, count: int = 30, client: bytes = ip4(LAN + 16)) -> None:
        for i in range(count):
            label = "".join(self.rnd.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(52))
            self.dns(t + i * 1.0, client, f"{label}.t.example.com")

    def beacon(self, t: float, count: int = 15, interval: float = 60.0, client: bytes = ip4(LAN + 17)) -> None:
        for i in range(count):
            self.tls_like(t + i * interval + self.rnd.uniform(-2, 2), client, C2, self.rnd.randrange(20000, 60000), 8443, up=64, down=64)

    def listed_contact(self, t: float, client: bytes = ip4(LAN + 18)) -> None:
        self.tls_like(t, client, LISTED, 45555, 443)

    # ---- 挙動による攻撃(Step 17)
    def fanout(self, t: float, count: int = 380, client: bytes = ip4(LAN + 19)) -> None:
        """感染したホストが、30 秒ほどのあいだに多数の外部へ接続する(応答のある、ふつうの TLS 風の接続)。"""
        for i in range(count):
            self.tls_like(t + i * 0.08, client, ip4(0xC6336500 + i % 250 + (i // 250) * 0x100), 30000 + i)

    def ssh_bruteforce(self, t: float, count: int = 40, victim: bytes = ip4(LAN + 2)) -> None:
        """外部から、SSH へ短い接続を繰り返す(パスワードの総当たり)。"""
        for i in range(count):
            self.tls_like(t + i * 3.0, ATTACKER, victim, 41000 + i, 22, up=120, down=140)

    def upload(self, t: float, megabytes: int = 6, client: bytes = ip4(LAN + 20)) -> None:
        """外部へ大量に送る(ジャンボ相当のフレーム 8000 バイトで、メガバイトを稼ぐ)。"""
        self.add(t, tcp_frame(client, C2, 52000, 443, SYN))
        self.add(t + 0.01, tcp_frame(C2, client, 443, 52000, SYN | ACK))
        for i in range(megabytes * 128):
            self.add(t + 0.02 + i * 0.1, tcp_frame(client, C2, 52000, 443, ACK, b"u" * 8000))

    def null_scan(self, t: float, ports: int = 40) -> None:
        """フラグの無い TCP パケット(NULL スキャン)。"""
        victim = ip4(LAN + 4)
        for i in range(ports):
            self.add(t + i * 0.2, tcp_frame(ATTACKER, victim, 42000 + i, 1 + i, 0))

    def udp_scan_replies(self, t: float, count: int = 60, victim: bytes = ip4(LAN + 21)) -> None:
        """UDP スキャンを受けたホストが、閉じたポートごとに「到達できない」を返す。"""
        for i in range(count):
            self.add(t + i * 0.3, udp_frame(ATTACKER, victim, 43000, 2000 + i, b"x"))
            inner = b"\x45" + b"\x00" * 27  # 元のパケットの先頭(中身は検知に使わない)
            self.add(t + i * 0.3 + 0.001, ab.ethernet(ab.ipv4(1, ab.icmp(3, 3, payload=inner), "10.0.0.21", "203.0.113.9"), 0x0800))

    # ---- 取り出し
    def frames(self) -> list[RawFrame]:
        self.out.sort(key=lambda x: x[0])
        return [RawFrame(ts_ns=round((T0 + t) * NS), data=d, wire_len=len(d), cap_len=len(d), ifindex=2, link_type=LinkType.ETHERNET, direction=dr, iface="eth0")
                for t, d, dr in self.out]


def full_day(*, attacks: bool, seed: int = 1, behavior: bool = False) -> list[RawFrame]:
    """behavior=True: Step 17 の挙動による攻撃(大量接続・総当たり・大量送信・NULL スキャン・UDP スキャン)も重ねる。"""
    day = Day(seed)
    day.normal()
    if behavior:
        day.fanout(900)
        day.ssh_bruteforce(1000)
        day.upload(1100)
        day.null_scan(1200)
        day.udp_scan_replies(1300)
    if attacks:
        day.beacon(100)
        day.port_scan(300)
        day.syn_flood(400)
        day.dga(500)
        day.dns_tunnel(600)
        day.listed_contact(800)
    return day.frames()
