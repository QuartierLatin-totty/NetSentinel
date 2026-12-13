"""フィルタ式 → 古典 BPF 命令列のコンパイラ。

対応する式(tcpdump の部分集合。名前解決はしない)

    ip | ip6 | arp | tcp | udp | icmp | icmp6
    [src | dst] host <IPv4/IPv6アドレス>
    [src | dst] port <0-65535>
    not X / X and Y / X or Y / ( X )
    プロトコル語の直後に host / port を続ける短縮形:  tcp port 443  ==  tcp and port 443

  * 優先順位は not > and > or(一般的な論理式と同じ)。tcpdump は and と or が同順位なので、
    "a or b and c" の意味が異なる。混在させるときは括弧を付けること。
  * port は TCP/UDP のみ。IPv4 の非先頭フラグメント(ポート情報なし)には一致しない。
  * IPv6 は拡張ヘッダを辿らない(tcpdump と同じ)。次ヘッダが直接 TCP/UDP のものだけが対象。
  * 空の式は「すべて通す」。

処理の流れ
  1. 字句解析+再帰下降パーサ → 抽象構文木(AST)
  2. AST を「真のときの行き先」「偽のときの行き先」ラベルを引き回しながら命令に展開する
     (and/or/not は「ラベルの付け替え」だけで表現できる。短絡評価になる)
  3. ラベルを前方ジャンプの相対距離に解決する

フレームの先頭の形式(LinkType)で、IP ヘッダの位置と「IPv4/IPv6 の判定方法」が変わる。
  ETHERNET: IP ヘッダは 14 バイト目から。EtherType(12〜13バイト目)で判定。
  RAW_IP  : IP ヘッダは 0 バイト目から。先頭バイトの上位4ビット(バージョン)で判定。
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from netsentinel.bpf.program import (
    BPF_ABS, BPF_ALU, BPF_AND, BPF_B, BPF_H, BPF_IND, BPF_JEQ, BPF_JMP, BPF_JSET, BPF_K, BPF_LD,
    BPF_LDX, BPF_MSH, BPF_RET, BPF_W, MAX_JUMP, BpfInsn, BpfProgram, validate_program,
)
from netsentinel.core.errors import FilterError
from netsentinel.core.models import LinkType

MAX_EXPR_LEN = 1024
MAX_TOKENS = 256
MAX_NESTING = 32
DEFAULT_SNAPLEN = 262144

ETH_HLEN = 14
ETH_P_IP, ETH_P_IPV6, ETH_P_ARP = 0x0800, 0x86DD, 0x0806
IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMPV6 = 1, 6, 17, 58
IPV6_HLEN = 40
IP_FRAG_OFFSET_MASK = 0x1FFF


# ============================ 抽象構文木 ============================
# 原子(1回の比較で決まるもの)と、論理演算。すべて不変。


@dataclass(frozen=True, slots=True)
class IsIp4:
    """IPv4 パケットか。"""


@dataclass(frozen=True, slots=True)
class IsIp6:
    """IPv6 パケットか。"""


@dataclass(frozen=True, slots=True)
class IsArp:
    """ARP か(Ethernet のみ)。"""


@dataclass(frozen=True, slots=True)
class Proto4:
    """IPv4 のプロトコル番号が一致するか。"""

    number: int


@dataclass(frozen=True, slots=True)
class Proto6:
    """IPv6 の次ヘッダが一致するか(拡張ヘッダは辿らない)。"""

    number: int


@dataclass(frozen=True, slots=True)
class Word:
    """IP ヘッダの offset バイト目から始まる 32bit が値と一致するか(アドレス比較に使う)。"""

    offset: int
    value: int


@dataclass(frozen=True, slots=True)
class PortV4:
    """IPv4 の L4 ヘッダ内(IPヘッダ長はIHLから動的に求める)の 16bit ポートが一致するか。"""

    offset: int  # L4 ヘッダ先頭から: 0 = 送信元ポート、2 = 宛先ポート
    number: int


@dataclass(frozen=True, slots=True)
class PortV6:
    offset: int
    number: int


@dataclass(frozen=True, slots=True)
class NotFragment:
    """IPv4 のフラグメントオフセットが 0 か(先頭フラグメントか、非分割か)。"""


@dataclass(frozen=True, slots=True)
class And:
    left: Node
    right: Node


@dataclass(frozen=True, slots=True)
class Or:
    left: Node
    right: Node


@dataclass(frozen=True, slots=True)
class Not:
    operand: Node


Node = IsIp4 | IsIp6 | IsArp | Proto4 | Proto6 | Word | PortV4 | PortV6 | NotFragment | And | Or | Not


def _any(nodes: list[Node]) -> Node:
    result = nodes[0]
    for node in nodes[1:]:
        result = Or(result, node)
    return result


def _all(nodes: list[Node]) -> Node:
    result = nodes[0]
    for node in nodes[1:]:
        result = And(result, node)
    return result


def _l4(number: int) -> Node:
    """IPv4 でも IPv6 でも、L4 プロトコルが number であること。"""
    return Or(And(IsIp4(), Proto4(number)), And(IsIp6(), Proto6(number)))


_PROTOCOLS: dict[str, Node] = {
    "ip": IsIp4(),
    "ip6": IsIp6(),
    "arp": IsArp(),
    "tcp": _l4(IPPROTO_TCP),
    "udp": _l4(IPPROTO_UDP),
    "icmp": And(IsIp4(), Proto4(IPPROTO_ICMP)),
    "icmp6": And(IsIp6(), Proto6(IPPROTO_ICMPV6)),
}


def _host(direction: str, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Node:
    packed = address.packed
    words = [int.from_bytes(packed[i : i + 4], "big") for i in range(0, len(packed), 4)]
    if isinstance(address, ipaddress.IPv4Address):
        src_off, dst_off, family = 12, 16, IsIp4()
    else:
        src_off, dst_off, family = 8, 24, IsIp6()
    candidates: list[Node] = []
    if direction in ("src", "any"):
        candidates.append(_all([Word(src_off + 4 * i, w) for i, w in enumerate(words)]))
    if direction in ("dst", "any"):
        candidates.append(_all([Word(dst_off + 4 * i, w) for i, w in enumerate(words)]))
    return And(family, _any(candidates))


def _port(direction: str, number: int) -> Node:
    offsets = {"src": [0], "dst": [2], "any": [0, 2]}[direction]
    v4 = _all([
        IsIp4(),
        Or(Proto4(IPPROTO_TCP), Proto4(IPPROTO_UDP)),
        NotFragment(),
        _any([PortV4(o, number) for o in offsets]),
    ])
    v6 = _all([
        IsIp6(),
        Or(Proto6(IPPROTO_TCP), Proto6(IPPROTO_UDP)),
        _any([PortV6(o, number) for o in offsets]),
    ])
    return Or(v4, v6)


# ============================ パーサ ============================


class _Parser:
    """再帰下降パーサ。文法(優先順位の低い順):

        or_expr  := and_expr { "or" and_expr }
        and_expr := not_expr { "and" not_expr }
        not_expr := "not" not_expr | primary
        primary  := "(" or_expr ")" | proto [ qualified ] | qualified
        qualified:= [ "src" | "dst" ] ( "host" ADDR | "port" NUMBER )
    """

    def __init__(self, tokens: list[str]) -> None:
        self._tokens = tokens
        self._pos = 0
        self._depth = 0

    def parse(self) -> Node:
        node = self._or_expr()
        if self._pos != len(self._tokens):
            raise self._error(f"予期しない語です: '{self._tokens[self._pos]}'")
        return node

    # --- 補助 ---
    def _peek(self) -> str | None:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _next(self) -> str:
        token = self._peek()
        if token is None:
            raise self._error("式が途中で終わっています")
        self._pos += 1
        return token

    def _error(self, message: str) -> FilterError:
        return FilterError(f"フィルタ式の誤り(語 {self._pos + 1}): {message}")

    def _enter(self) -> None:
        self._depth += 1
        if self._depth > MAX_NESTING:
            raise self._error(f"入れ子が深すぎます(最大 {MAX_NESTING})")

    # --- 文法 ---
    def _or_expr(self) -> Node:
        node = self._and_expr()
        while self._peek() == "or":
            self._pos += 1
            node = Or(node, self._and_expr())
        return node

    def _and_expr(self) -> Node:
        node = self._not_expr()
        while self._peek() == "and":
            self._pos += 1
            node = And(node, self._not_expr())
        return node

    def _not_expr(self) -> Node:
        if self._peek() == "not":
            self._pos += 1
            self._enter()
            try:
                return Not(self._not_expr())
            finally:
                self._depth -= 1
        return self._primary()

    def _primary(self) -> Node:
        token = self._peek()
        if token == "(":
            self._pos += 1
            self._enter()
            try:
                node = self._or_expr()
            finally:
                self._depth -= 1
            if self._peek() != ")":
                raise self._error("')' が必要です")
            self._pos += 1
            return node
        if token in _PROTOCOLS:
            self._pos += 1
            proto = _PROTOCOLS[token]
            if self._peek() in ("src", "dst", "host", "port"):  # 短縮形: tcp port 443
                return And(proto, self._qualified())
            return proto
        if token in ("src", "dst", "host", "port"):
            return self._qualified()
        if token is None:
            raise self._error("式が途中で終わっています")
        raise self._error(f"未知の語です: '{token}'")

    def _qualified(self) -> Node:
        direction = "any"
        if self._peek() in ("src", "dst"):
            direction = self._next()
        kind = self._next()
        if kind == "host":
            return _host(direction, self._address(self._next()))
        if kind == "port":
            return _port(direction, self._port_number(self._next()))
        self._pos -= 1
        raise self._error(f"'host' か 'port' が必要です(得られた語: '{kind}')")

    def _address(self, token: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        try:
            if "%" in token:
                raise ValueError("scope id")
            return ipaddress.ip_address(token)
        except ValueError:
            self._pos -= 1
            raise self._error(
                f"IPアドレスとして解釈できません: '{token}'(ホスト名の名前解決は行いません)"
            ) from None

    def _port_number(self, token: str) -> int:
        if not (token.isascii() and token.isdecimal() and int(token) <= 65535):
            self._pos -= 1
            raise self._error(f"ポート番号は 0〜65535 の整数です: '{token}'")
        return int(token)


def parse_filter(expression: str) -> Node | None:
    """フィルタ式を AST にする。空(空白のみ)なら None(=すべて通す)。"""
    if len(expression) > MAX_EXPR_LEN:
        raise FilterError(f"フィルタ式が長すぎます(最大 {MAX_EXPR_LEN} 文字)")
    tokens = re.findall(r"[()]|[^\s()]+", expression.lower())
    if not tokens:
        return None
    if len(tokens) > MAX_TOKENS:
        raise FilterError(f"フィルタ式の語数が多すぎます(最大 {MAX_TOKENS})")
    return _Parser(tokens).parse()


# ============================ コード生成 ============================


class _Label:
    """ジャンプ先。place() された位置(命令番号)を持つ。"""

    __slots__ = ("position",)

    def __init__(self) -> None:
        self.position: int | None = None


@dataclass(slots=True)
class _Pending:
    code: int
    k: int
    jt: _Label | None = None
    jf: _Label | None = None


_LDW_ABS = BPF_LD | BPF_W | BPF_ABS
_LDH_ABS = BPF_LD | BPF_H | BPF_ABS
_LDB_ABS = BPF_LD | BPF_B | BPF_ABS
_LDH_IND = BPF_LD | BPF_H | BPF_IND
_LDXB_MSH = BPF_LDX | BPF_B | BPF_MSH
_AND_K = BPF_ALU | BPF_AND | BPF_K
_JEQ_K = BPF_JMP | BPF_JEQ | BPF_K
_JSET_K = BPF_JMP | BPF_JSET | BPF_K
_RET_K = BPF_RET | BPF_K


class _CodeGen:
    def __init__(self, link_type: LinkType) -> None:
        if link_type not in (LinkType.ETHERNET, LinkType.RAW_IP):
            raise FilterError(f"このリンク種別にはフィルタを付けられません: {link_type!r}")
        self._ethernet = link_type is LinkType.ETHERNET
        self._l3 = ETH_HLEN if self._ethernet else 0  # IP ヘッダの開始位置
        self.items: list[_Pending] = []

    # --- 命令列の組み立て ---
    def emit(self, code: int, k: int = 0, jt: _Label | None = None, jf: _Label | None = None) -> None:
        self.items.append(_Pending(code, k, jt, jf))

    def place(self, label: _Label) -> None:
        label.position = len(self.items)

    # --- AST → 命令 ---
    def gen(self, node: Node, t: _Label, f: _Label) -> None:
        """node が真なら t へ、偽なら f へ進む命令列を出す。"""
        match node:
            case And(left, right):
                mid = _Label()
                self.gen(left, mid, f)  # left が偽ならすぐ f(短絡評価)
                self.place(mid)
                self.gen(right, t, f)
            case Or(left, right):
                mid = _Label()
                self.gen(left, t, mid)  # left が真ならすぐ t
                self.place(mid)
                self.gen(right, t, f)
            case Not(operand):
                self.gen(operand, f, t)  # 真偽の行き先を入れ替えるだけ
            case _:
                self._atom(node, t, f)

    def _atom(self, node: Node, t: _Label, f: _Label) -> None:
        l3 = self._l3
        match node:
            case IsIp4():
                self._version(ETH_P_IP, 0x40, t, f)
            case IsIp6():
                self._version(ETH_P_IPV6, 0x60, t, f)
            case IsArp():
                if not self._ethernet:
                    raise FilterError("arp は Ethernet のインターフェースでのみ使えます")
                self.emit(_LDH_ABS, 12)
                self.emit(_JEQ_K, ETH_P_ARP, t, f)
            case Proto4(number):
                self.emit(_LDB_ABS, l3 + 9)  # IPv4: プロトコル番号は 9 バイト目
                self.emit(_JEQ_K, number, t, f)
            case Proto6(number):
                self.emit(_LDB_ABS, l3 + 6)  # IPv6: 次ヘッダは 6 バイト目
                self.emit(_JEQ_K, number, t, f)
            case Word(offset, value):
                self.emit(_LDW_ABS, l3 + offset)
                self.emit(_JEQ_K, value, t, f)
            case PortV4(offset, number):
                self.emit(_LDXB_MSH, l3)  # X = IPv4 ヘッダ長(IHL × 4)。オプション付きでも正しく L4 を指せる
                self.emit(_LDH_IND, l3 + offset)  # A = パケット[X + l3 + offset]
                self.emit(_JEQ_K, number, t, f)
            case PortV6(offset, number):
                self.emit(_LDH_ABS, l3 + IPV6_HLEN + offset)  # IPv6 ヘッダは固定長 40 バイト
                self.emit(_JEQ_K, number, t, f)
            case NotFragment():
                self.emit(_LDH_ABS, l3 + 6)  # フラグ(上位3ビット)+フラグメントオフセット(下位13ビット)
                self.emit(_JSET_K, IP_FRAG_OFFSET_MASK, f, t)  # オフセットが 0 でなければ「偽」
            case _:  # pragma: no cover - AST の網羅漏れ防止
                raise AssertionError(f"未知のノード: {node!r}")

    def _version(self, ethertype: int, version_byte: int, t: _Label, f: _Label) -> None:
        if self._ethernet:
            self.emit(_LDH_ABS, 12)
            self.emit(_JEQ_K, ethertype, t, f)
        else:  # L2 ヘッダなし: 先頭バイトの上位4ビット(IPバージョン)で判定
            self.emit(_LDB_ABS, 0)
            self.emit(_AND_K, 0xF0)
            self.emit(_JEQ_K, version_byte, t, f)

    # --- ラベル解決 ---
    def resolve(self) -> BpfProgram:
        program: list[BpfInsn] = []
        for index, item in enumerate(self.items):
            jt = self._distance(index, item.jt)
            jf = self._distance(index, item.jf)
            program.append(BpfInsn(item.code, jt, jf, item.k))
        return tuple(program)

    @staticmethod
    def _distance(index: int, label: _Label | None) -> int:
        if label is None:
            return 0
        assert label.position is not None, "未配置のラベル"
        distance = label.position - (index + 1)  # ジャンプは「次の命令から数えて」何個先か
        assert distance >= 0, "後方ジャンプは生成されないはず"
        if distance > MAX_JUMP:
            raise FilterError(
                f"フィルタが複雑すぎます(ジャンプ距離 {distance} が上限 {MAX_JUMP} を超えています)。"
                "条件を減らしてください"
            )
        return distance


def compile_filter(
    expression: str,
    *,
    link_type: LinkType = LinkType.ETHERNET,
    snaplen: int = DEFAULT_SNAPLEN,
) -> BpfProgram:
    """フィルタ式を BPF 命令列にする。

    一致したパケットには snaplen バイトまで通す(RET snaplen)。一致しなければ破棄(RET 0)。
    """
    if not 1 <= snaplen <= 0xFFFFFFFF:
        raise FilterError(f"snaplen が範囲外です: {snaplen}")
    ast = parse_filter(expression)
    gen = _CodeGen(link_type)
    if ast is None:
        gen.emit(_RET_K, snaplen)
    else:
        accept, reject = _Label(), _Label()
        gen.gen(ast, accept, reject)
        gen.place(accept)
        gen.emit(_RET_K, snaplen)
        gen.place(reject)
        gen.emit(_RET_K, 0)
    program = gen.resolve()
    validate_program(program)
    return program
