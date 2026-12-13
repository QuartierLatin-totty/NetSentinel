"""DNS メッセージの解析(RFC 1035 + EDNS0 / RFC 6891)。標準ライブラリだけ。

DNS は「攻撃者が内容を決められる」データ: 悪意あるサーバや、LAN 内の誰かが、好きなバイト列を送れる。
そのため、読む側は次を守る(それぞれテストあり)。

  * 例外で止まらない: 12 バイト未満以外は DnsError を出さず、読めたところまでを返し、問題は `issues` に書く。
  * 圧縮ポインタ: 必ず「今の位置より前」を指す(前方・自己参照を拒否 → ループできない)。さらに辿る回数にも上限。
  * 名前は 255 バイト、ラベルは 63 バイトまで。予約済みのラベル種別(上位 2 ビットが 01 / 10)は拒否。
  * レコード数は、ヘッダの申告ではなく「残りバイトに収まる数」で検査し、1 メッセージで読む件数にも上限を置く
    (65535 件と申告して CPU/メモリを食わせる手口への備え)。
  * 名前は presentation 形式の文字列にする際、印字できないバイトと、ラベル内の '.' や '\\' をエスケープする(RFC 4343)。
    ログや UI に、制御文字や偽の区切りを持ち込ませない。**この文字列も、UI に出すときは HTML エスケープすること。**
  * 大文字小文字は保持する(0x20 ビットによる DNS キャッシュポイズニング対策のランダム大文字化を観測できる)。

TCP 上の DNS(2 バイトの長さ接頭辞、複数セグメントにまたがる)は、TCP の再構築が要るので対象外。
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

from netsentinel.core.errors import DnsError

MAX_NAME_BYTES = 255
MAX_LABEL_BYTES = 63
MAX_POINTER_JUMPS = 32
MIN_QUESTION_BYTES = 5  # 最短の名前(ルート、1 バイト) + type(2) + class(2)
MIN_RECORD_BYTES = 11  # 最短の名前(1) + type(2) + class(2) + ttl(4) + rdlength(2)
HEADER_BYTES = 12
MAX_ITEMS_PER_MESSAGE = 512  # 1 メッセージで読む質問+レコードの上限(通常は高々数十。巨大な応答で CPU を食わせない)

TYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
              41: "OPT", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 52: "TLSA", 64: "SVCB", 65: "HTTPS",
              255: "ANY", 252: "AXFR", 251: "IXFR", 257: "CAA"}
RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
OPCODE_NAMES = {0: "QUERY", 1: "IQUERY", 2: "STATUS", 4: "NOTIFY", 5: "UPDATE"}
CLASS_IN = 1


@dataclass(frozen=True, slots=True)
class DnsQuestion:
    name: str
    qtype: int
    qclass: int

    @property
    def type_name(self) -> str:
        return TYPE_NAMES.get(self.qtype, f"TYPE{self.qtype}")


@dataclass(frozen=True, slots=True)
class DnsRecord:
    name: str
    rtype: int
    rclass: int  # OPT レコードでは、送信者の UDP ペイロードサイズ
    ttl: int
    rdata: bytes  # 生の RDATA
    value: str | tuple[str, ...] | None = None  # 解析できた型の、人間向けの値(A/AAAA/CNAME/NS/PTR/MX/TXT/SOA/SRV)

    @property
    def type_name(self) -> str:
        return TYPE_NAMES.get(self.rtype, f"TYPE{self.rtype}")


@dataclass(frozen=True, slots=True)
class DnsMessage:
    id: int
    is_response: bool
    opcode: int
    authoritative: bool
    truncated: bool  # TC ビット(UDP に収まらなかった。TCP で再問い合わせされる)
    recursion_desired: bool
    recursion_available: bool
    authentic_data: bool
    checking_disabled: bool
    rcode: int  # EDNS の拡張 rcode を含む
    questions: tuple[DnsQuestion, ...]
    answers: tuple[DnsRecord, ...]
    authority: tuple[DnsRecord, ...]
    additional: tuple[DnsRecord, ...]
    edns_udp_size: int | None = None
    dnssec_ok: bool = False
    complete: bool = True  # 申告された全レコードを読み終えた
    issues: tuple[str, ...] = field(default=())

    @property
    def rcode_name(self) -> str:
        return RCODE_NAMES.get(self.rcode, f"RCODE{self.rcode}")

    @property
    def opcode_name(self) -> str:
        return OPCODE_NAMES.get(self.opcode, f"OPCODE{self.opcode}")


class _Malformed(Exception):
    """内部用: このレコード(または名前)を読めない。parse_dns が捕まえて、issues に記録して打ち切る。"""


def parse_dns(data: bytes, *, max_bytes: int = 65535) -> DnsMessage:
    """DNS メッセージを解析する。12 バイト未満だけ DnsError。それ以外の問題は issues に記録して、読めた分を返す。"""
    if len(data) < HEADER_BYTES:
        raise DnsError(f"DNS ヘッダに満たない長さです({len(data)} バイト)")
    data = data[:max_bytes]
    ident, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:HEADER_BYTES])
    issues: list[str] = []
    pos = HEADER_BYTES
    sections: list[list[object]] = [[], [], [], []]
    counts = (qd, an, ns, ar)
    complete = True
    parsed = 0

    for index, count in enumerate(counts):
        minimum = MIN_QUESTION_BYTES if index == 0 else MIN_RECORD_BYTES
        if count * minimum > len(data) - pos and complete:
            issues.append(f"{_SECTION_NAMES[index]}の件数({count})が、残りのバイト数に収まりません")
            count = (len(data) - pos) // minimum  # 実際に読めうる件数に抑える(巨大な申告で CPU を食わせない)
            complete = False
        for _ in range(count):
            if parsed >= MAX_ITEMS_PER_MESSAGE:
                issues.append(f"件数が多いため、{MAX_ITEMS_PER_MESSAGE} 件で読むのをやめました")
                complete = False
                break
            parsed += 1
            try:
                item, pos = _question(data, pos) if index == 0 else _record(data, pos)
            except _Malformed as exc:
                issues.append(f"{_SECTION_NAMES[index]}を読めません: {exc}")
                complete = False
                break
            sections[index].append(item)
        if not complete:
            break
    if complete and pos < len(data):
        issues.append(f"メッセージの末尾に {len(data) - pos} バイトの余りがあります")

    additional: tuple[DnsRecord, ...] = tuple(sections[3])  # type: ignore[arg-type]
    rcode = flags & 0xF
    udp_size = None
    do_bit = False
    for record in additional:
        if record.rtype == 41:  # OPT(EDNS0): class=UDP サイズ、ttl の上位 8 ビット=拡張 rcode、次の 8 ビット=バージョン、DO=0x8000
            udp_size = record.rclass
            rcode |= (record.ttl >> 24) << 4
            do_bit = bool(record.ttl & 0x8000)
    return DnsMessage(
        id=ident, is_response=bool(flags & 0x8000), opcode=(flags >> 11) & 0xF, authoritative=bool(flags & 0x400),
        truncated=bool(flags & 0x200), recursion_desired=bool(flags & 0x100), recursion_available=bool(flags & 0x80),
        authentic_data=bool(flags & 0x20), checking_disabled=bool(flags & 0x10), rcode=rcode,
        questions=tuple(sections[0]),  # type: ignore[arg-type]
        answers=tuple(sections[1]),  # type: ignore[arg-type]
        authority=tuple(sections[2]),  # type: ignore[arg-type]
        additional=additional, edns_udp_size=udp_size, dnssec_ok=do_bit, complete=complete, issues=tuple(issues))


_SECTION_NAMES = ("Question", "Answer", "Authority", "Additional")


def _question(data: bytes, pos: int) -> tuple[DnsQuestion, int]:
    name, pos = read_name(data, pos)
    if pos + 4 > len(data):
        raise _Malformed("type/class が途中で切れています")
    qtype, qclass = struct.unpack_from("!HH", data, pos)
    return DnsQuestion(name, qtype, qclass), pos + 4


def _record(data: bytes, pos: int) -> tuple[DnsRecord, int]:
    name, pos = read_name(data, pos)
    if pos + 10 > len(data):
        raise _Malformed("レコードのヘッダが途中で切れています")
    rtype, rclass, ttl, rdlen = struct.unpack_from("!HHIH", data, pos)
    pos += 10
    if pos + rdlen > len(data):
        raise _Malformed(f"RDATA({rdlen} バイト)が途中で切れています")
    rdata = data[pos:pos + rdlen]
    return DnsRecord(name, rtype, rclass, ttl, rdata, _rdata_value(data, pos, rtype, rdata)), pos + rdlen


def _rdata_value(data: bytes, pos: int, rtype: int, rdata: bytes) -> str | tuple[str, ...] | None:
    """型ごとの RDATA を、読めるものだけ文字列にする。読めなければ None(rdata は生のまま残る)。"""
    try:
        if rtype == 1 and len(rdata) == 4:
            return str(ipaddress.IPv4Address(rdata))
        if rtype == 28 and len(rdata) == 16:
            return str(ipaddress.IPv6Address(rdata))
        if rtype in (2, 5, 12):  # NS, CNAME, PTR(名前は、メッセージ全体の中の圧縮ポインタを辿れる)
            return _name_within(data, pos, len(rdata))
        if rtype == 15 and len(rdata) >= 3:  # MX: 優先度 + 名前
            return (str(int.from_bytes(rdata[:2], "big")), _name_within(data, pos + 2, len(rdata) - 2))
        if rtype == 33 and len(rdata) >= 7:  # SRV: priority weight port + 名前
            prio, weight, port = struct.unpack("!HHH", rdata[:6])
            return (str(prio), str(weight), str(port), _name_within(data, pos + 6, len(rdata) - 6))
        if rtype == 6:  # SOA: mname rname serial refresh retry expire minimum
            mname, p = read_name(data, pos)
            rname, p = read_name(data, p)
            if p + 20 > pos + len(rdata):
                return None
            return (mname, rname, *(str(v) for v in struct.unpack_from("!IIIII", data, p)))
        if rtype == 16:  # TXT: 長さ付き文字列の並び
            parts, i = [], 0
            while i < len(rdata):
                length = rdata[i]
                if i + 1 + length > len(rdata):
                    return None
                parts.append(_escape_bytes(rdata[i + 1:i + 1 + length]))
                i += 1 + length
            return tuple(parts)
    except (_Malformed, ValueError):
        return None
    return None


def _name_within(data: bytes, pos: int, rdlength: int) -> str:
    name, end = read_name(data, pos)
    if end > pos + rdlength:
        raise _Malformed("名前が RDATA の範囲を超えています")
    return name


def read_name(data: bytes, pos: int) -> tuple[str, int]:
    """pos から名前を読み、(presentation 形式の文字列, 名前の直後の位置)を返す。圧縮ポインタを辿る。

    戻り値の位置は「最初のポインタの直後」(ポインタの先は読み進めた位置に含めない)。
    """
    labels: list[str] = []
    total = 0  # ワイヤ上の名前の長さ(ラベルの長さバイト + ラベル + 最後のゼロ)の累計
    jumps = 0
    end = -1  # 最初のポインタに出会った時の、元の列での続きの位置
    cursor = pos
    seen_lowest = pos  # 辿る先は、これまでに見たどの位置よりも前でなければならない(ループ防止)
    while True:
        if cursor >= len(data):
            raise _Malformed("名前が途中で切れています")
        length = data[cursor]
        kind = length & 0xC0
        if kind == 0xC0:  # 圧縮ポインタ
            if cursor + 1 >= len(data):
                raise _Malformed("圧縮ポインタが途中で切れています")
            target = ((length & 0x3F) << 8) | data[cursor + 1]
            if end < 0:
                end = cursor + 2
            jumps += 1
            if jumps > MAX_POINTER_JUMPS:
                raise _Malformed("圧縮ポインタの連鎖が長すぎます")
            if target >= seen_lowest:
                raise _Malformed("圧縮ポインタが前方または自分自身を指しています")
            seen_lowest = target
            cursor = target
            continue
        if kind != 0:  # 0x40 / 0x80: 予約済み(拡張ラベル型)
            raise _Malformed("予約済みのラベル種別です")
        if length == 0:  # 名前の終端
            total += 1
            if total > MAX_NAME_BYTES:
                raise _Malformed("名前が 255 バイトを超えています")
            return (".".join(labels) if labels else "."), (end if end >= 0 else cursor + 1)
        if length > MAX_LABEL_BYTES:  # kind == 0 なので到達しないが、上限を明示しておく
            raise _Malformed("ラベルが 63 バイトを超えています")
        if cursor + 1 + length > len(data):
            raise _Malformed("ラベルが途中で切れています")
        total += 1 + length
        if total > MAX_NAME_BYTES:
            raise _Malformed("名前が 255 バイトを超えています")
        labels.append(_escape_label(data[cursor + 1:cursor + 1 + length]))
        cursor += 1 + length


def _escape_label(raw: bytes) -> str:
    """RFC 4343 / 1035 の presentation 形式: 印字可能な ASCII はそのまま('.' と '\\' は \\ 付き)、他は \\DDD。"""
    out = []
    for b in raw:
        if b in (0x2E, 0x5C):
            out.append("\\" + chr(b))
        elif 0x21 <= b <= 0x7E:
            out.append(chr(b))
        else:
            out.append(f"\\{b:03d}")
    return "".join(out)


def _escape_bytes(raw: bytes) -> str:
    """TXT の文字列用: 印字可能な ASCII(空白を含む)はそのまま、'\\' と '"' はエスケープ、他は \\DDD。"""
    out = []
    for b in raw:
        if b in (0x5C, 0x22):
            out.append("\\" + chr(b))
        elif 0x20 <= b <= 0x7E:
            out.append(chr(b))
        else:
            out.append(f"\\{b:03d}")
    return "".join(out)
