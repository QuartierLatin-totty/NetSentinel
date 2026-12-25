"""TLS の ClientHello の解析(Step 19)。TCP のペイロード(の先頭から)を読んで、ClientHello の項目を取り出す。

入力は「TLS のバイト列の先頭から」で、1 パケットに収まっていても、TCP の分割を先頭から並べ直したものでもよい
(並べ直しは tls_stream.py の仕事。この中は、ネットワークも時計も状態も持たない純粋な関数で、あとで Rust に置き換えやすい)。

読むのは ClientHello だけ(ServerHello・証明書・暗号化されたあとのデータは読まない)。取り出す項目は JA4(Step 20)と、
「どこへ・何で」つなごうとしているか(SNI・ALPN・版)の判断に必要なものだけ:
  レコード版・legacy_version・暗号スイート・拡張の番号の並び・SNI・ALPN・supported_versions・supported_groups・
  signature_algorithms・ECH(0xfe0d)の有無。

攻撃者が作れる入力なので:
  * **長さは全部検査**する(レコード・ハンドシェイク・暗号スイート・圧縮・拡張・拡張の中の一覧)。合わなければ TlsError。
  * 足りないだけなら TlsIncomplete(needed つき)。大きすぎる(MAX_HELLO_BYTES 超)なら TlsTooLarge。
  * 拡張 1 つの中身が壊れているときは、その拡張だけ読み飛ばして `issues` に理由を残す(ほかの項目は使える)。
  * 文字列(SNI・ALPN)は、印字できる ASCII だけをそのまま、他は `\\DDD` にして、長さを制限する(画面・DB・ログに出しても安全)。
  * 読む量・作る物は、入力の長さ(MAX_HELLO_BYTES = 8 KiB)で上限が決まる。
"""

from __future__ import annotations

import struct

from netsentinel.core.errors import TlsError, TlsIncomplete, TlsTooLarge
from netsentinel.core.models.tls_event import ClientHello

__all__ = ["MAX_HELLO_BYTES", "ClientHello", "escape_bytes", "looks_like_client_hello", "parse_client_hello"]

MAX_HELLO_BYTES = 8192  # ClientHello 全体(レコードのヘッダを含む)の上限。実際の ClientHello は 0.5〜2.5 KiB 程度(ポスト量子の鍵共有で約 1.7 KiB)
MAX_RECORDS = 8  # 1 つのハンドシェイクを、いくつのレコードにまたがって読むか(ほぼ必ず 1)
MAX_SNI_BYTES = 255  # ホスト名の上限(RFC 1035: 253)
MAX_ALPN = 16  # 読む ALPN の数
SIGNATURE_LEN = 6  # looks_like_client_hello が見るバイト数

EXT_SERVER_NAME = 0
EXT_SUPPORTED_GROUPS = 10
EXT_SIGNATURE_ALGORITHMS = 13
EXT_ALPN = 16
EXT_SUPPORTED_VERSIONS = 43
EXT_ECH = 0xFE0D

_HELLO_MIN = 2 + 32 + 1  # legacy_version + random + session_id の長さ


def looks_like_client_hello(data: bytes, off: int = 0) -> bool:
    """データの先頭(off)が ClientHello のレコード + ハンドシェイクの先頭らしいか(6 バイトだけ見る安い判定。TCP のパケットごとに使う)。
    22(handshake) 3 0〜4(版) 長さ 2 バイト 1(ClientHello)。"""
    try:
        return data[off] == 0x16 and data[off + 1] == 3 and data[off + 2] <= 4 and data[off + 5] == 1
    except IndexError:
        return False


def parse_client_hello(data: bytes) -> ClientHello:
    """TLS のバイト列の先頭から ClientHello を読む。読めなければ TlsError(足りないだけなら TlsIncomplete、大きすぎれば TlsTooLarge)。
    **TlsError 以外の例外は出さない**(壊れた入力が、解析全体を止めないため)。"""
    try:
        return _parse(data)
    except TlsError:
        raise
    except (IndexError, struct.error, ValueError, UnicodeError) as exc:  # 検査の漏れがあっても、攻撃者に例外を出させない(試験では、これに来ないことを確かめる)
        raise TlsError(f"解析中の想定外のエラー: {type(exc).__name__}") from exc


def _parse(data: bytes) -> ClientHello:
    n = len(data)
    if n >= 1 and data[0] != 0x16:
        raise TlsError("TLS のハンドシェイクのレコードではありません")
    if n >= 2 and data[1] != 3:
        raise TlsError("TLS の版が読めません")
    if n >= 3 and data[2] > 4:
        raise TlsError("TLS の版が読めません")
    pos = 0
    hs = b""
    hs_len = -1  # ハンドシェイクのヘッダ(4 バイト)が読めるまで未定
    record_version = 0
    records = 0
    while True:
        if n - pos < 5:
            raise TlsIncomplete("レコードのヘッダが足りません", max(pos + 5, 9 if pos == 0 else 0))
        if data[pos] != 0x16 or data[pos + 1] != 3 or data[pos + 2] > 4:
            raise TlsError("ハンドシェイクのレコードが続いていません")
        rlen = (data[pos + 3] << 8) | data[pos + 4]
        if rlen == 0 or rlen > 16384:
            raise TlsError(f"レコードの長さが不正です({rlen})")
        if records == 0:
            record_version = (data[pos + 1] << 8) | data[pos + 2]
        start = pos + 5
        take = min(rlen, n - start)
        hs = data[start:start + take] if records == 0 else hs + data[start:start + take]
        if hs_len < 0 and len(hs) >= 4:
            if hs[0] != 1:
                raise TlsError("ClientHello ではありません")
            hs_len = (hs[1] << 16) | (hs[2] << 8) | hs[3]
            if hs_len + 4 + 5 > MAX_HELLO_BYTES:
                raise TlsTooLarge(f"ClientHello が大きすぎます({hs_len + 4} バイト)")
            if hs_len < _HELLO_MIN:
                raise TlsError("ClientHello が短すぎます")
        if hs_len >= 0 and len(hs) >= hs_len + 4:
            wire = start + take
            break
        if take < rlen:  # このレコードの続きが、まだ来ていない
            raise TlsIncomplete("レコードの続きが足りません", start + rlen)
        pos = start + rlen
        records += 1
        if records >= MAX_RECORDS:
            raise TlsError("ハンドシェイクが多すぎるレコードに分かれています")
    return _parse_body(hs[4:4 + hs_len], record_version, wire, trailing=len(hs) > hs_len + 4)


def _parse_body(b: bytes, record_version: int, wire_len: int, *, trailing: bool) -> ClientHello:
    n = len(b)
    version = (b[0] << 8) | b[1]
    sid = b[34]
    if sid > 32:
        raise TlsError(f"session_id が長すぎます({sid})")
    p = 35 + sid
    if p + 2 > n:
        raise TlsError("暗号スイートの長さが読めません")
    cl = (b[p] << 8) | b[p + 1]
    p += 2
    if cl < 2 or cl & 1 or p + cl > n:
        raise TlsError(f"暗号スイートの長さが不正です({cl})")
    ciphers = struct.unpack_from(f">{cl >> 1}H", b, p)
    p += cl
    if p >= n:
        raise TlsError("圧縮方式が読めません")
    cm = b[p]
    p += 1
    if cm == 0 or p + cm > n:
        raise TlsError(f"圧縮方式の長さが不正です({cm})")
    p += cm
    issues: list[str] = []
    if trailing:
        issues.append("ClientHello のあとに余分なバイトがあります")
    exts: list[int] = []
    sni = ""
    alpn: tuple[str, ...] = ()
    alpn_first = b""
    versions: tuple[int, ...] = ()
    groups: tuple[int, ...] = ()
    sigs: tuple[int, ...] = ()
    ech = False
    if p < n:  # 拡張は無いこともある(古い TLS)
        if p + 2 > n:
            raise TlsError("拡張の長さが読めません")
        el = (b[p] << 8) | b[p + 1]
        p += 2
        if p + el > n:
            raise TlsError(f"拡張の長さが不正です({el})")
        if p + el < n:
            issues.append("拡張のあとに余分なバイトがあります")
        end = p + el
        while p < end:
            if end - p < 4:
                raise TlsError("拡張のヘッダが足りません")
            et = (b[p] << 8) | b[p + 1]
            ln = (b[p + 2] << 8) | b[p + 3]
            p += 4
            if p + ln > end:
                raise TlsError(f"拡張 {et} の長さが不正です({ln})")
            exts.append(et)
            ed = b[p:p + ln]
            p += ln
            try:
                if et == EXT_SERVER_NAME:
                    if not sni:
                        sni = _read_sni(ed, issues)
                elif et == EXT_ALPN:
                    alpn, alpn_first = _read_alpn(ed, issues)
                elif et == EXT_SUPPORTED_VERSIONS:
                    versions = _read_u16_list(ed, 1, "supported_versions")
                elif et == EXT_SUPPORTED_GROUPS:
                    groups = _read_u16_list(ed, 2, "supported_groups")
                elif et == EXT_SIGNATURE_ALGORITHMS:
                    sigs = _read_u16_list(ed, 2, "signature_algorithms")
                elif et == EXT_ECH:
                    ech = True
            except _BadExtension as exc:
                issues.append(f"拡張 {et}: {exc}")
    return ClientHello(record_version, version, sid, ciphers, tuple(exts), sni, alpn, versions, groups, sigs, ech, wire_len, tuple(issues), alpn_first)


class _BadExtension(Exception):
    """拡張 1 つの中身の不備(その拡張だけ読み飛ばす)。外には出さない。"""


def _read_u16_list(ed: bytes, len_bytes: int, name: str) -> tuple[int, ...]:
    """「長さ(1 か 2 バイト) + 2 バイトの値の並び」の形の拡張(supported_versions は 1 バイト、groups・署名方式は 2 バイト)。"""
    if len(ed) < len_bytes:
        raise _BadExtension(f"{name} が短すぎます")
    ln = ed[0] if len_bytes == 1 else (ed[0] << 8) | ed[1]
    if ln & 1 or ln + len_bytes != len(ed):
        raise _BadExtension(f"{name} の長さが合いません")
    return struct.unpack_from(f">{ln >> 1}H", ed, len_bytes)


def _read_sni(ed: bytes, issues: list[str]) -> str:
    if len(ed) < 2:
        raise _BadExtension("server_name が短すぎます")
    ll = (ed[0] << 8) | ed[1]
    if ll + 2 != len(ed):
        raise _BadExtension("server_name の長さが合いません")
    p, end = 2, 2 + ll
    while p + 3 <= end:
        kind = ed[p]
        ln = (ed[p + 1] << 8) | ed[p + 2]
        p += 3
        if p + ln > end:
            raise _BadExtension("server_name の名前の長さが合いません")
        if kind == 0:
            raw = ed[p:p + ln]
            if ln > MAX_SNI_BYTES:
                issues.append(f"SNI が {MAX_SNI_BYTES} バイトを超えています({ln} バイト。先頭だけ残しました)")
                raw = raw[:MAX_SNI_BYTES]
            return escape_bytes(raw)
        p += ln
    return ""


def _read_alpn(ed: bytes, issues: list[str]) -> tuple[tuple[str, ...], bytes]:
    if len(ed) < 2:
        raise _BadExtension("ALPN が短すぎます")
    ll = (ed[0] << 8) | ed[1]
    if ll + 2 != len(ed):
        raise _BadExtension("ALPN の長さが合いません")
    out: list[str] = []
    first = b""
    p, end = 2, 2 + ll
    while p < end:
        ln = ed[p]
        p += 1
        if ln == 0 or p + ln > end:
            raise _BadExtension("ALPN のプロトコル名の長さが合いません")
        if len(out) >= MAX_ALPN:
            issues.append(f"ALPN が {MAX_ALPN} 個を超えています(先頭だけ残しました)")
            break
        if not out:
            first = ed[p:p + ln]
        out.append(escape_bytes(ed[p:p + ln]))
        p += ln
    return tuple(out), first


def escape_bytes(raw: bytes) -> str:
    """攻撃者が決めるバイト列を、安全に表示できる文字列にする: 印字できる ASCII(空白と '\\' を除く)はそのまま、他は \\DDD。"""
    if raw.isascii():
        s = raw.decode("ascii")
        if s.isprintable() and " " not in s and "\\" not in s:
            return s
    return "".join(chr(b) if 0x21 <= b <= 0x7E and b != 0x5C else f"\\{b:03d}" for b in raw)
