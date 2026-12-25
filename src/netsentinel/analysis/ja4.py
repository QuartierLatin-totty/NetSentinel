"""JA4(Step 20): TLS クライアントの指紋。ClientHello の「選んだ暗号・拡張・版・ALPN」から作る短い文字列で、同じソフト(ブラウザ・curl・ライブラリ)は
だいたい同じ値になる。FoxIO の JA4 仕様(technical_details/JA4.md、BSD-3-Clause)の **JA4(TLS・TCP)だけ**を実装する。JA4S / JA4H / JA4X / JA4T などの JA4+ は使わない。

    JA4 = a_b_c
      a = 通信種別(t) + 版(2 文字) + SNI の有無(d/i) + 暗号の数(2 桁) + 拡張の数(2 桁) + 最初の ALPN の先頭と末尾(2 文字)
      b = 暗号スイートを 16 進 4 桁にして並べ替え、カンマでつないだ文字列の SHA-256 の先頭 12 桁
      c = 拡張(SNI と ALPN を除く)を 16 進 4 桁にして並べ替え + "_" + 署名方式(届いた順)の SHA-256 の先頭 12 桁
    GREASE(RFC 8701)の値は、どこでも無視する。空のリストのハッシュは "000000000000"。

QUIC(q)は Step 24。ここは純粋な関数(状態なし)。JA4 だけで悪性とは言えない(一般のアプリでも珍しい値が出る。偽装もできる)。
"""

from __future__ import annotations

from hashlib import sha256

from netsentinel.core.models.tls_event import ClientHello

_EMPTY = "000000000000"
_VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2",
             0xFEFF: "d1", 0xFEFD: "d2", 0xFEFC: "d3"}
_ALNUM = frozenset(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")


def is_grease(v: int) -> bool:
    """RFC 8701 の GREASE 値(0x0a0a, 0x1a1a, ..., 0xfafa)。"""
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def ja4(h: ClientHello, proto: str = "t") -> str:
    """ClientHello から JA4(a_b_c)を作る。proto: "t"(TCP の TLS)。"""
    ciphers = [c for c in h.ciphers if not is_grease(c)]
    exts = [e for e in h.extensions if not is_grease(e)]
    real_versions = [v for v in h.versions if not is_grease(v)]
    ver = _VERSIONS.get(max(real_versions) if real_versions else h.version, "00")
    a = (f"{proto}{ver}{'d' if 0 in h.extensions else 'i'}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}"
         f"{_alpn_chars(h.alpn_first)}")
    b = _hash(",".join(f"{c:04x}" for c in sorted(ciphers))) if ciphers else _EMPTY
    mid = sorted(e for e in exts if e != 0 and e != 16)
    if mid:
        text = ",".join(f"{e:04x}" for e in mid)
        sigs = [s for s in h.sig_algs if not is_grease(s)]
        if sigs:
            text += "_" + ",".join(f"{s:04x}" for s in sigs)
        c = _hash(text)
    else:
        c = _EMPTY
    return f"{a}_{b}_{c}"


def _hash(text: str) -> str:
    return sha256(text.encode("ascii")).hexdigest()[:12]


def _alpn_chars(first: bytes) -> str:
    """最初の ALPN の先頭と末尾の文字(h2 → "h2"、http/1.1 → "h1")。無い・空なら "00"。1 文字なら同じ文字を 2 回。
    先頭と末尾のどちらかが英数字でなければ、全体を 16 進にして、その先頭と末尾の 1 文字ずつ(0xAB → "ab"、0x20 0x61 → "21")。"""
    if not first:
        return "00"
    if first[0] in _ALNUM and first[-1] in _ALNUM:
        return chr(first[0]) + chr(first[-1])
    hx = first.hex()
    return hx[0] + hx[-1]
