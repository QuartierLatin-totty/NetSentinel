"""TlsEvent: TCP の先頭の ClientHello 1 件を、1 回だけ読み解いた結果(検知・履歴・JA4 が共有する)。DnsEvent と同じ考え方。

ClientHello は、1 パケットに収まっていれば、そのパケットだけで読む(状態を持たない)。分割されているときだけ、
上限つきで先頭を並べ直す(analysis/tls_stream.py)。読めなかったときも、理由つきのイベントにする(「見えていない」を数えるため)。
アドレスは PacketSummary と同じ、パック済みバイト列。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import NamedTuple


@dataclass(frozen=True, slots=True)
class ClientHello:
    """ClientHello から取り出した項目(analysis/tls.py の parse_client_hello が作る)。"""

    record_version: int  # 最初のレコードの版(0x0301 など)
    version: int  # legacy_version(TLS 1.3 でも 0x0303)
    session_id_len: int
    ciphers: tuple[int, ...]  # 暗号スイート(GREASE を含む、届いた順)
    extensions: tuple[int, ...]  # 拡張の番号(GREASE を含む、届いた順)
    sni: str  # 最初の host_name(エスケープ済み)。無ければ ""
    alpn: tuple[str, ...]  # (エスケープ済み、届いた順)
    versions: tuple[int, ...]  # supported_versions(無ければ空)
    groups: tuple[int, ...]  # supported_groups
    sig_algs: tuple[int, ...]  # signature_algorithms(届いた順)
    ech: bool  # Encrypted Client Hello(0xfe0d)の拡張がある。true のとき、SNI は外側の名前(本当の行き先ではない)
    wire_len: int  # 読むのに使った、TLS のバイト列の長さ(レコードのヘッダを含む)
    issues: tuple[str, ...] = ()  # 拡張の中の不備など(読めた項目は使える)
    alpn_first: bytes = b""  # 最初の ALPN の生のバイト(JA4 の a 部が、エスケープ前の先頭と末尾の文字を見る。最大 255 バイト)


TLS_OK = 0  # 読めた(hello が有効)
TLS_UNDECODABLE = 1  # ClientHello のように始まっているが、読めなかった(長さが合わない、など。壊れている、または偽物)
TLS_TRUNCATED = 2  # キャプチャ(snaplen)や IP 断片で切れていて、読み切れなかった(snaplen を大きくすると読める)
TLS_TOO_LARGE = 3  # 宣言された長さが上限(8 KiB)を超えている(読まない。メモリを使わせる偽物の可能性)
TLS_INCOMPLETE = 4  # 分割された続きが、期限(5 秒)までに来なかった(取りこぼし、または偽物の SYN・先頭だけの大量送信)
TLS_DROPPED = 5  # 並べ直しの上限(同時 512 件・合計 4 MiB・順序外 4 個)のために、読むのをやめた

STATUS_NAMES = {TLS_OK: "ok", TLS_UNDECODABLE: "undecodable", TLS_TRUNCATED: "truncated", TLS_TOO_LARGE: "too_large",
                TLS_INCOMPLETE: "incomplete", TLS_DROPPED: "dropped"}


class TlsEvent(NamedTuple):
    ts_ns: int  # ClientHello の最初のパケットの時刻
    src: bytes  # クライアント
    dst: bytes  # サーバー
    sport: int
    dport: int
    status: int = TLS_OK
    hello: ClientHello | None = None  # status == TLS_OK のときだけ
    segments: int = 1  # 何個の TCP セグメントから読んだか(2 以上 = 並べ直した)
    ja4: str = ""  # JA4(Step 20。status == TLS_OK のときだけ。ClientHello が完結した時点で 1 回だけ作る)


@dataclass(slots=True)
class TlsCounters:
    """TLS の抽出の累計(画面・API・健全性用)。pending / pending_bytes だけは、いまの値。"""

    candidates: int = 0  # ClientHello の先頭らしいもの(読もうとした数)
    ok: int = 0
    reassembled: int = 0  # ok のうち、複数のセグメントから読んだもの
    undecodable: int = 0
    truncated: int = 0
    too_large: int = 0
    incomplete: int = 0
    dropped_full: int = 0  # 並べ直しの表が満杯(512 件か 4 MiB)で、始められなかった
    dropped_ooo: int = 0  # 順序外のセグメントが 4 個を超えた
    duplicates: int = 0  # 再送などで、すでにあるバイトと重なって捨てたセグメント
    pending: int = 0
    pending_bytes: int = 0

    def to_dict(self) -> dict[str, int]:
        return {n: getattr(self, n) for n in self.__slots__}

    @property
    def missed(self) -> int:
        """読み切れなかった(snaplen 以外の理由の)ClientHello の数。"""
        return self.incomplete + self.too_large + self.dropped_full + self.dropped_ooo
