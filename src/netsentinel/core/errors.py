"""NetSentinel 共通の例外。各レイヤーはここの型を使い、素の OSError を上位に漏らさない。"""

from __future__ import annotations


class NetSentinelError(Exception):
    """NetSentinel が意図して送出する例外の基底クラス。"""


class FilterError(NetSentinelError):
    """フィルタ式の構文エラー、または BPF プログラムとして不正・複雑すぎる。"""


class IpcError(NetSentinelError):
    """agent との通信(接続・送受信・プロトコル違反)の失敗。"""


class AgentError(IpcError):
    """agent が要求を拒否した、または失敗を返した。

    code は ipc.control.ErrorCode の文字列(例: "not_allowed")。サーバ側が送出し、
    クライアント側でも同じ型で受け取るので、呼び出し側は code で分岐できる。
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


class ResponderError(IpcError):
    """responder(nftables を操作する特権プロセス)が、要求を拒否した / 失敗を返した。code は response.protocol.ErrorCode の文字列。

    `refused`(安全装置が止めた)や `limit`(上限)は、同じ要求を繰り返しても通らない。`backend` / `internal` は、待てば通ることがある。
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


class CaptureError(NetSentinelError):
    """キャプチャの開始・受信・停止に失敗した。"""


class CapturePermissionError(CaptureError):
    """キャプチャに必要な権限(CAP_NET_RAW)がない。"""


class PcapError(NetSentinelError):
    """pcap / pcapng ファイルの読み書きの失敗(形式の不正、未対応、書き込み先の問題)。"""


class SourceExhausted(NetSentinelError):
    """FrameSource の入力が尽きた(pcap ファイルを最後まで読んだ)。異常ではなく、正常な終了の合図。

    IPC の切断(IpcError)は「異常」、これは「予定どおりの終わり」。呼び出し側は区別して扱う。
    """


class DnsError(NetSentinelError):
    """DNS メッセージとして読めない(12 バイトのヘッダにも満たない)。それ以降の不正は例外にせず、
    DnsMessage.issues に記録して、読めたところまでを返す(攻撃者が作れる入力で、解析全体を止めないため)。"""


class TlsError(NetSentinelError):
    """TLS の ClientHello として読めない(レコード・ハンドシェイクの長さが合わない、など)。攻撃者が作れる入力なので、
    呼び出し側は必ず捕まえて「読めなかった」と数える(解析全体を止めない)。"""


class TlsIncomplete(TlsError):
    """ここまでは ClientHello として正しいが、バイト列が足りない(TCP で分割されている、またはキャプチャで切れている)。
    needed: 読み切るのに最低限必要な、先頭からのバイト数(これ以上の見積もりは、続きが来るまで分からない)。"""

    def __init__(self, message: str, needed: int) -> None:
        super().__init__(message)
        self.needed = needed


class TlsTooLarge(TlsError):
    """ClientHello として宣言された長さが、上限(8 KiB)を超えている。メモリを使わせるための偽物の可能性があるので、読まずに数える。"""


class ConfigError(NetSentinelError):
    """設定ファイルの不備(TOML の構文、未知のキー、型・範囲の誤り、安全でないファイル権限)。どのキーが悪いかをメッセージに含める。"""


class StorageError(NetSentinelError):
    """保存先(DB)の失敗: 接続できない、スキーマが新しすぎる/改ざんされている、書き込みに失敗した、など。

    retryable=True: 待てば直るかもしれない(接続断、ロック、ディスクの一時的な不足)。False: 同じ入力では何度やっても失敗する。
    """

    def __init__(self, message: str = "", *, retryable: bool = False) -> None:
        super().__init__(message)
        self.retryable = retryable


class ApiError(NetSentinelError):
    """API サーバを起動できない(ポートが使用中、など)。待てば直るかもしれないので、設定の誤り(ConfigError)とは別にする。"""
