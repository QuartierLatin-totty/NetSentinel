"""検知器の共通の形。

検知器は、パケット(`on_packets`)かフロー(`on_flow`)を見て、疑わしければ `emit(Alert)` を呼ぶ。
重複の抑制・許可リスト・保存・ログは DetectionEngine の仕事なので、検知器は「見つけたら毎回 emit する」だけでよい。

守ること:
  * **状態は必ず上限つき**にする(攻撃者は、送信元・宛先・名前を好きなだけ増やせる)。
  * 時間は、パケット・フローの時刻(ts_ns)と tick(now_ns) だけを使う(壁時計を読まない。pcap の再生でも同じ結果になる)。
  * 入力の想定外(読めないパケットなど)で例外を出さない。出しても、DetectionEngine が隔離する。
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field

from netsentinel.core.models import Alert, Confidence, DnsEvent, FlowRecord, PacketSummary, RawFrame, TlsEvent
from netsentinel.detect.aggregate import FeatureAggregator
from netsentinel.detect.history import FlowUpdate, HostHistory
from netsentinel.detect.netset import HomeNets, IpSet

Emit = Callable[[Alert], None]


def confidence_for(observed: float, threshold: float) -> Confidence:
    """確信度 = 実測値がしきい値をどれだけ超えたか。しきい値の 4 倍以上 = HIGH、2 倍以上 = MEDIUM、それ未満 = LOW。
    確率ではない。「ぎりぎり超えただけ」と「大きく超えた」を区別して、利用者が確認の順番を決められるようにする。"""
    if threshold <= 0:
        return Confidence.MEDIUM
    ratio = observed / threshold
    return Confidence.HIGH if ratio >= 4 else Confidence.MEDIUM if ratio >= 2 else Confidence.LOW


@dataclass(frozen=True, slots=True)
class DetectContext:
    home: IpSet | HomeNets  # 「内部」のアドレス
    loopback_ifindexes: frozenset[int] = field(default_factory=frozenset)  # IN 側の複製を数えない IF
    features: FeatureAggregator | None = None  # 内部ホストごとの集計(エンジンが 1 つだけ持ち、検知器は読むだけ)
    history: HostHistory | None = None  # 「初めて」の記録と 1 時間ごとの基準線(Step 18。エンジンが持ち、検知器は読むだけ)


class Detector:
    name = ""
    cooldown_s = 300.0  # 同じ (種類, 送信元, 宛先) のアラートを、この秒数のあいだ 1 回にまとめる
    key_by_dst = True  # False: 重複の判定に宛先を使わない(同じ送信元が多数の宛先に同じことをしても、1 件にまとめる)
    wants_packets = False
    wants_flows = False
    wants_events = False  # DnsEvent(エンジンが 1 回だけ解析した DNS)を受け取る
    wants_tls = False  # TlsEvent(エンジンが 1 回だけ読んだ ClientHello。読めなかった理由つきのものも来る)を受け取る(on_tls)
    wants_features = False  # 毎秒、数字が変わったホストの一覧を受け取る(on_features。集計は ctx.features)
    wants_history = False  # フローを履歴(ctx.history)に入れたあとの、そのホストのいまの 1 時間の要約を受け取る(on_history)
    blind = 0  # 切れていて読めなかった入力の累計(snaplen が小さいと増える。健全性で警告する)

    def __init__(self, emit: Emit, ctx: DetectContext) -> None:
        self._emit = emit
        self.ctx = ctx

    def on_packets(self, frames: Sequence[RawFrame], summaries: Sequence[PacketSummary]) -> None:
        pass

    def on_events(self, events: Sequence[DnsEvent]) -> None:
        pass

    def on_tls(self, events: Sequence[TlsEvent]) -> None:
        pass

    def on_features(self, features: FeatureAggregator, hosts: Collection[bytes], now_ns: int) -> None:
        """前回から数字が変わった内部ホスト(hosts)の集計を調べる。約 1 秒ごと(パケットの時刻で数える)と、終了時に呼ばれる。"""

    def on_flow(self, record: FlowRecord) -> None:
        pass

    def on_history(self, update: FlowUpdate) -> None:
        """フローを履歴に入れたあとの、内部ホストのいまの 1 時間の要約(送信バイト数・接続先の数)。フローごとに呼ばれる。"""

    def tick(self, now_ns: int) -> None:
        """時間が進んだ(壁時計の周期処理、または再生中の最新のパケット時刻)。古い状態を捨て、確定した集計を判定する。"""

    def close(self) -> None:
        """終了: まだ判定していない集計を判定する。"""

    def tracked(self) -> int:
        """いま覚えている状態の数(上限が効いているかの監視用)。"""
        return 0


NS = 1_000_000_000


class SecondClock:
    """1 秒ごとの集計を区切る。時刻はパケットの ts_ns(と tick)から。`on_close(sec)` は、その秒が終わったときに 1 回だけ呼ばれる。

    パケットの時刻が少し巻き戻っても(取り込みの順序の乱れ)、いまの秒に数える(過去の秒を開き直さない)。
    """

    def __init__(self, on_close: Callable[[int], None]) -> None:
        self.sec: int | None = None
        self._on_close = on_close

    def advance(self, ts_ns: int) -> None:
        sec = ts_ns // NS
        if self.sec is None:
            self.sec = sec
        elif sec > self.sec:
            closed, self.sec = self.sec, sec
            self._on_close(closed)

    def tick(self, now_ns: int) -> None:
        if self.sec is not None and now_ns // NS > self.sec:
            closed, self.sec = self.sec, None
            self._on_close(closed)

    def flush(self) -> None:
        if self.sec is not None:
            closed, self.sec = self.sec, None
            self._on_close(closed)
