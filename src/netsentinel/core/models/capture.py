"""キャプチャエンジンの統計。"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class CaptureStats:
    """エンジンを open してからの累積値。

    frames_delivered : recv() が呼び出し側に返したフレーム数。
    kernel_seen      : カーネルがこのソケットに渡そうとしたフレーム数(kernel_drops を含む)。
    kernel_drops     : ソケットの受信バッファが溢れて、カーネルが捨てたフレーム数。
                       増えていたら「取りこぼしが起きている」ということ。
    """

    frames_delivered: int = 0
    kernel_seen: int = 0
    kernel_drops: int = 0


@dataclass(frozen=True, slots=True)
class FrameSourceStats:
    """FrameSource(core 側のフレーム入口)の累積統計。

    取りこぼしは3か所で数える(設計 v0.2 の 2.3)。ここにあるのは agent が報告した ①② と、
    core が batch_seq の飛びから検知した分。③ core 内キューの溢れは、そのキューの持ち主が数える。

    kernel_drops : ① カーネルが捨てたフレーム数(agent が報告する最新の累積値)。
    agent_drops  : ② agent が捨てたフレーム数(キュー溢れ + 送信できなかったバッチ分。同上)。
    lost_batches : batch_seq の飛びから推定した、届かなかったバッチ数。
    seq_resets   : batch_seq が逆戻りした回数(agent の再起動など。通常 0)。
    """

    batches: int = 0
    frames: int = 0
    kernel_drops: int = 0
    agent_drops: int = 0
    lost_batches: int = 0
    seq_resets: int = 0
    reconnects: int = 0  # agent と切れて、つなぎ直した回数(切れている間に通ったフレームは数えようがない = 見えていない区間)
    connected: bool = True  # いま agent とつながっているか(False = 再接続を待っている)

    @property
    def total_drops(self) -> int:
        return self.kernel_drops + self.agent_drops
