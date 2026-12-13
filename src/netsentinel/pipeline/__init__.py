"""core 側の受信パイプライン: FrameSource から読み、FrameSink に配る。core にだけ依存する。"""

from netsentinel.pipeline.pipeline import Pipeline, PipelineStats

__all__ = ["Pipeline", "PipelineStats"]
