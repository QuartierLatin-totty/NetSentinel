"""pcap / pcapng ファイルの入出力と、それを FrameSource / FrameSink として使うための部品。

core にだけ依存する(IPC も BPF も知らない)。オフライン解析や、キャプチャの保存に使う。
"""

from netsentinel.pcap.reader import PcapReader
from netsentinel.pcap.sink import PcapSink
from netsentinel.pcap.source import PcapFileSource
from netsentinel.pcap.writer import PcapNgWriter, PcapWriter, open_writer

__all__ = ["PcapReader", "PcapWriter", "PcapNgWriter", "PcapSink", "PcapFileSource", "open_writer"]
