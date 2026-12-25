"""読み取り専用の API(REST + WebSocket)。標準ライブラリだけ。core 以外には依存しない(組み立ては service が行う)。

設計と防御は docs/api.md、サーバの防御の要点は server.py の先頭。
"""

from netsentinel.api.auth import TokenAuth, new_token, write_token_file
from netsentinel.api.hub import SnapshotHub
from netsentinel.api.routes import Analysis, ApiContext
from netsentinel.api.server import ApiServer

__all__ = ["Analysis", "ApiContext", "ApiServer", "SnapshotHub", "TokenAuth", "new_token", "write_token_file"]
