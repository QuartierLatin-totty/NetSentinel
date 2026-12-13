"""TOML 設定の読み込みと検証。

方針(設定は「信頼する入力」だが、間違えやすく、間違いが安全に直結する):
  * 未知のキーは**エラー**(綴りの間違いで、意図した制限が黙って効かなくなるのを防ぐ)。
  * 型は厳密(`"30"` を数として受け取らない。bool は int として受け取らない)。どのキーが悪いかを `[section] key` で示す。
  * 値の範囲の検査は、各設定クラスの `__post_init__`(FlowConfig など)に任せ、そのメッセージにキーの位置を付ける。
  * 秘密(DB のパスワード)は設定ファイルに書かせない: 接続文字列は環境変数か、0600 以下のファイルから読む。
  * 設定ファイルが他人に書き換えられる状態(world-writable)なら、読まずに拒否する。
"""

from __future__ import annotations

import os
import stat
import tomllib
import types
import typing
from collections.abc import Mapping
from dataclasses import fields, is_dataclass
from pathlib import Path
from typing import Any

from netsentinel.config.schema import AppConfig
from netsentinel.core.errors import ConfigError
from netsentinel.core.redact import redact_dsn

ENV_CONFIG = "NETSENTINEL_CONFIG"
DEFAULT_PATHS = (Path("/etc/netsentinel/netsentinel.toml"),)
MAX_CONFIG_BYTES = 256 * 1024  # 設定が巨大なら、何かおかしい

# [flow] では FlowConfig の loopback_ifindexes(番号)を直接は書かせない。IF 名で書く [agent] loopback_interfaces を使う。
_HIDDEN = {"FlowConfig": {"loopback_ifindexes"}, "StatsConfig": {"loopback_ifindexes"}}


def _type_name(tp: Any) -> str:
    return getattr(tp, "__name__", str(tp))


def _convert(value: Any, tp: Any, where: str) -> Any:
    """TOML の値を、型 tp に厳密に変換する。"""
    origin = typing.get_origin(tp)
    if origin in (typing.Union, types.UnionType):
        args = [a for a in typing.get_args(tp) if a is not type(None)]
        if value is None:
            return None
        return _convert(value, args[0], where)
    if tp is bool:
        if not isinstance(value, bool):
            raise ConfigError(f"{where}: true / false で指定してください(得た値: {value!r})")
        return value
    if tp is int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigError(f"{where}: 整数で指定してください(得た値: {value!r})")
        return value
    if tp is float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ConfigError(f"{where}: 数で指定してください(得た値: {value!r})")
        return float(value)
    if tp is str:
        if not isinstance(value, str):
            raise ConfigError(f"{where}: 文字列で指定してください(得た値: {value!r})")
        return value
    if tp is Path:
        if not isinstance(value, str) or not value:
            raise ConfigError(f"{where}: パスを文字列で指定してください(得た値: {value!r})")
        return Path(value)
    if origin is tuple:
        (item_tp, *_rest) = typing.get_args(tp)
        if not isinstance(value, list):
            raise ConfigError(f"{where}: 配列で指定してください(得た値: {value!r})")
        return tuple(_convert(v, item_tp, f"{where}[{i}]") for i, v in enumerate(value))
    raise ConfigError(f"{where}: 対応していない型です({_type_name(tp)})")  # 実装側の不備(テストで検出する)


def _build(cls: type, table: Mapping[str, Any], path: str) -> Any:
    """dataclass cls を TOML のテーブルから作る。未知のキー・型の誤り・範囲の誤りは ConfigError。"""
    hints = typing.get_type_hints(cls)
    hidden = _HIDDEN.get(cls.__name__, set())
    known = {f.name: f for f in fields(cls) if f.name not in hidden}
    unknown = sorted(set(table) - set(known))
    if unknown:
        where = f"[{path}]" if path else "設定のトップレベル"
        raise ConfigError(f"{where} に未知のキーがあります: {', '.join(unknown)}"
                          f"(使えるキー: {', '.join(sorted(known))})")
    kwargs: dict[str, Any] = {}
    for name, value in table.items():
        tp = hints[name]
        sub = f"{path}.{name}" if path else name
        if is_dataclass(tp):
            if not isinstance(value, dict):
                raise ConfigError(f"[{sub}]: テーブルで指定してください")
            kwargs[name] = _build(tp, value, sub)
        else:
            kwargs[name] = _convert(value, tp, f"[{path}] {name}" if path else name)
    try:
        return cls(**kwargs)
    except ValueError as exc:
        raise ConfigError(f"[{path}] {exc}" if path else str(exc)) from exc


def parse_config(text: str, *, source: str = "<string>") -> AppConfig:
    """TOML の文字列から AppConfig を作る。"""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{source}: TOML の構文エラー: {exc}") from exc
    try:
        return _build(AppConfig, data, "")
    except ConfigError as exc:
        raise ConfigError(f"{source}: {exc}") from None


def check_file_permissions(path: Path, st: os.stat_result) -> None:
    """設定ファイルが他人に書き換えられる状態なら拒否する(中身で agent への接続先や保存先が決まる)。"""
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"{path}: 通常のファイルではありません")
    if st.st_mode & stat.S_IWOTH:
        raise ConfigError(f"{path}: 誰でも書き換えられる権限(world-writable)です。chmod o-w で直してください")
    if st.st_size > MAX_CONFIG_BYTES:
        raise ConfigError(f"{path}: 大きすぎます({st.st_size} バイト)")


def find_config_path(explicit: Path | None, env: Mapping[str, str]) -> Path | None:
    """--config > 環境変数 NETSENTINEL_CONFIG > 既定の場所(あれば)。無ければ None(= 既定値だけ)。"""
    if explicit is not None:
        return explicit
    if env.get(ENV_CONFIG):
        return Path(env[ENV_CONFIG])
    for candidate in DEFAULT_PATHS:
        if candidate.exists():
            return candidate
    return None


def load_config(path: Path | None = None, env: Mapping[str, str] | None = None) -> AppConfig:
    """設定を読む。path が None なら探す。見つからなければ既定値。明示した(または環境変数の)ファイルが無ければエラー。"""
    env = os.environ if env is None else env
    chosen = find_config_path(path, env)
    if chosen is None:
        return AppConfig()
    try:
        fd = os.open(chosen, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)  # 差し替え(シンボリックリンク)を追わない
    except FileNotFoundError:
        raise ConfigError(f"{chosen}: 設定ファイルが見つかりません") from None
    except OSError as exc:
        raise ConfigError(f"{chosen}: 開けません: {exc.strerror or exc}") from exc
    try:
        check_file_permissions(chosen, os.fstat(fd))  # 開いたものに対して検査する(検査と読み込みの間に差し替えられない)
        raw = os.read(fd, MAX_CONFIG_BYTES + 1)
    finally:
        os.close(fd)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"{chosen}: UTF-8 ではありません: {exc}") from exc
    return parse_config(text, source=str(chosen))


def _read_secret_file(where: str, path: str) -> str:
    """秘密を書いたファイルを読む(0600 以下の権限・通常のファイルだけ。シンボリックリンクは追わない)。"""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise ConfigError(f"{where} {path}: 開けません: {exc.strerror or exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError(f"{where} {path}: 通常のファイルではありません")
        if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise ConfigError(f"{where} {path}: 他のユーザーが読める権限です。chmod 600 にしてください")
        text = os.read(fd, 8192).decode("utf-8", "replace").strip()
    finally:
        os.close(fd)
    if not text:
        raise ConfigError(f"{where} {path}: 空です")
    return text


def read_secret_dsn(storage_env_name: str, dsn_file: str, env: Mapping[str, str]) -> str:
    """接続文字列(パスワードを含みうる)を、ファイル(0600 以下)または環境変数から読む。どちらも無ければ ConfigError。"""
    if dsn_file:
        return _read_secret_file("[storage] dsn_file", dsn_file)
    value = env.get(storage_env_name, "").strip()
    if not value:
        raise ConfigError(f"[storage] 接続文字列がありません: 環境変数 {storage_env_name} を設定するか、dsn_file を指定してください")
    return value


MIN_TOKEN_LEN = 32


def token_problem(token: str) -> str | None:
    """API トークンとして不適切なら、その理由(適切なら None)。"""
    if len(token) < MIN_TOKEN_LEN:
        return f"短すぎます({len(token)} 文字。{MIN_TOKEN_LEN} 文字以上が必要です)"
    if not (token.isascii() and token.isprintable()) or any(c.isspace() for c in token):
        return "空白や制御文字を含まない ASCII の文字列にしてください"
    return None


def read_api_token(token_env: str, token_file: str, env: Mapping[str, str]) -> str:
    """API のトークンを、ファイル(0600 以下)または環境変数から読む。無い・弱い場合は ConfigError(トークンの値は出さない)。"""
    if token_file:
        token = _read_secret_file("[api] token_file", token_file)
        where = f"[api] token_file {token_file}"
    else:
        token = env.get(token_env, "").strip()
        where = f"[api] 環境変数 {token_env}"
        if not token:
            raise ConfigError(f"[api] トークンがありません: 環境変数 {token_env} を設定するか、token_file を指定してください"
                              "(`netsentinel api token` で作れます)")
    problem = token_problem(token)
    if problem:
        raise ConfigError(f"{where}: トークンが{problem}。`netsentinel api token` で作り直してください")
    return token


def config_to_dict(cfg: Any) -> dict[str, Any]:
    """表示・検査用の辞書(Path は文字列、tuple はリスト、frozenset は並べ替えたリスト)。秘密は設定に無いので隠す必要がない。"""
    if is_dataclass(cfg) and not isinstance(cfg, type):
        return {f.name: config_to_dict(getattr(cfg, f.name)) for f in fields(cfg)}
    if isinstance(cfg, Path):
        return str(cfg)
    if isinstance(cfg, (tuple, list)):
        return [config_to_dict(v) for v in cfg]  # type: ignore[return-value]
    if isinstance(cfg, frozenset):
        return sorted(cfg)  # type: ignore[return-value]
    return cfg


__all__ = ["ENV_CONFIG", "check_file_permissions", "config_to_dict", "find_config_path", "load_config", "parse_config",
           "read_api_token", "read_secret_dsn", "redact_dsn", "token_problem"]
