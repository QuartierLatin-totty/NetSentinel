"""設定のプロファイル(Step 23): 小型プロファイルは「覚えておく量」だけを小さくし、検知の中身は変えない。"""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from netsentinel.cli import service_cmd
from netsentinel.config import AppConfig, parse_config
from netsentinel.config.profiles import PROFILES, SMALL_TOML, profile_config, profile_toml

DEPLOY = Path(__file__).resolve().parents[2] / "deploy"


def _flatten(obj: object, prefix: str = "") -> dict[str, object]:
    out: dict[str, object] = {}
    for f in dataclasses.fields(obj):  # type: ignore[arg-type]
        v = getattr(obj, f.name)
        if dataclasses.is_dataclass(v):
            out.update(_flatten(v, f"{prefix}{f.name}."))
        else:
            out[f"{prefix}{f.name}"] = v
    return out


def test_default_profile_is_the_empty_configuration() -> None:
    assert profile_toml("default") == "" and profile_config("default") == AppConfig()


def test_unknown_profile_is_rejected() -> None:
    with pytest.raises(ValueError, match="不明なプロファイル"):
        profile_toml("huge")
    assert PROFILES == ("default", "small")


def test_the_small_profile_loads_and_only_ever_lowers_memory_limits() -> None:
    small, base = _flatten(profile_config("small")), _flatten(AppConfig())
    changed = {k: (base[k], small[k]) for k in base if base[k] != small[k]}
    assert changed, "小型プロファイルが既定と同じ"
    for key, (was, now) in changed.items():
        assert isinstance(was, int) and isinstance(now, int) and now < was, f"{key}: {was} → {now}(小さくする値だけを変える)"
        assert key.rsplit(".", 1)[-1].startswith(("max_", "queue_")), f"{key} は上限の値ではない"


def test_the_small_profile_never_changes_what_is_detected() -> None:
    """検知器の種類・しきい値・有効/無効は既定のまま(小型でも見える攻撃は同じ)。"""
    small, base = profile_config("small").detect, AppConfig().detect
    for f in dataclasses.fields(base):
        a, b = getattr(base, f.name), getattr(small, f.name)
        if dataclasses.is_dataclass(a):
            for g in dataclasses.fields(a):
                if not g.name.startswith(("max_", "queue_")):
                    assert getattr(a, g.name) == getattr(b, g.name), f"{f.name}.{g.name}"
        else:
            assert a == b, f.name


def test_the_shipped_small_toml_is_exactly_the_built_in_profile() -> None:
    assert (DEPLOY / "netsentinel-small.toml").read_text(encoding="utf-8") == SMALL_TOML
    assert parse_config(SMALL_TOML) == profile_config("small")


def test_config_example_prints_the_profile(capsys: pytest.CaptureFixture[str]) -> None:
    assert service_cmd.config_main(["example", "--profile", "small"]) == 0
    assert capsys.readouterr().out == SMALL_TOML
    assert service_cmd.config_main(["example"]) == 0
    assert capsys.readouterr().out.startswith("#")  # 従来どおりの、全部の値が入った注釈つきの例


def test_config_example_rejects_an_unknown_profile() -> None:
    with pytest.raises(SystemExit) as exc:
        service_cmd.config_main(["example", "--profile", "huge"])
    assert exc.value.code == 2


def test_every_value_in_the_small_profile_is_explained_on_its_line() -> None:
    for line in SMALL_TOML.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            assert "#" in line, f"説明のない行: {line!r}"
