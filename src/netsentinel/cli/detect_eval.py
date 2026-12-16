"""`netsentinel detect eval`: 検知の評価。ラベル付きの pcap の一覧(期待するアラートつき)を流し、検知器ごとの検出・見逃し・誤検知を出す。

評価の一覧(JSON)。ファイル名は、この JSON があるディレクトリからの相対:

    {"cases": [
        {"name": "攻撃の 1 日", "file": "attack.pcapng", "expect": ["port_scan/vertical", "dns/odd_names"]},
        {"name": "ふつうの 1 日", "file": "calm.pcapng", "expect": []}
    ]}

  expect: そのファイルで出るべきアラートの「検知器/種類」。空 = 何も出てはいけない(正常な通信)。
  検出 = 期待して出た / 見逃し = 期待したのに出なかった / 誤検知 = 期待していないのに出た。
  検知器/種類 ごとに、適合率 = 検出 / (検出 + 誤検知)、再現率 = 検出 / (検出 + 見逃し)(分母が 0 なら出さない)。
検知の変更の前後でこの表を比べると、精度が上がったか・誤検知が増えていないかを、数字で確かめられる。
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from collections.abc import Mapping
from pathlib import Path

from netsentinel.cli.detect import replay
from netsentinel.core.errors import ConfigError

MAX_CASES = 1000
MAX_MANIFEST_BYTES = 1_000_000


def load_cases(path: Path) -> list[tuple[str, Path, list[str]]]:
    """評価の一覧を読んで検査する。形が違えば ConfigError(何が悪いかを書く)。"""
    try:
        if path.stat().st_size > MAX_MANIFEST_BYTES:
            raise ConfigError(f"評価の一覧が大きすぎます(上限 {MAX_MANIFEST_BYTES} バイト): {path}")
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"評価の一覧を読めません: {path}({exc.strerror})") from exc
    except ValueError as exc:
        raise ConfigError(f"評価の一覧が JSON として読めません: {path}({exc})") from exc
    cases = raw.get("cases") if isinstance(raw, dict) else None
    if not isinstance(cases, list) or not cases:
        raise ConfigError('評価の一覧は {"cases": [ ... ]}(1 件以上)の形にしてください')
    if len(cases) > MAX_CASES:
        raise ConfigError(f"ケースが多すぎます(上限 {MAX_CASES})")
    out: list[tuple[str, Path, list[str]]] = []
    for i, c in enumerate(cases, 1):
        if not isinstance(c, dict) or set(c) - {"name", "file", "expect"} or not isinstance(c.get("file"), str) or not c["file"]:
            raise ConfigError(f'{i} 番目のケースは {{"name": ..., "file": "x.pcap", "expect": ["検知器/種類", ...]}} の形にしてください')
        expect = c.get("expect", [])
        if not isinstance(expect, list) or not all(isinstance(e, str) and e.count("/") == 1 and all(e.split("/")) for e in expect):
            raise ConfigError(f'{i} 番目のケースの expect は "検知器/種類" の文字列のリストにしてください')
        name = c.get("name", c["file"])
        if not isinstance(name, str):
            raise ConfigError(f"{i} 番目のケースの name は文字列にしてください")
        out.append((name, path.parent / c["file"], list(dict.fromkeys(expect))))
    return out


def evaluate(cases: list[tuple[str, Path, list[str]]], cfg_path: Path | None, env: Mapping[str, str], snaplen: int | None = None) -> dict:
    """全ケースを流して、ケースごとの結果と、検知器/種類ごとの集計を返す(JSON にできる形)。"""
    per_case: list[dict] = []
    totals: dict[str, dict[str, int]] = defaultdict(lambda: {"detected": 0, "missed": 0, "false_positive": 0})
    for name, file, expect in cases:
        if not file.is_file():
            raise ConfigError(f"pcap が見つかりません: {file}")
        alerts, monitor = replay(file, cfg_path, dict(env), snaplen)
        seen = list(dict.fromkeys(f"{a.detector}/{a.kind}" for a in alerts))
        detected = [e for e in expect if e in seen]
        missed = [e for e in expect if e not in seen]
        false_pos = [s for s in seen if s not in expect]
        for k in detected:
            totals[k]["detected"] += 1
        for k in missed:
            totals[k]["missed"] += 1
        for k in false_pos:
            totals[k]["false_positive"] += 1
        blind = sum(monitor.detect.stats().blind.values()) if monitor.detect is not None else 0  # type: ignore[union-attr]
        per_case.append({"name": name, "file": str(file), "expected": expect, "detected": detected, "missed": missed,
                         "false_positive": false_pos, "alerts": len(alerts), "blind_inputs": blind})
    kinds = {}
    for k in sorted(totals):
        t = totals[k]
        tp, fn, fp = t["detected"], t["missed"], t["false_positive"]
        kinds[k] = {**t, "precision": tp / (tp + fp) if tp + fp else None, "recall": tp / (tp + fn) if tp + fn else None}
    return {"snaplen": snaplen, "cases": per_case, "kinds": kinds,
            "detected": sum(t["detected"] for t in totals.values()), "missed": sum(t["missed"] for t in totals.values()),
            "false_positive": sum(t["false_positive"] for t in totals.values()),
            "blind_inputs": sum(c["blind_inputs"] for c in per_case)}


def _pct(v: float | None) -> str:
    return "-" if v is None else f"{v:.0%}"


def render(result: dict, out) -> None:
    from netsentinel.cli.live_render import safe_text  # noqa: PLC0415

    print(f"評価({'snaplen ' + str(result['snaplen']) if result['snaplen'] else '切り詰めなし'}): ケース {len(result['cases'])} 件", file=out)
    for c in result["cases"]:
        mark = "OK  " if not c["missed"] and not c["false_positive"] else "NG  "
        detail = []
        if c["missed"]:
            detail.append("見逃し: " + ", ".join(c["missed"]))
        if c["false_positive"]:
            detail.append("誤検知: " + ", ".join(c["false_positive"]))
        if c["blind_inputs"]:
            detail.append(f"切れて読めなかった入力 {c['blind_inputs']} 件")
        print(f"  {mark}{safe_text(c['name'], 60)}(アラート {c['alerts']} 件)" + ("  " + " / ".join(detail) if detail else ""), file=out)
    if result["kinds"]:
        print(f"\n{'検知器/種類':<28}{'検出':>5}{'見逃し':>6}{'誤検知':>6}{'適合率':>7}{'再現率':>7}", file=out)
        for k, t in result["kinds"].items():
            print(f"{safe_text(k, 28):<28}{t['detected']:>5}{t['missed']:>6}{t['false_positive']:>6}{_pct(t['precision']):>7}{_pct(t['recall']):>7}", file=out)
    print(f"\n合計: 検出 {result['detected']} / 見逃し {result['missed']} / 誤検知 {result['false_positive']}", file=out)


def run_eval(cases_path: Path, cfg_path: Path | None, env: Mapping[str, str], *, snaplen: int | None = None, as_json: bool = False,
             strict: bool = False, out=None) -> int:
    out = out if out is not None else sys.stdout
    if not cases_path.is_file():
        print(f"エラー: 評価の一覧が見つかりません: {cases_path}", file=sys.stderr)
        return 2
    result = evaluate(load_cases(cases_path), cfg_path, env, snaplen)
    if as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2), file=out)
    else:
        render(result, out)
    return 1 if strict and (result["missed"] or result["false_positive"]) else 0
