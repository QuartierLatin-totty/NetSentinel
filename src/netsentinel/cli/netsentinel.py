"""`netsentinel` コマンド: サブコマンドを振り分ける入口。

    netsentinel live -i eth0        トラフィックをリアルタイム表示(Step 8)
    netsentinel pcap info a.pcap    pcap の記録・変換・確認(pcaptool)
    netsentinel run -c netsentinel.toml   常駐サービスとして監視(取り込み・解析・DB への保存)(Step 9)
    netsentinel config check|show|example 設定の検査・表示・例
    netsentinel db migrate|status|flows|traffic|events|purge  DB の管理と検索
    netsentinel api token [--write FILE]    API のトークンを作る(Step 10)
    netsentinel detect pcap a.pcap   pcap を流して、検知のアラートを見る・しきい値を調整する(Step 13)
    netsentinel response status|list|approve|reject|block|unblock|flush  対応(遮断)の確認・承認(Step 14)
    netsentinel suppress add|list|end  誤検知の記録と抑止(期限つき。Step 22)
    netsentinel bench                合成トラフィックで解析の速さ・メモリを測る(Step 12)
    netsentinel soak --token-file F  稼働中のサービスを長時間観測して判定する(Step 12)
"""

from __future__ import annotations

import sys

from netsentinel.cli import bench, detect, live, pcaptool, response, service_cmd, soak, suppress

_COMMANDS = {"live": live.main, "pcap": pcaptool.main, "run": service_cmd.run_main, "config": service_cmd.config_main, "db": service_cmd.db_main, "api": service_cmd.api_main, "bench": bench.main, "soak": soak.main, "detect": detect.main, "response": response.main, "suppress": suppress.main}


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print("使い方: netsentinel {live,pcap,run,config,db,api,detect,response,suppress,bench,soak} ...\n  live    トラフィックをリアルタイム表示\n  pcap    pcap の記録・変換・確認\n"
              "  run     常駐サービスとして監視(取り込み・解析・DB への保存)\n  config  設定の検査・表示・例\n  db      DB の管理と、保存したデータの検索\n  api     API のトークンを作る\n  detect  検知の確認・調整(pcap を流してアラートを見る)\n  response 対応(遮断)の確認・承認・緊急停止\n  suppress 誤検知の記録と抑止(期限つき)\n  bench   合成トラフィックで解析の速さ・メモリを測る\n  soak    稼働中のサービスを長時間観測して判定する")
        return 0 if argv else 2
    handler = _COMMANDS.get(argv[0])
    if handler is None:
        print(f"エラー: 不明なコマンド {argv[0]!r}(live / pcap / run / config / db / api / detect / response / suppress / bench / soak)", file=sys.stderr)
        return 2
    return handler(argv[1:])


if __name__ == "__main__":
    sys.exit(main())
