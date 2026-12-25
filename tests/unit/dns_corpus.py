"""DNS 検知のテスト用の名前の集まり。実在しそうな正規の名前(ブランド・サービス・日本語ローマ字・複合語・ホスト名)と、合成した DGA / トンネルの名前。"""

from __future__ import annotations

import random
import string

# 登録ドメインの第 1 ラベル(正規): ブランド名・サービス名・複合語・ローマ字の日本語・長めのもの
NORMAL_SLDS = """
google facebook youtube amazon wikipedia twitter instagram linkedin microsoft apple netflix yahoo reddit github stackoverflow cloudflare
mozilla ubuntu debian archlinux python rust golang nodejs kubernetes docker terraform hashicorp elastic mongodb postgresql mysql redis
salesforce atlassian slack zoom dropbox spotify twitch discord telegram whatsapp signal paypal stripe shopify wordpress medium substack
nytimes bbc cnn reuters bloomberg economist guardian washingtonpost forbes techcrunch theverge wired arstechnica engadget gizmodo
rakuten mercari yahoo-japan nikkei asahi mainichi yomiuri nhk toyota honda nissan sony panasonic hitachi toshiba fujitsu mitsubishi
softbank docomo kddi ntt sakura sakuraweb lolipop xserver conoha kagoya muumuu onamae gmo cybozu freee moneyforward sansan
microsoftonline officeapps windowsupdate bing msedge azureedge visualstudio onedrive sharepoint outlook hotmail
googleapis gstatic googletagmanager doubleclick googlesyndication googleadservices
christmasgifts weatherchannel backpackingtrips strengthtraining newsstandmagazine screenshotsupload printershopping
tripadvisor booking expedia airbnb skyscanner kayak hotels agoda trivago
openstreetmap archive internetarchive wikimedia wikipedia mediawiki sourceforge gitlab bitbucket npmjs pypi crates rubygems
anthropic openai huggingface kaggle jupyter pytorch tensorflow numpy pandas scipy matplotlib
nationalgeographic smithsonianmag sciencemag nature springer elsevier wiley sciencedirect researchgate
tokyoelectricpower kansaielectric japanpost sagawa yamato seveneleven familymart lawson aeon muji uniqlo nitori
accenture deloitte mckinsey pwc kpmg ibm oracle sap vmware redhat suse canonical
fastly akamai cloudflarestream jsdelivr unpkg cdnjs bootstrapcdn fontawesome typekit
""".split()

# サブドメイン部分(正規): 普通のホスト名・サービス名
NORMAL_SUBS = """
www mail smtp imap pop api cdn static assets img images media video download update updates telemetry ocsp crl time ntp ftp vpn gateway
login auth accounts sso id idp portal intranet wiki docs help support status blog news shop store pay checkout app apps m mobile web
dev staging test beta stage prod origin edge proxy cache dl files share drive sync backup git ci build registry mirror repo
s3 s3-us-west-2 ec2-1-2-3-4 us-east-1 ap-northeast-1 eu-west-2 east west north south tokyo osaka frankfurt
fonts ajax cdnjs analytics metrics logs events push notify gcm fcm apns safebrowsing clients1 clients2 clients4 www-google
mt0 mt1 r1---sn-abc123 i1 i2 pixel track ads
""".split()

TLDS = ("com", "net", "org", "jp", "io", "co.jp", "dev", "info")


def dga_random_letters(rnd: random.Random, n: int = 6) -> list[str]:
    """文字をでたらめに並べた DGA(長さ 10〜18)。"""
    return ["".join(rnd.choice(string.ascii_lowercase) for _ in range(rnd.randint(10, 18))) + "." + rnd.choice(("com", "net", "org", "info", "biz"))
            for _ in range(n)]


def dga_alnum(rnd: random.Random, n: int = 6) -> list[str]:
    """英数字を混ぜた DGA(長さ 12〜20)。"""
    return ["".join(rnd.choice(string.ascii_lowercase + string.digits) for _ in range(rnd.randint(12, 20))) + "." + rnd.choice(("com", "net", "ru", "cc"))
            for _ in range(n)]


def dga_hex(rnd: random.Random, n: int = 6) -> list[str]:
    return ["".join(rnd.choice("0123456789abcdef") for _ in range(rnd.choice((16, 24, 32)))) + ".com" for _ in range(n)]


def dga_words(rnd: random.Random, n: int = 6) -> list[str]:
    """辞書の単語をつないだ DGA。**見抜けない**(限界として、テストで明示する)。"""
    words = ["table", "garden", "sunrise", "window", "yellow", "family", "bridge", "number", "summer", "silver", "market", "dinner"]
    return [rnd.choice(words) + rnd.choice(words) + ".com" for _ in range(n)]


def tunnel_subdomain(rnd: random.Random, labels: int = 2, size: int = 40) -> str:
    """base32 でデータを載せたサブドメイン(iodine / dnscat2 などの形)。"""
    return ".".join("".join(rnd.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(size)) for _ in range(labels))
