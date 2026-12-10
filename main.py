# ==============================================================================
# 【設計仕様・不変条件・修正履歴（変更時は必ずここを参照・追記すること）】
# 1. 方式（絶対維持）: CTログ監視方式（GitHub Actions 6並列 + GAS Code_gs_fixed_latest.txt 連携）
#    - 別ルート（実績ページ監視や国税庁API等）へ勝手に切り替えないこと。
# 2. 目的: 日本のWeb制作会社が納品した「新規・リニューアル中小企業/店舗HP」のBtoBテレアポリスト抽出。
#    - 除外対象: 自作・個人サイト・既存サイト(2024年以前のブログ/実績あり)・同業他社・自治体/学校/公的機関。
# 3. 技術制約:
#    - GASロック競合回避: OPERATOR_START_OFFSET (20秒間隔), add_pending上限300件(.jp限定), リトライ15回。
#    - Code.gs 側の関数（triggerGitHubActions等）や保留キューシート構成を壊さない。
# 4. 修正履歴:
#    - v1-v2: 6並列化、CDN非.jp遮断、Tier1-4優先度制御、GASロック対策実装。
#    - v3 (今回): 24時間稼働でも制作会社案件が漏れていた3大原因を修正:
#      (a) CTログ読み取り高速化（2048件×12並列・打ち切り時間延長）で最新エントリ(tree_size)まで確実に追従。
#      (b) 「指定外IP」の国内制作案件が捨てられていた穴を修正（国内ビジネスシグナルがあるサイトは
#          番号未掲載・準備中でも「公開前」追跡およびAI判定へ回す）。
#      (c) AIプロンプトの誤除外緩和（過去設立年・モダンLP構成・フォームのみ・画像内電話番号を救済）。
# ==============================================================================

import os
import sys
import re
import time
import json
import random
import socket
import base64
import hashlib
import asyncio
import datetime
import ipaddress
import unicodedata
from urllib.parse import urljoin, urlparse
import aiohttp
import aiodns
from bs4 import BeautifulSoup
from cryptography import x509
from cryptography.x509.oid import NameOID
from pydantic import BaseModel
from google import genai
from google.genai import types

GAS_WEBAPP_URL = os.environ["GAS_WEBAPP_URL"]
GEMINI_API_KEY = os.environ["GEMINI_API_KEY"]
TARGET_OPERATOR = sys.argv[1] if len(sys.argv) > 1 else "google"

client = genai.Client(api_key=GEMINI_API_KEY)

class SiteAnalysisResult(BaseModel):
    id: int
    is_japan_business: bool
    is_newly_launched: bool
    company_name: str
    prefecture: str
    address: str
    phone: str
    major_industry: str
    industry_detail: str
    capital: str
    employees: str

# CTログ最新位置まで一気に追いつくためのスループット設定
MAX_TOTAL_ENTRIES_PER_JOB = 12000000
MIN_ENTRIES_PER_LOG = 1000000
INITIAL_LOOKBACK_ENTRIES = 500000
CT_FETCH_TIME_LIMIT_SEC = 340
DNS_CONCURRENCY = 300
MAX_TIER2_JP_HTML_PER_JOB = 900
MAX_TIER3_OTHER_HTML_PER_JOB = 600
MAX_TIER4_CDN_COM_LIGHT_PER_JOB = 300
GEMINI_BATCH_SIZE = 30
JOB_SOFT_TIMEOUT_SEC = 690
MAX_HTML_BYTES = 1500000
MAX_SAN_DOMAINS_PER_CERT = 60

# GASロック競合を防ぐため各ジョブの開始タイミングを20秒ずつ分散
OPERATOR_START_OFFSET = {
    "google": 0,
    "cloudflare": 20,
    "sectigo": 40,
    "letsencrypt": 60,
    "digicert": 80,
    "other": 100
}

OPERATOR_BUCKET_INDEX = {
    "google": 0,
    "cloudflare": 1,
    "sectigo": 2,
    "letsencrypt": 3,
    "digicert": 4,
    "other": 5
}

VALID_JP_PREFECTURES = {
    "北海道", "青森県", "岩手県", "宮城県", "秋田県", "山形県", "福島県",
    "茨城県", "栃木県", "群馬県", "埼玉県", "千葉県", "東京都", "神奈川県",
    "新潟県", "富山県", "石川県", "福井県", "山梨県", "長野県", "岐阜県",
    "静岡県", "愛知県", "三重県", "滋賀県", "京都府", "大阪府", "兵庫県",
    "奈良県", "和歌山県", "鳥取県", "島根県", "岡山県", "広島県", "山口県",
    "徳島県", "香川県", "愛媛県", "高知県", "福岡県", "佐賀県", "長崎県",
    "熊本県", "大分県", "宮崎県", "鹿児島県", "沖縄県"
}

EXCLUDED_TLDS = {
    "cn", "ru", "br", "de", "uk", "fr", "it", "es", "nl", "pl", "in", "kr", "tw", "vn",
    "id", "th", "au", "ca", "se", "ch", "tr", "ir", "ua", "za", "mx", "ar", "cl", "pe",
    "co.uk", "com.au", "com.br", "com.cn", "com.tw", "co.kr", "co.in", "co.id", "co.za",
    "cz", "hu", "ro", "bg", "gr", "pt", "be", "at", "dk", "fi", "no", "ie", "il", "sa",
    "ae", "eg", "ng", "ke", "pk", "bd", "ph", "my", "sg", "hk", "nz", "kz", "by", "uz",
    "tk", "ml", "ga", "cf", "gq", "top", "loan", "win", "bid", "stream", "download",
    "gdn", "racing", "review", "party", "date", "faith", "accountant", "science",
    "cricket", "webcam", "trade", "men", "kim", "icu", "buzz", "cyou", "cfd", "sbs",
    "rest", "monster", "xyz", "club"
}

UNMATCHED_EXCLUDED_TLDS = {
    "io", "ai", "dev", "app", "me", "tv", "cc", "ws", "gg", "sh", "so", "to", "ly", "fm", "am"
}

EXCLUDED_PUBLIC_DOMAIN_PATTERN = re.compile(
    r"(^|\.)("
    r"lg\.jp|go\.jp|ac\.jp|ed\.jp|metro\.tokyo\.jp|"
    r"(?:pref|city|town|vill)\.[a-z0-9\-]+\.jp"
    r")$",
    re.IGNORECASE
)

EXCLUDED_PLATFORM_PATTERN = re.compile(
    r"(^|\.)("
    r"ameblo\.jp|amebaownd\.com|hatenablog\.com|hatenadiary\.jp|livedoor\.jp|fc2\.com|seesaa\.net|jugem\.jp|"
    r"cocolog-nifty\.com|goo\.ne\.jp|exblog\.jp|wordpress\.com|blogspot\.com|tumblr\.com|"
    r"wixsite\.com|peraichi\.com|jimdofree\.com|jimdosite\.com|weebly\.com|strikingly\.com|"
    r"canva\.site|myportfolio\.com|webnode\.jp|crayonsite\.net|"
    r"rakuten\.co\.jp|stores\.jp|thebase\.in|base\.shop|myshopify\.com|makeshop\.jp|shop-pro\.jp"
    r")$",
    re.IGNORECASE
)

EXCLUDED_SUBDOMAIN_PREFIX = re.compile(
    r"^(mail|webmail|smtp|pop|pop3|imap|mx|mx1|mx2|ns|ns1|ns2|dns|ftp|sftp|vpn|remote|rdp|"
    r"autodiscover|cpanel|whm|plesk|webdisk|api|cdn|static|assets|img|images|media|status|"
    r"ja|en|zh|zh-cn|zh-tw|ko|de|fr|es|it|pt|ru|vi|th|id|ms|km|ga|el|nl|pl|tr|ar|hi)\.",
    re.IGNORECASE
)

SPAM_RANDOM_DOMAIN_PATTERN = re.compile(
    r"(?:^[a-z0-9]{5,8}\.(?:shop|online|site|click|info|work|xyz)$|^[a-z]{4,6}\.[a-z0-9]{5,8}\.)",
    re.IGNORECASE
)

COMPETITOR_DETAIL_PATTERN = re.compile(
    r"(Web制作|ホームページ制作|HP制作|ウェブサイト制作|Webデザイン|UI/UX|"
    r"動画制作|映像制作|動画マーケティング|YouTube運用|TikTok運用|Instagram運用|LINE公式|"
    r"SNS運用|SNSマーケティング|MEO|Googleマップ集客|SEO対策|Web集客|集客支援|集客代行|"
    r"Webマーケティング|インターネット広告|デジタルマーケティング|広告代理|リスティング|運用型広告|"
    r"DX支援|DX推進|ITコンサル|Webコンサル|クリエイティブ制作|"
    r"システム開発|アプリ開発|ソフトウェア開発|SaaS|クラウドサービス|Webメディア|オウンドメディア|情報メディア|ポータルサイト|"
    r"比較サイト|ランキングサイト|アフィリエイト|個人運営|個人サイト|ポートフォリオ|作品紹介|UIモック)",
    re.IGNORECASE
)

PUBLIC_ORG_PATTERN = re.compile(
    r"(市役所|区役所|町役場|村役場|県庁|都庁|道庁|府庁|自治体|行政機関|独立行政法人|"
    r"商工会|商工会議所|観光協会|振興協会|青年会議所|労働組合|協同組合連合会|"
    r"学校法人|国立大学|公立大学|私立大学|短期大学|専門学校|高等学校|中学校|小学校|幼稚園)",
    re.IGNORECASE
)

PRELAUNCH_TEXT_PATTERN = re.compile(
    r"(coming\s*soon|under\s*construction|now\s*printing|welcome\s*to\s*nginx|apache2\s*ubuntu\s*default|iis\s*windows\s*server|"
    r"公開準備中|サイト準備中|ホームページ準備中|リニューアル準備中|近日公開|ただいま準備中|メンテナンス中|工事中|制作中|初期設定が完了|サーバー設定が完了)",
    re.IGNORECASE
)

JP_BUSINESS_SIGNAL_PATTERN = re.compile(
    r"(株式会社|有限会社|合同会社|合資会社|医療法人|社会福祉法人|一般社団法人|一般財団法人|NPO法人|"
    r"弁護士|税理士|司法書士|行政書士|社会保険労務士|クリニック|医院|歯科|整骨院|接骨院|薬局|サロン|美容室|"
    r"代表取締役|院長|理事長|所長|〒\s*\d{3}[\-ー]?\d{4}|会社概要|法人概要|特定商取引法|お問い合わせ|事業内容|アクセス|"
    r"東京都|大阪府|神奈川県|愛知県|埼玉県|千葉県|兵庫県|北海道|福岡県|静岡県|茨城県|広島県|京都府|宮城県|新潟県|長野県|岐阜県|群馬県|栃木県|岡山県|福島県|三重県|熊本県|鹿児島県|沖縄県|滋賀県|山口県|愛媛県|長崎県|奈良県|青森県|岩手県|大分県|石川県|山形県|宮崎県|富山県|秋田県|香川県|和歌山県|佐賀県|山梨県|福井県|徳島県|高知県|島根県|鳥取県)"
)

GLOBAL_CDN_BUILDER_PREFIXES = {
    "162.159.143", "172.66.3", "198.185.159", "103.169.142", "216.198.79",
    "162.159.128", "216.150.1", "172.67.134", "104.21.78", "104.21.21",
    "104.21.45", "76.76.21", "104.26.8", "162.159.129", "104.19.169",
    "75.2.60", "185.199.108", "185.199.109", "104.17.80", "185.60.251",
    "185.230.63", "198.49.23", "23.236.62", "23.227.38", "192.0.78"
}

OVERSEAS_BULK_HOSTING_CIDRS = [
    ipaddress.ip_network("23.227.38.0/24"),
    ipaddress.ip_network("34.102.136.0/24"),
    ipaddress.ip_network("35.208.0.0/12"),
    ipaddress.ip_network("35.224.0.0/12"),
    ipaddress.ip_network("50.62.0.0/15"),
    ipaddress.ip_network("64.202.160.0/19"),
    ipaddress.ip_network("66.96.128.0/18"),
    ipaddress.ip_network("66.147.240.0/20"),
    ipaddress.ip_network("68.178.208.0/20"),
    ipaddress.ip_network("72.167.0.0/16"),
    ipaddress.ip_network("74.208.0.0/16"),
    ipaddress.ip_network("82.165.0.0/16"),
    ipaddress.ip_network("85.214.0.0/15"),
    ipaddress.ip_network("92.204.0.0/15"),
    ipaddress.ip_network("104.16.0.0/12"),
    ipaddress.ip_network("107.180.0.0/16"),
    ipaddress.ip_network("134.209.0.0/16"),
    ipaddress.ip_network("138.68.0.0/16"),
    ipaddress.ip_network("142.93.0.0/16"),
    ipaddress.ip_network("148.72.0.0/16"),
    ipaddress.ip_network("157.230.0.0/16"),
    ipaddress.ip_network("159.65.0.0/16"),
    ipaddress.ip_network("162.241.0.0/16"),
    ipaddress.ip_network("162.255.119.0/24"),
    ipaddress.ip_network("164.90.0.0/15"),
    ipaddress.ip_network("165.22.0.0/16"),
    ipaddress.ip_network("167.71.0.0/16"),
    ipaddress.ip_network("167.99.0.0/16"),
    ipaddress.ip_network("172.64.0.0/13"),
    ipaddress.ip_network("173.201.0.0/16"),
    ipaddress.ip_network("178.128.0.0/16"),
    ipaddress.ip_network("184.168.0.0/16"),
    ipaddress.ip_network("185.27.134.0/24"),
    ipaddress.ip_network("185.230.63.0/24"),
    ipaddress.ip_network("192.185.0.0/16"),
    ipaddress.ip_network("198.54.112.0/20"),
    ipaddress.ip_network("198.71.128.0/17"),
    ipaddress.ip_network("206.189.0.0/16"),
    ipaddress.ip_network("208.91.196.0/22"),
    ipaddress.ip_network("208.109.0.0/16"),
    ipaddress.ip_network("216.239.32.0/21"),
    ipaddress.ip_network("217.160.0.0/16"),
]

FALLBACK_LOGS = {
    "google": [
        ("google_argon2026h2", "https://ct.googleapis.com/logs/us1/argon2026h2/ct/v1/"),
        ("google_xenon2026h2", "https://ct.googleapis.com/logs/eu1/xenon2026h2/ct/v1/")
    ],
    "cloudflare": [
        ("cloudflare_nimbus2026", "https://ct.cloudflare.com/logs/nimbus2026/ct/v1/")
    ],
    "sectigo": [
        ("sectigo_sabre2026h2", "https://sabre2026h2.ct.sectigo.com/ct/v1/")
    ],
    "letsencrypt": [
        ("letsencrypt_oak2026h2", "https://oak.ct.letsencrypt.org/2026h2/ct/v1/")
    ],
    "digicert": [
        ("digicert_wyvern2026h2", "https://wyvern.ct.digicert.com/2026h2/ct/v1/")
    ],
    "other": []
}

HIGH_PRIORITY_LINK = re.compile(r"(company|about|overview|profile|law|tokushoho|contact|inquiry|corporate|gaiyou|kaisya|会社概要|企業情報|法人概要|特定商取引|お問い合わせ)", re.IGNORECASE)
MID_PRIORITY_LINK = re.compile(r"(shop|store|salon|clinic|access|office|history|service|店舗|医院|サロン|アクセス|事務所|沿革|事業内容)", re.IGNORECASE)
JP_PHONE_REGEX = re.compile(r"(?:0\d{1,4}[\-\s]?\d{1,4}[\-\s]?\d{3,4}|0120[\-\s]?\d{3}[\-\s]?\d{3}|0800[\-\s]?\d{3}[\-\s]?\d{4})")
FAX_CONTEXT_REGEX = re.compile(r"(?:fax|ファックス|ファクス|ｆａｘ)\s*[:：]?\s*$", re.IGNORECASE)

def clean_cell_text(val, max_len: int = 200) -> str:
    if val is None:
        return ""
    s = re.sub(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]", " ", str(val)).strip()
    if len(s) > max_len:
        s = s[:max_len]
    return s

def is_overseas_bulk_hosting(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return any(ip_obj in net for net in OVERSEAS_BULK_HOSTING_CIDRS)
    except Exception:
        return False

def is_global_cdn_or_builder(ip_str: str, prefix: str) -> bool:
    if prefix in GLOBAL_CDN_BUILDER_PREFIXES:
        return True
    return is_overseas_bulk_hosting(ip_str)

def resolve_available_gemini_models() -> list[str]:
    preferred_order = [
        "gemini-3.1-flash-lite",
        "gemini-3.5-flash",
        "gemini-3.1-flash",
        "gemini-3.0-flash",
        "gemini-3-flash-preview",
        "gemini-flash-latest"
    ]
    deprecated_prefixes = ("gemini-1.", "gemini-2.0", "gemini-2.5")
    available = []
    try:
        for m in client.models.list():
            name = (getattr(m, "name", "") or "").replace("models/", "")
            if name.startswith(deprecated_prefixes):
                continue
            methods = getattr(m, "supported_actions", None) or getattr(m, "supported_generation_methods", None) or []
            if "flash" in name.lower() and (not methods or "generateContent" in methods):
                if "embedding" not in name.lower() and "image" not in name.lower() and "audio" not in name.lower():
                    available.append(name)
    except Exception as e:
        print(f"[{TARGET_OPERATOR}] モデル一覧取得スキップ: {e}")

    ordered = [p for p in preferred_order if p in available]
    for a in available:
        if a not in ordered:
            ordered.append(a)
    return ordered if ordered else ["gemini-3.1-flash-lite", "gemini-3.5-flash", "gemini-flash-latest"]

def normalize_domain(domain: str) -> str:
    if not domain or not isinstance(domain, str):
        return ""
    d = domain.strip().lower()
    d = re.sub(r"^https?://", "", d).split("/")[0].split(":")[0]
    d = re.sub(r"^(\*\.)+", "", d)
    d = re.sub(r"^www\.", "", d)
    if not re.match(r"^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)+$", d):
        return ""
    return d

def is_valid_business_domain(domain: str) -> bool:
    if not domain or len(domain) > 253:
        return False
    if EXCLUDED_PUBLIC_DOMAIN_PATTERN.search(domain):
        return False
    if EXCLUDED_PLATFORM_PATTERN.search(domain):
        return False
    if EXCLUDED_SUBDOMAIN_PREFIX.search(domain):
        return False
    if SPAM_RANDOM_DOMAIN_PATTERN.search(domain):
        return False

    parts = domain.split(".")
    if len(parts) < 2 or len(parts) > 4:
        return False

    tld = parts[-1]
    two_part_tld = f"{parts[-2]}.{parts[-1]}"
    if tld in EXCLUDED_TLDS or two_part_tld in EXCLUDED_TLDS:
        return False

    return True

def get_ip_prefix(ip: str) -> str:
    parts = ip.strip().split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}" if len(parts) == 4 else ""

def is_valid_jp_phone(phone_str: str) -> bool:
    if not phone_str:
        return False
    norm = unicodedata.normalize("NFKC", phone_str)
    cleaned = re.sub(r"[^0-9]", "", norm)
    if cleaned.startswith("81") and len(cleaned) >= 11:
        cleaned = "0" + cleaned[2:]
    return bool(re.match(r"^0[1-9]", cleaned)) and len(cleaned) in (10, 11)

def normalize_jp_phone(phone_str: str) -> str:
    if not phone_str:
        return ""
    norm = unicodedata.normalize("NFKC", phone_str).strip()
    norm = re.sub(r"^\+81[\-\s]?", "0", norm)
    norm = re.sub(r"[‐‑‒–—―ー−]", "-", norm)
    norm = re.sub(r"\s+", "-", norm)
    return norm if is_valid_jp_phone(norm) else ""

def select_best_jp_phone(candidates: list[str] | set[str]) -> str:
    valid = []
    for c in candidates:
        n = normalize_jp_phone(c)
        if n and n not in valid:
            valid.append(n)
    if not valid:
        return ""

    def score(num: str) -> int:
        digits = re.sub(r"[^0-9]", "", num)
        if digits.startswith(("0120", "0800")):
            return 0
        if digits.startswith(("090", "080", "070", "050")):
            return 2
        return 1

    valid.sort(key=lambda x: (score(x), x))
    return valid[0]

def classify_operator_bucket(op_name: str) -> str:
    lower = op_name.lower()
    if "google" in lower:
        return "google"
    if "cloudflare" in lower:
        return "cloudflare"
    if "sectigo" in lower or "comodo" in lower:
        return "sectigo"
    if "let's encrypt" in lower or "letsencrypt" in lower:
        return "letsencrypt"
    if "digicert" in lower:
        return "digicert"
    return "other"

async def resolve_all_active_ct_logs(session: aiohttp.ClientSession, operator_key: str) -> list[tuple[str, str]]:
    found_logs = []
    try:
        async with session.get("https://www.gstatic.com/ct/log_list/v3/log_list.json", timeout=10) as resp:
            if resp.status == 200:
                data = await resp.json()
                now = datetime.datetime.now(datetime.timezone.utc)
                for op in data.get("operators", []):
                    op_name = op.get("name", "")
                    if classify_operator_bucket(op_name) != operator_key:
                        continue
                    for log in op.get("logs", []):
                        state = log.get("state", {})
                        if "usable" not in state and "qualified" not in state:
                            continue
                        ti = log.get("temporal_interval", {})
                        start_s = ti.get("start_inclusive")
                        end_s = ti.get("end_exclusive")
                        if start_s and end_s:
                            s_dt = datetime.datetime.fromisoformat(start_s.replace("Z", "+00:00"))
                            e_dt = datetime.datetime.fromisoformat(end_s.replace("Z", "+00:00"))
                            if not (s_dt <= now < e_dt):
                                continue
                        url = log["url"].rstrip("/") + "/"
                        url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()[:12]
                        found_logs.append((f"{operator_key}_{url_hash}", f"{url}ct/v1/"))
    except Exception:
        pass
    return found_logs if found_logs else FALLBACK_LOGS.get(operator_key, [])

def parse_domains_from_ct_entry(entry: dict, cutoff_dt: datetime.datetime) -> list[str]:
    try:
        leaf_bytes = base64.b64decode(entry["leaf_input"])
        entry_type = int.from_bytes(leaf_bytes[10:12], "big")
        if entry_type == 0:
            cert_len = int.from_bytes(leaf_bytes[12:15], "big")
            cert_der = leaf_bytes[15:15 + cert_len]
        elif entry_type == 1:
            extra_bytes = base64.b64decode(entry["extra_data"])
            cert_len = int.from_bytes(extra_bytes[0:3], "big")
            cert_der = extra_bytes[3:3 + cert_len]
        else:
            return []

        cert = x509.load_der_x509_certificate(cert_der)
        if cert.not_valid_before_utc < cutoff_dt:
            return []

        domains = set()
        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            dns_names = ext.value.get_values_for_type(x509.DNSName)
            if len(dns_names) > MAX_SAN_DOMAINS_PER_CERT:
                return []
            for name in dns_names:
                domains.add(name)
        except x509.ExtensionNotFound:
            for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
                domains.add(attr.value)

        valid_domains = []
        for raw_d in domains:
            d = normalize_domain(raw_d)
            if d and is_valid_business_domain(d):
                valid_domains.append(d)

        return valid_domains
    except Exception:
        return []

async def fetch_ct_log_dynamic(session: aiohttp.ClientSession, log_key: str, base_url: str, last_idx: int | None, budget: int, cert_cutoff_dt: datetime.datetime, existing_domains: set[str], job_start_ts: float) -> tuple[int, set[str]]:
    sth = None
    for attempt in range(3):
        try:
            async with session.get(f"{base_url}get-sth", timeout=10) as sth_resp:
                if sth_resp.status == 200:
                    sth = await sth_resp.json()
                    if isinstance(sth, dict) and "tree_size" in sth:
                        break
        except Exception:
            pass
        await asyncio.sleep(1.5 * (attempt + 1))

    if not sth or "tree_size" not in sth:
        raise RuntimeError(f"get-sth failed for {log_key}")

    tree_size = int(sth["tree_size"])

    if last_idx is None:
        current_idx = max(0, tree_size - INITIAL_LOOKBACK_ENTRIES)
    else:
        current_idx = int(last_idx)

    if current_idx >= tree_size or budget <= 0:
        return current_idx, set()

    target_end = min(tree_size - 1, current_idx + budget - 1)
    print(f"[{log_key}] 差分取得: {current_idx} -> {target_end} (最新: {tree_size} / 残りラグ: {tree_size - current_idx})")

    extracted = set()
    # 2048件×12並列で最新エントリまで一気に追いつく
    while current_idx <= target_end:
        if time.monotonic() - job_start_ts > CT_FETCH_TIME_LIMIT_SEC:
            break

        batch_ranges = []
        temp_idx = current_idx
        for _ in range(12):
            if temp_idx > target_end:
                break
            req_end = min(target_end, temp_idx + 2047)
            batch_ranges.append((temp_idx, req_end))
            temp_idx = req_end + 1

        async def fetch_range(s_idx: int, e_idx: int):
            url = f"{base_url}get-entries?start={s_idx}&end={e_idx}"
            for attempt in range(3):
                try:
                    async with session.get(url, timeout=12) as resp:
                        if resp.status == 200:
                            data = await resp.json()
                            return s_idx, data.get("entries", [])
                        elif resp.status == 429:
                            await asyncio.sleep(2 * (attempt + 1))
                        else:
                            await asyncio.sleep(1)
                except Exception:
                    await asyncio.sleep(1)
            return s_idx, None

        results = await asyncio.gather(*(fetch_range(s, e) for s, e in batch_ranges))
        results.sort(key=lambda x: x[0])

        aborted = False
        for s_idx, entries in results:
            if entries is None or len(entries) == 0:
                aborted = True
                break
            for entry in entries:
                for d in parse_domains_from_ct_entry(entry, cert_cutoff_dt):
                    if d not in existing_domains:
                        extracted.add(d)
            current_idx = s_idx + len(entries)

        if aborted:
            break

    return current_idx, extracted

async def resolve_domains_with_retry_queue(domains: list[str]) -> tuple[dict[str, str], list[str]]:
    loop = asyncio.get_running_loop()
    resolver = aiodns.DNSResolver(nameservers=["8.8.8.8", "1.1.1.1"], timeout=3.0, loop=loop)
    dns_fn = getattr(resolver, "query_dns", resolver.query)
    sem = asyncio.Semaphore(DNS_CONCURRENCY)
    ip_map = {}
    unresolved_candidates = []

    async def lookup(domain: str):
        async with sem:
            resolved = False
            for host in (domain, f"www.{domain}"):
                try:
                    res = await dns_fn(host, "A")
                    if res:
                        first = res[0]
                        ip = getattr(first, "host", None) or getattr(getattr(first, "data", None), "host", None)
                        if ip:
                            ip_map[domain] = ip
                            resolved = True
                            break
                except Exception:
                    pass
                try:
                    infos = await asyncio.wait_for(
                        loop.getaddrinfo(host, None, family=socket.AF_INET), timeout=3.0
                    )
                    if infos:
                        ip_map[domain] = infos[0][4][0]
                        resolved = True
                        break
                except Exception:
                    pass

            if not resolved and domain.endswith(".jp"):
                unresolved_candidates.append(domain)

    await asyncio.gather(*(lookup(d) for d in domains))
    return ip_map, unresolved_candidates

def decode_html_bytes(raw_bytes: bytes, content_type: str = "") -> str:
    if not raw_bytes:
        return ""
    head_ascii = raw_bytes[:2048].decode("ascii", errors="ignore").lower()
    m = re.search(r'charset=["\']?\s*([a-z0-9\-_]+)', head_ascii)
    if not m and content_type:
        m = re.search(r'charset=([a-z0-9\-_]+)', content_type.lower())
    detected = m.group(1) if m else ""

    candidates = []
    if detected:
        if "shift" in detected or "sjis" in detected or "932" in detected:
            candidates.append("cp932")
        elif "euc" in detected:
            candidates.append("euc_jp")
        else:
            candidates.append(detected)
    candidates.extend(["utf-8", "cp932", "euc_jp"])

    for enc in candidates:
        try:
            return raw_bytes.decode(enc)
        except Exception:
            continue
    return raw_bytes.decode("utf-8", errors="replace")

def extract_tel_candidates(soup: BeautifulSoup, plain_text: str) -> list[str]:
    ordered_tels = []
    seen = set()

    def add_tel(raw: str):
        norm = normalize_jp_phone(raw)
        if norm and norm not in seen:
            seen.add(norm)
            ordered_tels.append(norm)

    for a in soup.find_all("a", href=True):
        href = str(a.get("href") or "").strip()
        if href.lower().startswith("tel:"):
            link_txt = a.get_text(" ", strip=True)
            if "fax" in link_txt.lower() or "ファックス" in link_txt:
                continue
            add_tel(href[4:].strip())

    for img in soup.find_all("img", alt=True):
        alt_txt = unicodedata.normalize("NFKC", str(img.get("alt") or "").strip())
        if "fax" in alt_txt.lower() or "ファックス" in alt_txt:
            continue
        for m in JP_PHONE_REGEX.findall(alt_txt):
            add_tel(m)

    nfkc_text = unicodedata.normalize("NFKC", plain_text)
    for match in JP_PHONE_REGEX.finditer(nfkc_text):
        start_pos = match.start()
        prefix_ctx = nfkc_text[max(0, start_pos - 25):start_pos]
        if FAX_CONTEXT_REGEX.search(prefix_ctx):
            continue
        add_tel(match.group(0))

    return ordered_tels

def extract_meta_info(soup: BeautifulSoup) -> str:
    meta_parts = []
    title_tag = soup.find("title")
    if title_tag:
        t = title_tag.get_text(" ", strip=True)
        if t:
            meta_parts.append(f"タイトル: {t}")

    meta_keys = {
        "description": "概要",
        "og:title": "OGタイトル",
        "og:site_name": "サイト名",
        "og:description": "OG概要",
        "twitter:title": "Xタイトル",
        "twitter:description": "X概要"
    }
    for m in soup.find_all("meta"):
        key = (m.get("name") or m.get("property") or "").strip().lower()
        content = (m.get("content") or "").strip()
        if key in meta_keys and content:
            meta_parts.append(f"{meta_keys[key]}: {content}")

    for script in soup.find_all("script"):
        s_type = (script.get("type") or "").strip().lower()
        s_id = (script.get("id") or "").strip()
        raw_ld = (script.string or script.get_text() or "").strip()
        if not raw_ld:
            continue
        if s_type == "application/ld+json" and len(raw_ld) <= 2500:
            meta_parts.append(f"構造化データ: {raw_ld}")
        elif s_id == "__NEXT_DATA__" or "json" in s_type:
            jp_chunks = re.findall(
                r'["\']([^"\']{2,100}(?:株式会社|有限会社|合同会社|〒\d{3}|都|道|府|県|市|区|TEL|電話|代表|事業|サロン|クリニック)[^"\']{0,100})["\']',
                raw_ld
            )
            if jp_chunks:
                meta_parts.append("JSデータ: " + " / ".join(dict.fromkeys(jp_chunks[:25])))

    return " / ".join(meta_parts)

def safe_join_and_filter_url(base_url: str, href: str, root_netloc: str) -> str:
    try:
        if not href or len(href) > 512:
            return ""
        clean_href = href.strip()
        if not clean_href or clean_href.startswith(("#", "javascript:", "mailto:", "tel:", "data:", "blob:")):
            return ""
        if any(ord(ch) < 32 for ch in clean_href):
            return ""
        if "://" not in clean_href and not clean_href.startswith("/"):
            if re.search(r'[\s<>"\'｜|◆★●■▲▼]', clean_href):
                return ""
        joined = urljoin(base_url, clean_href).split("#")[0]
        parsed = urlparse(joined)
        if parsed.scheme not in ("http", "https"):
            return ""
        if not parsed.netloc or parsed.netloc != root_netloc:
            return ""
        if any(ord(ch) > 127 or ord(ch) <= 32 for ch in parsed.netloc):
            return ""
        return joined
    except Exception:
        return ""

def collect_priority_links(soup: BeautifulSoup, current_url: str, root_netloc: str, seen_urls: set[str]) -> list[str]:
    high_links = []
    mid_links = []
    for a in soup.find_all("a", href=True):
        href = str(a.get("href") or "").strip()
        full_sub = safe_join_and_filter_url(current_url, href, root_netloc)
        if not full_sub:
            continue
        norm_sub = full_sub.rstrip("/")
        if full_sub in seen_urls or norm_sub in seen_urls:
            continue

        text = a.get_text(strip=True)
        if HIGH_PRIORITY_LINK.search(href) or HIGH_PRIORITY_LINK.search(text):
            seen_urls.add(full_sub)
            seen_urls.add(norm_sub)
            high_links.append(full_sub)
        elif MID_PRIORITY_LINK.search(href) or MID_PRIORITY_LINK.search(text):
            seen_urls.add(full_sub)
            seen_urls.add(norm_sub)
            mid_links.append(full_sub)
    return high_links + mid_links

async def read_html_limited(resp: aiohttp.ClientResponse, max_bytes: int = MAX_HTML_BYTES) -> str:
    ctype = (resp.headers.get("Content-Type") or "").lower()
    if ctype and ("text/html" not in ctype and "application/xhtml" not in ctype and "text/plain" not in ctype):
        return ""
    raw_bytes = await resp.content.read(max_bytes)
    if not raw_bytes:
        return ""
    return decode_html_bytes(raw_bytes, ctype)

async def try_fetch_url_sequence(session: aiohttp.ClientSession, domain: str, headers: dict, timeout_sec: float, max_bytes: int = MAX_HTML_BYTES) -> tuple[int, str, str, str]:
    candidates = [
        f"https://{domain}",
        f"https://www.{domain}",
        f"http://{domain}",
        f"http://www.{domain}"
    ]
    last_status = 0
    last_err = ""
    for url in candidates:
        try:
            async with session.get(url, headers=headers, timeout=timeout_sec, allow_redirects=True, max_redirects=5, ssl=False) as resp:
                status = resp.status
                last_status = status
                if status in (401, 403, 406, 429, 503):
                    last_err = f"認証/WAF制限 (HTTP {status})"
                    continue
                if 200 <= status < 300:
                    html_str = await read_html_limited(resp, max_bytes)
                    if html_str:
                        return status, str(resp.url), html_str, ""
                else:
                    last_err = f"HTTP {status}"
        except asyncio.TimeoutError:
            last_err = "接続タイムアウト"
        except aiohttp.ClientSSLError:
            last_err = "SSL反映待ち/SNI不一致"
        except Exception:
            last_err = ""
    return last_status, "", "", last_err

async def fetch_site_status_and_text(session: aiohttp.ClientSession, domain: str, is_matched_ip: bool, light_mode: bool = False) -> tuple[str, str, str, list[str]]:
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36",
        "Accept-Language": "ja,en-US;q=0.9,en;q=0.8"
    }
    req_timeout = 7.5 if is_matched_ip else (3.5 if light_mode else 4.5)
    read_limit = 120000 if light_mode else MAX_HTML_BYTES
    status, final_url, html_str, err_reason = await try_fetch_url_sequence(session, domain, headers, req_timeout, read_limit)

    if not html_str:
        # IP一致または国内.jpドメインで公開準備中/認証制限/SSL待ちのものは「公開前」へ保存して継続追跡
        if (is_matched_ip or domain.endswith(".jp")) and (status in (401, 403, 503) or "SSL" in err_reason or "タイムアウト" in err_reason):
            if status != 404 and err_reason:
                return "prelaunch", err_reason, "", []
        return "skip", "", "", []

    soup = BeautifulSoup(html_str, "html.parser")
    title_tag = soup.find("title")
    page_title = title_tag.get_text(" ", strip=True)[:80] if title_tag else ""

    meta_refresh = soup.find("meta", attrs={"http-equiv": re.compile(r"^refresh$", re.I)})
    if meta_refresh and meta_refresh.get("content"):
        m = re.search(r"url\s*=\s*['\"]?([^'\">\s]+)", str(meta_refresh["content"]), re.I)
        if m:
            try:
                redirect_target = urljoin(final_url, m.group(1).strip())
                r_parsed = urlparse(redirect_target)
                if r_parsed.scheme in ("http", "https") and r_parsed.netloc:
                    async with session.get(redirect_target, headers=headers, timeout=req_timeout, allow_redirects=True, max_redirects=5, ssl=False) as r_resp:
                        if 200 <= r_resp.status < 300:
                            r_html = await read_html_limited(r_resp, read_limit)
                            if r_html:
                                final_url = str(r_resp.url)
                                html_str = r_html
                                soup = BeautifulSoup(html_str, "html.parser")
                                t2 = soup.find("title")
                                if t2:
                                    page_title = t2.get_text(" ", strip=True)[:80]
            except Exception:
                pass

    html_tag = soup.find("html")
    if html_tag and html_tag.get("lang"):
        lang_val = str(html_tag["lang"]).strip().lower()
        if lang_val and not lang_val.startswith("ja") and not is_matched_ip:
            return "skip", "", "", []

    meta_summary = extract_meta_info(soup)

    final_netloc = urlparse(final_url).netloc
    seen_urls = {final_url, final_url.rstrip("/")}
    level2_urls = collect_priority_links(soup, final_url, final_netloc, seen_urls)[:3]

    def extract_head_and_footer(s_obj: BeautifulSoup) -> str:
        for tag in s_obj(["script", "style", "noscript", "svg"]):
            tag.decompose()
        full_str = re.sub(r"\s+", " ", s_obj.get_text(separator=" ", strip=True))
        if len(full_str) <= 2200:
            return full_str
        return f"{full_str[:1400]} ... {full_str[-800:]}"

    tel_numbers = extract_tel_candidates(soup, soup.get_text(" ", strip=True))
    top_text = extract_head_and_footer(soup)
    eval_text = f"{meta_summary} {top_text}"
    kana_count = len(re.findall(r"[\u3040-\u309F\u30A0-\u30FF]", eval_text))

    # IP一致または.jpドメインは公開準備中・作成途中ページも「公開前」へ退避して追跡
    if is_matched_ip or domain.endswith(".jp"):
        if PRELAUNCH_TEXT_PATTERN.search(eval_text):
            return "prelaunch", "公開準備中/初期ページ", page_title, tel_numbers
        if kana_count < 25 and (domain.endswith(".jp") or kana_count > 0):
            return "prelaunch", "作成途中/文字少ページ", page_title, tel_numbers

    if light_mode:
        if kana_count < 35 or not JP_BUSINESS_SIGNAL_PATTERN.search(eval_text):
            return "skip", "", "", []
    elif kana_count < 25:
        return "skip", "", "", []

    combined_text = f"【メタ情報・OGP】\n{meta_summary}\n【トップページ】\n{top_text}" if meta_summary else f"【トップページ】\n{top_text}"
    level3_candidates = []

    for sub_url in level2_urls:
        try:
            async with session.get(sub_url, headers=headers, timeout=4.5, max_redirects=5, ssl=False) as sub_resp:
                if sub_resp.status == 200:
                    sub_html = await read_html_limited(sub_resp)
                    if sub_html:
                        sub_soup = BeautifulSoup(sub_html, "html.parser")
                        for t in extract_tel_candidates(sub_soup, sub_soup.get_text(" ", strip=True)):
                            if t not in tel_numbers:
                                tel_numbers.append(t)
                        level3_candidates.extend(collect_priority_links(sub_soup, sub_url, final_netloc, seen_urls))
                        combined_text += f"\n【2階層目】\n{extract_head_and_footer(sub_soup)[:1100]}"
        except Exception:
            pass

    has_cap_or_emp = ("資本金" in combined_text) or ("従業員" in combined_text)
    if level3_candidates and (not tel_numbers or not has_cap_or_emp):
        for l3_url in level3_candidates[:2]:
            try:
                async with session.get(l3_url, headers=headers, timeout=4.5, max_redirects=5, ssl=False) as l3_resp:
                    if l3_resp.status == 200:
                        l3_html = await read_html_limited(l3_resp)
                        if l3_html:
                            l3_soup = BeautifulSoup(l3_html, "html.parser")
                            for t in extract_tel_candidates(l3_soup, l3_soup.get_text(" ", strip=True)):
                                if t not in tel_numbers:
                                    tel_numbers.append(t)
                            combined_text += f"\n【3階層目】\n{extract_head_and_footer(l3_soup)[:900]}"
            except Exception:
                pass

    if not tel_numbers:
        base_root = f"{urlparse(final_url).scheme}://{final_netloc}"
        for fallback_path in ("/company", "/about", "/contact", "/law", "/tokushoho", "/corporate", "/access"):
            cand_url = f"{base_root}{fallback_path}"
            if cand_url in seen_urls:
                continue
            seen_urls.add(cand_url)
            try:
                async with session.get(cand_url, headers=headers, timeout=4, max_redirects=5, ssl=False) as fb_resp:
                    if fb_resp.status == 200:
                        fb_html = await read_html_limited(fb_resp)
                        if fb_html:
                            fb_soup = BeautifulSoup(fb_html, "html.parser")
                            found = extract_tel_candidates(fb_soup, fb_soup.get_text(" ", strip=True))
                            if found:
                                for t in found:
                                    if t not in tel_numbers:
                                        tel_numbers.append(t)
                                combined_text += f"\n【追加探索】\n{extract_head_and_footer(fb_soup)[:800]}"
                                break
            except Exception:
                pass

    # 指定外IPの.com/.netでも、日本企業シグナルがあれば電話番号未掲載（フォームのみ等）でもAI判定へ通す
    if not is_matched_ip:
        if not JP_BUSINESS_SIGNAL_PATTERN.search(combined_text) and not domain.endswith(".jp"):
            return "skip", "", "", []

    if tel_numbers:
        combined_text += f"\n【検出電話番号候補】: {', '.join(tel_numbers[:6])}"
    return "ok", combined_text[:4500], page_title, tel_numbers

async def analyze_batch_with_gemini(site_items: list[dict], today_str: str, candidate_models: list[str]) -> tuple[bool, list[dict]]:
    sites_block = ""
    for idx, item in enumerate(site_items):
        matched_note = "【国内制作会社・実績サーバー一致】" if item.get("is_matched_ip") else ""
        sites_block += f"\n--- サイトID: {idx} | ドメイン: {item['domain']} {matched_note} ---\n{item['text']}\n"

    prompt = f"""
あなたは日本のBtoBテレアポ営業リスト作成専門のアナリストです。本日は {today_str} です。
以下の複数サイト（サイトID: 0〜{len(site_items)-1}）を分析し、指定のJSON配列スキーマで回答してください。

【最重要目的：国内のWeb制作会社が納品した新規・リニューアル中小企業HPの営業リスト抽出】
- 以下の明確な除外対象に該当する場合は、`【国内制作会社・実績サーバー一致】` であっても**例外なく `is_japan_business: false`** にしてください：
  1. **同業他社・競合**：Web制作・ホームページ制作・動画制作・映像制作・MEO対策・SEO対策・SNS運用代行・Web広告代理店・デジタルマーケティング・DX支援・システム/アプリ開発会社
  2. **公的機関・団体・教育機関**：自治体（市区町村・都道府県）・官公庁・商工会・商工会議所・観光協会・青年会議所・財団法人・学校法人・大学・小中高・幼稚園
  3. **テレアポ対象外**：上場大企業・大手フランチャイズチェーン・個人ブログ・ニュースメディア・ポータルサイト・比較ランキングサイト・実店舗のないネット通販専用ECサイト・海外企業サイト・中身が極端に薄い個人趣味ページ
- 上記1〜3に該当しない**日本国内の一般中小企業・店舗・クリニック・医院・サロン・士業・工務店・不動産・飲食店**については、**電話番号が画像化されている・お問い合わせフォームのみで電話番号未掲載・LP（1ページ構成）であっても取りこぼさず `is_japan_business: true`** にしてください。

【各フィールドの判定・抽出基準】
- id: 入力のサイトID
- is_japan_business: 上記1〜3の除外対象なら false、一般の中小企業・店舗・クリニック・士業等なら true。
- is_newly_launched: ゆるめに判定すること。**会社概要や沿革にある「設立年月日（例: 2018年設立、平成30年創業）」やドメイン名に含まれる過去年号は古いサイト判定に絶対に使わないこと**（設立から数年経って初めてHPを公開する企業や全面リニューアル案件が多いため）。ブログやお知らせ機能がないサイト・年号記載がないサイト・判断に迷うサイトはすべて true にする。**2024年以前の過去のブログ記事・ニュース・施工実績の投稿日付が明確に複数掲載されている既存サイトのみ false** とする。
- company_name: 日本の会社名・屋号・店舗名・医院名（ロゴ画像のみでテキスト不明なら ""）
- prefecture: 日本の47都道府県名のいずれか（例: "東京都", "福岡県"。住所や市外局番から補完可。不明なら ""）
- address: 都道府県以降の日本の住所（不明なら ""）
- phone: 日本の代表・問い合わせ電話番号（0から始まるハイフンあり形式、FAX除外。不明なら ""）
- major_industry: 大業種（以下から最も近いものを1つ選択: "建設・不動産", "医療・福祉", "美容・ヘルスケア", "飲食・宿泊", "小売・EC", "IT・Web・通信", "士業・コンサルティング", "製造・メーカー", "教育・スクール", "運輸・物流", "サービス・その他"。不明なら ""）
- industry_detail: 具体的な業種詳細（簡潔に記載。不明なら ""）
- capital: 資本金（会社概要等に記載があれば "1,000万円" のように記載。記載がなければ ""）
- employees: 従業員数（会社概要等に記載があれば "15名" のように記載。記載がなければ ""）

【分析対象サイト一覧】
{sites_block}
"""
    model_idx = 0
    for attempt in range(len(candidate_models) + 2):
        model_name = candidate_models[min(model_idx, len(candidate_models) - 1)]
        try:
            response = await asyncio.to_thread(
                client.models.generate_content,
                model=model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema=list[SiteAnalysisResult]
                )
            )
            raw_text = getattr(response, "text", None)
            if not raw_text:
                raise ValueError("Empty Gemini response text")
            res_json = json.loads(raw_text)
            return True, (res_json if isinstance(res_json, list) else [])
        except Exception as e:
            err_str = str(e)
            short_err = err_str.splitlines()[0][:140]
            if "404" in err_str or "RESOURCE_EXHAUSTED" in err_str or "PerDay" in err_str:
                model_idx += 1
                wait_sec = 2
            else:
                wait_sec = 8
            print(f"[{TARGET_OPERATOR}] Gemini切替/リトライ ({attempt + 1}, model={model_name}): {short_err}")
            await asyncio.sleep(wait_sec)
            if model_idx >= len(candidate_models):
                break
    return False, []

async def main():
    job_start_ts = time.monotonic()
    offset = OPERATOR_START_OFFSET.get(TARGET_OPERATOR, 0)
    if offset > 0:
        await asyncio.sleep(offset)

    candidate_models = resolve_available_gemini_models()
    print(f"[{TARGET_OPERATOR}] 利用可能Geminiモデル候補: {candidate_models[:4]}")

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    cert_cutoff_dt = now_utc - datetime.timedelta(days=90)
    today_jst = (now_utc + datetime.timedelta(hours=9)).strftime("%Y-%m-%d")

    connector = aiohttp.TCPConnector(limit=180, ttl_dns_cache=300)
    async with aiohttp.ClientSession(connector=connector) as session:
        config = None
        for attempt in range(5):
            try:
                async with session.get(f"{GAS_WEBAPP_URL}?action=get_config", timeout=30) as resp:
                    if resp.status == 200:
                        config = await resp.json()
                        break
            except Exception:
                await asyncio.sleep(3 * (attempt + 1))

        if not config or config.get("status") != "ok":
            print("GASからの設定取得に失敗しました。")
            return

        ip_list = config.get("ips", [])
        existing_domains = set(config.get("existing_domains", []))
        ct_state = config.get("ct_state", {})
        all_pending_domains = set(config.get("pending_domains", []))
        prelaunch_candidates = config.get("prelaunch_candidates", [])

        def is_named_agency_label(label: str) -> bool:
            return not bool(re.match(r"^(HP\d+|IPアドレス\d+|指定サーバー)$", label.strip()))

        target_exact_ip_map = {}
        target_prefix_map = {}
        for item in ip_list:
            raw_ip = str(item.get("ip", "")).strip()
            srv_name = str(item.get("name", "指定サーバー")).strip()
            if raw_ip:
                if raw_ip not in target_exact_ip_map or is_named_agency_label(srv_name):
                    target_exact_ip_map[raw_ip] = srv_name
                prefix = get_ip_prefix(raw_ip)
                if prefix:
                    if prefix not in target_prefix_map or is_named_agency_label(srv_name):
                        target_prefix_map[prefix] = srv_name

        if not target_exact_ip_map:
            print("対象IPリストが空です。")
            return

        active_logs = await resolve_all_active_ct_logs(session, TARGET_OPERATOR)
        per_log_budget = max(MIN_ENTRIES_PER_LOG, MAX_TOTAL_ENTRIES_PER_JOB // max(1, len(active_logs)))

        my_bucket = OPERATOR_BUCKET_INDEX.get(TARGET_OPERATOR, 0)
        my_pending_shard = set()
        for pd in all_pending_domains:
            if pd in existing_domains:
                continue
            h_val = int(hashlib.md5(pd.encode("utf-8")).hexdigest()[:8], 16)
            if h_val % 6 == my_bucket:
                my_pending_shard.add(pd)

        candidate_domains = set(my_pending_shard)

        log_updates = {}
        for log_key, base_url in active_logs:
            try:
                next_idx, domains = await fetch_ct_log_dynamic(
                    session, log_key, base_url, ct_state.get(log_key), per_log_budget, cert_cutoff_dt, existing_domains, job_start_ts
                )
                log_updates[log_key] = next_idx
                candidate_domains.update(domains)
            except Exception as e:
                print(f"[{log_key}] ログ取得スキップ: {e}")

        print(f"[{TARGET_OPERATOR}] フィルタ通過・DNS照会対象ドメイン数: {len(candidate_domains)} (うち保留分担: {len(my_pending_shard)} 件)")

        tier1_matched_targets = []
        tier2_jp_targets = []
        tier3_other_targets = []
        tier4_cdn_light_targets = []
        new_pending = []
        resolved_pending = []

        if candidate_domains:
            ip_map, unresolved_all = await resolve_domains_with_retry_queue(list(candidate_domains))
            new_pending = [d for d in unresolved_all if d not in all_pending_domains]
            resolved_pending = [d for d in ip_map.keys() if d in my_pending_shard]

            for domain, resolved_ip in ip_map.items():
                prefix = get_ip_prefix(resolved_ip)
                is_jp = domain.endswith(".jp")
                is_cdn = is_global_cdn_or_builder(resolved_ip, prefix)

                matched_label = None
                if resolved_ip in target_exact_ip_map:
                    matched_label = target_exact_ip_map[resolved_ip]
                elif prefix in target_prefix_map:
                    matched_label = target_prefix_map[prefix]

                if is_cdn and not is_jp:
                    tld = domain.split(".")[-1]
                    if tld in ("com", "net", "jp", "co"):
                        tier4_cdn_light_targets.append({
                            "domain": domain,
                            "ip": resolved_ip,
                            "label": matched_label if matched_label else "指定外",
                            "is_matched_ip": bool(matched_label),
                            "from_prelaunch": False,
                            "light_mode": True
                        })
                    continue

                if matched_label:
                    tier1_matched_targets.append({
                        "domain": domain,
                        "ip": resolved_ip,
                        "label": matched_label,
                        "is_matched_ip": True,
                        "from_prelaunch": False,
                        "light_mode": False
                    })
                elif is_jp:
                    tier2_jp_targets.append({
                        "domain": domain,
                        "ip": resolved_ip,
                        "label": "指定外",
                        "is_matched_ip": False,
                        "from_prelaunch": False,
                        "light_mode": False
                    })
                else:
                    tld = domain.split(".")[-1]
                    if tld in UNMATCHED_EXCLUDED_TLDS:
                        continue
                    tier3_other_targets.append({
                        "domain": domain,
                        "ip": resolved_ip,
                        "label": "指定外",
                        "is_matched_ip": False,
                        "from_prelaunch": False,
                        "light_mode": False
                    })

        recheck_count = 0
        if prelaunch_candidates:
            seen_matched = {t["domain"] for t in tier1_matched_targets}
            for pc in prelaunch_candidates:
                dom = normalize_domain(str(pc.get("domain", "")))
                if not dom or dom in seen_matched or not is_valid_business_domain(dom):
                    continue
                h_val = int(hashlib.md5(dom.encode("utf-8")).hexdigest()[:8], 16)
                if h_val % 6 != my_bucket:
                    continue
                pc_ip = str(pc.get("ip", "")).strip()
                pc_pref = get_ip_prefix(pc_ip)
                if is_global_cdn_or_builder(pc_ip, pc_pref) and not dom.endswith(".jp"):
                    continue
                tier1_matched_targets.append({
                    "domain": dom,
                    "ip": pc_ip,
                    "label": str(pc.get("label", "指定サーバー")).strip(),
                    "is_matched_ip": True,
                    "from_prelaunch": True,
                    "light_mode": False
                })
                seen_matched.add(dom)
                recheck_count += 1

        secondary_targets = (
            tier2_jp_targets[:MAX_TIER2_JP_HTML_PER_JOB]
            + tier3_other_targets[:MAX_TIER3_OTHER_HTML_PER_JOB]
            + tier4_cdn_light_targets[:MAX_TIER4_CDN_COM_LIGHT_PER_JOB]
        )
        print(
            f"[{TARGET_OPERATOR}] Tier1(制作会社・実績IP一致): {len(tier1_matched_targets)} 件 (うち公開前再巡回: {recheck_count} 件) / "
            f"Tier2(.jp指定外): {min(len(tier2_jp_targets), MAX_TIER2_JP_HTML_PER_JOB)}/{len(tier2_jp_targets)} 件 / "
            f"Tier3(非JP指定外): {min(len(tier3_other_targets), MAX_TIER3_OTHER_HTML_PER_JOB)}/{len(tier3_other_targets)} 件 / "
            f"Tier4(CDN軽量救済): {min(len(tier4_cdn_light_targets), MAX_TIER4_CDN_COM_LIGHT_PER_JOB)}/{len(tier4_cdn_light_targets)} 件 / "
            f"新規保留(.jp): {len(new_pending)} 件"
        )

        html_sem = asyncio.Semaphore(120)
        valid_matched_sites = []
        valid_unmatched_sites = []
        prelaunch_rows = []
        update_prelaunch_list = []
        remove_prelaunch_list = []
        html_timed_out = False
        site_error_count = 0

        async def gather_site(target: dict):
            nonlocal html_timed_out, site_error_count
            if time.monotonic() - job_start_ts > JOB_SOFT_TIMEOUT_SEC - 140:
                html_timed_out = True
                return
            async with html_sem:
                try:
                    state, info_or_text, page_title, tel_list = await fetch_site_status_and_text(
                        session, target["domain"], target["is_matched_ip"], target.get("light_mode", False)
                    )
                    if state == "ok":
                        item_obj = {**target, "text": info_or_text, "tel_list": tel_list}
                        if target["is_matched_ip"]:
                            valid_matched_sites.append(item_obj)
                        else:
                            valid_unmatched_sites.append(item_obj)
                    elif state == "prelaunch" and not target.get("light_mode", False):
                        if target.get("from_prelaunch"):
                            update_prelaunch_list.append({
                                "domain": target["domain"],
                                "title": clean_cell_text(page_title, 80),
                                "reason": clean_cell_text(info_or_text, 100)
                            })
                        else:
                            prelaunch_rows.append([
                                target["domain"],
                                f"{target['ip']} ({target['label']})",
                                today_jst,
                                clean_cell_text(page_title, 80),
                                "",
                                "",
                                "",
                                "公開前",
                                clean_cell_text(info_or_text, 100),
                                "",
                                "",
                                False,
                                False
                            ])
                except Exception:
                    site_error_count += 1

        if tier1_matched_targets:
            await asyncio.gather(*(gather_site(t) for t in tier1_matched_targets))
        if secondary_targets and not html_timed_out:
            await asyncio.gather(*(gather_site(t) for t in secondary_targets))

        valid_sites = valid_matched_sites + valid_unmatched_sites
        print(f"[{TARGET_OPERATOR}] 本公開HTML有効: {len(valid_sites)} 件 (Tier1優先: {len(valid_matched_sites)} 件 / Tier2-4指定外: {len(valid_unmatched_sites)} 件) / 公開前検出: {len(prelaunch_rows)} 件 / 例外隔離: {site_error_count} 件")

        new_rows = []
        unmatched_rows = []
        drop_stats = {"ai_false": 0, "competitor_or_public": 0, "no_phone_hold": 0}
        ai_failed = html_timed_out

        for i in range(0, len(valid_sites), GEMINI_BATCH_SIZE):
            if time.monotonic() - job_start_ts > JOB_SOFT_TIMEOUT_SEC:
                print(f"[{TARGET_OPERATOR}] セーフティタイマー到達のため安全に切り上げます（未処理分は次回再取得するためCTインデックスは保留）。")
                ai_failed = True
                break

            batch = valid_sites[i:i + GEMINI_BATCH_SIZE]
            ok, ai_results = await analyze_batch_with_gemini(batch, today_jst, candidate_models)
            if not ok:
                print(f"[{TARGET_OPERATOR}] Gemini API上限/エラーのため未判定分の取りこぼしを防止（CTインデックスは進めず次回持ち越し）")
                ai_failed = True
                break

            res_map = {r.get("id"): r for r in ai_results if isinstance(r, dict)}

            for idx, item in enumerate(batch):
                ai_res = res_map.get(idx)
                if not ai_res:
                    if item["is_matched_ip"] and not item.get("from_prelaunch"):
                        prelaunch_rows.append([
                            item["domain"],
                            f"{item['ip']} ({item['label']})",
                            today_jst,
                            "",
                            "",
                            "",
                            "",
                            "公開前",
                            "AI未返却退避",
                            "",
                            "",
                            False,
                            False
                        ])
                    continue

                company_name = clean_cell_text(ai_res.get("company_name"), 100)
                pref = clean_cell_text(ai_res.get("prefecture"), 20)
                address = clean_cell_text(ai_res.get("address"), 200)
                major_ind = clean_cell_text(ai_res.get("major_industry"), 40)
                detail_ind = clean_cell_text(ai_res.get("industry_detail"), 100)
                capital = clean_cell_text(ai_res.get("capital"), 40)
                employees = clean_cell_text(ai_res.get("employees"), 40)

                ai_phone = normalize_jp_phone(clean_cell_text(ai_res.get("phone"), 30))
                html_best_phone = select_best_jp_phone(item.get("tel_list", []))
                phone = ai_phone if ai_phone else html_best_phone

                is_competitor = (
                    major_ind == "IT・Web・通信"
                    or bool(COMPETITOR_DETAIL_PATTERN.search(detail_ind))
                    or bool(COMPETITOR_DETAIL_PATTERN.search(company_name))
                )
                is_public = (
                    bool(PUBLIC_ORG_PATTERN.search(company_name))
                    or bool(PUBLIC_ORG_PATTERN.search(detail_ind))
                )
                if is_competitor or is_public:
                    drop_stats["competitor_or_public"] += 1
                    if item.get("from_prelaunch"):
                        remove_prelaunch_list.append(item["domain"])
                    continue

                if ai_res.get("is_japan_business") is not True or ai_res.get("is_newly_launched") is not True:
                    drop_stats["ai_false"] += 1
                    if item.get("from_prelaunch"):
                        remove_prelaunch_list.append(item["domain"])
                    continue

                if pref and pref not in VALID_JP_PREFECTURES:
                    pref = ""

                if not phone:
                    drop_stats["no_phone_hold"] += 1
                    # 電話番号未掲載（画像内番号・フォームのみ等）の日本企業はすべて「公開前」に保存して追跡
                    if item.get("from_prelaunch"):
                        update_prelaunch_list.append({
                            "domain": item["domain"],
                            "title": company_name,
                            "reason": "本公開済・電話番号未掲載"
                        })
                    else:
                        prelaunch_rows.append([
                            item["domain"],
                            f"{item['ip']} ({item['label']})",
                            today_jst,
                            company_name,
                            pref,
                            address,
                            "",
                            "公開前",
                            "本公開済・電話番号未掲載",
                            "",
                            "",
                            False,
                            False
                        ])
                    continue

                row_data = [
                    item["domain"],
                    f"{item['ip']} ({item['label']})",
                    today_jst,
                    company_name,
                    pref,
                    address,
                    phone,
                    major_ind,
                    detail_ind,
                    capital,
                    employees,
                    False,
                    False
                ]

                if item["is_matched_ip"]:
                    new_rows.append(row_data)
                    if item.get("from_prelaunch"):
                        remove_prelaunch_list.append(item["domain"])
                else:
                    unmatched_rows.append(row_data)

            if i + GEMINI_BATCH_SIZE < len(valid_sites):
                await asyncio.sleep(2.0)

        print(f"[{TARGET_OPERATOR}] 判定内訳 -> 即架電通過: {len(new_rows) + len(unmatched_rows)} 件 / 同業・自治体除外: {drop_stats['competitor_or_public']} 件 / AI対象外除外: {drop_stats['ai_false']} 件 / 番号未掲載(公開前退避): {drop_stats['no_phone_hold']} 件")

        payload = {
            "log_updates": {} if ai_failed else log_updates,
            "add_pending": new_pending[:300],
            "remove_pending": [] if ai_failed else resolved_pending,
            "rows": new_rows,
            "unmatched_rows": unmatched_rows,
            "prelaunch_rows": prelaunch_rows,
            "update_prelaunch": [] if html_timed_out else update_prelaunch_list,
            "remove_prelaunch": remove_prelaunch_list
        }

        for attempt in range(15):
            try:
                async with session.post(GAS_WEBAPP_URL, json=payload, timeout=45) as post_resp:
                    res_data = await post_resp.json()
                    if res_data.get("status") == "ok":
                        print(f"[{TARGET_OPERATOR}] GAS送信完了（新着: {res_data.get('added', 0)} 件 / 指定外: {res_data.get('added_unmatched', 0)} 件 / 公開前追加: {res_data.get('added_prelaunch', 0)} 件 / 公開前昇格削除: {res_data.get('removed_prelaunch', 0)} 件 / 進捗保存: {'保留(次回リトライ)' if ai_failed else '更新完了'}）")
                        break
                    print(f"[{TARGET_OPERATOR}] GASロック待機リトライ ({attempt + 1}/15): {res_data}")
            except Exception as e:
                print(f"[{TARGET_OPERATOR}] GAS送信リトライ ({attempt + 1}/15): {e}")
            await asyncio.sleep(random.uniform(4.0, 8.0) + attempt * 2)

if __name__ == "__main__":
    asyncio.run(main())
