import base64
import datetime
import hashlib
import html
import ipaddress
import json
import os
import random
import re
import socket
import struct
import sys
import time
import urllib.parse
import warnings
from concurrent.futures import ThreadPoolExecutor, as_completed

import dns.resolver
import requests
import urllib3
from bs4 import BeautifulSoup, XMLParsedAsHTMLWarning
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ExtensionOID, NameOID
from google import genai
from google.genai import types

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)

GAS_WEBAPP_URL = os.environ.get("GAS_WEBAPP_URL", "").strip()
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "").strip()

OPERATOR_ARG = sys.argv[1].strip().lower() if len(sys.argv) > 1 else "all"

MAX_BATCH_ENTRIES = 50000
CT_FETCH_STEP = 256
JOB_SOFT_TIMEOUT_SEC = 660  # 11分で安全切り上げ（未処理分は進捗ロック保護）
DNS_TIMEOUT_SEC = 3.5
HTTP_TIMEOUT_MATCHED = 10.0
HTTP_TIMEOUT_UNMATCHED = 6.0

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
]

# 明らかに業務対象外の大手プラットフォーム・システム系のみ除外（demo/test/stg/sakura/xsrvは除外しない）
HARD_EXCLUDED_SUFFIXES = (
    ".amazonaws.com",
    ".googleusercontent.com",
    ".cloudfront.net",
    ".azurewebsites.net",
    ".herokuapp.com",
    ".github.io",
    ".gitlab.io",
    ".pages.dev",
    ".workers.dev",
    ".vercel.app",
    ".netlify.app",
    ".shopify.com",
    ".myshopify.com",
    ".wixsite.com",
    ".wordpress.com",
    ".blogspot.com",
    ".fc2.com",
    ".amebaownd.com",
    ".base.shop",
    ".stores.jp",
    ".google.com",
    ".yahoo.co.jp",
    ".rakuten.co.jp",
    ".amazon.co.jp",
    ".apple.com",
    ".microsoft.com",
    ".office.com",
    ".adobe.com",
    ".ac.jp",
    ".ed.jp",
    ".go.jp",
    ".lg.jp",
)

NOISE_SUBDOMAIN_PREFIXES = (
    "mail.",
    "smtp.",
    "pop.",
    "pop3.",
    "imap.",
    "webmail.",
    "autodiscover.",
    "cpanel.",
    "whm.",
    "webdisk.",
    "cpcalendars.",
    "cpcontacts.",
    "ns1.",
    "ns2.",
    "ns3.",
    "ns4.",
    "dns.",
    "vpn.",
    "ftp.",
    "sftp.",
    "ssh.",
    "db.",
    "mysql.",
    "phpmyadmin.",
    "api.",
    "cdn.",
    "static.",
    "assets.",
    "img.",
    "images.",
    "media.",
)

# 制作会社自身のドメイン（クライアントではなく制作会社自社サイトを除外する用）
AGENCY_SELF_DOMAINS = {
    "rm-hd.co.jp",
    "rm-tokyo.co.jp",
    "sungrove.co.jp",
    "sk-tsushin.co.jp",
    "share-inc.co.jp",
    "share-kk.co.jp",
}

PRELAUNCH_KEYWORDS = (
    "coming soon",
    "under construction",
    "maintenance",
    "now printing",
    "in preparation",
    "welcome to nginx",
    "apache2 ubuntu default page",
    "apache2 debian default page",
    "iis windows server",
    "test page for the http server",
    "plesk obsidian",
    "準備中",
    "公開準備",
    "制作中",
    "工事中",
    "メンテナンス中",
    "リニューアル準備",
    "ただいま準備",
    "サイト公開まで",
    "オープン準備",
    "ドメイン取得完了",
    "初期設定が完了",
    "サーバー設定が完了",
    "アクセス権がありません",
    "forbidden",
    "access denied",
)


def log(msg: str):
    print(f"[{OPERATOR_ARG}] {msg}", flush=True)


def normalize_host_key(domain: str) -> str:
    d = str(domain or "").strip().lower()
    d = re.sub(r"^https?://", "", d).split("/")[0].split(":")[0]
    if d.startswith("*."):
        d = d[2:]
    if d.startswith("www."):
        d = d[4:]
    return d.strip(".")


def clean_fqdn(domain: str) -> str:
    d = str(domain or "").strip().lower()
    d = re.sub(r"^https?://", "", d).split("/")[0].split(":")[0]
    if d.startswith("*."):
        d = d[2:]
    return d.strip(".")


def get_gas_config() -> dict:
    if not GAS_WEBAPP_URL:
        raise RuntimeError("GAS_WEBAPP_URL が未設定です。")
    for attempt in range(4):
        try:
            resp = requests.get(GAS_WEBAPP_URL, params={"action": "get_config"}, timeout=35)
            resp.raise_for_status()
            data = resp.json()
            if data.get("status") == "ok":
                return data
        except Exception as e:
            log(f"GAS設定取得リトライ ({attempt+1}/4): {e}")
            time.sleep(2 + attempt * 2)
    raise RuntimeError("GAS設定の取得に失敗しました。")


def post_gas_results(payload: dict) -> dict:
    if not GAS_WEBAPP_URL:
        return {"status": "error"}
    for attempt in range(8):
        try:
            resp = requests.post(
                GAS_WEBAPP_URL,
                data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                timeout=45,
            )
            data = resp.json()
            if data.get("status") == "ok":
                return data
            if data.get("status") == "busy":
                wait_sec = random.uniform(3.0, 8.0) + attempt * 1.5
                log(f"GASロック競合(busy)のため {wait_sec:.1f}秒 待機して再送 ({attempt+1}/8)")
                time.sleep(wait_sec)
                continue
            log(f"GAS応答エラー: {data}")
        except Exception as e:
            log(f"GAS送信例外 ({attempt+1}/8): {e}")
        time.sleep(3 + attempt * 2)
    return {"status": "failed"}


def classify_operator(op_name: str, desc: str) -> str:
    text = f"{op_name} {desc}".lower()
    if "google" in text:
        return "google"
    if "cloudflare" in text:
        return "cloudflare"
    if "sectigo" in text or "comodo" in text:
        return "sectigo"
    if "let's encrypt" in text or "letsencrypt" in text or "oak" in text:
        return "letsencrypt"
    if "digicert" in text:
        return "digicert"
    return "other"


def fetch_active_ct_logs() -> list:
    url = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
    resp = requests.get(url, timeout=25)
    resp.raise_for_status()
    data = resp.json()
    logs = []
    for op in data.get("operators", []):
        op_name = op.get("name", "")
        for entry in op.get("logs", []):
            state = entry.get("state", {})
            if "usable" not in state and "qualified" not in state:
                continue
            log_url = entry.get("url", "").rstrip("/")
            if not log_url:
                continue
            desc = entry.get("description", "")
            bucket = classify_operator(op_name, desc)
            if OPERATOR_ARG != "all" and bucket != OPERATOR_ARG:
                continue
            log_id_b64 = entry.get("log_id", "")
            short_key = hashlib.sha1(log_url.encode("utf-8")).hexdigest()[:12]
            logs.append(
                {
                    "key": f"{bucket}_{short_key}",
                    "url": log_url,
                    "desc": desc,
                    "log_id": log_id_b64,
                }
            )
    return logs


def extract_domains_from_x509_der(der_bytes: bytes) -> list:
    domains = []
    try:
        cert = x509.load_der_x509_certificate(der_bytes, default_backend())
        try:
            san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            for dns_name in san.value.get_values_for_type(x509.DNSName):
                if dns_name:
                    domains.append(dns_name)
        except x509.ExtensionNotFound:
            pass
        if not domains:
            for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
                if attr.value and "." in attr.value:
                    domains.append(attr.value)
    except Exception:
        pass
    return domains


def parse_ct_entry(leaf_input_b64: str, extra_data_b64: str) -> list:
    try:
        leaf = base64.b64decode(leaf_input_b64)
        if len(leaf) < 12:
            return []
        entry_type = struct.unpack(">H", leaf[10:12])[0]
        if entry_type == 0:  # X509Entry
            if len(leaf) < 15:
                return []
            cert_len = int.from_bytes(leaf[12:15], "big")
            der = leaf[15 : 15 + cert_len]
            return extract_domains_from_x509_der(der)
        elif entry_type == 1:  # PrecertEntry
            extra = base64.b64decode(extra_data_b64)
            if len(extra) < 3:
                return []
            cert_len = int.from_bytes(extra[0:3], "big")
            der = extra[3 : 3 + cert_len]
            return extract_domains_from_x509_der(der)
    except Exception:
        pass
    return []


def fetch_ct_log_slice(log_info: dict, start_idx: int, end_idx: int) -> tuple:
    base_url = log_info["url"]
    domains_found = []
    last_fetched_idx = start_idx - 1
    cur = start_idx
    while cur <= end_idx:
        batch_end = min(cur + CT_FETCH_STEP - 1, end_idx)
        try:
            r = requests.get(
                f"{base_url}/ct/v1/get-entries",
                params={"start": cur, "end": batch_end},
                timeout=20,
            )
            if r.status_code != 200:
                break
            entries = r.json().get("entries", [])
            if not entries:
                break
            for item in entries:
                doms = parse_ct_entry(item.get("leaf_input", ""), item.get("extra_data", ""))
                domains_found.extend(doms)
            last_fetched_idx = cur + len(entries) - 1
            cur = last_fetched_idx + 1
        except Exception:
            break
    return domains_found, last_fetched_idx


def is_candidate_domain(fqdn: str) -> bool:
    if not fqdn or "." not in fqdn or len(fqdn) > 253:
        return False
    if any(c in fqdn for c in (" ", "_", "@", "/")):
        return False
    if fqdn.endswith(HARD_EXCLUDED_SUFFIXES):
        return False
    if fqdn.startswith(NOISE_SUBDOMAIN_PREFIXES):
        return False
    key = normalize_host_key(fqdn)
    if key in AGENCY_SELF_DOMAINS:
        return False
    # 階層が深すぎるシステムサブドメイン除外（例: a.b.c.d.example.com）
    parts = key.split(".")
    if key.endswith(".jp"):
        if len(parts) > 4:
            return False
    else:
        if len(parts) > 3:
            return False
    return True


def resolve_domain_ips(fqdn: str) -> tuple:
    """
    元FQDNでDNS照会し、失敗時はwww.あり/なしを切り替えてリトライ。
    CNAME経由のAレコードもdnspythonが自動追跡する。
    戻り値: (resolved_fqdn, [ip_list])
    """
    alt_fqdn = fqdn[4:] if fqdn.startswith("www.") else f"www.{fqdn}"
    candidates = [fqdn, alt_fqdn]

    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = DNS_TIMEOUT_SEC
    resolver.lifetime = DNS_TIMEOUT_SEC
    resolver.nameservers = ["8.8.8.8", "1.1.1.1", "8.8.4.4"]

    for host in candidates:
        ips = []
        try:
            answers = resolver.resolve(host, "A")
            for rdata in answers:
                ips.append(rdata.to_text())
        except Exception:
            pass
        if not ips:
            try:
                infos = socket.getaddrinfo(host, 443, socket.AF_INET)
                for info in infos:
                    ip = info[4][0]
                    if ip not in ips:
                        ips.append(ip)
            except Exception:
                pass
        if ips:
            return host, ips
    return fqdn, []


def match_target_ip(ips: list, exact_ip_map: dict, prefix24_map: dict, is_jp: bool) -> tuple:
    """
    1. 完全IP一致を最優先で判定
    2. 完全一致しない場合、JPドメインに限り/24プレフィックス一致を許容
    """
    for ip in ips:
        if ip in exact_ip_map:
            return True, ip, exact_ip_map[ip], "exact"
    if is_jp:
        for ip in ips:
            p24 = ".".join(ip.split(".")[:3])
            if p24 in prefix24_map:
                return True, ip, prefix24_map[p24], "prefix24"
    return False, (ips[0] if ips else ""), "", ""


def decode_html_bytes(raw_bytes: bytes, header_charset: str = "") -> str:
    if not raw_bytes:
        return ""
    head_ascii = raw_bytes[:2048].decode("ascii", errors="ignore").lower()
    m = re.search(r'charset=["\']?\s*([a-z0-9\-_]+)', head_ascii)
    detected = m.group(1) if m else header_charset.lower()

    enc_candidates = []
    if detected:
        if "shift" in detected or "sjis" in detected or "932" in detected:
            enc_candidates.append("cp932")
        elif "euc" in detected:
            enc_candidates.append("euc_jp")
        else:
            enc_candidates.append(detected)
    enc_candidates.extend(["utf-8", "cp932", "euc_jp"])

    for enc in enc_candidates:
        try:
            return raw_bytes.decode(enc)
        except Exception:
            continue
    return raw_bytes.decode("utf-8", errors="replace")


def extract_rich_text_from_html(html_text: str, base_url: str) -> tuple:
    """
    通常HTML + Next.js(__NEXT_DATA__) / JSON-LD / OGP / メタ情報から本文抽出し、
    下層ページ(会社概要・特商法等)とmeta refresh先URLも返す。
    """
    soup = BeautifulSoup(html_text, "html.parser")

    # meta refresh 検出
    meta_redirect = ""
    for meta in soup.find_all("meta"):
        http_equiv = str(meta.get("http-equiv", "")).lower()
        if http_equiv == "refresh":
            content = str(meta.get("content", ""))
            m = re.search(r"url\s*=\s*['\"]?([^'\"\s>]+)", content, re.I)
            if m:
                meta_redirect = urllib.parse.urljoin(base_url, m.group(1))
                break

    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    meta_desc = ""
    for meta in soup.find_all("meta"):
        name_attr = str(meta.get("name", "") or meta.get("property", "")).lower()
        if name_attr in ("description", "og:description", "og:title", "og:site_name"):
            c = str(meta.get("content", "")).strip()
            if c:
                meta_desc += f" {c}"

    # JS描画サイト（STUDIO / Next.js / JSON-LD）用データ抽出
    structured_chunks = []
    for script in soup.find_all("script"):
        s_id = str(script.get("id", ""))
        s_type = str(script.get("type", "")).lower()
        if s_id == "__NEXT_DATA__" or "json" in s_type:
            raw_json = script.get_text(strip=True)
            if raw_json:
                # 日本語文字列や法人・住所キーワード部分を抽出
                jp_tokens = re.findall(
                    r'["\']([^"\']{2,120}(?:株式会社|有限会社|合同会社|〒\d{3}|都|道|府|県|市|区|TEL|電話|事業|サービス|代表)[^"\']{0,120})["\']',
                    raw_json,
                )
                if jp_tokens:
                    structured_chunks.extend(jp_tokens[:30])

    # 下層リンク抽出（href および data-href）
    sub_links = []
    target_kw = ("company", "about", "corporate", "profile", "overview", "law", "tokushoho", "会社", "概要", "企業", "店舗", "特商")
    for tag in soup.find_all(["a", "button", "div", "li"]):
        href = tag.get("href") or tag.get("data-href") or ""
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        link_text = tag.get_text(" ", strip=True).lower()
        href_lower = href.lower()
        if any(k in href_lower or k in link_text for k in target_kw):
            full_u = urllib.parse.urljoin(base_url, href)
            if urllib.parse.urlparse(full_u).netloc == urllib.parse.urlparse(base_url).netloc:
                if full_u not in sub_links:
                    sub_links.append(full_u)

    for tag in soup(["script", "style", "noscript", "svg"]):
        tag.decompose()

    body_text = soup.get_text(" ", strip=True)
    body_text = re.sub(r"\s+", " ", body_text)

    combined = f"タイトル: {title}\n概要: {meta_desc}\n本文: {body_text}"
    if structured_chunks:
        combined += "\n構造化データ: " + " / ".join(dict.fromkeys(structured_chunks))

    return combined[:7000], sub_links[:3], meta_redirect


def fetch_site_details(fqdn: str, is_matched_ip: bool) -> dict:
    """
    戻り値:
      status: "published" | "prelaunch" | "skip"
      reason: str
      text: str
      final_host: str
    """
    timeout = HTTP_TIMEOUT_MATCHED if is_matched_ip else HTTP_TIMEOUT_UNMATCHED
    alt_fqdn = fqdn[4:] if fqdn.startswith("www.") else f"www.{fqdn}"
    urls_to_try = [
        f"https://{fqdn}/",
        f"http://{fqdn}/",
        f"https://{alt_fqdn}/",
    ]

    last_reason = "接続タイムアウト/SSL反映待ち"
    session = requests.Session()

    for idx, url in enumerate(urls_to_try):
        headers = {
            "User-Agent": USER_AGENTS[idx % len(USER_AGENTS)],
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "ja,en-US;q=0.7,en;q=0.3",
        }
        try:
            resp = session.get(url, headers=headers, timeout=timeout, verify=False, allow_redirects=True)
            code = resp.status_code
            if code in (401, 403, 406, 429, 503):
                last_reason = f"アクセス制限/WAF/準備中 (HTTP {code})"
                continue
            if code >= 400:
                last_reason = f"HTTPエラー ({code})"
                continue

            charset = resp.encoding or ""
            html_str = decode_html_bytes(resp.content, charset)
            text, sub_links, meta_redirect = extract_rich_text_from_html(html_str, resp.url)

            if meta_redirect:
                try:
                    r2 = session.get(meta_redirect, headers=headers, timeout=timeout, verify=False, allow_redirects=True)
                    if r2.status_code < 400:
                        html_str2 = decode_html_bytes(r2.content, r2.encoding or "")
                        text, sub_links, _ = extract_rich_text_from_html(html_str2, r2.url)
                except Exception:
                    pass

            lower_text = text.lower()
            jp_chars = len(re.findall(r"[ぁ-んァ-ヶ一-龠]", text))
            total_clean_len = len(re.sub(r"\s+", "", text))

            # 準備中・デフォルト画面判定
            if any(kw in lower_text for kw in PRELAUNCH_KEYWORDS) and jp_chars < 120:
                return {
                    "status": "prelaunch" if is_matched_ip else "skip",
                    "reason": "公開前・準備中/デフォルト画面",
                    "text": text[:1500],
                    "final_host": fqdn,
                }

            # 文字数が極端に少ない（空ページ・構築中）
            if total_clean_len < 40 or (jp_chars < 15 and not is_matched_ip):
                return {
                    "status": "prelaunch" if is_matched_ip else "skip",
                    "reason": "コンテンツ構築中（文字数不足）",
                    "text": text[:1500],
                    "final_host": fqdn,
                }

            # 実績IP一致でも日本語がほぼ無い場合（海外デフォルト画面等）は公開前へ
            if is_matched_ip and jp_chars < 15:
                return {
                    "status": "prelaunch",
                    "reason": "公開前・日本語コンテンツ未掲載",
                    "text": text[:1500],
                    "final_host": fqdn,
                }

            # 下層ページ（会社概要など）を最大2ページ追加取得して情報補完
            extra_texts = []
            for sub_u in sub_links[:2]:
                try:
                    sr = session.get(sub_u, headers=headers, timeout=5.0, verify=False, allow_redirects=True)
                    if sr.status_code < 400:
                        s_html = decode_html_bytes(sr.content, sr.encoding or "")
                        s_text, _, _ = extract_rich_text_from_html(s_html, sr.url)
                        extra_texts.append(s_text[:3000])
                except Exception:
                    pass

            full_text = text
            if extra_texts:
                full_text += "\n\n【下層ページ情報】\n" + "\n---\n".join(extra_texts)

            return {
                "status": "published",
                "reason": "正常取得",
                "text": full_text[:11000],
                "final_host": fqdn,
            }

        except requests.exceptions.SSLError:
            last_reason = "SSL証明書反映待ち/SNI不一致"
        except requests.exceptions.Timeout:
            last_reason = "接続タイムアウト（応答遅延/ファイアウォール）"
        except Exception as e:
            last_reason = f"接続待機中 ({type(e).__name__})"

    # 全URL失敗時：実績IP一致なら絶対に捨てず「公開前」へ送る
    if is_matched_ip:
        return {
            "status": "prelaunch",
            "reason": last_reason,
            "text": "",
            "final_host": fqdn,
        }
    return {"status": "skip", "reason": last_reason, "text": "", "final_host": fqdn}


def get_available_gemini_models(client: genai.Client) -> list:
    preferred = [
        "gemini-2.5-flash-lite",
        "gemini-2.5-flash",
        "gemini-2.0-flash-lite",
        "gemini-2.0-flash",
    ]
    try:
        available = []
        for m in client.models.list():
            name = m.name.replace("models/", "")
            if "flash" in name and "audio" not in name and "image" not in name:
                available.append(name)
        ordered = [p for p in preferred if p in available]
        for a in available:
            if a not in ordered:
                ordered.append(a)
        if ordered:
            return ordered[:4]
    except Exception:
        pass
    return preferred


def analyze_batch_with_gemini(client: genai.Client, models: list, batch_items: list) -> tuple:
    """
    戻り値: (results_dict, ai_failed_bool)
    """
    if not batch_items:
        return {}, False

    prompt_entries = []
    for item in batch_items:
        prompt_entries.append(
            {
                "domain": item["domain"],
                "is_matched_ip": item["is_matched_ip"],
                "content": item["text"][:4500],
            }
        )

    system_prompt = """あなたは日本の法人・店舗営業リスト作成の専門アナリストです。
与えられたWebサイト群（JSON配列）を解析し、各ドメインについて以下のJSON配列だけを返してください（Markdownコードブロック不要、純粋なJSONのみ）。

【判定ルール】
1. is_matched_ip が true のドメインは、制作会社が納品した日本の顧客サイトであることが確定しています。
   - Web制作会社自身の自社サイトや、明らかな海外スパム・エラーページである場合のみ keep: false にし、それ以外は情報量が少ないLPや開業直後サイトであっても **必ず keep: true** にしてください。
2. is_matched_ip が false のドメインは、日本国内の事業・店舗・団体サイトであれば keep: true、海外サイト・個人ブログ・アダルト・エラーページは keep: false にしてください。
3. 会社名・屋号、都道府県、住所、電話番号、大業種、業種詳細、資本金、従業員数をサイト本文から正確に抽出してください（記載がない項目は空文字 "" にする。推測で捏造しない）。

【出力JSONフォーマット】
[
  {
    "domain": "入力と同じdomain",
    "keep": true,
    "company_name": "会社名または店舗・屋号",
    "prefecture": "都道府県（例: 東京都）",
    "address": "市区町村以降の住所",
    "phone": "電話番号",
    "industry_major": "大業種（例: 建設・不動産 / 医療・福祉 / 飲食・宿泊 / 美容・サロン / 小売・EC / IT・Web / 士業・コンサル / 製造・卸 / サービス・その他）",
    "industry_detail": "具体的な事業内容（20文字以内）",
    "capital": "資本金（記載あれば）",
    "employees": "従業員数（記載あれば）"
  }
]"""

    user_content = json.dumps(prompt_entries, ensure_ascii=False)

    for model_name in models:
        for attempt in range(2):
            try:
                resp = client.models.generate_content(
                    model=model_name,
                    contents=[system_prompt, user_content],
                    config=types.GenerateContentConfig(
                        temperature=0.1,
                        response_mime_type="application/json",
                    ),
                )
                raw = resp.text.strip()
                raw = re.sub(r"^```json\s*|\s*```$", "", raw, flags=re.I).strip()
                parsed = json.loads(raw)
                res_map = {}
                for row in parsed:
                    d = str(row.get("domain", "")).strip()
                    if d:
                        res_map[d] = row
                return res_map, False
            except Exception as e:
                err_str = str(e)
                log(f"Gemini切替/リトライ ({attempt+1}, model={model_name}): {err_str[:140]}")
                if "429" in err_str or "RESOURCE_EXHAUSTED" in err_str:
                    time.sleep(4)
                    break  # 次のモデルへ切替
                time.sleep(2)

    return {}, True


def main():
    start_time = time.time()
    today_str = datetime.datetime.now(
        datetime.timezone(datetime.timedelta(hours=9))
    ).strftime("%Y-%m-%d")

    config = get_gas_config()
    ip_entries = config.get("ips", [])
    if not ip_entries:
        log("対象IPリストが空です。「設定」シートを確認してください。")
        return

    exact_ip_map = {}
    prefix24_map = {}
    for entry in ip_entries:
        ip = str(entry.get("ip", "")).strip()
        name = str(entry.get("name", "指定サーバー")).strip()
        try:
            ipaddress.ip_address(ip)
            exact_ip_map[ip] = name
            p24 = ".".join(ip.split(".")[:3])
            if p24 not in prefix24_map:
                prefix24_map[p24] = name
        except ValueError:
            continue

    existing_keys = set(config.get("existing_domains", []))
    ct_state = config.get("ct_state", {})
    pending_domains = config.get("pending_domains", [])

    client = genai.Client(api_key=GEMINI_API_KEY)
    models = get_available_gemini_models(client)
    log(f"利用可能Geminiモデル候補: {models}")

    logs = fetch_active_ct_logs()
    if not logs:
        log("該当オペレーターのアクティブCTログが見つかりませんでした。")
        return

    raw_candidates = []
    proposed_log_updates = {}
    fetched_from_ct = {}

    for log_info in logs:
        if time.time() - start_time > JOB_SOFT_TIMEOUT_SEC * 0.45:
            break
        lkey = log_info["key"]
        lurl = log_info["url"]
        try:
            sth = requests.get(f"{lurl}/ct/v1/get-sth", timeout=15).json()
            tree_size = int(sth.get("tree_size", 0))
            if tree_size <= 0:
                continue
            latest_idx = tree_size - 1
            saved_idx = ct_state.get(lkey)
            if saved_idx is None:
                start_idx = max(0, latest_idx - 25000)
            else:
                start_idx = int(saved_idx) + 1
            if start_idx > latest_idx:
                continue
            end_idx = min(latest_idx, start_idx + MAX_BATCH_ENTRIES - 1)
            doms, last_done = fetch_ct_log_slice(log_info, start_idx, end_idx)
            lag = max(0, latest_idx - last_done)
            log(f"{lkey} 差分取得: {start_idx} -> {last_done} (最新: {latest_idx} / 残りラグ: {lag})")
            if last_done >= start_idx:
                proposed_log_updates[lkey] = last_done
                fetched_from_ct[lkey] = doms
                raw_candidates.extend(doms)
        except Exception as e:
            log(f"{lkey} STH取得スキップ: {e}")

    # 保留キュー（DNS未解決ドメイン）も今回チェック対象に合流
    all_raw = list(pending_domains) + raw_candidates
    unique_fqdns = {}
    for d in all_raw:
        fqdn = clean_fqdn(d)
        if not is_candidate_domain(fqdn):
            continue
        key = normalize_host_key(fqdn)
        if key in existing_keys:
            continue
        # www.なしを優先しつつ、元FQDNを保持
        if key not in unique_fqdns or (unique_fqdns[key].startswith("www.") and not fqdn.startswith("www.")):
            unique_fqdns[key] = fqdn

    candidate_list = list(unique_fqdns.values())
    log(f"フィルタ通過・DNS照会対象ドメイン数: {len(candidate_list)} (うち保留再試行: {len(pending_domains)})")

    matched_targets = []
    unmatched_targets = []
    add_pending = []
    remove_pending = []
    timed_out_early = False

    # 並列DNS照会
    with ThreadPoolExecutor(max_workers=35) as pool:
        future_map = {pool.submit(resolve_domain_ips, fqdn): fqdn for fqdn in candidate_list}
        for fut in as_completed(future_map):
            if time.time() - start_time > JOB_SOFT_TIMEOUT_SEC * 0.72:
                timed_out_early = True
                break
            orig_fqdn = future_map[fut]
            try:
                resolved_fqdn, ips = fut.result()
                if not ips:
                    add_pending.append(orig_fqdn)
                    continue
                remove_pending.append(orig_fqdn)
                is_jp = resolved_fqdn.endswith(".jp")
                is_match, rep_ip, srv_name, match_type = match_target_ip(
                    ips, exact_ip_map, prefix24_map, is_jp
                )
                item = {
                    "domain": resolved_fqdn,
                    "ip": rep_ip,
                    "server_name": srv_name,
                    "is_matched_ip": is_match,
                    "is_jp": is_jp,
                }
                if is_match:
                    matched_targets.append(item)
                else:
                    unmatched_targets.append(item)
            except Exception:
                add_pending.append(orig_fqdn)

    # 指定外調査対象は.jp優先で最大600件までWeb確認（実績IP一致は全件無制限でWeb確認）
    unmatched_jp = [x for x in unmatched_targets if x["is_jp"]]
    unmatched_other = [x for x in unmatched_targets if not x["is_jp"]]
    random.shuffle(unmatched_other)
    selected_unmatched = (unmatched_jp + unmatched_other)[:600]

    log(
        f"実績IP一致: {len(matched_targets)} 件 / 指定外調査対象: {len(selected_unmatched)} 件 "
        f"(.jp: {len(unmatched_jp)}, 非JP: {len(unmatched_other)}) / 新規保留: {len(add_pending)} 件"
    )

    to_fetch = matched_targets + selected_unmatched
    published_items = []
    prelaunch_rows = []

    with ThreadPoolExecutor(max_workers=25) as pool:
        future_map = {
            pool.submit(fetch_site_details, item["domain"], item["is_matched_ip"]): item
            for item in to_fetch
        }
        for fut in as_completed(future_map):
            if time.time() - start_time > JOB_SOFT_TIMEOUT_SEC * 0.90:
                timed_out_early = True
                break
            item = future_map[fut]
            try:
                res = fut.result()
                st = res["status"]
                if st == "published":
                    item["text"] = res["text"]
                    published_items.append(item)
                elif st == "prelaunch" and item["is_matched_ip"]:
                    ip_label = f"{item['ip']} ({item['server_name']})"
                    prelaunch_rows.append(
                        [
                            item["domain"],
                            ip_label,
                            today_str,
                            f"【公開前】{res['reason']}",
                            "",
                            "",
                            "",
                            "",
                            "",
                            "",
                            "",
                            False,
                            False,
                        ]
                    )
            except Exception:
                if item["is_matched_ip"]:
                    ip_label = f"{item['ip']} ({item['server_name']})"
                    prelaunch_rows.append(
                        [
                            item["domain"],
                            ip_label,
                            today_str,
                            "【公開前】取得例外",
                            "",
                            "",
                            "",
                            "",
                            "",
                            "",
                            "",
                            False,
                            False,
                        ]
                    )

    log(f"本公開HTML有効: {len(published_items)} 件 / 公開前検出: {len(prelaunch_rows)} 件")

    # Gemini AI解析（25件ずつバッチ処理）
    new_rows = []
    unmatched_rows = []
    ai_failed_any = False
    ai_passed = 0
    ai_excluded = 0

    BATCH_SIZE = 25
    for i in range(0, len(published_items), BATCH_SIZE):
        batch = published_items[i : i + BATCH_SIZE]
        ai_map, failed = analyze_batch_with_gemini(client, models, batch)
        if failed:
            ai_failed_any = True
            # AI障害時でも実績IP一致ドメインは取りこぼさず「公開前/AI再確認待ち」として救済出力
            for item in batch:
                if item["is_matched_ip"]:
                    ip_label = f"{item['ip']} ({item['server_name']})"
                    prelaunch_rows.append(
                        [
                            item["domain"],
                            ip_label,
                            today_str,
                            "【AI一時制限・要確認】",
                            "",
                            "",
                            "",
                            "",
                            "",
                            "",
                            "",
                            False,
                            False,
                        ]
                    )
            continue

        for item in batch:
            dom = item["domain"]
            info = ai_map.get(dom, {})
            keep = bool(info.get("keep", item["is_matched_ip"]))
            if not keep and not item["is_matched_ip"]:
                ai_excluded += 1
                continue
            if not keep and item["is_matched_ip"]:
                # 実績IP一致でAIがfalseにした場合も念のため公開前シートへ退避して取りこぼしゼロにする
                ip_label = f"{item['ip']} ({item['server_name']})"
                prelaunch_rows.append(
                    [
                        dom,
                        ip_label,
                        today_str,
                        f"【除外判定退避】{info.get('company_name', '')}",
                        info.get("prefecture", ""),
                        info.get("address", ""),
                        info.get("phone", ""),
                        info.get("industry_major", ""),
                        info.get("industry_detail", ""),
                        info.get("capital", ""),
                        info.get("employees", ""),
                        False,
                        False,
                    ]
                )
                ai_excluded += 1
                continue

            ai_passed += 1
            ip_label = (
                f"{item['ip']} ({item['server_name']})"
                if item["is_matched_ip"]
                else item["ip"]
            )
            row_data = [
                dom,
                ip_label,
                today_str,
                info.get("company_name", ""),
                info.get("prefecture", ""),
                info.get("address", ""),
                info.get("phone", ""),
                info.get("industry_major", ""),
                info.get("industry_detail", ""),
                info.get("capital", ""),
                info.get("employees", ""),
                False,
                False,
            ]
            if item["is_matched_ip"]:
                new_rows.append(row_data)
            else:
                unmatched_rows.append(row_data)

    log(f"判定内訳 -> 通過: {ai_passed} 件 / 除外・退避: {ai_excluded} 件")

    # 途中タイムアウトまたはAI障害発生時はCTインデックスを進めない（取りこぼし防止）
    final_log_updates = {} if (timed_out_early or ai_failed_any) else proposed_log_updates
    progress_status = (
        "進捗ロック保持（途中打ち切り/AI制限のため次回再試行）"
        if not final_log_updates and proposed_log_updates
        else "進捗保存: 更新完了"
    )

    payload = {
        "rows": new_rows,
        "unmatched_rows": unmatched_rows,
        "prelaunch_rows": prelaunch_rows,
        "log_updates": final_log_updates,
        "add_pending": add_pending,
        "remove_pending": remove_pending,
    }

    gas_res = post_gas_results(payload)
    log(
        f"GAS送信完了（新着: {gas_res.get('added', 0)} 件 / "
        f"指定外: {gas_res.get('added_unmatched', 0)} 件 / "
        f"公開前: {gas_res.get('added_prelaunch', 0)} 件 / {progress_status}）"
    )


if __name__ == "__main__":
    main()
