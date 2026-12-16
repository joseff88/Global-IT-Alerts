import os
import json
import re
import hashlib
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET

from pathlib import Path
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime
from html import unescape
from gmail_alerts import send_gmail

TOKEN = os.environ["TELEGRAM_BOT_TOKEN"]
CHAT_ID = os.environ["TELEGRAM_CHAT_ID"]

STATE_FILE = Path("alert_state.json")

SOURCES = {
    "Cloudflare": (
        "https://www.cloudflarestatus.com/api/v2/incidents/unresolved.json"
    ),
    "Microsoft Azure": (
        "https://azurestatuscdn.azureedge.net/en-us/status/feed/"
    ),
    "Microsoft MSRC": (
        "https://api.msrc.microsoft.com/update-guide/rss"
    ),
    "Fortinet PSIRT": (
        "https://www.fortiguard.com/rss/ir.xml"
    ),
    "CISA KEV": (
        "https://raw.githubusercontent.com/cisagov/kev-data/develop/"
        "known_exploited_vulnerabilities.json"
    )
}

WINDOW_HOURS = 48

CRITICAL_TERMS = (
    "critical",
    "zero-day",
    "zero day",
    "actively exploited",
    "exploitation detected",
    "remote code execution",
    "ransomware",
    "authentication bypass",
    "unauthenticated",
    "outage",
    "service disruption",
    "widespread",
    "global outage",
    "emergency update",
    "out-of-band",
    "security vulnerability",
    "privilege escalation",
    "security advisory",
)

VENDORS = (
    "microsoft",
    "fortinet",
    "vmware",
    "broadcom",
    "cisco",
)

MAX_ALERTS_PER_SOURCE = 5


def fetch(url):
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Global-IT-Alerts/2.0",
            "Accept": "application/json, application/rss+xml, application/xml, */*"
        }
    )

    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def load_state():
    if not STATE_FILE.exists():
        return set()

    with STATE_FILE.open("r", encoding="utf-8") as file:
        return set(json.load(file))


def save_state(state):
    temporary = STATE_FILE.with_suffix(".tmp")

    with temporary.open("w", encoding="utf-8") as file:
        json.dump(
            sorted(state),
            file,
            ensure_ascii=False,
            indent=2
        )

    temporary.replace(STATE_FILE)


def make_id(source, value):
    raw = f"{source}:{value}"

    return hashlib.sha256(
        raw.encode("utf-8")
    ).hexdigest()


def clean_text(text):
    text = re.sub(r"<[^>]+>", " ", text or "")
    text = unescape(text)
    return " ".join(text.split())


def send_telegram(message):
    url = f"https://api.telegram.org/bot{TOKEN}/sendMessage"

    payload = urllib.parse.urlencode({
        "chat_id": CHAT_ID,
        "text": message[:4000],
        "disable_web_page_preview": "true"
    }).encode("utf-8")

    request = urllib.request.Request(
        url,
        data=payload,
        method="POST"
    )

    with urllib.request.urlopen(request, timeout=30) as response:
        result = json.load(response)

    if not result.get("ok"):
        raise RuntimeError("Telegram mesajı gönderilemedi.")

    try:
        send_gmail(
            "Global IT Alerts - Kritik BT Uyarisi",
            message
        )
        print("Gmail bildirimi gonderildi.")

    except Exception as error:
        print(f"[GMAIL HATASI] {error}")


def is_recent(date_text):
    if not date_text:
        return False

    try:
        published = parsedate_to_datetime(date_text)

        if published.tzinfo is None:
            published = published.replace(tzinfo=timezone.utc)

        published = published.astimezone(timezone.utc)

        now = datetime.now(timezone.utc)

        return (
            now - timedelta(hours=WINDOW_HOURS)
            <= published
            <= now
        )

    except (ValueError, TypeError):
        return False


def is_critical(text):
    text = text.lower()

    return any(
        term in text
        for term in CRITICAL_TERMS
    )


def notify(source, alert_id, title, link, state):
    if alert_id in state:
        return False

    message = (
        f"🚨 KRİTİK BT UYARISI\n\n"
        f"Kaynak: {source}\n\n"
        f"Olay: {title}\n\n"
        f"Resmî bağlantı:\n{link}"
    )

    send_telegram(message)

    state.add(alert_id)
    save_state(state)

    print(f"[BILDIRIM] {source}: {title}")

    return True


def check_cloudflare(state):
    print("Cloudflare kontrol ediliyor...")

    data = json.loads(fetch(SOURCES["Cloudflare"]))

    incidents = data.get("incidents", [])

    print(f"Cloudflare: {len(incidents)} aktif olay.")

    candidates = []

    for incident in incidents:
        impact = incident.get("impact", "").lower()

        if impact not in ("major", "critical"):
            continue

        incident_id = incident.get("id", "")

        if not incident_id:
            continue

        candidates.append({
            "id": make_id("Cloudflare", incident_id),
            "title": incident.get("name", "Bilinmeyen olay"),
            "link": incident.get(
                "shortlink"
            ) or "https://www.cloudflarestatus.com"
        })

    return candidates


def parse_rss(source):
    print(f"{source} RSS kontrol ediliyor...")

    raw = fetch(SOURCES[source])
    root = ET.fromstring(raw)

    items = root.findall(".//item")

    print(f"{source}: {len(items)} RSS kaydı.")

    candidates = []

    for item in items:
        title = clean_text(item.findtext("title", ""))
        description = clean_text(
            item.findtext("description", "")
        )

        link = item.findtext("link", "").strip()
        guid = item.findtext("guid", "").strip()
        pub_date = item.findtext("pubDate", "").strip()

        if not title:
            continue

        if not is_recent(pub_date):
            continue

        combined = f"{title} {description}".lower()

        if source == "Microsoft Azure":
            matched = is_critical(combined)

        elif source == "Microsoft MSRC":
            matched = (
                is_critical(combined)
                and (
                    "cve-" in combined
                    or "critical" in combined
                    or "zero-day" in combined
                    or "actively exploited" in combined
                    or "out-of-band" in combined
                )
            )

        elif source == "Fortinet PSIRT":
            matched = (
                "critical" in combined
                or "actively exploited" in combined
                or "zero-day" in combined
                or "remote code execution" in combined
                or "authentication bypass" in combined
                or "unauthenticated" in combined
            )

        else:
            matched = False

        if not matched:
            continue

        candidates.append({
            "id": make_id(
                source,
                guid or link or title
            ),
            "title": title,
            "link": link or SOURCES[source]
        })

    return candidates


def check_cisa(state):
    print("CISA KEV kontrol ediliyor...")

    data = json.loads(fetch(SOURCES["CISA KEV"]))

    vulnerabilities = data.get("vulnerabilities", [])

    print(
        f"CISA KEV: {len(vulnerabilities)} kayıt kontrol ediliyor."
    )

    cutoff = (
        datetime.now(timezone.utc)
        - timedelta(hours=WINDOW_HOURS)
    ).date()

    candidates = []

    for item in vulnerabilities:
        vendor = item.get("vendorProject", "").lower()
        product = item.get("product", "")
        cve = item.get("cveID", "")
        date_added = item.get("dateAdded", "")

        if not any(name in vendor for name in VENDORS):
            continue

        try:
            added = datetime.strptime(
                date_added,
                "%Y-%m-%d"
            ).date()

        except ValueError:
            continue

        if added < cutoff:
            continue

        alert_id = make_id("CISA", cve)

        title = (
            f"{cve} | "
            f"{item.get('vendorProject', '')} "
            f"{product}\n"
            f"{item.get('vulnerabilityName', '')}"
        )

        link = (
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
        )

        candidates.append({
            "id": alert_id,
            "title": title,
            "link": link
        })

    return candidates


def process_source(source, function, state):
    marker = f"initialized-v2:{source}"

    first_run = marker not in state

    candidates = function(state)

    if first_run:
        print(
            f"{source}: İlk kontrol. "
            "Mevcut kayıtlar bildirilmeyecek."
        )

        for candidate in candidates:
            state.add(candidate["id"])

        state.add(marker)
        save_state(state)

        print(f"{source}: Başlangıç kaydı oluşturuldu.")
        return

    sent = 0

    for candidate in candidates:
        if candidate["id"] in state:
            continue

        if sent >= MAX_ALERTS_PER_SOURCE:
            print(
                f"{source}: Bildirim sınırına ulaşıldı. "
                "Kalan kayıtlar sonraki çalışmada değerlendirilecek."
            )
            break

        if notify(
            source,
            candidate["id"],
            candidate["title"],
            candidate["link"],
            state
        ):
            sent += 1

    print(f"{source}: {sent} yeni bildirim gönderildi.")


def main():
    state = load_state()

    errors = []

    checks = [
        ("Cloudflare", check_cloudflare),
        (
            "Microsoft Azure",
            lambda s: parse_rss("Microsoft Azure")
        ),
        (
            "Microsoft MSRC",
            lambda s: parse_rss("Microsoft MSRC")
        ),
        (
            "Fortinet PSIRT",
            lambda s: parse_rss("Fortinet PSIRT")
        ),
        ("CISA KEV", check_cisa),
    ]

    for source, function in checks:
        try:
            process_source(source, function, state)

        except Exception as error:
            print(f"[HATA] {source}: {error}")
            errors.append(source)

    save_state(state)

    print("\nGlobal IT kontrolü tamamlandı.")

    if errors:
        raise RuntimeError(
            "Başarısız kaynaklar: " + ", ".join(errors)
        )


if __name__ == "__main__":
    main()
