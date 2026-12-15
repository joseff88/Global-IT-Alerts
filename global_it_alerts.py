import os
import json
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET

from pathlib import Path
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime

TOKEN = os.environ["TELEGRAM_BOT_TOKEN"]
CHAT_ID = os.environ["TELEGRAM_CHAT_ID"]

STATE_FILE = Path("alert_state.json")

CLOUDFLARE_URL = (
    "https://www.cloudflarestatus.com/api/v2/incidents/unresolved.json"
)

MICROSOFT_URL = (
    "https://azurestatuscdn.azureedge.net/en-us/status/feed/"
)

CRITICAL_KEYWORDS = (
    "outage",
    "service disruption",
    "service degradation",
    "major incident",
    "widespread",
    "global",
    "unavailable",
    "connectivity issue",
    "kesinti",
)

USER_AGENT = "Global-IT-Alerts/1.0"


def get_response(url):
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT}
    )

    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def load_state():
    if STATE_FILE.exists():
        with STATE_FILE.open("r", encoding="utf-8") as file:
            data = json.load(file)

        return set(data)

    return set()


def save_state(state):
    with STATE_FILE.open("w", encoding="utf-8") as file:
        json.dump(
            sorted(state),
            file,
            ensure_ascii=False,
            indent=2
        )


def send_telegram(message):
    url = f"https://api.telegram.org/bot{TOKEN}/sendMessage"

    payload = urllib.parse.urlencode({
        "chat_id": CHAT_ID,
        "text": message,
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
        raise RuntimeError("Telegram bildirimi başarısız.")

    return True


def is_critical(text):
    text = text.lower()

    return any(
        keyword in text
        for keyword in CRITICAL_KEYWORDS
    )


def check_cloudflare(state, first_run):
    print("Cloudflare kontrol ediliyor.")

    raw = get_response(CLOUDFLARE_URL)
    data = json.loads(raw)

    incidents = data.get("incidents", [])

    print(f"Cloudflare: {len(incidents)} aktif olay bulundu.")

    for incident in incidents:
        impact = incident.get("impact", "").lower()

        if impact not in ("major", "critical"):
            continue

        incident_id = incident.get("id")

        if not incident_id:
            continue

        alert_id = f"cloudflare-{incident_id}"

        if alert_id in state:
            continue

        name = incident.get("name", "Bilinmeyen olay")
        status = incident.get("status", "unknown")

        link = incident.get(
            "shortlink",
            "https://www.cloudflarestatus.com"
        )

        if first_run:
            state.add(alert_id)
            save_state(state)
            continue

        message = (
            "🚨 KRİTİK CLOUDFLARE UYARISI\n\n"
            f"Olay: {name}\n"
            f"Önem: {impact.upper()}\n"
            f"Durum: {status}\n\n"
            f"Resmî kaynak:\n{link}"
        )

        send_telegram(message)

        state.add(alert_id)
        save_state(state)

        print(f"Cloudflare bildirimi gönderildi: {name}")


def check_microsoft(state, first_run):
    print("Microsoft Azure kontrol ediliyor.")

    raw = get_response(MICROSOFT_URL)

    root = ET.fromstring(raw)

    channel_title = root.findtext(
        "./channel/title",
        "Bilinmeyen kanal"
    )

    print(f"Microsoft RSS kanalı: {channel_title}")

    items = root.findall("./channel/item")

    print(f"Microsoft: {len(items)} RSS duyurusu bulundu.")

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=24)

    for item in items:
        title = item.findtext("title", "").strip()
        description = item.findtext("description", "").strip()
        link = item.findtext("link", "").strip()
        guid = item.findtext("guid", "").strip()
        pub_date = item.findtext("pubDate", "").strip()

        if not title:
            continue

        incident_id = guid or link or title
        alert_id = f"microsoft-{incident_id}"

        if alert_id in state:
            continue

        combined_text = f"{title} {description}"

        if not is_critical(combined_text):
            continue

        if not pub_date:
            print(f"Tarih bulunamadı, atlandı: {title}")
            continue

        try:
            published = parsedate_to_datetime(pub_date)

            if published.tzinfo is None:
                published = published.replace(
                    tzinfo=timezone.utc
                )

            published = published.astimezone(timezone.utc)

        except (TypeError, ValueError):
            print(f"Tarih okunamadı, atlandı: {title}")
            continue

        if published < cutoff or published > now:
            continue

        if first_run:
            state.add(alert_id)
            save_state(state)
            continue

        message = (
            "🚨 KRİTİK MICROSOFT AZURE UYARISI\n\n"
            f"Olay: {title}\n\n"
            f"Yayın tarihi: {pub_date}\n\n"
            f"Resmî kaynak:\n{link or MICROSOFT_URL}"
        )

        send_telegram(message)

        state.add(alert_id)
        save_state(state)

        print(f"Microsoft bildirimi gönderildi: {title}")


def main():
    first_run = not STATE_FILE.exists()

    state = load_state()

    if first_run:
        print("İlk çalıştırma: Mevcut olaylar başlangıç kaydı olarak işaretlenecek.")

    errors = []

    try:
        check_cloudflare(state, first_run)

    except Exception as error:
        print(f"Cloudflare hatası: {error}")
        errors.append("Cloudflare")

    try:
        check_microsoft(state, first_run)

    except Exception as error:
        print(f"Microsoft hatası: {error}")
        errors.append("Microsoft")

    save_state(state)

    print("Global IT kontrolü tamamlandı.")

    if errors:
        raise RuntimeError(
            "Kontrol başarısız: " + ", ".join(errors)
        )


if __name__ == "__main__":
    main()
