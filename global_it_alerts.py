import os
import json
import urllib.request
import urllib.parse
from pathlib import Path
import xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta

TOKEN = os.environ["TELEGRAM_BOT_TOKEN"]
CHAT_ID = os.environ["TELEGRAM_CHAT_ID"]

STATUS_URL = "https://www.cloudflarestatus.com/api/v2/incidents/unresolved.json"
STATE_FILE = Path("alert_state.json")


def get_json(url):
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Global-IT-Alerts/1.0"}
    )
    with urllib.request.urlopen(req, timeout=20) as response:
        return json.load(response)


def load_state():
    if STATE_FILE.exists():
        with STATE_FILE.open("r", encoding="utf-8") as f:
            return set(json.load(f))
    return set()


def save_state(state):
    with STATE_FILE.open("w", encoding="utf-8") as f:
        json.dump(sorted(state), f)


def send_telegram(message):
    url = f"https://api.telegram.org/bot{TOKEN}/sendMessage"

    payload = urllib.parse.urlencode({
        "chat_id": CHAT_ID,
        "text": message
    }).encode("utf-8")

    req = urllib.request.Request(url, data=payload)

    with urllib.request.urlopen(req, timeout=20) as response:
        result = json.load(response)

    if not result.get("ok"):
        raise RuntimeError("Telegram bildirimi basarisiz")

def get_microsoft_incidents():
    url = "https://azurestatuscdn.azureedge.net/en-us/status/feed/"

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Global-IT-Alerts/1.0"}
    )

    with urllib.request.urlopen(req, timeout=20) as response:
        root = ET.fromstring(response.read())
        
    print(f"Microsoft RSS kok etiketi: {root.tag}")
    print(f"Microsoft RSS kanal basligi: {root.findtext('./channel/title', 'Bulunamadi')}")

    incidents = []

    for item in root.findall(".//item"):
        title = item.findtext("title", "Bilinmeyen olay")
        link = item.findtext("link", "")
        guid = item.findtext("guid", link or title)

        incidents.append({
            "id": "microsoft-" + guid,
            "name": title,
            "link": link
        })

    return incidents
def check_microsoft_alerts():
    incidents = get_microsoft_incidents()
    print(f"Microsoft: {len(incidents)} duyuru kontrol ediliyor.")

    state = load_state()

    for incident in incidents:
        incident_id = incident["id"]

        if incident_id in state:
            continue

        name = incident["name"]
        link = incident["link"]

        message = (
            "🚨 MICROSOFT AZURE DUYURUSU\n\n"
            f"Olay: {name}\n\n"
            f"Kaynak: {link}"
        )

        send_telegram(message)
        state.add(incident_id)
        save_state(state)

        print(f"Microsoft bildirimi gonderildi: {name}")

def main():
    data = get_json(STATUS_URL)
    incidents = data.get("incidents", [])

    print(f"Cloudflare: {len(incidents)} aktif olay bulundu.")

    state = load_state()

    for incident in incidents:
        if incident.get("impact") not in ("major", "critical"):
            continue

        incident_id = incident.get("id")

        if not incident_id or incident_id in state:
            continue

        name = incident.get("name", "Bilinmeyen olay")
        status = incident.get("status", "unknown")
        link = incident.get("shortlink", "https://www.cloudflarestatus.com")

        message = (
            "🚨 KRITIK CLOUDFLARE UYARISI\n\n"
            f"Olay: {name}\n"
            f"Durum: {status}\n\n"
            f"Kaynak: {link}"
        )

        send_telegram(message)
        state.add(incident_id)
        save_state(state)

        print(f"Bildirim gonderildi: {name}")

    save_state(state)
    print("Kontrol tamamlandi.")


if __name__ == "__main__":
    main()

    try:
        microsoft_incidents = get_microsoft_incidents()
        print(f"Microsoft: {len(microsoft_incidents)} RSS duyurusu bulundu.")
    except Exception as e:
        print(f"Microsoft RSS hatasi: {e}")
        raise
