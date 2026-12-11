import os
import json
import urllib.request
import urllib.parse

TOKEN = os.environ["TELEGRAM_BOT_TOKEN"]
CHAT_ID = os.environ["TELEGRAM_CHAT_ID"]

STATUS_URL = "https://www.cloudflarestatus.com/api/v2/incidents/unresolved.json"


def get_incidents():
    req = urllib.request.Request(
        STATUS_URL,
        headers={"User-Agent": "Global-IT-Alerts/1.0"}
    )

    with urllib.request.urlopen(req, timeout=20) as response:
        data = json.load(response)

    return data.get("incidents", [])


def send_telegram(message):
    url = f"https://api.telegram.org/bot{TOKEN}/sendMessage"

    payload = urllib.parse.urlencode({
        "chat_id": CHAT_ID,
        "text": message
    }).encode("utf-8")

    req = urllib.request.Request(url, data=payload)

    with urllib.request.urlopen(req, timeout=20) as response:
        return json.load(response)


def main():
    incidents = get_incidents()

    print(f"Cloudflare: {len(incidents)} aktif olay bulundu.")

    if not incidents:
        print("Cloudflare: Aktif olay bulunamadi.")
        return

    for incident in incidents:
        if incident.get("impact") not in ("major", "critical"):
            continue

        name = incident.get("name", "Bilinmeyen olay")
        status = incident.get("status", "unknown")
        incident_id = incident.get("id", "")

        message = (
            "🚨 KRITIK CLOUDFLARE UYARISI\n\n"
            f"Olay: {name}\n"
            f"Durum: {status}\n"
            f"Olay ID: {incident_id}\n\n"
            "Kaynak: Cloudflare Status"
        )

        send_telegram(message)
        print(f"Bildirim gonderildi: {name}")


if __name__ == "__main__":
    main()
