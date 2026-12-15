import os
import json
import hashlib
import urllib.request
from pathlib import Path
from html.parser import HTMLParser
from urllib.parse import urljoin

from global_it_alerts import (
    load_state,
    save_state,
    send_telegram
)


WINDOWS_SOURCES = {
    "Windows 11 26H2": "https://learn.microsoft.com/en-us/windows/release-health/status-windows-11-26h2",
    "Windows 11 25H2": "https://learn.microsoft.com/en-us/windows/release-health/status-windows-11-25h2",
    "Windows 11 24H2": "https://learn.microsoft.com/en-us/windows/release-health/status-windows-11-24h2",
    "Windows Server 2025": "https://learn.microsoft.com/en-us/windows/release-health/status-windows-server-2025",
    "Windows Server 2022": "https://learn.microsoft.com/en-us/windows/release-health/status-windows-server-2022",
}

MESSAGE_CENTER = (
    "https://learn.microsoft.com/en-us/windows/"
    "release-health/windows-message-center"
)

CRITICAL_WORDS = (
    "blue screen",
    "bsod",
    "system crash",
    "boot failure",
    "fails to boot",
    "unable to boot",
    "boot loop",
    "authentication failure",
    "sign-in failure",
    "login failure",
    "network connectivity",
    "network connection failure",
    "internet connectivity",
    "dns resolution",
    "vpn connection failure",
    "remote desktop connection",
    "active directory",
    "domain controller",
    "exchange server",
    ".net framework",
    ".net runtime",
    "application crash",
    "applications fail to start",
    "out-of-band",
    "emergency update",
    "known issue rollback",
    "widespread issue",
    "critical issue",
)

ACTIVE_STATUSES = (
    "investigating",
    "confirmed",
    "mitigated",
)

MAX_ALERTS = 5


class TableParser(HTMLParser):

    def __init__(self):
        super().__init__()

        self.rows = []
        self.in_row = False
        self.in_cell = False
        self.cells = []
        self.cell_text = []
        self.cell_links = []
        self.links = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)

        if tag == "tr":
            self.in_row = True
            self.cells = []
            self.links = []

        elif tag in ("td", "th") and self.in_row:
            self.in_cell = True
            self.cell_text = []
            self.cell_links = []

        elif tag == "a" and self.in_cell:
            href = attrs.get("href", "")

            if href:
                self.cell_links.append(href)

    def handle_data(self, data):
        if self.in_cell:
            self.cell_text.append(data)

    def handle_endtag(self, tag):

        if tag in ("td", "th") and self.in_cell:
            text = " ".join(
                " ".join(self.cell_text).split()
            )

            self.cells.append(text)
            self.links.extend(self.cell_links)

            self.in_cell = False

        elif tag == "tr" and self.in_row:
            if self.cells:
                self.rows.append({
                    "cells": self.cells[:],
                    "links": self.links[:]
                })

            self.in_row = False


def download_page(url):
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 GlobalITAlerts/1.0"
        }
    )

    with urllib.request.urlopen(
        request,
        timeout=30
    ) as response:

        return response.read().decode(
            "utf-8",
            errors="replace"
        )


def make_id(source, title):
    value = f"windows:{source}:{title}"

    return hashlib.sha256(
        value.encode("utf-8")
    ).hexdigest()


def is_critical(text):
    text = text.lower()

    return any(
        word in text
        for word in CRITICAL_WORDS
    )


def get_windows_issues(source, url):

    html = download_page(url)

    parser = TableParser()
    parser.feed(html)

    issues = []

    for row in parser.rows:

        cells = row["cells"]

        if len(cells) < 3:
            continue

        title = cells[0]
        status = cells[2].lower()

        if not any(
            word in status
            for word in ACTIVE_STATUSES
        ):
            continue

        if not is_critical(title):
            continue

        link = url

        if row["links"]:
            link = urljoin(url, row["links"][0])

        issues.append({
            "id": make_id(source, title),
            "title": title,
            "source": source,
            "status": cells[2],
            "link": link
        })

    return issues


def get_message_center():

    html = download_page(MESSAGE_CENTER)

    parser = TableParser()
    parser.feed(html)

    issues = []

    for row in parser.rows:

        cells = row["cells"]

        if len(cells) < 2:
            continue

        title = cells[0]

        if not is_critical(title):
            continue

        link = MESSAGE_CENTER

        if row["links"]:
            link = urljoin(
                MESSAGE_CENTER,
                row["links"][0]
            )

        issues.append({
            "id": make_id("Windows Message Center", title),
            "title": title,
            "source": "Windows Message Center",
            "status": "Yeni duyuru",
            "link": link
        })

    print("\nWINDOWS MESSAGE CENTER - SECILEN DUYURULAR:")

    for issue in issues:
        print(f"- {issue['title']}")

    return issues


def main():

    state = load_state()

    marker = "windows-health-initialized-v1"

    first_run = marker not in state

    all_issues = []
    errors = []

    for source, url in WINDOWS_SOURCES.items():

        try:
            issues = get_windows_issues(source, url)

            print(
                f"{source}: "
                f"{len(issues)} uygun aktif sorun."
            )

            all_issues.extend(issues)

        except Exception as error:
            print(f"[HATA] {source}: {error}")
            errors.append(source)

    try:
        announcements = get_message_center()

        print(
            "Windows Message Center: "
            f"{len(announcements)} uygun duyuru."
        )

        all_issues.extend(announcements)

    except Exception as error:
        print(f"[HATA] Message Center: {error}")
        errors.append("Message Center")

    if errors:
        print(
            "Bazı kaynaklar okunamadı. "
            "Başlangıç kaydı tamamlanmayacak."
        )

        raise RuntimeError(
            "Başarısız Windows kaynakları: "
            + ", ".join(errors)
        )

    if first_run:

        print(
            "Windows ilk kontrol: "
            "Mevcut olaylar başlangıç kaydına alınıyor."
        )

        for issue in all_issues:
            state.add(issue["id"])

        state.add(marker)

        save_state(state)

        print("Windows başlangıç kaydı tamamlandı.")

        return

    sent = 0

    for issue in all_issues:

        if issue["id"] in state:
            continue

        if sent >= MAX_ALERTS:
            break

        message = (
            "🚨 WINDOWS KRİTİK UYARI\n\n"
            f"Sistem: {issue['source']}\n\n"
            f"Sorun: {issue['title']}\n\n"
            f"Durum: {issue['status']}\n\n"
            f"Microsoft kaynağı:\n{issue['link']}"
        )

        send_telegram(message)

        state.add(issue["id"])
        save_state(state)

        sent += 1

        print(
            f"Windows bildirimi gönderildi: "
            f"{issue['title']}"
        )

    print(
        f"Windows kontrolü tamamlandı. "
        f"{sent} bildirim gönderildi."
    )


if __name__ == "__main__":
    main()
