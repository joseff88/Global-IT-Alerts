import hashlib
import urllib.request
from html import unescape
from html.parser import HTMLParser
from urllib.parse import urljoin

from global_it_alerts import load_state, save_state, send_telegram


WINDOWS_SOURCES = {
    "Windows 11 26H2": "https://learn.microsoft.com/en-us/windows/release-health/status-windows-11-26h2",
    "Windows 11 25H2": "https://learn.microsoft.com/en-us/windows/release-health/status-windows-11-25h2",
    "Windows 11 24H2": "https://learn.microsoft.com/en-us/windows/release-health/status-windows-11-24h2",
    "Windows Server 2025": "https://learn.microsoft.com/en-us/windows/release-health/status-windows-server-2025",
    "Windows Server 2022": "https://learn.microsoft.com/en-us/windows/release-health/status-windows-server-2022",
}

MESSAGE_CENTER = "https://learn.microsoft.com/en-us/windows/release-health/windows-message-center"

STATE_VERSION = "windows-health-v4"
MAX_ALERTS = 5

ACTIVE_STATUSES = (
    "investigating",
    "confirmed",
    "mitigated",
)

EXCLUDE_TERMS = (
    "reminder:",
    "end of updates",
    "end of support",
    "new report",
    "new feature",
    "new capabilities",
    "updated guidance",
    "servicing explained",
    "public preview",
    "general availability",
    "security update is now available",
    "windows news you can use",
    "risk-based patching",
    "rollout begins",
    "recap",
)

CRITICAL_TERMS = (
    "blue screen",
    "bsod",
    "stop error",
    "boot failure",
    "fails to boot",
    "failed to start",
    "unable to boot",
    "authentication failure",
    "remote desktop services",
    "security vulnerability",
    "remote code execution",
    "unauthenticated attacker",
    "actively exploited",
    "known issue rollback",
    "emergency update",
)

PRODUCT_TERMS = (
    ".net framework",
    ".net runtime",
    "windows server",
    "windows update",
    "windows security update",
    "hotpatch",
    "iis",
    "internet information services",
    "active directory",
    "domain controller",
    "kerberos",
    "hyper-v",
    "rdp",
    "rds",
    "vpn",
    "dns",
    "kms",
    "driver",
)

ERROR_TERMS = (
    "fail",
    "failure",
    "error",
    "crash",
    "unable",
    "cannot",
    "not responding",
    "issue affecting",
    "vulnerability",
    "bypass",
    "disruption",
)


def normalize(text):
    return " ".join(unescape(text or "").split())


def make_id(source, title):
    value = f"windows:{source}:{title}"
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def download_page(url):
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 GlobalITAlerts/4.0"}
    )

    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read().decode("utf-8", errors="replace")


class TableParser(HTMLParser):

    def __init__(self):
        super().__init__()

        self.rows = []
        self.in_row = False
        self.in_cell = False
        self.in_anchor = False

        self.cells = []
        self.links = []
        self.anchors = []

        self.cell_text = []
        self.anchor_text = []
        self.anchor_href = ""

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)

        if tag == "tr":
            self.in_row = True
            self.cells = []
            self.links = []
            self.anchors = []

        elif tag in ("td", "th") and self.in_row:
            self.in_cell = True
            self.cell_text = []

        elif tag == "a" and self.in_cell:
            self.in_anchor = True
            self.anchor_text = []
            self.anchor_href = attrs.get("href", "")

    def handle_data(self, data):
        if self.in_cell:
            self.cell_text.append(data)

        if self.in_anchor:
            self.anchor_text.append(data)

    def handle_endtag(self, tag):

        if tag == "a" and self.in_anchor:
            text = normalize(" ".join(self.anchor_text))

            if text:
                self.anchors.append({
                    "text": text,
                    "href": self.anchor_href
                })

            if self.anchor_href:
                self.links.append(self.anchor_href)

            self.in_anchor = False

        elif tag in ("td", "th") and self.in_cell:
            text = normalize(" ".join(self.cell_text))
            self.cells.append(text)
            self.in_cell = False

        elif tag == "tr" and self.in_row:
            if self.cells:
                self.rows.append({
                    "cells": self.cells[:],
                    "links": self.links[:],
                    "anchors": self.anchors[:]
                })

            self.in_row = False


def is_critical(title, description=""):
    title_lower = title.lower()
    combined = f"{title} {description}".lower()

    if any(term in title_lower for term in EXCLUDE_TERMS):
        return False

    if any(term in title_lower for term in CRITICAL_TERMS):
        return True

    technical = any(
        term in combined for term in PRODUCT_TERMS
    )

    problem = any(
        term in combined for term in ERROR_TERMS
    )

    title_problem = any(
        term in title_lower
        for term in (
            "issue",
            "fail",
            "error",
            "crash",
            "vulnerab",
            "affect",
            "prevent",
        )
    )

    if "out-of-band" in title_lower or "oob" in title_lower:
        return technical and problem

    return technical and problem and title_problem


def get_windows_issues(source, url):
    html = download_page(url)

    parser = TableParser()
    parser.feed(html)

    issues = []

    for row in parser.rows:
        cells = row["cells"]

        if len(cells) < 3:
            continue

        title = normalize(cells[0])
        status = normalize(cells[2])

        if not title:
            continue

        if not any(
            word in status.lower() for word in ACTIVE_STATUSES
        ):
            continue

        if not is_critical(title):
            continue

        link = url

        if row["links"]:
            link = urljoin(url, row["links"][0])

        issues.append({
            "id": make_id(source, title),
            "title": title[:300],
            "source": source,
            "status": status,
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

        full_text = normalize(cells[0])

        if not full_text:
            continue

        title = full_text
        link = MESSAGE_CENTER

        if row["anchors"]:
            anchor = row["anchors"][0]

            if anchor["text"]:
                title = anchor["text"]

            if anchor["href"]:
                link = urljoin(
                    MESSAGE_CENTER,
                    anchor["href"]
                )

        if not is_critical(title, full_text):
            continue

        issues.append({
            "id": make_id("Windows Message Center", title),
            "legacy_id": make_id(
                "Windows Message Center",
                full_text
            ),
            "title": title[:300],
            "source": "Windows Message Center",
            "status": "Microsoft duyurusu",
            "link": link
        })

    return issues


def main():
    state = load_state()

    marker = f"{STATE_VERSION}:initialized"
    first_run = marker not in state

    all_issues = []
    errors = []

    for source, url in WINDOWS_SOURCES.items():
        try:
            issues = get_windows_issues(source, url)

            print(
                f"{source}: {len(issues)} uygun aktif sorun."
            )

            all_issues.extend(issues)

        except Exception as error:
            print(f"[HATA] {source}: {error}")
            errors.append(source)

    try:
        announcements = get_message_center()

        print(
            f"Windows Message Center: "
            f"{len(announcements)} uygun duyuru."
        )

        for issue in announcements:
            print(f"[DUYURU] {issue['title'][:150]}")

        all_issues.extend(announcements)

    except Exception as error:
        print(f"[HATA] Windows Message Center: {error}")
        errors.append("Windows Message Center")

    if first_run:
        print(
            "Windows v4 ilk kontrol: "
            "Mevcut olaylar kaydediliyor."
        )

        if not errors:
            for issue in all_issues:
                state.add(issue["id"])

                if issue.get("legacy_id"):
                    state.add(issue["legacy_id"])

            state.add(marker)
            save_state(state)

            print("Windows v4 baslangic kaydi tamamlandi.")

        else:
            print(
                "Windows v4 baslangic kaydi "
                "kaynak hatasi nedeniyle ertelendi."
            )

    else:
        sent = 0

        for issue in all_issues:
            alert_id = issue["id"]
            legacy_id = issue.get("legacy_id")

            if alert_id in state:
                continue

            if legacy_id and legacy_id in state:
                state.add(alert_id)
                continue

            if sent >= MAX_ALERTS:
                print("Bildirim sinirina ulasildi.")
                break

            message = (
                "KRITIK WINDOWS UYARISI\n\n"
                f"Sistem: {issue['source']}\n"
                f"Sorun: {issue['title']}\n"
                f"Durum: {issue['status']}\n\n"
                f"Microsoft kaynagi: {issue['link']}"
            )

            send_telegram(message)

            state.add(alert_id)

            if legacy_id:
                state.add(legacy_id)

            save_state(state)
            sent += 1

            print(f"[BILDIRIM] {issue['title'][:150]}")

        save_state(state)

        print(
            f"Windows kontrolu tamamlandi. "
            f"{sent} bildirim gonderildi."
        )

    if errors:
        raise RuntimeError(
            "Okunamayan kaynaklar: " + ", ".join(errors)
        )


if __name__ == "__main__":
    main()
