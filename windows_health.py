import hashlib
import re
import urllib.request

from html import unescape
from html.parser import HTMLParser
from urllib.parse import urljoin

from global_it_alerts import (
    load_state,
    save_state,
    send_telegram
)


WINDOWS_SOURCES = {
    "Windows 11 26H2":
        "https://learn.microsoft.com/en-us/windows/release-health/status-windows-11-26h2",

    "Windows 11 25H2":
        "https://learn.microsoft.com/en-us/windows/release-health/status-windows-11-25h2",

    "Windows 11 24H2":
        "https://learn.microsoft.com/en-us/windows/release-health/status-windows-11-24h2",

    "Windows Server 2025":
        "https://learn.microsoft.com/en-us/windows/release-health/status-windows-server-2025",

    "Windows Server 2022":
        "https://learn.microsoft.com/en-us/windows/release-health/status-windows-server-2022",
}

MESSAGE_CENTER = (
    "https://learn.microsoft.com/en-us/windows/"
    "release-health/windows-message-center"
)

STATE_VERSION = "windows-health-v2"

MAX_ALERTS = 5

ACTIVE_STATUSES = (
    "investigating",
    "confirmed",
    "mitigated",
)

CRITICAL_PHRASES = (
    "blue screen",
    "bsod",
    "stop error",
    "boot failure",
    "fails to boot",
    "failed to start",
    "unable to start",
    "unable to boot",
    "boot loop",
    "system crash",
    "application crash",
    "applications fail",
    "authentication failure",
    "authentication failures",
    "sign-in failure",
    "login failure",
    "remote desktop services",
    "remote desktop connection",
    "domain controller",
    "active directory",
    "kerberos",
    "dns resolution",
    "network connectivity",
    "internet connectivity",
    "vpn connection",
    "exchange server",
    "hyper-v",
    "security vulnerability",
    "unauthenticated attacker",
    "remote code execution",
    "privilege escalation",
    "out-of-band",
    "emergency update",
    "known issue rollback",
)

TECHNICAL_TERMS = (
    ".net framework",
    ".net runtime",
    "iis",
    "internet information services",
    "windows server",
    "windows update",
    "windows security update",
    "hotpatch",
    "rdp",
    "rds",
    "kms",
    "slmgr",
    "activation",
    "certificate",
    "driver",
    "bluetooth",
)

PROBLEM_TERMS = (
    "fail",
    "failure",
    "error",
    "crash",
    "unable",
    "cannot",
    "not working",
    "not responding",
    "stops responding",
    "prevent",
    "issue affecting",
    "vulnerability",
    "security flaw",
    "bypass",
    "disruption",
    "broken",
)

INFORMATIONAL_TERMS = (
    "new report",
    "new feature",
    "new capabilities",
    "more control for",
    "updated guidance",
    "servicing explained",
    "learn more about",
    "report is now available",
    "rollout begins",
    "public preview",
    "general availability",
)


def normalize(text):
    return " ".join(unescape(text or "").split())


def make_id(source, title):
    value = f"windows:{source}:{title}"

    return hashlib.sha256(
        value.encode("utf-8")
    ).hexdigest()


def download_page(url):
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 GlobalITAlerts/2.0"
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

    if any(
        phrase in title_lower
        for phrase in INFORMATIONAL_TERMS
    ):
        return False

    if any(
        phrase in title_lower
        for phrase in CRITICAL_PHRASES
    ):
        return True

    technical = any(
        term in combined
        for term in TECHNICAL_TERMS
    )

    problem = any(
        term in combined
        for term in PROBLEM_TERMS
    )

    return technical and problem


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
            word in status.lower()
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
            first_anchor = row["anchors"][0]

            if first_anchor["text"]:
                title = first_anchor["text"]

            if first_anchor["href"]:
                link = urljoin(
                    MESSAGE_CENTER,
                    first_anchor["href"]
                )

        # Bazı Microsoft tablolarında başlık ve
        # açıklama aynı hücrede bulunabilir.
        description = full_text

        if not is_critical(title, description):
            continue

        # Önceki sürümün kayıt kimliğini de koru.
        # Böylece eski olaylar yeniden bildirilmez.
        old_id = make_id(
            "Windows Message Center",
            full_text
        )

        new_id = make_id(
            "Windows Message Center",
            title
        )

        issues.append({
            "id": new_id,
            "legacy_id": old_id,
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
            issues = get_windows_issues(
                source,
                url
            )

            print(
                f"{source}: "
                f"{len(issues)} uygun aktif sorun."
            )

            all_issues.extend(issues)

        except Exception as error:
            print(f"[HATA] {source}: {error}")
            errors.append(source)

    message_center_ok = False

    try:
        announcements = get_message_center()

        message_center_ok = True

        print(
            "Windows Message Center: "
            f"{len(announcements)} uygun duyuru."
        )

        for item in announcements:
            print(
                f"[DUYURU] {item['title'][:150]}"
            )

        all_issues.extend(announcements)

    except Exception as error:
        print(
            f"[HATA] Windows Message Center: {error}"
        )
        errors.append("Windows Message Center")

    if first_run:
        print(
            "Windows v2 ilk kontrol: "
            "Mevcut olaylar başlangıç kaydına alınıyor."
        )

        for issue in all_issues:
            state.add(issue["id"])

            if issue.get("legacy_id"):
                state.add(issue["legacy_id"])

        # Başlangıç kaydı ancak bütün kaynaklar
        # başarılı okunursa tamamlanır.
        if not errors and message_center_ok:
            state.add(marker)

        save_state(state)

        print("Windows v2 başlangıç kontrolü tamamlandı.")

        if errors:
            raise RuntimeError(
                "Okunamayan kaynaklar: "
                + ", ".join(errors)
            )

        return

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
            print(
                "Bildirim sınırına ulaşıldı. "
                "Kalan olaylar sonraki kontrolde değerlendirilecek."
            )
            break

        message = (
            "🚨 KRİTİK WINDOWS UYARISI\n\n"
            f"Sistem: {issue['source']}\n\n"
            f"Sorun: {issue['title']}\n\n"
            f"Durum: {issue['status']}\n\n"
            f"Microsoft kaynağı:\n{issue['link']}"
        )

        send_telegram(message)

        state.add(alert_id)

        if legacy_id:
            state.add(legacy_id)

        save_state(state)

        sent += 1

        print(
            f"[BILDIRIM] {issue['title'][:150]}"
        )

    save_state(state)

    print(
        "Windows kontrolü tamamlandı. "
        f"{sent} bildirim gönderildi."
    )

    if errors:
        raise RuntimeError(
            "Okunamayan kaynaklar: "
            + ", ".join(errors)
        )


if __name__ == "__main__":
    main()
