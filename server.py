"""Naija Scam Shield: MCP connector."""
import hashlib
import os
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from mcp.server.fastmcp import FastMCP

DB = Path(__file__).with_name("scams.db")
# Many unrelated people share these hosts, so match the whole link, not the host.
SHARED_HOSTS = {"bit.ly", "tinyurl.com", "t.co", "wa.me", "t.me", "forms.gle",
                "docs.google.com", "sites.google.com", "drive.google.com", "facebook.com",
                "m.facebook.com", "web.facebook.com", "instagram.com", "whatsapp.com",
                "chat.whatsapp.com", "api.whatsapp.com", "linktr.ee", "tiktok.com",
                "tiny.one", "cutt.ly", "rb.gy", "is.gd", "shorturl.at", "ow.ly",
                "tiny.cc", "buff.ly", "bitly.ws", "s.id", "goo.gl", "youtu.be"}
BANK_ALIASES = {"gtb": "gtbank", "gtco": "gtbank", "guarantytrust": "gtbank",
                "first": "firstbank", "fbn": "firstbank", "unitedforafrica": "uba",
                "paycom": "opay",
                "firstnigeria": "firstbank", "firstcitymonument": "fcmb"}
mcp = FastMCP("naija-scam-shield")


def query(sql, args=()):
    with closing(sqlite3.connect(DB)) as con, con:
        con.row_factory = sqlite3.Row
        con.execute("""CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY,
            kind TEXT NOT NULL,
            value TEXT NOT NULL,
            scam_type TEXT NOT NULL,
            description TEXT,
            country TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
        # Upgrade databases made by the first version.
        columns = {row["name"] for row in con.execute("PRAGMA table_info(reports)")}
        for column in ("bank", "seen_on", "fingerprint"):
            if column not in columns:
                con.execute(f"ALTER TABLE reports ADD COLUMN {column} TEXT")
        return [dict(row) for row in con.execute(sql, args)]


def normalise(kind, value, country="NG"):
    value = value.strip()
    if kind == "number":
        digits = re.sub(r"\D", "", value)
        if country == "NG" and not value.startswith("+"):
            if len(digits) == 11 and digits.startswith("0"):
                digits = "234" + digits[1:]
            elif len(digits) == 10:  # typed without the leading 0
                digits = "234" + digits
        if not 8 <= len(digits) <= 15:
            raise ValueError("Not a valid phone number")
        return "+" + digits
    if kind == "account":
        digits = re.sub(r"\D", "", value)
        if len(digits) != 10:  # Nigerian NUBAN numbers have 10 digits
            raise ValueError("A Nigerian account number has 10 digits")
        return digits
    if kind == "link":
        parts = urlsplit(value if "://" in value else "http://" + value)
        host = (parts.hostname or "").removeprefix("www.")
        if "." not in host:
            raise ValueError("Not a valid link")
        if host in SHARED_HOSTS:
            return host + parts.path.rstrip("/") + ("?" + parts.query if parts.query else "")
        return host
    raise ValueError("kind must be number, link or account")


def normalise_bank(bank):
    name = re.sub(r"[^a-z0-9]", "", re.sub(r"\b(bank|plc|of)\b", "", bank.lower()))
    if not name:  # nothing given
        return ""
    name = BANK_ALIASES.get(name, name)
    return name


def fingerprint(text):
    """Identifies an exact repeat of a message without storing the message."""
    return hashlib.sha256(" ".join(text.lower().split()).encode()).hexdigest()


def today():
    return datetime.now(timezone(timedelta(hours=1))).date().isoformat()  # Nigeria


def save_report(kind, key, scam_type, note, country, bank, seen_on, mark, dry_run=False):
    """Save a report unless it is an exact repeat. Returns True if it is new."""
    if query("SELECT 1 FROM reports WHERE kind = ? AND value = ? "
             "AND IFNULL(bank, '') = ? AND fingerprint = ?", (kind, key, bank, mark)):
        return False
    if not dry_run:
        query("INSERT INTO reports (kind, value, scam_type, description, country, bank, "
              "seen_on, fingerprint) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
              (kind, key, scam_type, note, country, bank, seen_on, mark))
    return True


def verdict(count):
    if count == 0:
        return "no reports (not a guarantee that it is safe)"
    if count < 3:
        return "reported, unverified, be careful"
    return "multiple reports, likely scam"


def lookup(kind, value, country="NG", bank=""):
    key = normalise(kind, value, country)
    bank = normalise_bank(bank)
    rows = query("SELECT scam_type, description, country, bank, seen_on FROM reports "
                 "WHERE kind = ? AND value = ? ORDER BY seen_on DESC, id DESC", (kind, key))
    extra = {}
    if kind == "account":
        # The same number at two banks is two different accounts.
        groups = {}
        for row in rows:
            groups.setdefault(row["bank"] or "", []).append(row)
        if bank:
            rows = groups.get(bank, [])
            others = sum(len(g) for name, g in groups.items() if name != bank)
            extra = {"bank": bank, "reports_with_other_or_unknown_bank": others}
        else:
            rows = max(groups.values(), key=len, default=[])
            extra = {"reports_by_bank": {name or "unknown": len(g)
                                         for name, g in groups.items()},
                     "advice": "Ask the user for the bank name to match the exact account."}
    dates = [row["seen_on"] for row in rows if row["seen_on"]]
    return {"checked": key, "reported": bool(rows), "report_count": len(rows),
            "level": verdict(len(rows)), "most_recent_date": max(dates, default=None),
            "reports": rows[:5], **extra,
            "note": "Community reports are unverified. No reports does not mean safe."}


@mcp.tool()
def check_number(phone_number: str, country: str = "NG") -> dict:
    """Check whether a phone number has been reported as a scam."""
    return lookup("number", phone_number, country.upper())


@mcp.tool()
def check_link(link: str) -> dict:
    """Check whether a link or website has been reported. Does not open the link."""
    return lookup("link", link)


@mcp.tool()
def check_account(account_number: str, bank_name: str = "") -> dict:
    """Check whether a Nigerian bank account has been reported. Give the bank name
    when known, because account numbers are only unique per bank."""
    return lookup("account", account_number, bank=bank_name)


def report_scam(kind: str, value: str, scam_type: str,
                description: str = "", country: str = "NG",
                bank_name: str = "") -> dict:
    """Add a scam report. kind is number, link or account. Only call this after the
    user confirms. Never include victim names or victim details in the description.
    Give bank_name for accounts."""
    country = country.upper()
    key = normalise(kind, value, country)
    if kind == "link" and key in SHARED_HOSTS:
        raise ValueError("Report the full link to the page, not the whole platform")
    bank = normalise_bank(bank_name) if kind == "account" else ""
    # Safety net for emails and long numbers. It cannot detect names.
    clean = re.sub(r"\S+@\S+", "[email]", description)
    clean = re.sub(r"\+?\d(?:[ -]?\d){7,}", "[number]", clean)[:300]
    saved = save_report(kind, key, scam_type, clean, country, bank, today(),
                        fingerprint(description or scam_type))
    return {"saved": saved, "kind": kind, "value": key,
            **({} if saved else {"reason": "This exact report already exists"})}


# The public (hosted) version only checks; reports are added by the team.
if not os.environ.get("NSS_PUBLIC"):
    mcp.tool()(report_scam)


if __name__ == "__main__":
    mcp.run()
