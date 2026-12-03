"""Naija Scam Shield: MCP connector (starter version)."""
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

from mcp.server.fastmcp import FastMCP

DB = Path(__file__).with_name("scams.db")
# Many unrelated people share these hosts, so match the whole link, not the host.
SHARED_HOSTS = {"bit.ly", "tinyurl.com", "t.co", "wa.me", "t.me", "forms.gle",
                "docs.google.com", "sites.google.com"}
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
        return [dict(row) for row in con.execute(sql, args)]


def normalise(kind, value, country="NG"):
    value = value.strip()
    if kind == "number":
        digits = re.sub(r"\D", "", value)
        if country == "NG" and len(digits) == 11 and digits.startswith("0"):
            digits = "234" + digits[1:]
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


def lookup(kind, value, country="NG"):
    key = normalise(kind, value, country)
    rows = query("SELECT scam_type, description, country, created_at FROM reports "
                 "WHERE kind = ? AND value = ? ORDER BY id DESC", (kind, key))
    return {"checked": key, "reported": bool(rows), "report_count": len(rows),
            "reports": rows[:5],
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
def check_account(account_number: str) -> dict:
    """Check whether a Nigerian bank account number has been reported."""
    return lookup("account", account_number)


@mcp.tool()
def report_scam(kind: str, value: str, scam_type: str,
                description: str = "", country: str = "NG") -> dict:
    """Add a scam report. kind is number, link or account. Only call this after the
    user confirms. Never include victim names or victim details in the description."""
    country = country.upper()
    key = normalise(kind, value, country)
    # Safety net for emails and long numbers. It cannot detect names.
    clean = re.sub(r"\S+@\S+", "[email]", description)
    clean = re.sub(r"\+?\d(?:[ -]?\d){7,}", "[number]", clean)[:300]
    query("INSERT INTO reports (kind, value, scam_type, description, country) "
          "VALUES (?, ?, ?, ?, ?)", (kind, key, scam_type, clean, country))
    return {"saved": True, "kind": kind, "value": key}


if __name__ == "__main__":
    mcp.run()
