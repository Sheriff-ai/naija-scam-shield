"""Import the researchers' CSV into the scam database.

Usage: python import_data.py data.csv [--dry-run]
"""
import argparse
import csv
import re
from datetime import datetime

from server import fingerprint, normalise, normalise_bank, save_report

COUNTRIES = {"": "NG", "ng": "NG", "nigeria": "NG", "gh": "GH", "ghana": "GH",
             "ke": "KE", "kenya": "KE"}
SOURCES = {"sms": "SMS", "whatsapp": "WhatsApp", "call": "call"}
EMPTY = {"", "-", "none", "nil", "n/a", "na"}


def find_column(headers, start):
    for header in headers:
        if header.strip().lower().startswith(start):
            return header
    raise SystemExit(f"Missing column starting with '{start}'. Found: {headers}")


def parse_date(text):
    for pattern in ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y"):
        try:
            return datetime.strptime(text, pattern).date().isoformat()
        except ValueError:
            pass
    return None


def detect_kind(value, has_bank=False):
    if "@" in value and "://" not in value:
        raise ValueError("email addresses are not supported")
    if re.search(r"[A-Za-z]", value):
        if " " in value or "." not in value:
            raise ValueError("not a number or link")
        return "link"
    if not re.fullmatch(r"[+\d ()-]+", value):
        raise ValueError("not a number or link")
    digits = re.sub(r"\D", "", value)
    if value.startswith("+") or re.fullmatch(r"0[789]\d{9}|234\d{10}", digits):
        return "number"
    if len(digits) == 10:
        # With no bank listed, 70.., 80.., 81.. etc. is likely a phone missing its 0.
        return "number" if not has_bank and re.match(r"[789][01]", digits) else "account"
    raise ValueError("unclear number (was a leading 0 lost?)")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("csv_file")
    parser.add_argument("--dry-run", action="store_true", help="show, but do not save")
    args = parser.parse_args()

    added = duplicates = not_scam = no_value = 0
    problems, seen = [], set()
    with open(args.csv_file, newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        headers = reader.fieldnames or []
        label, scam_type, source, values, country = (
            find_column(headers, name)
            for name in ("label", "scam type", "source", "scammer", "country"))
        message, date = (find_column(headers, name) for name in ("message", "date"))
        bank_column = next((h for h in headers if h.strip().lower().startswith("bank")), None)

        for row_number, row in enumerate(reader, start=2):
            cell = {key: (row[key] or "").strip()
                    for key in (label, scam_type, source, values, country)}
            if cell[label].lower() != "scam":
                not_scam += 1
                continue
            if cell[values].lower() in EMPTY:
                no_value += 1
                continue
            code = COUNTRIES.get(cell[country].lower())
            if not code:
                problems.append(f"Row {row_number}: unknown country, row skipped")
                continue
            kind_of_scam = cell[scam_type].lower() or "unknown"
            note = "Imported research data"
            if cell[source].lower() in SOURCES:
                note += f" (source: {SOURCES[cell[source].lower()]})"

            bank = normalise_bank(row.get(bank_column) or "") if bank_column else ""
            seen_on = parse_date((row[date] or "").strip())
            if not seen_on:
                problems.append(f"Row {row_number}: date missing or unclear, saved without it")

            # One cell may list several values. "/" is not a separator: links use it.
            for value in re.split(r"[;,\n]|\s+and\s+", cell[values]):
                value = value.strip().rstrip(".")
                if not value:
                    continue
                try:
                    kind = detect_kind(value, bool(bank))
                    if code != "NG" and kind == "account":
                        raise ValueError("only Nigerian accounts are supported")
                    if code != "NG" and kind == "number" and not value.startswith("+"):
                        raise ValueError("non-Nigerian numbers need the + country code")
                    key = normalise(kind, value, code)
                except ValueError as error:
                    problems.append(f"Row {row_number}: {error}")
                    continue
                if kind == "number" and re.fullmatch(r"[789][01]\d{8}", value):
                    problems.append(f"Row {row_number}: 10 digits and no bank, "
                                    "saved as a phone number")
                # Same message text = same report, even if collected twice.
                mark = fingerprint((row[message] or "").strip() or f"row {row_number}")
                account_bank = bank if kind == "account" else ""
                record = (kind, key, account_bank, mark)
                if record not in seen and save_report(
                        kind, key, kind_of_scam, note, code, account_bank, seen_on,
                        mark, args.dry_run):
                    added += 1
                else:
                    duplicates += 1
                seen.add(record)

    for problem in problems:
        print(problem)
    print(f"{'Would add' if args.dry_run else 'Added'}: {added} | duplicates: {duplicates}"
          f" | not labelled scam: {not_scam} | scam with no value: {no_value}"
          f" | warnings: {len(problems)}")


if __name__ == "__main__":
    main()
