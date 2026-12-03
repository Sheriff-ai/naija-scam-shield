"""Import the researchers' CSV into the scam database.

Usage: python import_data.py data.csv [--dry-run]
"""
import argparse
import csv
import re

from server import normalise, query

COUNTRIES = {"": "NG", "ng": "NG", "nigeria": "NG", "gh": "GH", "ghana": "GH",
             "ke": "KE", "kenya": "KE"}
SOURCES = {"sms": "SMS", "whatsapp": "WhatsApp", "call": "call"}
EMPTY = {"", "-", "none", "nil", "n/a", "na"}


def find_column(headers, start):
    for header in headers:
        if header.strip().lower().startswith(start):
            return header
    raise SystemExit(f"Missing column starting with '{start}'. Found: {headers}")


def detect_kind(value):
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
        return "account"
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

            # One cell may list several values. "/" is not a separator: links use it.
            for value in re.split(r"[;,\n]|\s+and\s+", cell[values]):
                value = value.strip().rstrip(".")
                if not value:
                    continue
                try:
                    kind = detect_kind(value)
                    if code != "NG" and kind == "account":
                        raise ValueError("only Nigerian accounts are supported")
                    if code != "NG" and kind == "number" and not value.startswith("+"):
                        raise ValueError("non-Nigerian numbers need the + country code")
                    key = normalise(kind, value, code)
                except ValueError as error:
                    problems.append(f"Row {row_number}: {error}")
                    continue
                if kind == "account" and re.match(r"[789][01]", key):
                    problems.append(f"Row {row_number}: saved as account, but check it "
                                    "is not a phone number missing its 0")
                record = (kind, key, kind_of_scam)
                if record in seen or query(
                        "SELECT 1 FROM reports WHERE kind=? AND value=? AND scam_type=?",
                        record):
                    duplicates += 1
                    continue
                seen.add(record)
                if not args.dry_run:
                    query("INSERT INTO reports (kind, value, scam_type, description, "
                          "country) VALUES (?, ?, ?, ?, ?)", (*record, note, code))
                added += 1

    for problem in problems:
        print(problem)
    print(f"{'Would add' if args.dry_run else 'Added'}: {added} | duplicates: {duplicates}"
          f" | not labelled scam: {not_scam} | scam with no value: {no_value}"
          f" | warnings: {len(problems)}")


if __name__ == "__main__":
    main()
