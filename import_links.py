"""Import known scam numbers, links and accounts from a CSV with these columns:
kind, value, scam type, bank, country, description, date, evidence_url

Usage: python import_links.py file.csv [--dry-run]
"""
import argparse
import csv

from import_data import COUNTRIES, parse_date
from server import fingerprint, normalise, normalise_bank, save_report

REQUIRED = {"kind", "value", "scam type", "country"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("csv_file")
    parser.add_argument("--dry-run", action="store_true", help="show, but do not save")
    args = parser.parse_args()

    added = duplicates = 0
    problems = []
    with open(args.csv_file, newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        headers = {h.strip().lower() for h in reader.fieldnames or []}
        if not REQUIRED <= headers:
            raise SystemExit(f"Missing columns: {sorted(REQUIRED - headers)}")
        for number, raw in enumerate(reader, start=2):
            row = {(k or "").strip().lower(): (v or "").strip() for k, v in raw.items()}
            kind, value = row["kind"].lower(), row["value"]
            code = COUNTRIES.get(row["country"].lower())
            if kind not in ("number", "link", "account") or not value or not code:
                problems.append(f"Row {number}: bad kind, value or country, skipped")
                continue
            try:
                key = normalise(kind, value, code)
            except ValueError as error:
                problems.append(f"Row {number}: {error}, skipped")
                continue
            seen_on = parse_date(row.get("date", ""))
            bank = normalise_bank(row.get("bank", "")) if kind == "account" else ""
            note = row.get("description", "")[:250]
            if row.get("evidence_url"):
                note += f" Source: {row['evidence_url']}"
            # The source article identifies the report: same article = same report.
            mark = fingerprint(f"{row.get('evidence_url', '')}|{kind}|{key}")
            if save_report(kind, key, row["scam type"].lower() or "unknown", note,
                           code, bank, seen_on, mark, args.dry_run):
                added += 1
            else:
                duplicates += 1
    for problem in problems:
        print(problem)
    print(f"{'Would add' if args.dry_run else 'Added'}: {added} | duplicates: {duplicates}"
          f" | skipped: {len(problems)}")


if __name__ == "__main__":
    main()
