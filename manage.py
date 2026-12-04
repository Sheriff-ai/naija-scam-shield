"""List or delete reports. Run by the team only; Claude cannot call this.

python manage.py list
python manage.py delete 3 4
"""
import sys

from server import query

command, ids = (sys.argv[1:2] or [""])[0], sys.argv[2:]
if command == "list" and not ids:
    for row in query("SELECT id, kind, value, bank, scam_type, seen_on FROM reports ORDER BY id"):
        print(*(row[key] or "-" for key in row), sep=" | ")
elif command == "delete" and ids and all(i.isdigit() for i in ids):
    for report_id in ids:
        gone = query("DELETE FROM reports WHERE id = ? RETURNING id", (int(report_id),))
        print(f"{report_id}: {'deleted' if gone else 'not found'}")
else:
    sys.exit(__doc__)
