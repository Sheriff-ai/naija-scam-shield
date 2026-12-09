
# Naija Scam Shield 🛡️

**A Claude extension that gives Claude local scam intelligence: a community-reported Nigerian scam database plus knowledge of Nigerian fraud patterns.**

Built by a Miva Open University team for the Claude build submission (deadline: 10 December 2026).

## The problem

Many Nigerians lose money to fake bank alerts, phishing SMS, fake BVN/NIN update requests, POS reversal tricks, fake job offers and "you've won" scams on SMS and WhatsApp. General AI assistants don't know which phone numbers, links and accounts have already been reported locally.

## Our solution

1. **Connector (MCP server):** tools Claude can call:
   - `check_number`: has this phone number been reported as a scam?
   - `check_link`: has this link or website been reported?
   - `check_account`: has this bank account number been reported?
   - `report_scam`: add a new scam report to the database
2. **Skill:** teaches Claude Nigerian scam patterns and how to answer: a clear verdict, the reasons, and what to do next.
3. **Evaluation:** we test plain Claude vs Claude with our extension on real, anonymised Nigerian messages and report accuracy, missed scams and false alarms.

**Nigeria first, built to expand:** the database stores a country for every report and uses international phone formats, so other African countries can be added next.

## Privacy by design

- We only see messages a user chooses to check or report. Nothing is scanned automatically.
- Personal details (names, victims' phone numbers and account details) are removed before anything is stored.
- Future auto-alert app: a small model running on the phone itself, so messages never leave the device.

## Team

| Role | Person |
| --- | --- |
| Team lead, Skill, prompts, evaluation, backend support | Sherif |
| Backend & Connector | Abdulmalik |
| Research & Data | Daniel, ThankGod, Becky |
| Testing & QA | Joseph, Ezeaku, Enoch |
| Demo video & write-up | Becky |

## Timeline

| Dates | Milestone |
| --- | --- |
| Tue 1 Dec | Team confirmed, GitHub invites sent, data sheet shared, research starts |
| Wed 2 – Thu 3 Dec | Database + connector tools; Skill first draft; first 100 messages collected; test-results sheet ready. **Check-in call Thu** |
| Fri 4 Dec | **Checkpoint:** Claude + our connector correctly flags a real scam |
| Sat 5 – Sun 6 Dec | Bug fixes; test set frozen; heavy testing; demo script drafted |
| Mon 7 Dec | Evaluation (plain Claude vs our extension) + results chart; connector hosted publicly |
| Tue 8 Dec | Test with Miva students; final fixes; record demo video |
| Wed 9 Dec | Write-up finished, **submit** 🚀 |
| Thu 10 Dec | Official deadline (buffer only) |

## How we work

- Every evening, post a two-line update in the WhatsApp group: *Done today / Blocked on*
- Running late? Say so early so someone can cover.
- Never commit API keys or passwords. Keep them in a `.env` file (already ignored by `.gitignore`).

## Dataset format (researchers)

Shared Google Sheet columns: `message` · `label (scam/legit)` · `scam type` · `source (SMS/WhatsApp/call)` · `scammer's phone/link/account (if any)` · `country` · `date` (YYYY-MM-DD) · `bank` (for account numbers)

Remove names and victims' personal details before saving.

## Setup

Needs Git, Python 3.10+ and the Claude desktop app.

**Windows (PowerShell)**

```powershell
git clone https://github.com/Sheriff-ai/naija-scam-shield
cd naija-scam-shield
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

**Linux**

```bash
git clone https://github.com/Sheriff-ai/naija-scam-shield
cd naija-scam-shield
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

**Connect to Claude:** open Settings → Developer → Edit Config and add the block below with your own full paths (on Linux use `/.../.venv/bin/python`). Then quit Claude fully and reopen it.

```json
{
  "mcpServers": {
    "naija-scam-shield": {
      "command": "C:\\path\\to\\naija-scam-shield\\.venv\\Scripts\\python.exe",
      "args": ["C:\\path\\to\\naija-scam-shield\\server.py"]
    }
  }
}
```

**Data tools** (on Windows use `.venv\Scripts\python`):

```bash
.venv/bin/python import_data.py data.csv --dry-run
.venv/bin/python manage.py list
.venv/bin/python manage.py delete 3
```

To load known scam numbers and links (columns: kind, value, scam type, bank, country, description, date, evidence_url):

```bash
.venv/bin/python import_links.py data/public_scam_numbers_links.csv --dry-run
```

## Hosting a public, check-only version

The public version has no `report_scam` tool and is filled from `data/` each time it starts, so it works on hosts that erase files on restart.

```bash
python import_links.py data/public_scam_numbers_links.csv && python serve_public.py
```

It listens on `$PORT` (default 8000) at `/mcp`. Add the public `https://.../mcp` URL in Claude under Customize > Connectors > Add custom connector, with no sign-in.

## Tech stack

Python · MCP Python SDK · SQLite · Claude desktop app (demo)

## Roadmap after the build

- Telegram/WhatsApp bot using the same database
- Android app with automatic alerts
- Our own small on-device scam classifier trained on the collected dataset
- Expansion to Ghana, Kenya and other African countries