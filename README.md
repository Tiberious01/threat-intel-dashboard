# Local Threat Intelligence Dashboard

A self-hosted Docker threat intelligence collector and triage dashboard built with FastAPI, SQLite, and a dark-mode web UI. It aggregates malware sample IOCs, security advisories with extracted CVEs, and active phishing URLs, with one-click copy, indicator defanging, and KQL hunting query export.

## Features

- **Threat Feed & Enrichment Collectors**
  - **MalwareBazaar:** Collects recent malware sample metadata (SHA-256, file name, file type, signature, tags, reporter, first seen).
  - **VirusTotal:** Enriches SHA-256 hashes with detection ratios and threat labels while respecting lookup limits.
  - **Barracuda RSS:** Polls security advisories and extracts `CVE-YYYY-NNNNN` identifiers.
  - **OpenPhish:** Ingests active phishing URLs and extracts target domains.
- **Dashboard & Analyst Utilities**
  - **Unified Search & Refresh:** Filter across IOCs, advisories, and phishing URLs by keyword, or trigger a manual refresh via `/api/refresh` alongside scheduled background polling.
  - **One-Click Copy:** Copy full SHA-256 hashes, visible hash lists, advisory references, CVE lists, or phishing domains/URLs.
  - **Defang / Refang:** Convert URLs and domains (`https://` -> `hxxps[:]//`, `.` -> `[.]`) per row or across the phishing table.
  - **KQL Export:** Generate a modal preview, clipboard copy, or `.kql` download containing `dynamic([...])` hunting queries (`mal_hashes`, `phish_domains`, `phish_urls`) built from currently visible rows (up to 50 per indicator category by default).

## Project Structure

- `main.py` — FastAPI routes (`/`, `/health`, `/api/refresh`) and background polling scheduler.
- `database.py` — SQLite connection handling, schema initialization, and upsert/enrichment helpers.
- `collectors.py` — Feed ingestion and enrichment logic for MalwareBazaar, VirusTotal, Barracuda RSS, and OpenPhish.
- `templates/index.html` — Jinja2 dashboard template, styling, defang/copy helpers, and KQL export modal.
- `docker-compose.yml` — Container build, port binding (`127.0.0.1:8000:8000`), environment variables, and persistent storage.

## Setup & Running with Docker

1. **Configure environment variables:**
   Create a `.env` file in the project root (and keep secrets out of version control). Typical settings include your VirusTotal API key, poll interval, and lookup caps.

2. **Build and start the container:**
   ```powershell
   docker compose up --build -d