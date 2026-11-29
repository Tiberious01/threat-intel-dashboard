import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB_PATH = "/app/data/threat_intel.db" if os.path.exists("/app/data") else "threat_intel.db"
DB_PATH = Path(os.getenv("DB_PATH", DEFAULT_DB_PATH))


def get_conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS iocs (
                sha256 TEXT PRIMARY KEY,
                file_name TEXT,
                file_type TEXT,
                signature TEXT,
                tags TEXT,
                first_seen TEXT,
                mb_reporter TEXT,
                vt_malicious INTEGER DEFAULT -1,
                vt_total INTEGER DEFAULT 0,
                vt_threat_label TEXT,
                vt_last_checked TEXT,
                raw_json TEXT
            );

            CREATE TABLE IF NOT EXISTS advisories (
                id TEXT PRIMARY KEY,
                source TEXT,
                title TEXT,
                link TEXT,
                published TEXT,
                summary TEXT,
                extracted_cves TEXT
            );

            CREATE TABLE IF NOT EXISTS phishing_urls (
                url TEXT PRIMARY KEY,
                domain TEXT,
                source TEXT,
                first_seen TEXT
            );
            """
        )


def upsert_mb_sample(sample: dict) -> None:
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO iocs (
                sha256, file_name, file_type, signature, tags,
                first_seen, mb_reporter, raw_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(sha256) DO UPDATE SET
                signature = COALESCE(excluded.signature, iocs.signature),
                tags = COALESCE(excluded.tags, iocs.tags)
            """,
            (
                sample["sha256_hash"],
                sample.get("file_name") or "unknown",
                sample.get("file_type") or "unknown",
                sample.get("signature") or "Unclassified",
                ",".join(sample.get("tags") or []),
                sample.get("first_seen") or datetime.now(timezone.utc).isoformat(),
                sample.get("reporter") or "anonymous",
                str(sample),
            ),
        )


def update_vt_enrichment(sha256: str, malicious: int, total: int, label: str) -> None:
    with get_conn() as conn:
        conn.execute(
            """
            UPDATE iocs
            SET vt_malicious = ?,
                vt_total = ?,
                vt_threat_label = ?,
                vt_last_checked = ?
            WHERE sha256 = ?
            """,
            (malicious, total, label, datetime.now(timezone.utc).isoformat(), sha256),
        )


def upsert_advisory(item: dict) -> None:
    with get_conn() as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO advisories (
                id, source, title, link, published, summary, extracted_cves
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                item["id"],
                item["source"],
                item["title"],
                item["link"],
                item["published"],
                item["summary"],
                item["extracted_cves"],
            ),
        )
def upsert_phishing_url(url: str, domain: str, source: str = "OpenPhish") -> None:
    with get_conn() as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO phishing_urls (url, domain, source, first_seen)
            VALUES (?, ?, ?, ?)
            """,
            (url, domain, source, datetime.now(timezone.utc).isoformat()),
        )