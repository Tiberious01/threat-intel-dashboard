import os
import re
import time
from datetime import datetime, timezone

import feedparser
import requests
from dotenv import load_dotenv

from database import get_conn, update_vt_enrichment, upsert_advisory, upsert_mb_sample

from urllib.parse import urlparse
from database import get_conn, update_vt_enrichment, upsert_advisory, upsert_mb_sample, upsert_phishing_url
OPENPHISH_FEED_URL = os.getenv(
    "OPENPHISH_FEED_URL", "https://openphish.com/feed.txt"
).strip()

load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
MB_AUTH_KEY = os.getenv("MB_AUTH_KEY", "").strip()
BARRACUDA_RSS_URL = os.getenv(
    "BARRACUDA_RSS_URL", "https://blog.barracuda.com/feed/"
).strip()

MB_API_URL = "https://mb-api.abuse.ch/api/v1/"
VT_FILE_URL = "https://www.virustotal.com/api/v3/files/{sha256}"
VT_SLEEP_SECONDS = int(os.getenv("VT_SLEEP_SECONDS", "16"))
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def collect_malwarebazaar(limit: int = 25) -> int:
    if not MB_AUTH_KEY:
        print("[MB] Skipping: MB_AUTH_KEY is not set.")
        return 0

    headers = {"Auth-Key": MB_AUTH_KEY}
    payload = {"query": "get_recent", "selector": "100"}

    try:
        resp = requests.post(MB_API_URL, headers=headers, data=payload, timeout=20)
        resp.raise_for_status()
        data = resp.json()
    except Exception as exc:
        print(f"[MB] Fetch failed: {exc}")
        return 0

    status = data.get("query_status")
    if status != "ok":
        print(f"[MB] API status: {status}")
        return 0

    samples = (data.get("data") or [])[:limit]
    count = 0
    for sample in samples:
        if sample.get("sha256_hash"):
            upsert_mb_sample(sample)
            count += 1

    print(f"[MB] Upserted {count} samples.")
    return count


def enrich_virustotal(max_lookups: int = 10) -> int:
    if not VT_API_KEY:
        print("[VT] Skipping: VT_API_KEY is not set.")
        return 0

    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT sha256
            FROM iocs
            WHERE vt_malicious = -1
            ORDER BY first_seen DESC
            LIMIT ?
            """,
            (max_lookups,),
        ).fetchall()

    if not rows:
        print("[VT] No unenriched IOCs pending.")
        return 0

    headers = {"x-apikey": VT_API_KEY}
    enriched = 0

    for idx, row in enumerate(rows):
        sha256 = row["sha256"]
        try:
            resp = requests.get(
                VT_FILE_URL.format(sha256=sha256), headers=headers, timeout=20
            )
            if resp.status_code == 404:
                update_vt_enrichment(sha256, 0, 0, "Not found on VT")
                enriched += 1
            elif resp.status_code == 429:
                print("[VT] Rate limit (429) hit; stopping batch early.")
                break
            else:
                resp.raise_for_status()
                attrs = (resp.json().get("data") or {}).get("attributes") or {}
                stats = attrs.get("last_analysis_stats") or {}
                malicious = int(stats.get("malicious") or 0)
                total = sum(int(v or 0) for v in stats.values())
                threat_label = (
                    (attrs.get("popular_threat_classification") or {}).get(
                        "suggested_threat_label"
                    )
                    or ("Malicious" if malicious > 0 else "Clean / Low")
                )
                update_vt_enrichment(sha256, malicious, total, threat_label)
                enriched += 1
        except Exception as exc:
            print(f"[VT] Error enriching {sha256[:12]}...: {exc}")

        if idx < len(rows) - 1 and VT_SLEEP_SECONDS > 0:
            time.sleep(VT_SLEEP_SECONDS)

    print(f"[VT] Enriched {enriched} IOCs.")
    return enriched


def collect_barracuda_rss() -> int:
    if not BARRACUDA_RSS_URL:
        print("[RSS] Skipping: BARRACUDA_RSS_URL is not set.")
        return 0

    try:
        feed = feedparser.parse(BARRACUDA_RSS_URL)
    except Exception as exc:
        print(f"[RSS] Fetch failed: {exc}")
        return 0

    count = 0
    for entry in feed.entries or []:
        title = (entry.get("title") or "").strip()
        link = (entry.get("link") or "").strip()
        summary = re.sub(r"<[^>]+>", " ", entry.get("summary") or "").strip()
        published = (
            entry.get("published")
            or entry.get("updated")
            or datetime.now(timezone.utc).isoformat()
        )
        adv_id = (entry.get("id") or link or f"{title}-{published}")[:255]

        cves = sorted(
            {m.group(0).upper() for m in CVE_PATTERN.finditer(f"{title} {summary}")}
        )

        upsert_advisory(
            {
                "id": adv_id,
                "source": "Barracuda",
                "title": title or "Untitled Advisory",
                "link": link,
                "published": published,
                "summary": summary[:1000],
                "extracted_cves": ", ".join(cves),
            }
        )
        count += 1

    print(f"[RSS] Processed {count} Barracuda items.")
    return count

def collect_openphish(limit: int = 50) -> int:
    if not OPENPHISH_FEED_URL:
        print("[OpenPhish] Skipping: OPENPHISH_FEED_URL is not set.")
        return 0

    try:
        resp = requests.get(OPENPHISH_FEED_URL, timeout=20)
        resp.raise_for_status()
    except Exception as exc:
        print(f"[OpenPhish] Fetch failed: {exc}")
        return 0

    lines = [line.strip() for line in resp.text.splitlines() if line.strip()]
    count = 0
    for url in lines[:limit]:
        domain = urlparse(url).netloc.lower()
        if domain:
            upsert_phishing_url(url=url, domain=domain, source="OpenPhish")
            count += 1

    print(f"[OpenPhish] Processed {count} phishing URLs.")
    return count

def run_all_collectors(
    mb_limit: int = 25,
    vt_max_lookups: int = 5,
    openphish_limit: int = 50,
) -> None:
    collect_malwarebazaar(limit=mb_limit)
    collect_barracuda_rss()
    collect_openphish(limit=openphish_limit)
    enrich_virustotal(max_lookups=vt_max_lookups)

