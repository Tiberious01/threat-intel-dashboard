import asyncio
import os
from contextlib import asynccontextmanager
from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from apscheduler.schedulers.background import BackgroundScheduler

import collectors
import database

POLL_INTERVAL_MINUTES = int(os.getenv("POLL_INTERVAL_MINUTES", "30"))
MB_BATCH_LIMIT = int(os.getenv("MB_BATCH_LIMIT", "25"))
VT_MAX_LOOKUPS = int(os.getenv("VT_MAX_LOOKUPS", "5"))

scheduler = BackgroundScheduler()
_refresh_lock = asyncio.Lock()


def scheduled_collect() -> None:
    collectors.run_all_collectors(mb_limit=MB_BATCH_LIMIT, vt_max_lookups=VT_MAX_LOOKUPS)


@asynccontextmanager
async def lifespan(app: FastAPI):
    database.init_db()
    scheduler.add_job(
        scheduled_collect,
        trigger="interval",
        minutes=POLL_INTERVAL_MINUTES,
        id="threat_intel_poll",
        replace_existing=True,
    )
    scheduler.start()
    yield
    scheduler.shutdown(wait=False)


app = FastAPI(title="Local Threat Intel Dashboard", lifespan=lifespan)
templates = Jinja2Templates(directory="templates")


@app.get("/health")
def health():
    return {"status": "ok", "db_path": str(database.DB_PATH)}


@app.post("/api/refresh")
async def trigger_refresh():
    if _refresh_lock.locked():
        return JSONResponse(
            status_code=409,
            content={"status": "busy", "message": "Collection job already in progress."},
        )
    async with _refresh_lock:
        await asyncio.to_thread(scheduled_collect)
    return {"status": "ok", "message": "Collection and enrichment cycle completed."}


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, q: str = Query(default="", max_length=120)):
    term = q.strip()
    like = f"%{term}%"

    with database.get_conn() as conn:
        if term:
            iocs = conn.execute(
                """
                SELECT sha256, file_name, file_type, signature, tags, first_seen,
                       mb_reporter, vt_malicious, vt_total, vt_threat_label, vt_last_checked
                FROM iocs
                WHERE sha256 LIKE ?
                   OR file_name LIKE ?
                   OR signature LIKE ?
                   OR tags LIKE ?
                   OR vt_threat_label LIKE ?
                ORDER BY first_seen DESC
                LIMIT 100
                """,
                (like, like, like, like, like),
            ).fetchall()

            advisories = conn.execute(
                """
                SELECT id, source, title, link, published, summary, extracted_cves
                FROM advisories
                WHERE title LIKE ?
                   OR summary LIKE ?
                   OR extracted_cves LIKE ?
                ORDER BY rowid DESC
                LIMIT 50
                """,
                (like, like, like),
            ).fetchall()

            phishing_urls = conn.execute(
                """
                SELECT url, domain, source, first_seen
                FROM phishing_urls
                WHERE url LIKE ?
                   OR domain LIKE ?
                   OR source LIKE ?
                ORDER BY first_seen DESC
                LIMIT 100
                """,
                (like, like, like),
            ).fetchall()
        else:
            iocs = conn.execute(
                """
                SELECT sha256, file_name, file_type, signature, tags, first_seen,
                       mb_reporter, vt_malicious, vt_total, vt_threat_label, vt_last_checked
                FROM iocs
                ORDER BY first_seen DESC
                LIMIT 100
                """
            ).fetchall()

            advisories = conn.execute(
                """
                SELECT id, source, title, link, published, summary, extracted_cves
                FROM advisories
                ORDER BY rowid DESC
                LIMIT 50
                """
            ).fetchall()

            phishing_urls = conn.execute(
                """
                SELECT url, domain, source, first_seen
                FROM phishing_urls
                ORDER BY first_seen DESC
                LIMIT 100
                """
            ).fetchall()

        total_iocs = conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
        vt_flagged = conn.execute(
            "SELECT COUNT(*) FROM iocs WHERE vt_malicious > 0"
        ).fetchone()[0]
        total_advisories = conn.execute("SELECT COUNT(*) FROM advisories").fetchone()[0]
        total_phishing = conn.execute("SELECT COUNT(*) FROM phishing_urls").fetchone()[0]

    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "q": term,
            "iocs": iocs,
            "advisories": advisories,
            "phishing_urls": phishing_urls,
            "stats": {
                "total_iocs": total_iocs,
                "vt_flagged": vt_flagged,
                "total_advisories": total_advisories,
                "total_phishing": total_phishing,
                "interval_minutes": POLL_INTERVAL_MINUTES,
            },
        },
    )