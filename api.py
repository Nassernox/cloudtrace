"""Local CloudTrace ingestion and scoring API."""
from functools import lru_cache
import json

from fastapi import FastAPI, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from engine import LIMIT, analyze, audit_entry, group_events, read_log, train, write_audit

app = FastAPI(title="CloudTrace", version="1.0")


@lru_cache(maxsize=1)
def get_model():
    return train()


def analyze_payload(raw):
    events = read_log(raw)
    windows = analyze(group_events(events), get_model())
    audit = audit_entry(raw, windows)
    write_audit(audit)
    return {
        "windows": json.loads(windows.to_json(orient="records", date_format="iso")),
        "events": json.loads(events.to_json(orient="records", date_format="iso")),
        "audit": audit,
    }


@app.post("/analyze")
async def analyze_upload(request: Request):
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > LIMIT:
            raise HTTPException(status_code=413, detail="Le fichier dépasse 10 Mo.")
        raw.extend(chunk)
    try:
        return await run_in_threadpool(analyze_payload, bytes(raw))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
