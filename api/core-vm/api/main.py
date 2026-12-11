"""HoneyGuard API: receives normalized events, stores them in PostgreSQL, serves them back."""
import os
import secrets
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Literal, Optional
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, Security
from fastapi.security import APIKeyHeader
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field, IPvAnyAddress

DSN = os.environ["HG_DB_DSN"]          # postgresql://hg_api:<pw>@127.0.0.1:5432/honeyguard
API_KEY = os.environ["HG_API_KEY"]

Service = Literal["ssh", "http"]
Risk = Literal["faible", "moyen", "élevé"]

pool = ConnectionPool(DSN, min_size=1, max_size=5, kwargs={"row_factory": dict_row}, open=False)


@asynccontextmanager
async def lifespan(app: FastAPI):
    pool.open()
    yield
    pool.close()


app = FastAPI(title="HoneyGuard API", version="0.1.0", lifespan=lifespan)
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def require_key(key: Optional[str] = Security(api_key_header)) -> None:
    if not key or not secrets.compare_digest(key.encode(), API_KEY.encode()):
        raise HTTPException(status_code=401, detail="invalid or missing API key")


class EventIn(BaseModel):
    event_id: UUID
    timestamp: datetime
    source_ip: IPvAnyAddress
    service: Service
    event_type: str
    details: dict = Field(default_factory=dict)
    risk_score: Optional[Risk] = None


@app.get("/health")
def health():
    with pool.connection() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok"}


@app.post("/api/events", status_code=201, dependencies=[Depends(require_key)])
def create_event(event: EventIn):
    with pool.connection() as conn:
        cur = conn.execute(
            """INSERT INTO events (event_id, timestamp, source_ip, service, event_type, details, risk_score)
               VALUES (%s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (event_id) DO NOTHING""",
            (event.event_id, event.timestamp, str(event.source_ip), event.service,
             event.event_type, Jsonb(event.details), event.risk_score),
        )
        created = cur.rowcount == 1
    return {"status": "created" if created else "duplicate", "event_id": event.event_id}


@app.get("/api/events", dependencies=[Depends(require_key)])
def list_events(
    source_ip: Optional[IPvAnyAddress] = None,
    service: Optional[Service] = None,
    risk_score: Optional[Risk] = None,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
):
    where, params = [], []
    if source_ip:
        where.append("source_ip = %s::inet"); params.append(str(source_ip))
    if service:
        where.append("service = %s"); params.append(service)
    if risk_score:
        where.append("risk_score = %s"); params.append(risk_score)
    if since:
        where.append("timestamp >= %s"); params.append(since)
    if until:
        where.append("timestamp <= %s"); params.append(until)
    sql = ("SELECT event_id, timestamp, host(source_ip) AS source_ip, service, event_type, details, risk_score "
           "FROM events"
           + (" WHERE " + " AND ".join(where) if where else "")
           + " ORDER BY timestamp DESC LIMIT %s OFFSET %s")
    with pool.connection() as conn:
        return conn.execute(sql, params + [limit, offset]).fetchall()


@app.get("/api/alerts", dependencies=[Depends(require_key)])
def list_alerts(risk_level: Optional[Risk] = None, limit: int = Query(100, ge=1, le=1000)):
    sql = ("SELECT id, event_id, host(source_ip) AS source_ip, rule, risk_level, mitre_technique, "
           "description, created_at FROM alerts")
    params = []
    if risk_level:
        sql += " WHERE risk_level = %s"; params.append(risk_level)
    sql += " ORDER BY created_at DESC LIMIT %s"
    params.append(limit)
    with pool.connection() as conn:
        return conn.execute(sql, params).fetchall()
