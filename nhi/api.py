"""The web service: upload exports, read risk scores, open investigations, record decisions.

Every route except /health needs the token from NHI_API_TOKEN, as "Authorization: Bearer <token>" or as the password in
the browser's sign-in box. The service refuses to start without one.
"""
from __future__ import annotations

import os
import secrets
from contextlib import asynccontextmanager
from typing import Annotated, Literal
from urllib.parse import quote

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBasic, HTTPBasicCredentials, HTTPBearer
from pydantic import BaseModel, Field

from . import __version__
from .db import Store
from .explain import to_markdown
from .ingest import Networks
from .report import identity_page, overview_page

MAX_UPLOAD = 200 * 1024 * 1024
HEADERS = {"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}
bearer, basic = HTTPBearer(auto_error=False), HTTPBasic(auto_error=False)


class Decision(BaseModel):
    fingerprint: str = Field(max_length=900)
    status: Literal["open", "investigating", "confirmed", "false_positive", "resolved"]
    note: str = Field("", max_length=4000)


def create_app(store: Store | None = None, token: str | None = None) -> FastAPI:
    token = token or os.environ.get("NHI_API_TOKEN", "")
    if len(token) < 16:
        raise RuntimeError("Set NHI_API_TOKEN to a random value of at least 16 characters")
    state: dict = {"store": store, "pending": None}

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        state["store"] = state["store"] or Store()
        yield

    # The interactive docs load scripts from a CDN and would be public, so they are off.
    app = FastAPI(title="Non-human identity threat detection", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    def signed_in(b: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
                  p: Annotated[HTTPBasicCredentials | None, Depends(basic)]) -> None:
        given = b.credentials if b else p.password if p else ""
        if not secrets.compare_digest(given.encode(), token.encode()):
            raise HTTPException(401, "Token missing or wrong", {"WWW-Authenticate": "Basic"})

    def token_only(b: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]) -> None:
        signed_in(b, None)

    locked = [Depends(signed_in)]
    # Browsers attach a saved password to requests that other websites start. They never attach a bearer token by
    # themselves, so anything that changes data needs one.
    writes = [Depends(token_only)]

    @app.middleware("http")
    async def headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.update(HEADERS)
        return response

    def one(identity: str) -> dict:
        found = state["store"].report(identity)
        if not found:
            raise HTTPException(404, "No such identity")
        return found

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__}

    @app.post("/api/files/{name}", dependencies=writes, status_code=202)
    async def upload(name: str, request: Request) -> dict:
        """Add one export. Send the inventory files and the logs, then call /api/analyse."""
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_UPLOAD:
                raise HTTPException(413, "File is larger than 200 MB")
        state["pending"] = state["pending"] or await run_in_threadpool(
            state["store"].inventory, Networks(os.environ.get("NHI_NETWORKS") or None))
        found = await run_in_threadpool(state["pending"].add, name, bytes(body))
        return {"file": name, "found": found}

    @app.post("/api/analyse", dependencies=writes)
    def analyse(baseline_days: Annotated[int, Query(ge=1, le=365)] = 30) -> dict:
        """Store what was uploaded and score every identity again."""
        pending, state["pending"] = state["pending"], None
        added = state["store"].add(pending.resolve()) if pending else {"identities": 0, "events": 0}
        r = state["store"].analyse(baseline_days)
        return {"added": added, "identities": len(r.cases), "events": r.total_events, "investigate": [c.identity.name for c in r.cases if c.risk.investigate]}

    @app.get("/api/identities", dependencies=locked)
    def identities(investigate: bool | None = None, min_score: Annotated[int, Query(ge=0, le=100)] = 0) -> list[dict]:
        keep = ("id", "name", "kind", "provider", "owner", "score", "level", "investigate")
        return [{k: d[k] for k in keep} | {"access": d["access"]["label"], "findings": len(d["findings"])}
                for d in state["store"].reports(investigate, min_score)]

    # Identifiers contain slashes and colons (they are ARNs), so they travel as a query parameter.
    @app.get("/api/identity", dependencies=locked)
    def identity(id: str) -> dict:
        return one(id)

    @app.get("/api/identity/report.md", dependencies=locked, response_class=PlainTextResponse)
    def markdown(id: str) -> str:
        return to_markdown(one(id))

    @app.post("/api/decisions", dependencies=writes)
    def decide(d: Decision) -> dict:
        if not state["store"].decide(d.fingerprint, d.status, d.note):
            raise HTTPException(404, "No such finding")
        return {"saved": True}

    @app.get("/", dependencies=locked, response_class=HTMLResponse)
    def overview() -> str:
        meta = {"title": "Machine identities", **state["store"].meta()}
        return overview_page(state["store"].reports(), meta, lambda d: "/identity?id=" + quote(d["id"], safe=""))

    @app.get("/identity", dependencies=locked, response_class=HTMLResponse)
    def investigation(id: str) -> str:
        return identity_page(one(id), "/")

    return app
