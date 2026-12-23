"""Storage. PostgreSQL in production, SQLite for a quick start; the same tables work on both.

Raw events are kept so a new upload is judged together with everything seen before. Each analysis adds a row to the
score history, and an analyst's decision about a finding survives the next analysis.
"""
from __future__ import annotations

import os
from dataclasses import asdict
from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Integer, String, Text, create_engine, delete, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from .engine import Result, assess_all, sensitive_patterns
from .explain import describe
from .ingest import Inventory
from .model import Credential, Event, Identity
from .report import period

Json = JSON().with_variant(JSONB(), "postgresql")
Time = DateTime(timezone=True)
STATUSES = ("open", "investigating", "confirmed", "false_positive", "resolved")


class Base(DeclarativeBase):
    pass


class IdentityRow(Base):
    __tablename__ = "identities"
    id: Mapped[str] = mapped_column(String(400), primary_key=True)
    name: Mapped[str] = mapped_column(String(300), index=True)
    data: Mapped[dict] = mapped_column(Json)


class EventRow(Base):
    __tablename__ = "events"
    id: Mapped[str] = mapped_column(String(200), primary_key=True)
    ts: Mapped[datetime] = mapped_column(Time, index=True)
    identity: Mapped[str] = mapped_column(String(400), index=True)
    data: Mapped[dict] = mapped_column(Json)


class PersonRow(Base):
    """AWS users who are people, so later uploads don't mistake them for machines."""
    __tablename__ = "people"
    id: Mapped[str] = mapped_column(String(400), primary_key=True)


class ReportRow(Base):
    """The latest investigation of each identity."""
    __tablename__ = "reports"
    identity: Mapped[str] = mapped_column(ForeignKey("identities.id", ondelete="CASCADE"), primary_key=True)
    score: Mapped[int] = mapped_column(Integer, index=True)
    investigate: Mapped[bool] = mapped_column(index=True)
    position: Mapped[int] = mapped_column(Integer)
    data: Mapped[dict] = mapped_column(Json)


class ScoreRow(Base):
    __tablename__ = "score_history"
    n: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    identity: Mapped[str] = mapped_column(String(400), index=True)
    at: Mapped[datetime] = mapped_column(Time)
    score: Mapped[int] = mapped_column(Integer)


class DecisionRow(Base):
    """What an analyst decided about a finding."""
    __tablename__ = "decisions"
    fingerprint: Mapped[str] = mapped_column(String(900), primary_key=True)
    status: Mapped[str] = mapped_column(String(20))
    note: Mapped[str] = mapped_column(Text, default="")
    at: Mapped[datetime] = mapped_column(Time)


class RunRow(Base):
    __tablename__ = "runs"
    n: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(Time)
    seconds: Mapped[float] = mapped_column(Float)
    events: Mapped[int] = mapped_column(Integer)
    period: Mapped[str] = mapped_column(Text)


def _clean(value):
    """JSON-ready copy. PostgreSQL can't store the null character, and log fields may contain one."""
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {_clean(k): _clean(v) for k, v in value.items()}
    return [_clean(v) for v in value] if isinstance(value, (list, tuple)) else value


def _pack(obj) -> dict:
    return _clean(asdict(obj))


def _time(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _identity(d: dict) -> Identity:
    creds = [Credential(**{**c, **{k: _time(c[k]) for k in ("created", "expires", "last_used")}}) for c in d["credentials"]]
    return Identity(**{**d, "created": _time(d["created"]), "credentials": creds})


class Store:
    def __init__(self, url: str | None = None):
        url = url or os.environ.get("DATABASE_URL") or "sqlite:///nhi.db"
        if url.startswith(("postgres://", "postgresql://")):
            url = "postgresql+psycopg://" + url.split("://", 1)[1]
        self.engine = create_engine(url, pool_pre_ping=True)
        Base.metadata.create_all(self.engine)
        self.session = sessionmaker(self.engine, expire_on_commit=False)

    def _save(self, s: Session, table, rows: list[dict]) -> None:
        """Insert, or replace the row with the same key."""
        if not rows:
            return
        if self.engine.dialect.name == "postgresql":
            from sqlalchemy.dialects.postgresql import insert
        else:
            from sqlalchemy.dialects.sqlite import insert
        keys = [c.name for c in table.__table__.primary_key]
        for n in range(0, len(rows), 2000):
            q = insert(table)
            s.execute(q.on_conflict_do_update(index_elements=keys, set_={
                c.name: q.excluded[c.name] for c in table.__table__.columns if c.name not in keys}), rows[n:n + 2000])

    def add(self, inv: Inventory) -> dict[str, int]:
        with self.session.begin() as s:
            known = set(s.scalars(select(IdentityRow.id)))
            fresh = []
            for i in inv.identities.values():
                if i.kind == "unknown" and i.id in known:
                    continue                                 # a log-only sighting must not replace what we know
                data = _pack(i)
                fresh.append({"id": data["id"], "name": data["name"][:300], "data": data})
            self._save(s, IdentityRow, fresh)
            s.execute(delete(IdentityRow).where(IdentityRow.id.in_(inv.humans)))
            for person in inv.humans:
                s.merge(PersonRow(id=person))
            self._save(s, EventRow, [{"id": e.id, "ts": e.ts, "identity": e.identity, "data": _pack(e)} for e in inv.events.values()])
        return {"identities": len(inv.identities), "events": len(inv.events)}

    def inventory(self, networks=None) -> Inventory:
        """An empty upload that already knows the identities from earlier ones."""
        with self.session() as s:
            return Inventory(networks, {i: _identity(d) for i, d in s.execute(select(IdentityRow.id, IdentityRow.data))},
                             set(s.scalars(select(PersonRow.id))))

    def analyse(self, baseline_days: int = 30, sensitive: list[str] | None = None) -> Result:
        began = datetime.now(timezone.utc)
        with self.session.begin() as s:
            identities = {i: _identity(d) for i, d in s.execute(select(IdentityRow.id, IdentityRow.data))}
            events = [Event(**{**d, "ts": _time(d["ts"])}) for d in s.scalars(select(EventRow.data).order_by(EventRow.ts, EventRow.id))]
            result = assess_all(identities, events, baseline_days, sensitive or sensitive_patterns())
            s.execute(delete(ReportRow))
            s.add_all(ReportRow(identity=c.identity.id, score=c.risk.score, investigate=c.risk.investigate, position=n,
                                data=describe(c, result)) for n, c in enumerate(result.cases))
            s.add_all(ScoreRow(identity=c.identity.id, at=began, score=c.risk.score) for c in result.cases)
            s.add(RunRow(at=began, seconds=(datetime.now(timezone.utc) - began).total_seconds(), events=len(events), period=period(result)))
        return result

    def reports(self, investigate: bool | None = None, min_score: int = 0) -> list[dict]:
        q = select(ReportRow.data).where(ReportRow.score >= min_score).order_by(ReportRow.position)
        if investigate is not None:
            q = q.where(ReportRow.investigate == investigate)
        with self.session() as s:
            return self._with_decisions(s, list(s.scalars(q)))

    def report(self, identity: str) -> dict | None:
        with self.session() as s:
            row = s.get(ReportRow, identity)
            if not row:
                return None
            d = self._with_decisions(s, [row.data])[0]
            d["history"] = [{"at": at.isoformat(), "score": score} for at, score in s.execute(
                select(ScoreRow.at, ScoreRow.score).where(ScoreRow.identity == identity).order_by(ScoreRow.n.desc()).limit(50))]
            return d

    @staticmethod
    def _with_decisions(s: Session, reports: list[dict]) -> list[dict]:
        decided = {d.fingerprint: d for d in s.scalars(select(DecisionRow))}
        return [{**r, "findings": [{**f, "status": decided[f["fingerprint"]].status if f["fingerprint"] in decided else "open",
                                    "note": decided[f["fingerprint"]].note if f["fingerprint"] in decided else ""}
                                   for f in r["findings"]]} for r in reports]

    def decide(self, fingerprint: str, status: str, note: str) -> bool:
        """Returns False when no current report has this finding."""
        with self.session.begin() as s:
            if not any(f["fingerprint"] == fingerprint for d in s.scalars(select(ReportRow.data)) for f in d["findings"]):
                return False
            s.merge(DecisionRow(fingerprint=fingerprint, status=status, note=note, at=datetime.now(timezone.utc)))
        return True

    def meta(self) -> dict:
        with self.session() as s:
            run = s.scalars(select(RunRow).order_by(RunRow.n.desc()).limit(1)).first()
            return {"events": run.events, "period": run.period, "last_run": run.at.isoformat()} if run else {}
