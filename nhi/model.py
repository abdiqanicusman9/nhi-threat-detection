"""Types shared by every part of the engine."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

SEVERITIES = ("low", "medium", "high", "critical")

KINDS = {
    "ai_agent": "AI agent",
    "access_key": "Access key user",
    "workload": "Cloud workload",
    "pipeline": "CI/CD pipeline",
    "application": "Application",
    "oauth_app": "Third-party OAuth app",
    "unknown": "Seen in logs only",
}


@dataclass
class Credential:
    id: str
    kind: str                              # access key | client secret | certificate
    created: datetime | None = None
    expires: datetime | None = None
    last_used: datetime | None = None
    active: bool = True


@dataclass
class Identity:
    id: str                                # ARN, or azure:<appId>
    provider: str                          # aws | azure
    name: str
    kind: str = "unknown"
    created: datetime | None = None
    owner: str = ""
    enabled: bool = True
    credentials: list[Credential] = field(default_factory=list)
    policies: list[dict] = field(default_factory=list)      # AWS policy documents
    roles: list[str] = field(default_factory=list)          # Entra app permissions and directory roles
    scopes: list[str] = field(default_factory=list)         # Entra permissions delegated by users
    trust: list[dict] = field(default_factory=list)         # statements of an AWS role trust policy
    verified_publisher: str = ""
    object_id: str = ""                                     # Entra's other id, used by audit logs
    external: bool = False                                  # app that belongs to another organisation


@dataclass
class Event:
    id: str
    ts: datetime
    provider: str
    action: str                            # s3:GetObject, graph:GET messages, signin, Add service principal, ...
    service: str                           # s3, graph:messages, entra, ...
    actor: str                             # readable name of whoever did it
    identity: str = ""                     # id of the machine identity that did it, empty for people
    target: str = ""                       # id of the machine identity it was done to
    outcome: str = "success"               # success | failure | denied
    read_only: bool = False
    ip: str = ""
    network: str = ""                      # empty when the cloud provider made the call itself
    network_kind: str = ""                 # cloud | corporate | hosting | isp | unknown
    agent: str = ""
    credential: str = ""
    resource: str = ""
    details: dict = field(default_factory=dict)


@dataclass
class Finding:
    rule: str
    severity: str
    identity: str
    ts: datetime
    summary: str
    key: str = ""
    events: list[Event] = field(default_factory=list)

    @property
    def fingerprint(self) -> str:
        """Stays the same between runs, so an analyst's decision about a finding is not lost."""
        return f"{self.rule}|{self.identity}|{self.key}"
