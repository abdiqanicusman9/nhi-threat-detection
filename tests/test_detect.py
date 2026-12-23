"""For every behaviour rule: one case that must be found, and one harmless case that looks similar and must not be."""
from datetime import datetime, timedelta, timezone

import pytest

from nhi.detect import Detector
from nhi.ingest import Networks
from nhi.model import Event, Identity
from nhi.rules import RULES

T0, NETS = datetime(2026, 9, 1, tzinfo=timezone.utc), Networks()
BOT, AGENT, APP = "arn:aws:iam::111122223333:user/bot", "arn:aws:iam::111122223333:role/agent", "azure:app"
CLOUD, CLOUD2, OFFICE, VPS, HOME = "198.51.100.3", "198.51.100.85", "203.0.113.3", "192.0.2.3", "192.0.2.40"
SENSITIVE = ["arn:aws:s3:::payroll*"]
count = iter(range(10**9))


def ev(day, action="s3:GetObject", who=BOT, ip=CLOUD, minute=0.0, **kw) -> Event:
    net, kind = NETS.lookup(ip)
    kw.setdefault("service", action.split(":")[0] if ":" in action else "entra")
    kw.setdefault("agent", "Boto3 SDK")
    kw.setdefault("actor", who.rsplit("/", 1)[-1])
    kw.setdefault("read_only", ":Get" in action or ":List" in action)
    return Event(str(next(count)), T0 + timedelta(days=day, minutes=minute), "aws", action=action, identity=kw.pop("identity", who), ip=ip,
                 network=net, network_kind=kind, **kw)


def person(day, action, target=BOT, ip=OFFICE, name="ann", **kw) -> Event:
    return ev(day, action, name, ip, identity="", actor=name, target=target, **kw)


def history(who=BOT, days=range(30), **kw):
    return [ev(d, who=who, minute=n, **kw) for d in days for n in range(3)]


def run(*events, past=None, app=None) -> dict[str, str]:
    ids = {BOT: Identity(BOT, "aws", "bot", "access_key", T0 - timedelta(days=400)), AGENT: Identity(AGENT, "aws", "agent", "ai_agent", T0 - timedelta(days=400)),
           APP: app or Identity(APP, "azure", "app", "oauth_app", external=True)}
    all_events = sorted([*(history() if past is None else past), *events], key=lambda e: e.ts)
    return {f.rule: f.severity for f in Detector(ids, SENSITIVE, T0 + timedelta(days=30), T0).run(all_events)}


def reads(n, day=40, **kw):
    return [ev(day, minute=i / 10, **kw) for i in range(n)]


ADMIN = {"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
ROUTINE = [*history(), *[person(d, a) for d in range(3) for a in ("iam:CreateAccessKey", "iam:CreateUser")]]
SCOPES = {"ConsentAction.Permissions": " Mail.Read offline_access"}
CALLS = [f"s3:GetThing{n}" for n in range(7)]

FOUND = {
    "NHI-101": lambda: run(ev(45), past=[]),
    "NHI-102": lambda: run(ev(40, ip=VPS)),
    "NHI-103": lambda: run(ev(40, credential="K"), ev(40, ip=HOME, credential="K", minute=20)),
    "NHI-104": lambda: run(ev(40, agent="AWS CLI")),
    "NHI-201": lambda: run(person(40, "iam:AttachUserPolicy", details=ADMIN)),
    "NHI-202": lambda: run(person(40, "iam:CreateAccessKey", ip=HOME)),
    "NHI-203": lambda: run(person(40, "iam:CreateUser")),
    "NHI-204": lambda: run(person(40, "Consent to application", APP, details=SCOPES)),
    "NHI-301": lambda: run(ev(40, "sqs:SendMessage")),
    "NHI-302": lambda: run(ev(40, resource="arn:aws:s3:::payroll/oct")),
    "NHI-303": lambda: run(*[ev(40, a, minute=n) for n, a in enumerate(CALLS)]),
    "NHI-304": lambda: run(*reads(80)),
}
HARMLESS = {
    "NHI-101": lambda: run(ev(45), past=history(days=range(20, 44))),                            # busy until yesterday
    "NHI-102": lambda: run(ev(40, ip="198.51.100.9")),                                           # another address in the same network
    "NHI-103": lambda: run(ev(40, credential="K"), ev(41, ip=OFFICE, credential="K")),           # moved, not in two places at once
    "NHI-104": lambda: run(ev(40, agent="AWS CLI"), past=history(agent="AWS CLI")),              # a script that always used the CLI
    "NHI-201": lambda: run(person(40, "iam:AttachUserPolicy", details={"policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"})),
    "NHI-202": lambda: run(person(40, "iam:DeleteAccessKey", ip=HOME)),
    "NHI-203": lambda: run(person(40, "iam:TagUser")),
    "NHI-204": lambda: run(person(40, "Consent to application", APP, details={"ConsentAction.Permissions": "openid profile"})),
    "NHI-301": lambda: run(ev(40, "s3:PutObject")),                                              # new call, known service
    "NHI-302": lambda: run(ev(40, resource="arn:aws:s3:::payroll/oct"), past=history(resource="arn:aws:s3:::payroll/sep")),
    "NHI-303": lambda: run(*[ev(40, "s3:GetObject", outcome="denied", minute=n) for n in range(9)]),   # one broken call, repeated
    "NHI-304": lambda: run(*reads(80), past=[e for d in range(30) for e in reads(40, d)]),       # always reads a lot
}


def test_every_behaviour_rule_is_covered():
    assert set(FOUND) == set(HARMLESS) == {r for r in RULES if not r.startswith("NHI-P")}


@pytest.mark.parametrize("rule", FOUND)
def test_found(rule):
    assert rule in FOUND[rule]()


@pytest.mark.parametrize("rule", HARMLESS)
def test_harmless(rule):
    assert rule not in HARMLESS[rule]()


def test_same_change_is_routine_for_someone_who_always_does_it():
    key, user = person(40, "iam:CreateAccessKey"), person(41, "iam:CreateUser")
    assert run(key, user, past=ROUTINE) == {"NHI-202": "low", "NHI-203": "low"}
    assert run(person(40, "iam:CreateAccessKey", ip=VPS), past=ROUTINE)["NHI-202"] == "high"     # but not from anywhere
    assert run(person(40, "iam:CreateAccessKey", name="bob"), past=ROUTINE)["NHI-202"] == "medium"


def test_giving_yourself_admin_is_critical():
    assert run(ev(40, "iam:AttachUserPolicy", target=BOT, details=ADMIN))["NHI-201"] == "critical"


def test_admin_hidden_in_an_inline_policy():
    doc = '{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}'
    assert "NHI-201" in run(person(40, "iam:PutUserPolicy", details={"policyDocument": doc}))
    assert "NHI-201" not in run(person(40, "iam:PutUserPolicy", details={"policyDocument": "{broken"}))


def test_agent_leaving_its_tools_is_more_serious_than_a_workload_doing_so():
    assert run(ev(40, "secretsmanager:GetSecretValue", AGENT), past=history(AGENT))["NHI-301"] == "high"
    assert run(ev(40, "sqs:SendMessage"))["NHI-301"] == "medium"


def test_verified_publisher_lowers_the_alarm():
    app = Identity(APP, "azure", "app", "oauth_app", external=True, verified_publisher="Planwise AS")
    assert run(person(40, "Consent to application", APP, details=SCOPES), app=app)["NHI-204"] == "low"


def test_attacker_does_not_become_normal():
    ids = {BOT: Identity(BOT, "aws", "bot", "access_key", T0)}
    d = Detector(ids, SENSITIVE, T0 + timedelta(days=30), T0)
    d.run(history() + [ev(30 + n / 10, ip=VPS) for n in range(200)])
    assert d.profiles[BOT].networks == {"Production VPC Ireland"}


def test_calls_made_by_aws_itself_are_not_a_new_network():
    assert run(ev(40, ip="lambda.amazonaws.com")) == {}


def test_nothing_is_raised_while_learning():
    assert run(past=[*history(days=range(10)), ev(12, ip=VPS), ev(13, "iam:ListUsers")]) == {}


def test_planned_migration_is_only_medium():
    assert run(ev(40, ip=CLOUD2))["NHI-102"] == "medium"


def test_new_services_on_one_day_make_one_finding():
    d = Detector({BOT: Identity(BOT, "aws", "bot", "access_key", T0)}, SENSITIVE, T0 + timedelta(days=30), T0)
    found = [f for f in d.run(history() + [ev(40, "iam:ListUsers", ip=VPS), ev(40, "ec2:DescribeInstances", ip=VPS, minute=1)]) if f.rule == "NHI-301"]
    assert len(found) == 1 and found[0].summary == "First use of iam:ListUsers, ec2:DescribeInstances"
