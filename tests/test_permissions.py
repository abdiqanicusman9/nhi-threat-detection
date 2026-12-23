from datetime import datetime, timezone

import pytest

from nhi.model import Event, Identity
from nhi.permissions import Policy, analyse, overlap, smaller_policy

ME = "arn:aws:iam::111122223333"
SENSITIVE = ["arn:aws:s3:::payroll*", "arn:aws:secretsmanager:*:secret:prod/*"]


def policy(*statements):
    return [{"document": {"Statement": [{"Effect": "Allow", "Resource": "*", **s} for s in statements]}}]


def user(name="u", *statements, **kw):
    return Identity(f"{ME}:user/{name}", "aws", name, "access_key", policies=policy(*statements), **kw)


def access(*identities, events=()):
    return analyse({i.id: i for i in identities}, list(events), SENSITIVE)[identities[0].id]


@pytest.mark.parametrize("statement,admin", [
    ({"Action": "*"}, True),
    ({"Action": ["s3:*", "iam:*"]}, True),
    ({"Action": "*", "Resource": "arn:aws:s3:::x"}, False),
    ({"Action": "*", "Condition": {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}}, False),
    ({"NotAction": ["iam:*", "organizations:*"]}, False),
    ({"Action": "s3:*"}, False),
])
def test_admin(statement, admin):
    assert access(user("u", statement)).admin is admin


def test_deny_wins():
    p = Policy(policy({"Action": "*"}) + policy({"Effect": "Deny", "Action": "iam:*"}))
    assert not p.admin and p.allows("s3:GetObject") and not p.allows("iam:AttachUserPolicy")


def test_poweruser_can_write_but_is_not_admin():
    a = access(user("u", {"NotAction": ["iam:*", "organizations:*", "account:*"]}))
    assert a.everything and a.level == 60 and not a.escalation


@pytest.mark.parametrize("actions", [["iam:CreatePolicyVersion"], ["iam:PutUserPolicy"], ["iam:PassRole", "ec2:RunInstances"],
                                     ["iam:PassRole", "lambda:*"]])
def test_ways_to_become_admin(actions):
    a = access(user("u", {"Action": actions}))
    assert a.escalation and a.level == 85


def test_passrole_alone_is_not_enough():
    assert not access(user("u", {"Action": "iam:PassRole"})).escalation


def role(name, trust, *statements):
    return Identity(f"{ME}:role/{name}", "aws", name, "application", policies=policy(*statements), trust=[{"Effect": "Allow", **trust}])


ROOT = {"Principal": {"AWS": f"{ME}:root"}}


def test_admin_through_two_roles():
    a = access(user("u", {"Action": "sts:AssumeRole", "Resource": f"{ME}:role/middle"}),
               role("middle", ROOT, {"Action": "sts:AssumeRole", "Resource": f"{ME}:role/top"}), role("top", ROOT, {"Action": "*"}))
    assert a.admin and a.path == ["middle", "top"] and a.level == 100


def test_role_that_does_not_trust_the_caller():
    a = access(user("u", {"Action": "sts:AssumeRole"}), role("top", {"Principal": {"Service": "ec2.amazonaws.com"}}, {"Action": "*"}))
    assert not a.admin and not a.path


def test_account_trust_still_needs_permission_to_switch():
    assert not access(user("u", {"Action": "s3:GetObject"}), role("top", ROOT, {"Action": "*"})).admin


def test_roles_that_trust_each_other_do_not_loop():
    a = role("a", {"Principal": {"AWS": f"{ME}:role/b"}}, {"Action": "s3:GetObject"})
    b = role("b", {"Principal": {"AWS": f"{ME}:role/a"}}, {"Action": "s3:*"})
    assert access(a, b).path == ["b"]


def test_sensitive_data():
    a = access(user("u", {"Action": "secretsmanager:GetSecretValue", "Resource": "arn:aws:secretsmanager:eu-west-1:1:secret:prod/web-*"},
                    {"Action": "s3:GetObject", "Resource": "arn:aws:s3:::media/*"}))
    assert a.sensitive == ["secret prod/*"]


@pytest.mark.parametrize("a,b,hit", [("a*", "ab", True), ("*b", "a*", True), ("a*c", "abd", False), ("*", "x", True), ("ab", "ab", True),
                                     ("payroll*", "customers*", False)])
def test_overlap(a, b, hit):
    assert overlap(a, b) is overlap(b, a) is hit


@pytest.mark.parametrize("trust,who", [
    ({"Principal": "*"}, "anyone"),
    ({"Principal": {"AWS": "arn:aws:iam::999988887777:root"}}, "999988887777"),
    ({"Principal": {"Federated": f"{ME}:oidc-provider/token.actions.githubusercontent.com"}, "Condition": {"StringEquals": {"x:aud": "sts"}}}, "GitHub"),
])
def test_outsiders(trust, who):
    assert who in access(role("r", trust, {"Action": "s3:Get*"})).outsiders[0]


@pytest.mark.parametrize("trust", [
    ROOT, {"Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Condition": {"StringEquals": {"sts:ExternalId": "abc"}}},
    {"Principal": {"Federated": f"{ME}:oidc-provider/token.actions.githubusercontent.com"},
     "Condition": {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:org/app:*"}}}])
def test_safe_trust(trust):
    assert not access(role("r", trust, {"Action": "s3:Get*"})).outsiders


@pytest.mark.parametrize("roles,scopes,level,admin", [
    (["Global Administrator"], [], 100, True), (["RoleManagement.ReadWrite.Directory"], [], 100, True), (["Application.ReadWrite.All"], [], 85, False),
    (["Mail.ReadWrite"], [], 65, False), (["Mail.Read"], [], 55, False), ([], ["Mail.Read"], 40, False), (["User.Read.All"], [], 15, False), ([], [], 0, False)])
def test_entra_levels(roles, scopes, level, admin):
    a = access(Identity("azure:x", "azure", "x", roles=roles, scopes=scopes))
    assert (a.level, a.admin) == (level, admin)


def event(action, resource="", who=f"{ME}:user/u", provider="aws", **kw):
    return Event("1", datetime(2026, 10, 1, tzinfo=timezone.utc), provider, action, kw.pop("service", action.split(":")[0]), "u", who, resource=resource, **kw)


def test_unused_permissions():
    assert access(user("u", {"Action": ["s3:*", "sqs:*", "glue:*"]}), events=[event("s3:GetObject")]).unused == ["glue", "sqs"]
    app = Identity("azure:x", "azure", "x", roles=["Mail.Read", "User.Read.All"])
    assert access(app, events=[event("graph:GET users", who="azure:x", provider="azure", service="graph:users")]).unused == ["Mail.Read"]


def test_smaller_policy_covers_what_was_used_and_nothing_else():
    doc = smaller_policy([event("s3:GetObject", "arn:aws:s3:::media/1.jpg"), event("s3:GetObject", "arn:aws:s3:::media/2.jpg"),
                          event("s3:ListBuckets"), event("sqs:DeleteQueue", outcome="denied")])
    assert doc["Statement"] == [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::media/*"]},
                                {"Effect": "Allow", "Action": ["s3:ListAllMyBuckets"], "Resource": ["*"]}]
