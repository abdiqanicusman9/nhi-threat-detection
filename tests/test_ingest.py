import base64
import json
import urllib.parse

import pytest

from nhi.ingest import Inventory, Networks, client_family, parse_ts

ME = "arn:aws:iam::111122223333"
USER = {"UserDetailList": [{"UserName": "bot", "Arn": f"{ME}:user/bot", "CreateDate": "2025-01-01T00:00:00+00:00"}], "RoleDetailList": []}


def load(*docs) -> Inventory:
    inv = Inventory()
    for n, d in enumerate(docs):
        inv.add(f"{n}.json", d if isinstance(d, bytes) else json.dumps(d).encode())
    return inv.resolve()


def trail(name="GetObject", source="s3", **kw):
    return {"eventSource": f"{source}.amazonaws.com", "eventName": name, "eventTime": "2026-10-01T10:00:00Z", "eventID": kw.pop("id", "e1"),
            "sourceIPAddress": "198.51.100.3", "userAgent": "Boto3/1.40", "awsRegion": "eu-west-1",
            "userIdentity": {"type": "IAMUser", "arn": f"{ME}:user/bot", "userName": "bot", "accessKeyId": "AKIA1"}, **kw}


def role(name, trust, **kw):
    return {"UserDetailList": [], "RoleDetailList": [{"RoleName": name, "Arn": f"{ME}:role/{name}", "CreateDate": "2025-01-01T00:00:00Z",
                                                     "AssumeRolePolicyDocument": {"Statement": [trust]}, **kw}]}


@pytest.mark.parametrize("trust,kind", [
    ({"Principal": {"Service": "lambda.amazonaws.com"}}, "workload"),
    ({"Principal": {"Service": ["bedrock.amazonaws.com"]}}, "ai_agent"),
    ({"Principal": {"Federated": f"{ME}:oidc-provider/token.actions.githubusercontent.com"}}, "pipeline"),
    ({"Principal": {"AWS": f"{ME}:root"}}, "application"),
])
def test_role_kinds(trust, kind):
    assert load(role("r", trust)).identities[f"{ME}:role/r"].kind == kind


def test_tag_overrides_kind_and_sets_owner():
    i = load(role("r", {"Principal": {"AWS": "x"}}, Tags=[{"Key": "nhi-kind", "Value": "ai_agent"}, {"Key": "Owner", "Value": "data"}]))
    assert (i.identities[f"{ME}:role/r"].kind, i.identities[f"{ME}:role/r"].owner) == ("ai_agent", "data")


def test_people_and_aws_managed_roles_are_left_out():
    report = "user,arn,user_creation_time,password_enabled,access_key_1_active\nalice,%s:user/alice,2025-01-01T00:00:00Z,true,false\n" % ME
    doc = {"UserDetailList": [{"UserName": "alice", "Arn": f"{ME}:user/alice"}], "RoleDetailList": [
        {"RoleName": "AWSServiceRoleForX", "Arn": f"{ME}:role/aws-service-role/x/AWSServiceRoleForX"},
        {"RoleName": "AWSReservedSSO_Admin_1", "Arn": f"{ME}:role/aws-reserved/sso/AWSReservedSSO_Admin_1"}]}
    human = trail(userIdentity={"type": "IAMUser", "arn": f"{ME}:user/alice", "userName": "alice"})
    inv = load(doc, report.encode(), human)
    assert inv.identities == {} and [e.identity for e in inv.sorted_events()] == [""]


def test_credential_report_from_the_aws_cli():
    row = f"user,arn,user_creation_time,password_enabled,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_2_active,access_key_2_last_rotated\n" \
          f"bot,{ME}:user/bot,2025-01-01T00:00:00+00:00,false,true,2025-02-01T00:00:00+00:00,N/A,false,N/A\n"
    inv = load(USER, {"Content": base64.b64encode(row.encode()).decode(), "ReportFormat": "text/csv"})
    creds = inv.identities[f"{ME}:user/bot"].credentials
    assert len(creds) == 1 and creds[0].active and creds[0].last_used is None and creds[0].created.year == 2025


def test_url_encoded_policies_are_read():
    policy = urllib.parse.quote(json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    doc = {"UserDetailList": [{**USER["UserDetailList"][0], "UserPolicyList": [{"PolicyName": "p", "PolicyDocument": policy}]}]}
    assert load(doc).identities[f"{ME}:user/bot"].policies[0]["document"]["Statement"][0]["Action"] == "*"


def test_cloudtrail_details():
    inv = load(USER, {"Records": [
        trail("UpdateFunctionCode20150331v2", "lambda", id="a"),
        trail("GetSecretValue", "secretsmanager", id="b", requestParameters={"secretId": "prod/db"}),
        trail("ListRoles", "iam", id="c", errorCode="AccessDenied"),
        trail("PutMetricData", "monitoring", id="d"),
        trail(id="e", sourceIPAddress="lambda.amazonaws.com")]})
    a, b, c, d, e = inv.sorted_events()
    assert a.action == "lambda:UpdateFunctionCode" and not a.read_only and a.network == "Production VPC Ireland"
    assert b.resource == "arn:aws:secretsmanager:eu-west-1:111122223333:secret:prod/db"
    assert c.outcome == "denied" and c.read_only
    assert d.service == "cloudwatch"
    assert e.network == ""                                   # AWS made the call itself, so there is no address to judge


def test_assumed_role_is_the_role_not_the_session():
    who = {"type": "AssumedRole", "arn": f"{ME.replace('iam', 'sts')}:assumed-role/etl/run-1",
           "sessionContext": {"sessionIssuer": {"type": "Role", "arn": f"{ME}:role/etl", "userName": "etl"}}}
    inv = load(trail(userIdentity=who))
    assert list(inv.identities) == [f"{ME}:role/etl"] and inv.identities[f"{ME}:role/etl"].kind == "unknown"


ENTRA_SP = {"id": "sp1", "appId": "app1", "displayName": "sync", "servicePrincipalType": "Application", "appOwnerOrganizationId": "t1"}
ENTRA_APP = {"id": "o1", "appId": "app1", "displayName": "sync", "signInAudience": "AzureADMyOrg", "owners": [{"userPrincipalName": "ann@x"}],
             "passwordCredentials": [{"keyId": "k1", "startDateTime": "2026-01-01T00:00:00Z", "endDateTime": "2027-01-01T00:00:00Z"}]}


def test_entra_inventory():
    graph = {"id": "g", "appId": "00000003-0000-0000-c000-000000000000", "servicePrincipalType": "Application",
             "appOwnerOrganizationId": "f8cdef31-a31e-4b4a-93e4-5f571e91255a", "appRoles": [{"id": "r1", "value": "Mail.Read"}]}
    vendor = {**ENTRA_SP, "id": "sp2", "appId": "app2", "displayName": "vendor", "appOwnerOrganizationId": "other"}
    agent = {**ENTRA_SP, "id": "sp3", "appId": "app3", "displayName": "helper", "@odata.type": "#microsoft.graph.agentIdentity"}
    inv = load({"value": [graph, ENTRA_SP, vendor, agent]}, {"value": [ENTRA_APP]}, {"value": [{"appRoleId": "r1", "principalId": "sp1"}]},
               {"value": [{"clientId": "sp2", "scope": "Files.Read.All openid", "consentType": "Principal"}]},
               {"value": [{"roleDefinitionId": "x", "principalId": "sp1", "roleDefinition": {"displayName": "Global Administrator"}}]})
    sync = inv.identities["azure:app1"]
    assert sync.roles == ["Mail.Read", "Global Administrator"] and sync.owner == "ann@x" and sync.credentials[0].id == "k1"
    assert inv.identities["azure:app2"].kind == "oauth_app" and inv.identities["azure:app2"].scopes == ["Files.Read.All", "openid"]
    assert inv.identities["azure:app3"].kind == "ai_agent" and len(inv.identities) == 3


def test_graph_vault_and_signin_events():
    graph = {"time": "2026-10-01T10:00:00.1234567Z", "category": "MicrosoftGraphActivityLogs", "properties": {
        "requestId": "q1", "appId": "app1", "requestMethod": "GET", "responseStatusCode": 403, "ipAddress": "192.0.2.3",
        "requestUri": "https://graph.microsoft.com/v1.0/users/11111111-2222-3333-4444-555555555555/messages?$top=5"}}
    person = {**graph, "properties": {**graph["properties"], "requestId": "q2", "userId": "someone"}}
    vault = {"time": "2026-10-01T11:00:00Z", "category": "AuditEvent", "operationName": "SecretGet", "callerIpAddress": "192.0.2.3",
             "correlationId": "same", "identity": {"claim": {"appid": "app1"}}, "properties": {"id": "https://kv-prod.vault.azure.net/secrets/db"}}
    vault2 = {**vault, "properties": {"id": "https://kv-prod.vault.azure.net/secrets/api"}}
    signin = {"id": "s1", "createdDateTime": "2026-10-01T12:00:00Z", "appId": "app1", "servicePrincipalId": "sp1", "servicePrincipalName": "sync",
              "ipAddress": "192.0.2.3", "status": {"errorCode": 7000215}}
    g, v1, v2, s = load({"value": [ENTRA_SP]}, {"records": [graph, person, vault, vault2]}, {"value": [signin]}).sorted_events()
    assert (g.action, g.service, g.outcome, g.actor) == ("graph:GET messages", "graph:messages", "denied", "sync")
    assert v1.action == "keyvault:SecretGet" and v1.id != v2.id
    assert s.outcome == "failure" and s.identity == "azure:app1"


def test_order_of_files_does_not_matter():
    audit = {"id": "a1", "activityDateTime": "2026-10-01T10:00:00Z", "activityDisplayName": "Update application – Certificates and secrets management",
             "initiatedBy": {"user": {"userPrincipalName": "ann@x"}}, "targetResources": [{"id": "o1", "displayName": "sync", "type": "Application"}]}
    for docs in ([audit, {"value": [ENTRA_SP]}], [{"value": [ENTRA_SP]}, audit]):
        e = load(*docs).sorted_events()[0]
        assert e.target == "azure:app1" and e.action == "Update application - Certificates and secrets management"


def test_broken_input_is_reported_not_fatal():
    inv = load(b"{oops", b"\xff\xfe\x00", {"Records": [trail(), {"eventSource": "x"}, 5, {"foo": 1}]}, [], b"")
    assert len(inv.events) == 1 and inv.files["0.json"].startswith("not readable") and "skipped" in inv.files["2.json"]


def test_lookup_events_output():
    assert load(USER, {"Events": [{"EventId": "e1", "CloudTrailEvent": json.dumps(trail())}]}).sorted_events()[0].action == "s3:GetObject"


def test_helpers():
    assert parse_ts("N/A") is None and parse_ts("no_information") is None and parse_ts("2026-10-01T10:00:00.1234567Z").microsecond == 123456
    assert client_family("Boto3/1.40.1 x") == client_family("Boto3/1.41.0") == "Boto3 SDK"
    nets = Networks()
    assert nets.lookup("192.0.2.40") == ("Home broadband", "isp") and nets.lookup("8.8.8.8") == ("8.8.8.0/24", "unknown")
