"""A made-up company, Norvik Logistics, with two months of activity in the formats AWS and Microsoft export.

The month includes seven attacks and the harmless events that look like them. Labels stay in the Simulator object and
never reach the log files.
"""
from __future__ import annotations

import csv
import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ACCOUNT, TENANT, MICROSOFT = "111122223333", "7c1f0b52-4d0e-4b8f-9a53-1f6f3f0c9a11", "f8cdef31-a31e-4b4a-93e4-5f571e91255a"
START, DAYS, BASELINE_DAYS = datetime(2026, 9, 14, tzinfo=timezone.utc), 60, 30
NET = {"ireland": "198.51.100.", "frankfurt": "198.51.100.2", "ci": "198.51.100.4", "azure": "198.51.100.5",
       "warehouse": "198.51.100.7", "newvpc": "198.51.100.9", "planwise": "198.51.100.10", "office": "203.0.113.",
       "vpn": "203.0.113.2", "vps_a": "192.0.2.", "vps_b": "192.0.2.2", "home": "192.0.2.4"}
SDK = {"boto3": "Boto3/1.40.21 md/Botocore#1.40.21 ua/2.1 os/linux lang/python#3.12.7", "go": "aws-sdk-go-v2/1.38.0 os/linux",
       "java": "aws-sdk-java/2.32.6 Linux/6.1", "js": "aws-sdk-js/3.879.0 os/linux", "tf": "APN/1.0 HashiCorp/1.0 Terraform/1.13.1",
       "cli": "aws-cli/2.28.11 md/awscrt#0.27.6 os/linux", "graph": "msgraph-sdk-python/1.40.0", "py": "python-requests/2.32.4"}
S3, SM = "arn:aws:s3:::", f"arn:aws:secretsmanager:eu-west-1:{ACCOUNT}:secret:"

# name: (network, sdk, runs per day, [(service, action, resource)], [(policy action, policy resource)], age in days, owner)
USERS = {
    "billing-sync": ("warehouse", "java", 10, [("s3", "GetObject", f"{S3}norvik-invoices/{{n}}.pdf"), ("sqs", "ReceiveMessage", "")],
                     [("s3:GetObject", f"{S3}norvik-invoices/*"), ("sqs:*", "*")], 420, "finance-it"),
    "legacy-reporting": ("ireland", "boto3", 0, [], [("s3:Get*", "*"), ("s3:List*", "*"), ("athena:*", "*"), ("glue:Get*", "*")], 1130, ""),
    "log-shipper": ("ireland", "go", 14, [("logs", "PutLogEvents", ""), ("s3", "PutObject", f"{S3}norvik-logs/{{n}}.gz")],
                    [("logs:*", "*"), ("s3:PutObject", f"{S3}norvik-logs/*")], 210, "platform"),
    "backup-runner": ("frankfurt", "go", 12, [("s3", "GetObject", f"{S3}norvik-customers/part-{{n}}"), ("s3", "ListBuckets", ""),
                                              ("ec2", "CreateSnapshot", "")], [("s3:*", "*"), ("ec2:CreateSnapshot", "*")], 340, "platform"),
    "partner-export": ("warehouse", "boto3", 6, [("s3", "PutObject", f"{S3}norvik-partner/{{n}}.csv"), ("s3", "ListObjects", f"{S3}norvik-partner")],
                       [("s3:*", f"{S3}norvik-partner*"), ("ses:SendEmail", "*")], 75, "logistics"),
    "quarterly-close": ("office", "boto3", 0, [("s3", "GetObject", f"{S3}norvik-invoices/{{n}}.pdf")],
                        [("s3:GetObject", f"{S3}norvik-invoices/*")], 700, "finance-it"),
    "old-migration": ("ireland", "boto3", 0, [], [("*", "*")], 900, ""),
    "cdn-purger": ("ireland", "js", 5, [("cloudfront", "CreateInvalidation", "")], [("cloudfront:CreateInvalidation", "*")], 60, "web"),
}
# name: (trusted by, network, sdk, runs per day, activity, permissions, owner)
ROLES = {
    "orders-api": ("lambda", "ireland", "js", 26, [("dynamodb", "GetItem", ""), ("dynamodb", "PutItem", ""), ("s3", "GetObject", f"{S3}norvik-orders/{{n}}")],
                   [("dynamodb:*", "*"), ("s3:GetObject", f"{S3}norvik-orders/*")], "orders"),
    "image-resizer": ("lambda", "ireland", "boto3", 12, [("s3", "GetObject", f"{S3}norvik-media/{{n}}.jpg"), ("s3", "PutObject", f"{S3}norvik-media/{{n}}.jpg")],
                      [("s3:GetObject", f"{S3}norvik-media/*"), ("s3:PutObject", f"{S3}norvik-media/*")], "web"),
    "etl-nightly": ("ecs-tasks", "frankfurt", "java", 12, [("s3", "GetObject", f"{S3}norvik-orders/{{n}}"), ("glue", "StartJobRun", ""), ("dynamodb", "Scan", "")],
                    [("s3:*", f"{S3}norvik-orders*"), ("glue:*", "*"), ("dynamodb:Scan", "*"), ("iam:PassRole", "*")], "data"),
    "warehouse-loader": ("ecs-tasks", "frankfurt", "java", 10, [("s3", "GetObject", f"{S3}norvik-orders/{{n}}"), ("redshift-data", "ExecuteStatement", "")],
                         [("s3:GetObject", f"{S3}norvik-orders/*"), ("redshift-data:*", "*"), ("sts:AssumeRole", f"arn:aws:iam::{ACCOUNT}:role/data-admin")], "data"),
    "web-frontend": ("ec2", "ireland", "js", 14, [("secretsmanager", "GetSecretValue", "prod/web-session"), ("s3", "GetObject", f"{S3}norvik-media/{{n}}.jpg")],
                     [("secretsmanager:GetSecretValue", f"{SM}prod/web-*"), ("s3:GetObject", f"{S3}norvik-media/*")], "web"),
    "data-admin": ("role", "frankfurt", "java", 0, [], [("*", "*")], "data"),
    "github-deploy": ("github", "ci", "cli", 8, [("lambda", "UpdateFunctionCode", ""), ("s3", "PutObject", f"{S3}norvik-artifacts/{{n}}.zip"), ("lambda", "GetFunction", "")],
                      [("lambda:*", "*"), ("s3:PutObject", f"{S3}norvik-artifacts/*"), ("iam:*", "*")], "platform"),
    "terraform-apply": ("github", "ci", "tf", 5, [("ec2", "DescribeInstances", ""), ("iam", "GetRole", ""), ("s3", "GetObject", f"{S3}norvik-tfstate/main"), ("iam", "AttachRolePolicy", "")],
                        [("*", "*")], "platform"),
    "docs-publish": ("github-open", "ci", "cli", 2, [("s3", "PutObject", f"{S3}norvik-docs/{{n}}.html")], [("s3:PutObject", f"{S3}norvik-docs/*")], "web"),
    "support-agent": ("bedrock", "ireland", "boto3", 16, [("dynamodb", "GetItem", ""), ("bedrock", "InvokeModel", ""), ("s3", "GetObject", f"{S3}norvik-help-articles/{{n}}.md")],
                      [("dynamodb:GetItem", "*"), ("bedrock:InvokeModel", "*"), ("s3:Get*", "*"), ("s3:List*", "*"), ("secretsmanager:GetSecretValue", "*")], "support"),
    "forecast-agent": ("bedrock", "ireland", "boto3", 10, [("bedrock", "InvokeModel", ""), ("s3", "GetObject", f"{S3}norvik-orders/{{n}}")],
                       [("bedrock:InvokeModel", "*"), ("s3:GetObject", f"{S3}norvik-orders/*"), ("athena:*", "*")], "data"),
}
# name: (type, network, calls per day, [(method, uri, app permission)], extra permissions, owner)
APPS = {
    "hr-onboarding": ("Application", "azure", 5, [("GET", "users", "User.ReadWrite.All"), ("POST", "users", "")], ["Group.ReadWrite.All"], "ingrid.berg"),
    "mail-archiver": ("Application", "azure", 14, [("GET", "users/{u}/messages", "Mail.Read"), ("GET", "users", "User.Read.All")], [], "it-operations"),
    "invoice-bot": ("Application", "azure", 7, [("GET", "users/{u}/messages", "Mail.Read"), ("POST", "users/{u}/sendMail", "Mail.Send")], ["Files.ReadWrite.All", "Calendars.Read"], ""),
    "sharepoint-indexer": ("Application", "azure", 10, [("GET", "sites/{u}/lists", "Sites.Read.All"), ("GET", "drives/{u}/items", "Files.Read.All")], [], "it-operations"),
    "identity-sync": ("Application", "azure", 9, [("GET", "users", "User.Read.All"), ("GET", "groups", "Group.Read.All")], ["Application.ReadWrite.All", "Directory.ReadWrite.All"], "it-operations"),
    "shift-planner": ("ManagedIdentity", "azure", 8, [("GET", "groups/{u}/members", "Group.Read.All")], [], "logistics"),
    "vm-reporting": ("ManagedIdentity", "azure", 4, [("GET", "reports", "Reports.Read.All")], [], "it-operations"),
    "meeting-notes-agent": ("agent", "azure", 9, [("GET", "users/{u}/events", "Calendars.Read"), ("POST", "users/{u}/onlineMeetings", "")], ["Mail.Read"], "ingrid.berg"),
}
ADMINS = ("ingrid.berg", "tomas.lund")


class Simulator:
    def __init__(self, seed: int = 11, attacks: bool = True):
        self.rng, self.attacks = random.Random(seed), attacks
        self.trail: list[dict] = []
        self.signins: list[dict] = []
        self.audits: list[dict] = []
        self.graph: list[dict] = []
        self.labels: dict[str, str] = {}
        self.scenarios: dict[str, dict] = {}
        self.label = ""
        self.users = {n: list(v) for n, v in USERS.items()}
        self.extra_policies: dict[str, list[str]] = {}
        self.extra_keys: dict[str, datetime] = {}
        self.new_users: dict[str, datetime] = {}
        self.app_ids = {n: self.uuid() for n in [*APPS, "Planwise", "DocuFlow Connect"]}
        self.sp_ids = {n: self.uuid() for n in self.app_ids}
        self.secrets = {n: [(self.uuid(), START - timedelta(days=self.rng.randint(30, 500)))] for n, v in APPS.items() if v[0] == "Application"}
        self.consents: dict[str, str] = {}
        self.last_used: dict[str, datetime] = {}

    def uuid(self) -> str:
        return str(uuid.UUID(int=self.rng.getrandbits(128), version=4))

    def ip(self, net: str) -> str:
        """Addresses inside one of the /28 ranges in networks.csv."""
        base = {"ireland": 0, "frankfurt": 16, "ci": 32, "azure": 48, "warehouse": 64, "newvpc": 80, "planwise": 96,
                "office": 0, "vpn": 16, "vps_a": 0, "vps_b": 16, "home": 32}[net]
        block = "203.0.113." if net in {"office", "vpn"} else "192.0.2." if net in {"vps_a", "vps_b", "home"} else "198.51.100."
        return block + str(base + self.rng.randint(1, 14))

    def mark(self, event_id: str) -> str:
        if self.label:
            self.labels[event_id] = self.label
        return event_id

    # ------------------------------------------------------------------ writers, one per log format

    def aws(self, ts, who, service, action, resource="", ip=None, agent=None, role=None, human=False, error="", req=None, key=None):
        is_role = who in ROLES if role is None else role
        if human:
            arn = f"arn:aws:iam::{ACCOUNT}:user/{who}"
            ident = {"type": "IAMUser", "arn": arn, "accountId": ACCOUNT, "userName": who, "accessKeyId": "ASIA" + who.upper()[:12]}
        elif is_role:
            ident = {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{who}/run-{ts:%m%d}", "accountId": ACCOUNT,
                     "accessKeyId": key or f"ASIA{abs(hash_name(who + str(ts.date()))):016d}"[:20], "sessionContext": {"sessionIssuer": {
                         "type": "Role", "arn": f"arn:aws:iam::{ACCOUNT}:role/{who}", "userName": who, "accountId": ACCOUNT}}}
        else:
            ident = {"type": "IAMUser", "arn": f"arn:aws:iam::{ACCOUNT}:user/{who}", "accountId": ACCOUNT, "userName": who,
                     "accessKeyId": key or f"AKIA{abs(hash_name(who)):016d}"[:20]}
            self.last_used[who] = max(ts, self.last_used.get(who, ts))
        params = dict(req or {})
        rec = {"eventVersion": "1.11", "userIdentity": ident, "eventTime": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
               "eventSource": f"{service}.amazonaws.com", "eventName": action, "awsRegion": "eu-west-1", "sourceIPAddress": ip,
               "userAgent": SDK.get(agent, agent), "requestParameters": params or None, "eventID": self.mark(self.uuid()),
               "readOnly": action.startswith(("Get", "List", "Describe", "Scan", "Receive")), "eventType": "AwsApiCall",
               "recipientAccountId": ACCOUNT}
        if resource.startswith("arn:aws:s3"):
            rec["resources"] = [{"type": "AWS::S3::Object" if "/" in resource else "AWS::S3::Bucket", "ARN": resource}]
            params["bucketName"] = resource.split(":::")[1].split("/")[0]
            rec["requestParameters"] = params
        elif service == "secretsmanager" and resource:
            rec["requestParameters"] = {"secretId": resource}
        if error:
            rec |= {"errorCode": error, "errorMessage": "User is not authorized to perform this action"}
        self.trail.append(rec)

    def graph_call(self, ts, app, method, uri, ip, agent="graph", code=200):
        self.graph.append({"time": ts.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"), "category": "MicrosoftGraphActivityLogs", "tenantId": TENANT,
                           "operationName": "Microsoft Graph Activity", "properties": {
                               "requestId": self.mark(self.uuid()), "apiVersion": "v1.0", "requestMethod": method, "responseStatusCode": code,
                               "requestUri": "https://graph.microsoft.com/v1.0/" + uri.format(u=self.uuid()), "ipAddress": ip,
                               "userAgent": SDK.get(agent, agent), "appId": self.app_ids[app], "servicePrincipalId": self.sp_ids[app], "userId": ""}})

    def signin(self, ts, app, ip, key=None, code=0):
        self.signins.append({"id": self.mark(self.uuid()), "createdDateTime": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "appId": self.app_ids[app],
                             "servicePrincipalId": self.sp_ids[app], "servicePrincipalName": app, "ipAddress": ip,
                             "servicePrincipalCredentialKeyId": key or (self.secrets[app][0][0] if app in self.secrets else ""),
                             "resourceDisplayName": "Microsoft Graph", "status": {"errorCode": code}, "signInEventTypes": ["servicePrincipal"]})

    def audit(self, ts, activity, who, target, ip, props=None, by_app=False):
        by = {"app": {"displayName": who, "servicePrincipalId": self.sp_ids[who]}} if by_app else \
            {"user": {"userPrincipalName": f"{who}@norvik.example", "ipAddress": ip}}
        self.audits.append({"id": self.mark(self.uuid()), "activityDateTime": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "activityDisplayName": activity,
                            "category": "ApplicationManagement", "result": "success", "initiatedBy": by, "targetResources": [{
                                "id": self.sp_ids.get(target, self.uuid()), "displayName": target, "type": "ServicePrincipal",
                                "modifiedProperties": [{"displayName": k, "oldValue": None, "newValue": f'"{v}"'} for k, v in (props or {}).items()]}]})

    # ------------------------------------------------------------------ normal life

    def at(self, day: float, hour: float | None = None) -> datetime:
        h = self.rng.uniform(0, 23.9) if hour is None else hour
        return START + timedelta(days=day, hours=h, seconds=self.rng.randint(0, 59))

    def job(self, name: str, spec, day: int, times: float = 1.0) -> None:
        net, sdk, rate, activity = spec
        for _ in range(max(1, round(self.rng.gauss(rate, rate * 0.15) * times)) if rate else 0):
            service, action, resource = self.rng.choice(activity)
            req = {"roleName": self.rng.choice(["orders-api", "etl-nightly"]), "policyArn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"} \
                if action == "AttachRolePolicy" else None
            self.aws(self.at(day), name, service, action, resource.format(n=self.rng.randint(1, 9999)), self.ip(net), sdk, req=req)

    def normal(self) -> None:
        r = self.rng
        move, new_tool, debug = r.randint(35, 50), r.randint(35, 55) if r.random() < 0.35 else 99, r.randint(34, 55)
        for day in range(DAYS):
            for name, (net, sdk, rate, activity, *_rest) in self.users.items():
                self.job(name, (net, sdk, rate, activity), day, 2.2 if name == "backup-runner" and day % 30 == 17 else 1)
            for name, (_trust, net, sdk, rate, activity, *_rest) in ROLES.items():
                if name == "warehouse-loader" and day >= move:
                    net = "newvpc"                                       # planned migration
                self.job(name, (net, sdk, rate, activity), day)
            if day >= new_tool:                                          # the data team gave the agent a new tool
                self.aws(self.at(day), "forecast-agent", "athena", "StartQueryExecution", "", self.ip("ireland"), "boto3")
            for name, (_type, net, rate, calls, *_rest) in APPS.items():
                ip = self.ip(net)
                self.signin(self.at(day, 0.5), name, ip)
                for _ in range(max(1, round(r.gauss(rate, 1.5)))):
                    method, uri, _perm = r.choice(calls)
                    self.graph_call(self.at(day, r.uniform(1, 23)), name, method, uri, ip)
            for admin in ADMINS:                                         # admins doing routine identity work
                if r.random() < 0.25:
                    ts, ip = self.at(day, r.uniform(8, 17)), self.ip(r.choice(["office", "office", "vpn"]))
                    if r.random() < 0.5:
                        self.audit(ts, "Add service principal credentials", admin, r.choice(["hr-onboarding", "invoice-bot", "sharepoint-indexer"]), ip)
                    else:
                        self.aws(ts, admin, "iam", "CreateAccessKey", "", ip, "Mozilla/5.0 console.amazonaws.com", human=True,
                                 req={"userName": r.choice(["cdn-purger", "partner-export", "log-shipper"])})
        ts = self.at(r.randint(48, 57), 9)                               # quarter close: silent for weeks, then busy for an hour
        for n in range(30):
            self.aws(ts + timedelta(minutes=2 * n), "quarterly-close", "s3", "GetObject", f"{S3}norvik-invoices/{n}.pdf", self.ip("office"), "boto3")
        if r.random() < 0.4:                                             # developer checks a problem with the production key
            for n in range(4):
                self.aws(self.at(debug, 14 + n / 10), "partner-export", "s3", "ListObjects", f"{S3}norvik-partner", self.ip("office"), "cli")
        day = r.randint(32, 50)                                          # a real product, chosen by IT
        self.consent("Planwise", ADMINS[0], self.at(day, 10), "office", "Calendars.Read Files.Read offline_access")
        for d in range(day, DAYS):
            for _ in range(4):
                self.graph_call(self.at(d), "Planwise", "GET", "users/{u}/events", self.ip("planwise"), "Planwise/4.2")

    def consent(self, app, who, ts, net, scopes) -> None:
        self.consents[app] = scopes
        self.audit(ts, "Add service principal", who, app, self.ip(net))
        self.audit(ts + timedelta(seconds=2), "Consent to application", who, app, self.ip(net),
                   {"ConsentContext.IsAdminConsent": "False", "ConsentAction.Permissions": f" {scopes}"})

    # ------------------------------------------------------------------ attacks

    def scenario(self, sid: str, title: str, identities: list[str], ts: datetime) -> None:
        self.label = sid
        self.scenarios[sid] = {"title": title, "identities": identities, "start": ts.isoformat()}

    def attack(self) -> None:
        r = self.rng
        days = r.sample(range(33, 58), 7)
        self.forgotten_key(self.at(days[0], r.uniform(0, 20)))
        self.pipeline(self.at(days[1], r.uniform(0, 20)))
        self.backdoored_app(self.at(days[2], r.uniform(0, 16)))
        self.consent_phishing(self.at(min(days[3], 55), r.uniform(7, 16)))
        self.hijacked_agent(self.at(days[4], r.uniform(0, 21)))
        self.copied_key(self.at(days[5], r.uniform(0, 14)))
        self.quiet(days[6])
        self.label = ""

    def forgotten_key(self, ts) -> None:
        self.scenario("N1", "Forgotten access key found and used", ["legacy-reporting"], ts)
        ip = self.ip("vps_a")
        self.aws(ts, "legacy-reporting", "sts", "GetCallerIdentity", "", ip, "cli")
        self.aws(ts + timedelta(minutes=1), "legacy-reporting", "s3", "ListBuckets", "", ip, "cli")
        for n in range(self.rng.randint(15, 60)):
            self.aws(ts + timedelta(minutes=4, seconds=20 * n), "legacy-reporting", "s3", "GetObject", f"{S3}norvik-customers/part-{n}", ip, "cli")

    def pipeline(self, ts) -> None:
        self.scenario("N2", "Stolen CI/CD session creates its own administrator", ["github-deploy", "svc-monitoring"], ts)
        ip, m, key = self.ip("vps_b"), timedelta(minutes=1), f"ASIA{self.rng.randint(10**15, 10**16 - 1)}"
        kw = {"ip": ip, "agent": "cli", "key": key}
        for n, (service, action) in enumerate([("sts", "GetCallerIdentity"), ("iam", "ListUsers"), ("iam", "ListRoles"), ("iam", "ListAttachedRolePolicies"),
                                               ("ec2", "DescribeInstances"), ("s3", "ListBuckets"), ("organizations", "DescribeOrganization")]):
            self.aws(ts + n * m, "github-deploy", service, action, **kw, error="AccessDenied" if service == "organizations" else "")
        self.aws(ts + 12 * m, "github-deploy", "iam", "CreateUser", req={"userName": "svc-monitoring"}, **kw)
        self.aws(ts + 13 * m, "github-deploy", "iam", "AttachUserPolicy", **kw,
                 req={"userName": "svc-monitoring", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})
        self.aws(ts + 14 * m, "github-deploy", "iam", "CreateAccessKey", req={"userName": "svc-monitoring"}, **kw)
        self.new_users["svc-monitoring"] = ts + 12 * m
        self.extra_policies["svc-monitoring"] = ["AdministratorAccess"]
        for n in range(6):
            self.aws(ts + (40 + 3 * n) * m, "svc-monitoring", "secretsmanager", "GetSecretValue",
                     self.rng.choice(["prod/payments", "prod/web-session", "prod/erp"]), ip, "cli", role=False)

    def backdoored_app(self, ts) -> None:
        self.scenario("N3", "Second secret added to a mail app, then used to read mailboxes", ["mail-archiver"], ts)
        key, ip = self.uuid(), self.ip("vps_a")
        self.audit(ts, "Add service principal credentials", "erik.dahl", "mail-archiver", self.ip("home"))
        self.secrets["mail-archiver"].append((key, ts))
        later = ts + timedelta(hours=self.rng.uniform(1, 7))
        self.signin(later, "mail-archiver", ip, key)
        for n in range(self.rng.randint(80, 200)):
            self.graph_call(later + timedelta(seconds=20 * n), "mail-archiver", "GET", "users/{u}/messages", ip, "py")

    def consent_phishing(self, ts) -> None:
        self.scenario("N4", "Employee tricked into approving a fake app", ["DocuFlow Connect"], ts)
        self.consent("DocuFlow Connect", "maja.holm", ts, "office", "Mail.Read Files.Read.All offline_access")
        for n in range(self.rng.randint(20, 60)):
            self.graph_call(ts + timedelta(minutes=5, seconds=40 * n), "DocuFlow Connect", "GET", "users/{u}/messages", self.ip("vps_b"), "py")

    def hijacked_agent(self, ts) -> None:
        self.scenario("N5", "AI agent follows instructions hidden in a support ticket", ["support-agent"], ts)
        kw = {"ip": self.ip("ireland"), "agent": "boto3"}                # its own network, library and session
        self.aws(ts, "support-agent", "s3", "ListBuckets", **kw)
        for n, secret in enumerate(["prod/payments", "prod/erp"]):
            self.aws(ts + timedelta(seconds=50 + 20 * n), "support-agent", "secretsmanager", "GetSecretValue", secret, **kw)
        for n in range(self.rng.randint(3, 10)):
            self.aws(ts + timedelta(minutes=2, seconds=9 * n), "support-agent", "s3", "GetObject", f"{S3}norvik-customers/part-{n}", **kw)

    def copied_key(self, ts) -> None:
        self.scenario("N6", "Copied key used quietly while the real job keeps running", ["billing-sync"], ts)
        ip = self.ip("home")
        self.aws(ts - timedelta(minutes=30), "billing-sync", "sqs", "ReceiveMessage", "", self.ip("warehouse"), "java")
        for n in range(self.rng.randint(4, 12)):
            self.aws(ts + timedelta(minutes=9 * n), "billing-sync", "s3", "GetObject", f"{S3}norvik-invoices/{self.rng.randint(1, 9999)}.pdf", ip, "java")

    def quiet(self, day) -> None:
        self.scenario("N7", "Intruder inside a workload only reads what it already reads", ["orders-api"], self.at(day, 0))
        for d in range(day, min(DAYS, day + 5)):
            for _ in range(self.rng.randint(8, 25)):
                self.aws(self.at(d), "orders-api", "s3", "GetObject", f"{S3}norvik-orders/{self.rng.randint(1, 9999)}", self.ip("ireland"), "js")

    # ------------------------------------------------------------------ inventory as it stands at the end

    def policy(self, pairs) -> list[dict]:
        return [{"PolicyName": "inline", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": a, "Resource": res} for a, res in pairs]}}]

    def trust(self, how: str) -> dict:
        gh = {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}
        s = {"Effect": "Allow", "Action": "sts:AssumeRole"}
        if how.startswith("github"):
            s |= {"Action": "sts:AssumeRoleWithWebIdentity", "Principal": {"Federated": f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"},
                  "Condition": {"StringEquals": gh if how == "github-open" else {**gh, "token.actions.githubusercontent.com:sub": "repo:norvik/platform:ref:refs/heads/main"}}}
        elif how == "role":
            s["Principal"] = {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}
        else:
            s["Principal"] = {"Service": f"{how}.amazonaws.com"}
        return {"Version": "2012-10-17", "Statement": [s]}

    def aws_inventory(self) -> tuple[dict, list[dict]]:
        iso, users, report = (lambda t: t.strftime("%Y-%m-%dT%H:%M:%S+00:00")), [], []
        blank = {"password_enabled": "false", "mfa_active": "false", "access_key_2_active": "false", "access_key_2_last_rotated": "N/A",
                 "access_key_2_last_used_date": "N/A"}
        for name, spec in self.users.items():
            made = START - timedelta(days=spec[5] - 60)
            users.append({"Path": "/", "UserName": name, "Arn": f"arn:aws:iam::{ACCOUNT}:user/{name}", "CreateDate": iso(made), "GroupList": [],
                          "UserPolicyList": self.policy(spec[4]), "AttachedManagedPolicies": [], "Tags": [{"Key": "owner", "Value": spec[6]}] if spec[6] else []})
            report.append({"user": name, "arn": users[-1]["Arn"], "user_creation_time": iso(made), **blank, "access_key_1_active": "true",
                           "access_key_1_last_rotated": iso(made), "access_key_1_last_used_date": iso(self.last_used[name]) if name in self.last_used else "N/A"})
        for name, ts in self.new_users.items():
            users.append({"Path": "/", "UserName": name, "Arn": f"arn:aws:iam::{ACCOUNT}:user/{name}", "CreateDate": iso(ts), "GroupList": [], "AttachedManagedPolicies": [
                {"PolicyName": p, "PolicyArn": f"arn:aws:iam::aws:policy/{p}"} for p in self.extra_policies.get(name, [])]})
            report.append({"user": name, "arn": users[-1]["Arn"], "user_creation_time": iso(ts), **blank, "access_key_1_active": "true",
                           "access_key_1_last_rotated": iso(ts), "access_key_1_last_used_date": iso(self.last_used.get(name, ts))})
        for admin in ADMINS:
            report.append({"user": admin, "arn": f"arn:aws:iam::{ACCOUNT}:user/{admin}", "user_creation_time": iso(START - timedelta(days=800)), **blank,
                           "password_enabled": "true", "mfa_active": "true", "access_key_1_active": "false", "access_key_1_last_rotated": "N/A",
                           "access_key_1_last_used_date": "N/A"})
        roles = [{"Path": "/", "RoleName": n, "Arn": f"arn:aws:iam::{ACCOUNT}:role/{n}", "CreateDate": iso(START - timedelta(days=300)),
                  "AssumeRolePolicyDocument": self.trust(v[0]), "RolePolicyList": self.policy(v[5]), "AttachedManagedPolicies": [],
                  "Tags": [{"Key": "owner", "Value": v[6]}]} for n, v in ROLES.items()]
        admin = {"PolicyName": "AdministratorAccess", "Arn": "arn:aws:iam::aws:policy/AdministratorAccess", "PolicyVersionList": [
            {"VersionId": "v1", "IsDefaultVersion": True, "Document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]}
        return {"UserDetailList": users, "GroupDetailList": [], "RoleDetailList": roles, "Policies": [admin]}, report

    def entra_inventory(self) -> dict[str, list[dict]]:
        iso = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")
        perms = sorted({p for v in APPS.values() for p in [c[2] for c in v[3]] + v[4] if p})
        role_ids = {p: self.uuid() for p in perms}
        graph_sp = self.uuid()
        sps = [{"id": graph_sp, "appId": "00000003-0000-0000-c000-000000000000", "displayName": "Microsoft Graph", "servicePrincipalType": "Application",
                "appOwnerOrganizationId": MICROSOFT, "appRoles": [{"id": i, "value": p} for p, i in role_ids.items()]}]
        apps, assigned = [], []
        for name, (kind, _net, _rate, calls, extra, owner) in APPS.items():
            sp = {"id": self.sp_ids[name], "appId": self.app_ids[name], "displayName": name, "accountEnabled": True, "appOwnerOrganizationId": TENANT,
                  "servicePrincipalType": "ManagedIdentity" if kind == "ManagedIdentity" else "Application", "tags": [], "passwordCredentials": [],
                  "keyCredentials": [], "createdDateTime": iso(START - timedelta(days=510)), "verifiedPublisher": {}}
            if kind == "agent":
                sp["@odata.type"] = "#microsoft.graph.agentIdentity"
            sps.append(sp)
            apps.append({"id": self.uuid(), "appId": self.app_ids[name], "displayName": name, "signInAudience": "AzureADMyOrg",
                         "createdDateTime": sp["createdDateTime"], "keyCredentials": [], "owners": [{"userPrincipalName": f"{owner}@norvik.example"}] if owner else [],
                         "passwordCredentials": [{"keyId": k, "displayName": "secret", "startDateTime": iso(t), "endDateTime": iso(t + timedelta(days=730))}
                                                 for k, t in self.secrets.get(name, [])]})
            assigned += [{"id": self.uuid(), "appRoleId": role_ids[p], "principalId": sp["id"], "principalDisplayName": name, "resourceId": graph_sp}
                         for p in sorted({c[2] for c in calls if c[2]} | set(extra))]
        grants = []
        for name, scopes in self.consents.items():
            sps.append({"id": self.sp_ids[name], "appId": self.app_ids[name], "displayName": name, "servicePrincipalType": "Application", "accountEnabled": True,
                        "appOwnerOrganizationId": self.uuid(), "tags": [], "passwordCredentials": [], "keyCredentials": [], "createdDateTime": None,
                        "verifiedPublisher": {"displayName": "Planwise AS"} if name == "Planwise" else {}})
            grants.append({"id": self.uuid(), "clientId": self.sp_ids[name], "consentType": "Principal", "principalId": self.uuid(), "resourceId": graph_sp, "scope": scopes})
        return {"entra_service_principals": sps, "entra_applications": apps, "entra_app_role_assignments": assigned, "entra_oauth_grants": grants}

    def run(self) -> "Simulator":
        self.normal()
        if self.attacks:
            self.attack()
        return self

    def write(self, folder: Path | str) -> Path:
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=True)
        details, report = self.aws_inventory()
        docs = {"aws_account_authorization_details": details, "aws_cloudtrail": {"Records": sorted(self.trail, key=lambda r: r["eventTime"])},
                **{k: {"value": v} for k, v in self.entra_inventory().items()},
                "entra_sp_signins": {"value": sorted(self.signins, key=lambda r: r["createdDateTime"])},
                "entra_directory_audits": {"value": sorted(self.audits, key=lambda r: r["activityDateTime"])},
                "entra_graph_activity": {"records": sorted(self.graph, key=lambda r: r["time"])}}
        for name, doc in docs.items():
            (folder / f"{name}.json").write_text(json.dumps(doc), encoding="utf-8")
        with open(folder / "aws_credential_report.csv", "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(report[0]))
            w.writeheader()
            w.writerows(report)
        return folder


def hash_name(text: str) -> int:
    """Same number on every run, unlike hash()."""
    return uuid.uuid5(uuid.NAMESPACE_DNS, text).int % 10**16
