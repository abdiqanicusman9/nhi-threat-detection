# nhi-threat-detection

![tests](https://github.com/abdiqanicusman9/nhi-threat-detection/actions/workflows/tests.yml/badge.svg)

Most accounts in a cloud environment don't belong to people. They belong to scripts, pipelines, apps and AI agents. They
can't use MFA, they rarely have an owner, and some of them are administrators. If one is stolen, nobody gets a strange
login prompt.

This tool finds those machine identities in AWS and Entra ID, learns how each one normally works, and gives each a risk
score from 0 to 100. Then it writes an investigation that says why the identity is dangerous and what to do about it.

**Demo:** [report for a made-up company](https://abdiqanicusman9.github.io/nhi-threat-detection/), and the page for
[an AI agent that was tricked into reading production secrets](https://abdiqanicusman9.github.io/nhi-threat-detection/identities/aws-support-agent.html)

![List of machine identities, with the ones to investigate first](docs/img/overview.png)

## What it looks for

- A dormant account that suddenly wakes up
- A key used from a new network, or from two places at once
- Administrator rights being handed out, including to itself
- New credentials, new service principals, and apps that employees were tricked into approving
- An identity using services or opening data it never touched before, or far more data than usual
- Weak spots nobody has used yet: old keys, unused permissions, missing owners, trust policies open to outsiders

It covers access key users, AWS roles, CI/CD pipelines, managed identities, app registrations, third-party OAuth apps and
AI agents.

## The risk score

An alert says something happened. It doesn't say whether it matters. A strange login on an account that can only clear a
cache is a different day from the same login on an administrator.

So the score is **how likely it is to be abused** times **how much damage that would do**:

| | Factor | Comes from |
|---|---|---|
| Damage | Permission level | IAM policies, app permissions, directory roles, and roles it can switch into |
| Damage | Resource sensitivity | Which of your sensitive buckets, secrets and mailboxes it can open |
| Likelihood | Credential age | How old the keys are, whether they expire, how many are active |
| Likelihood | Activity pattern | Unused accounts, unused permissions, no owner, outsiders allowed in |
| Likelihood | Behaviour | The detections above |

Each factor shows its reasons and how many points you'd save by fixing it, so you can see where to start.

![The investigation of a hijacked AI agent](docs/img/investigation.png)

Two parts are worth a closer look:

- **Hidden administrators.** An identity can look harmless and still be one step from admin, for example because it can
  switch into a stronger role or edit its own policy. The tool reads the policies, follows role chains, and scores the
  identity by where it can end up.
- **AI agents.** When someone hides instructions in a support ticket and the agent obeys, the network, the credentials and
  the software are all the normal ones. The only thing that changes is which tools it uses, so an agent leaving its usual
  tools is treated as more serious than a normal workload doing the same.

## Running it

The command line needs Python 3.10 or newer and nothing else:

```bash
git clone https://github.com/abdiqanicusman9/nhi-threat-detection
cd nhi-threat-detection
pip install .
nhi simulate logs            # two months of made-up AWS and Entra exports
nhi analyse logs -o report   # then open report/index.html
```

### As a service

FastAPI and PostgreSQL, in Docker. Uploads add up over time, scores keep a history, and decisions about findings are
remembered.

```bash
cp .env.example .env         # fill in the two values
docker compose up --build -d
export NHI_API_TOKEN=...     # the one from .env
nhi upload logs
```

Then open http://127.0.0.1:8000 and use the token as the password. The API needs the same token:

| | |
|---|---|
| `POST /api/files/{name}` | Upload one export |
| `POST /api/analyse` | Score everything again |
| `GET /api/identities?investigate=true` | List, with filters |
| `GET /api/identity?id=...` | One investigation as JSON |
| `GET /api/identity/report.md?id=...` | The same as text, for a ticket |
| `POST /api/decisions` | Mark a finding as confirmed, false positive and so on |

Without Docker, `pip install ".[server]"` and `nhi serve` use a local SQLite file.

## How it works

```mermaid
flowchart LR
  A[AWS<br/>IAM export, credential<br/>report, CloudTrail] --> I[Inventory<br/>and events]
  B[Entra ID<br/>apps, permissions,<br/>sign-ins, audit, Graph] --> I
  I --> P[Permissions<br/>policies, role chains,<br/>unused rights]
  I --> D[Behaviour<br/>learn 30 days,<br/>then compare]
  P --> R[Risk engine]
  D --> R
  R --> H[Investigation]
  R --> DB[(PostgreSQL)]
```

The first 30 days are only used for learning. After that, each event is compared with what the identity did before.
Anything that raises a serious finding is never learned, and neither is anything else from that address, so an attacker
can't become normal by carrying on.

For AWS identities with too many permissions, the report also suggests a smaller policy based on what the identity did
before the trouble started.

## How well does it work?

I set the thresholds on 20 simulated companies, then ran it on 100 new ones.

| Attack | Found | Weak signal only | Median time to first finding | Median risk rank |
|---|---:|---:|---:|---:|
| Forgotten access key found and used | 100/100 | 0 | 0 min | 3 |
| Stolen CI/CD session creates its own administrator | 100/100 | 0 | 0 min | 1 |
| Second secret added to a mail app, then used to read mailboxes | 100/100 | 0 | 0 min | 5 |
| Employee tricked into approving a fake app | 100/100 | 0 | 0 min | 7 |
| AI agent follows instructions hidden in a support ticket | 100/100 | 0 | 1 min | 6 |
| Copied key used quietly while the real job keeps running | 100/100 | 0 | 0 min | 10 |
| Intruder inside a workload only reads what it already reads | 0/100 | 0 | n/a | 24 |
| **All** | **600/700 (86%)** | 0 | | |

It marked 742 identities for investigation and 700 of them had really been attacked. The 42 false alarms were mostly
(36) an AI agent that had been given a new tool on purpose. I left that alone, because I'd want someone to ask.

The last row is a real gap. If an attacker sits inside a workload and only reads what that workload already reads, these
logs show nothing unusual. You'd need to look at the machine itself.

I also checked whether the score is better than simply sorting by permissions. An attacked identity is in the top 8 by
risk score 71% of the time, and 14% of the time by permission level.

Please don't read 100% as "catches everything". The simulator and the detections are from the same project, so it means
"catches the attacks it was built for". `nhi evaluate --seeds 1001 --count 100` repeats the test.

## On your own account

Everything is read-only exports. Put them in one folder; file names don't matter.

```bash
aws iam get-account-authorization-details > exports/iam.json
aws iam generate-credential-report
aws iam get-credential-report > exports/credentials.json
aws cloudtrail lookup-events --start-time 2026-10-01 > exports/cloudtrail.json
```

`lookup-events` doesn't include reads of S3 objects. For those, turn on S3 data events and use the files from your
CloudTrail bucket.

For Entra ID, save the results of these Microsoft Graph calls as JSON. `Application.Read.All`, `Directory.Read.All` and
`AuditLog.Read.All` are enough.

| What | Where |
|---|---|
| Service principals | `/servicePrincipals` (`/beta` for AI agent identities) |
| App registrations and owners | `/applications?$expand=owners` |
| App permissions | `/servicePrincipals/{id of Microsoft Graph}/appRoleAssignedTo` |
| Permissions users agreed to | `/oauth2PermissionGrants` |
| Directory roles | `/roleManagement/directory/roleAssignments?$expand=roleDefinition` |
| Sign-ins | `/beta/auditLogs/signIns?$filter=signInEventTypes/any(t: t eq 'servicePrincipal')` |
| Changes | `/auditLogs/directoryAudits` |
| Graph and Key Vault activity | Diagnostic settings `MicrosoftGraphActivityLogs` and `AuditEvent` |

Copy `networks.csv` and `sensitive.json` from [`nhi/data`](nhi/data), describe your own networks and sensitive data, and
pass them with `--networks` and `--sensitive`. Tag AWS roles with `owner`, and with `nhi-kind = ai_agent` if the tool
can't tell from the trust policy.

Only use it on accounts you're allowed to look at.

## Rules

<details><summary>All rules with their ATT&CK techniques</summary>

| ID | Finding | ATT&CK |
|---|---|---|
| `NHI-101` | Dormant identity became active | T1078.004 |
| `NHI-102` | Used from a new network | T1078.004 |
| `NHI-103` | Same credential used in two places at once | T1078.004, T1552 |
| `NHI-104` | Machine credential used with a person's tool | T1078.004 |
| `NHI-201` | Administrator rights granted | T1098.003 |
| `NHI-202` | New credential added | T1098.001 |
| `NHI-203` | New machine identity created | T1136.003 |
| `NHI-204` | App was allowed to read company data | T1528 |
| `NHI-301` | Used a service it never used before | T1526 |
| `NHI-302` | First access to something sensitive | T1555.006, T1530 |
| `NHI-303` | Exploring the environment | T1580, T1087.004 |
| `NHI-304` | Unusual volume of data read | T1530 |
| `NHI-P01` | Has administrator rights | T1078.004 |
| `NHI-P02` | Can make itself administrator | T1098.003 |
| `NHI-P03` | Has permissions it never uses | T1078.004 |
| `NHI-P04` | Old credential | T1552 |
| `NHI-P05` | Not used but still enabled | T1078.004 |
| `NHI-P06` | No owner recorded | n/a |
| `NHI-P07` | Outsiders can use it | T1199 |
| `NHI-P08` | Several active credentials | T1552 |
| `NHI-P09` | Unverified app with access to company data | T1528 |

</details>

Every behaviour rule has a test with an attack and a test with something harmless that looks similar. The API tests run on
SQLite and PostgreSQL.

## Limits

It has only been run on simulated data. The formats are copied from AWS and Microsoft, but I haven't tried it on a live
account or tenant yet.

The policy reading covers the common cases: allow, explicit deny, wildcards, `NotAction` and role chains. It doesn't read
permission boundaries, organisation policies or resource policies, so it can overestimate what an identity can do.

The service has one shared token and no user accounts, and it only listens on your own computer. Put it behind a proper
login before sharing it. It also works on uploaded files, not a live stream.

The people, companies and addresses in the sample are made up.

MIT licence. [Abdikani Osman](https://www.linkedin.com/in/abdikani-osman-abdalla-abdalla-98b250342)
