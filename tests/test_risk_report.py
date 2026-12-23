import json
from datetime import datetime, timedelta, timezone

import pytest

from nhi.cli import main
from nhi.engine import analyse_folder, assess_all
from nhi.evaluate import judge
from nhi.explain import describe, safe, to_markdown
from nhi.model import Credential, Event, Identity
from nhi.report import identity_page, overview_page, slug, write_site
from nhi.risk import combine
from nhi.rules import RULES
from nhi.simulate import Simulator

NOW = datetime(2026, 11, 1, tzinfo=timezone.utc)
ZERO = {"permissions": 0, "sensitivity": 0, "credentials": 0, "activity": 0, "behaviour": 0}


@pytest.fixture(scope="module")
def tenant(tmp_path_factory):
    sim = Simulator(11).run()
    result, _ = analyse_folder(sim.write(tmp_path_factory.mktemp("logs")))
    return sim, result, {c.identity.name: c for c in result.cases}


def test_score_never_falls_when_a_factor_rises():
    for factor in ZERO:
        for other in (0, 50, 100):
            scores = [combine({**{k: other for k in ZERO}, factor: v}) for v in range(0, 101, 5)]
            assert scores == sorted(scores) and 0 <= scores[0] and scores[-1] <= 100


def test_damage_and_likelihood_both_matter():
    strong, attacked = {**ZERO, "permissions": 100, "sensitivity": 85}, {**ZERO, "behaviour": 80}
    assert combine(strong) < 35 and combine(attacked) < 60 and combine({**strong, "behaviour": 80}) >= 80


def test_saves_matches_the_score(tenant):
    for c in tenant[1].cases:
        values = {k: f.value for k, f in c.risk.factors.items()}
        for k, f in c.risk.factors.items():
            assert c.risk.score - f.saves == combine({**values, k: 0})


def test_loud_attacks_are_marked(tenant):
    sim, result, _ = tenant
    found = {sid for sid, a in judge(result, sim)["attacks"].items() if a["found"]}
    assert {"N1", "N2", "N3", "N4", "N5", "N6"} <= found


def test_every_weak_spot_rule_appears_in_the_sample(tenant):
    assert {f.rule for c in tenant[1].cases for f in c.weaknesses} == {r for r in RULES if r.startswith("NHI-P")}


def test_clean_tenants_stay_quiet(tmp_path):
    marked = [c.identity.name for seed in range(1, 5)
              for c in analyse_folder(Simulator(seed, attacks=False).run().write(tmp_path / str(seed)))[0].cases if c.risk.investigate]
    assert len(marked) <= 3


def test_labels_are_not_in_the_logs(tmp_path):
    folder = Simulator(3).run().write(tmp_path)
    text = "".join(p.read_text(encoding="utf-8") for p in folder.iterdir())
    assert "scenario" not in text and "attack" not in text.lower()


def test_simulator_is_repeatable(tmp_path):
    a, b = (Simulator(5).run().write(tmp_path / n) for n in "ab")
    assert all((b / p.name).read_bytes() == p.read_bytes() for p in a.iterdir())


def test_report_tells_the_story(tenant):
    _, result, cases = tenant
    d = describe(cases["svc-monitoring"], result)
    commands = " ".join(s["command"] for s in d["steps"])
    assert "github-deploy gave it AdministratorAccess" in " ".join(d["why"])
    assert "--status Inactive" in commands and "detach-user-policy --user-name svc-monitoring" in commands
    assert any("Change the secrets it read: prod/" in s["what"] for s in d["steps"])
    assert "What to do" in to_markdown(d)


def test_unused_permissions_ignore_what_the_attacker_used(tenant):
    _, _, cases = tenant
    assert "secretsmanager" in cases["support-agent"].access.unused and "iam" in cases["github-deploy"].access.unused


def test_smaller_policy_is_learned_from_before_the_attack(tenant):
    _, result, cases = tenant
    policy = json.dumps(describe(cases["github-deploy"], result)["policy"])
    assert "UpdateFunctionCode" in policy and "iam:" not in policy


def test_indirect_admin_is_explained(tenant):
    _, result, cases = tenant
    assert "switch into data-admin" in " ".join(describe(cases["warehouse-loader"], result)["why"])


BAD = '<script>alert(1)</script>"; rm -rf ~ #'


def test_hostile_names_are_harmless():
    i = Identity("arn:aws:iam::1:user/x", "aws", BAD, "access_key", NOW - timedelta(days=500), BAD,
                 credentials=[Credential(BAD, "access key", NOW - timedelta(days=500))])
    e = [Event(str(n), NOW - timedelta(days=40 - n), "aws", "s3:GetObject", "s3", BAD, i.id, ip="192.0.2.3" if n > 35 else "198.51.100.3",
               network=BAD if n > 35 else "a", network_kind="hosting" if n > 35 else "cloud", agent=BAD, resource=BAD) for n in range(40)]
    result = assess_all({i.id: i}, e)
    d = describe(result.cases[0], result)
    assert d["investigate"]
    for html in (identity_page(d), overview_page([d], {"title": BAD}, lambda _d: "javascript" + BAD)):
        assert "<script" not in html and "&lt;script&gt;" in html
    assert all("rm -rf" not in s["command"] for s in d["steps"])
    assert "/" not in slug(d) and safe("ok-name") == "ok-name" and safe("a b") == "<name>"


def test_same_name_in_both_clouds_gets_two_pages(tmp_path):
    result = assess_all({k: Identity(k, p, "sync", "application", NOW) for k, p in (("arn:aws:iam::1:user/sync", "aws"), ("azure:1", "azure"), ("azure:2", "azure"))}, [])
    write_site(result, tmp_path)
    assert sorted(p.name for p in (tmp_path / "identities").iterdir()) == ["aws-sync.html", "azure-sync-2.html", "azure-sync.html"]


def test_command_line(tmp_path, capsys):
    logs, out = str(tmp_path / "logs"), tmp_path / "out"
    assert main(["simulate", logs]) == 0
    assert main(["analyse", logs, "-o", str(out), "--json", str(tmp_path / "all.json")]) == 0
    assert "github-deploy" in capsys.readouterr().out and (out / "index.html").exists()
    assert len(json.loads((tmp_path / "all.json").read_text())) == 30
    assert main(["analyse", logs, "-o", str(out), "--baseline-days", "90"]) == 0 and "only for learning" in capsys.readouterr().err
    assert main(["analyse", str(tmp_path / "missing")]) == 2
