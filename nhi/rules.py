"""Every finding the engine can raise: what it means, its ATT&CK technique, and both explanations for it.

`group` is the kind of evidence. Findings in one group are often the same fact seen twice, so only the strongest of
each group counts towards the behaviour score.
"""
from __future__ import annotations

from typing import NamedTuple


class Rule(NamedTuple):
    title: str
    group: str
    techniques: tuple[str, ...]
    danger: str                        # why it matters
    innocent: str                      # the harmless explanation to rule out first


RULES: dict[str, Rule] = {
    # Behaviour: something happened
    "NHI-101": Rule("Dormant identity became active", "use of the credential", ("T1078.004",),
                    "Forgotten credentials are a favourite because nobody notices when they start working again.",
                    "A job that only runs once a quarter or once a year."),
    "NHI-102": Rule("Used from a new network", "use of the credential", ("T1078.004",),
                    "Machines rarely move. A new address often means the credential was copied somewhere else.",
                    "The workload was migrated. Check recent infrastructure changes."),
    "NHI-103": Rule("Same credential used in two places at once", "use of the credential", ("T1078.004", "T1552"),
                    "The original is still running while a second copy is used from another network.",
                    "Two deployments sharing one key, which should be split anyway."),
    "NHI-104": Rule("Machine credential used with a person's tool", "use of the credential", ("T1078.004",),
                    "Software keeps using the same library. A command line or browser suggests somebody typing.",
                    "A developer debugging with the production key."),
    "NHI-201": Rule("Administrator rights granted", "privileges", ("T1098.003",),
                    "Whoever holds this identity now controls the account.",
                    "A planned change. There should be a ticket for it."),
    "NHI-202": Rule("New credential added", "privileges", ("T1098.001",),
                    "An extra key keeps working after the first one is rotated, which makes it a good back door.",
                    "Normal key rotation by whoever owns the identity."),
    "NHI-203": Rule("New machine identity created", "privileges", ("T1136.003",),
                    "A new identity gives an attacker access that doesn't depend on the one they stole.",
                    "A new project. The creator should be able to say which."),
    "NHI-204": Rule("App was allowed to read company data", "privileges", ("T1528",),
                    "The app keeps its access when the user changes their password, and MFA doesn't apply to it.",
                    "A real product that somebody in the company chose."),
    "NHI-301": Rule("Used a service it never used before", "activity", ("T1526",),
                    "Automation repeats itself. A new service means new code, or a new user.",
                    "A release that added a feature."),
    "NHI-302": Rule("First access to something sensitive", "activity", ("T1555.006", "T1530"),
                    "The identity had no history with this resource and opened it anyway.",
                    "A new feature that needs the data. Ask the owner."),
    "NHI-303": Rule("Exploring the environment", "activity", ("T1580", "T1087.004"),
                    "Many different or refused calls in a short time is what someone does to learn what a key can reach.",
                    "A broken deployment that keeps hitting missing permissions."),
    "NHI-304": Rule("Unusual volume of data read", "activity", ("T1530",),
                    "Far more was read in one day than on any day before.",
                    "A backfill or a month-end job."),
    # Posture: nothing happened yet, but it would be easy
    "NHI-P01": Rule("Has administrator rights", "posture", ("T1078.004",),
                    "One leaked credential would be enough to take over the account.", ""),
    "NHI-P02": Rule("Can make itself administrator", "posture", ("T1098.003",),
                    "It doesn't look like an administrator in a permissions review, but it is one step away.", ""),
    "NHI-P03": Rule("Has permissions it never uses", "posture", ("T1078.004",),
                    "Unused permissions do nothing for the business and everything for an attacker.", ""),
    "NHI-P04": Rule("Old credential", "posture", ("T1552",),
                    "The longer a key exists, the more laptops, logs and repositories it has been in.", ""),
    "NHI-P05": Rule("Not used but still enabled", "posture", ("T1078.004",),
                    "Nobody would miss it, and nobody would notice it being used.", ""),
    "NHI-P06": Rule("No owner recorded", "posture", (),
                    "During an incident there is nobody to ask whether the activity is normal.", ""),
    "NHI-P07": Rule("Outsiders can use it", "posture", ("T1199",),
                    "The trust policy accepts callers from outside the organisation.", ""),
    "NHI-P08": Rule("Several active credentials", "posture", ("T1552",),
                    "One of them is probably forgotten.", ""),
    "NHI-P09": Rule("Unverified app with access to company data", "posture", ("T1528",),
                    "The publisher has not proved who they are.", ""),
}
