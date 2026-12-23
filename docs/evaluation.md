# Evaluation results

Seeds 1001 to 1100: 100 simulated tenants, 1,468,465 events, 700 attacks, about 30 machine identities each.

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

- 742 identities were marked for investigation and 700 of them were really attacked (94%).
- 42 false alarms in 3,000 days, about one every 71 days.
- An attacked identity is in the top 8 by risk score 71% of the time. Sorting by permission level alone gets 14%.

False alarms:

- forecast-agent (NHI-301): 36
- partner-export (NHI-104 + NHI-202): 3
- partner-export (NHI-103 + NHI-104 + NHI-202): 3
