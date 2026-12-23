# Wazuh Detection Lab

This is a small home lab for practicing detection. It has a Windows 11 VM that sends its logs (Sysmon and Security) to a Wazuh server on Ubuntu. I wrote 8 custom Wazuh rules, tested them on sample events, and then tried some of them with real events from the Windows VM.

What I wanted to know was if you can use Windows events to tell who started a process and what it did next. I wrote up two practice cases:

- [Case 1](docs/incident-report-01.md): the process GUID connects a PowerShell launch to a Run key that was written 4 seconds later.
- [Case 2](docs/incident-report-02.md): there's a gap in the logs between a new account and a process accessing LSASS, so you can't connect them for sure.

## The rules

| Rule | What it looks for | ATT&CK | Event | Level | Parent rule |
|---|---|---|---|---|---|
| 100000 | PowerShell with an encoded command | T1059.001 | Sysmon 1 | 7 | 61603 |
| 100001 | Run or RunOnce key set | T1547.001 | Sysmon 13 | 8 | 92300, 61615 |
| 100002 | Scheduled task that uses the user's temp folder | T1053.005 | Sysmon 1 | 8 | 61603 |
| 100003 | New account on the lab PC | T1136.001 | Security 4720 | 6 | 60109 |
| 100004 | PowerShell listing local users | T1087.001 | Sysmon 1 | 4 | 61603, 92027 |
| 100005 | Rundll32 with a DLL from Downloads | T1218.011 | Sysmon 1 | 8 | 61603 |
| 100006 | Security log cleared | T1685.005 | Security 1102 | 12 | 63103 |
| 100007 | LSASS access with certain read rights | T1003.001 | Sysmon 10 | 12 | 92900, 61612 |

The rules are in [local_rules.xml](configs/local_rules.xml). The levels are what I saw on the Wazuh manager.

## Test results

There are 16 sample events in [events.jsonl](tests/events.jsonl). They're made up. The first 8 should each match one rule, and the other 8 are normal looking versions that shouldn't match (event 9 goes with event 1, event 10 with event 2, and so on).

| Test | Result |
|---|---|
| [Offline script](evidence/offline.csv) | All 8 matched the right rule, and none of the 8 normal ones matched. The 3 config files are valid XML |
| [Wazuh 4.14.12 with the samples](evidence/manager.csv) | All 16 were decoded as `windows_eventchannel` and all 8 matched the right rule. Two of the normal ones matched rules that come with Wazuh, but none matched mine |
| [Wazuh indexer](evidence/indexed.csv) | Got all 10 alerts from the last run |
| [Real events from the VM](evidence/live.md) | 8 types of events were the same in Windows and on the manager. The dashboard API returned two of my rules, 100003 (I made a disabled test account) and 100004 (I listed the local users) |

So only 100003 and 100004 have been tested with real events. The other six have only been tested with the samples.

I also tried `wazuh-logtest`, but it reads the samples as plain JSON so none of the Windows rules run ([results](evidence/logtest.csv)). There's more about that in [detection-testing.md](docs/detection-testing.md).

## Setup

Both VMs are in Hyper-V on an internal switch called DetectLab. Wazuh runs on Ubuntu Server 24.04.5, and I could open the dashboard login page from my PC over HTTPS. Some output from the setup is in [hyperv.txt](evidence/hyperv.txt) and [server.txt](evidence/server.txt).

## Try it

**Without any VMs:** open PowerShell in the main folder of the repo and run

```powershell
./tests/check.ps1
```

It checks the rules against the samples, prints a table and updates [offline.csv](evidence/offline.csv). Compare lines 1 and 9. Both start PowerShell, but only line 1 has the encoded command option.

**With the VMs:** start LAB-SIEM first and then LAB-WIN. In the Windows VM, open PowerShell and run

```powershell
powershell.exe -NoProfile -Command "Get-LocalUser | Out-Null"
```

In the Wazuh dashboard go to Threat Hunting, set the time to the last 15 minutes and search for `agent.name:"LAB-WIN" AND rule.id:100004`. You can compare the process and its parent to [what I got](evidence/live.md).

## Other docs

- [Lab setup](docs/lab-setup.md)
- [How I tested the rules](docs/detection-testing.md)
- [Changes I made to the rules](docs/rule-tuning.md)

The rules, Sysmon config, log forwarding config and sample events were all made for this lab. The case write ups follow the detect, respond and recover steps from [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final).
