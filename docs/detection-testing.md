# How I Tested the Rules

[Sample events](../tests/events.jsonl) | [Offline results](../evidence/offline.csv) | [List of rules](../README.md#the-rules)

## 1. Offline script

`check.ps1` takes each `<field>` in a rule and compares it to the same field in the sample event, using the .NET regex engine. If the field isn't there it counts as no match. Each of the first 8 events has to match exactly one rule (the right one), and the other 8 can't match any of mine.

This doesn't test everything. It skips `if_sid`, the decoders, the order of the rules, and the PCRE2 engine that Wazuh uses. An event that passes as "normal" here could still match one of the rules that come with Wazuh.

## 2. Wazuh with the sample events

### Checking the rule IDs

I looked at the [rules that come with 4.14.12](https://github.com/wazuh/wazuh/tree/v4.14.12/ruleset/rules) and they don't use 100000 to 100007. But the `local_rules.xml` on the server already had an example SSH rule with the ID 100001. I made a backup, checked that 100008 was free, and moved the SSH rule to that. My rules are in their own file.

### Running it

Only do this on a test server with Wazuh 4.14.12. It shouldn't have real agents, integrations or active responses, because this makes real records with fake content.

First check that the rule IDs aren't being used in either folder, and fix that before you copy the file. Leave the other rules alone.

```sh
sudo grep -rhE -A3 '<rule id="(10000[0-8]|61603|92027|61615|61612|60109|63103|92900)"' /var/ossec/etc/rules /var/ossec/ruleset/rules
sudo test ! -e /var/ossec/etc/rules/student_lab.xml && sudo install -m 640 -o root -g wazuh configs/local_rules.xml /var/ossec/etc/rules/student_lab.xml
```

Then set `logall_json` to yes in the global section of `/var/ossec/etc/ossec.conf`. Run these from the main folder of the repo (you need Python 3). If the first command shows errors, fix them before restarting.

```sh
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
sudo /var/ossec/bin/wazuh-logtest < tests/events.jsonl | python3 tests/summarize.py
sudo python3 tests/replay.py
sleep 5
sudo python3 tests/collect.py
```

When you're done, change `logall_json` back and restart the manager again. Don't share the archive files. `collect.py` uses the newest copy of each sample in the current `archives.json`, so if you run it again around the time the logs rotate, check the timestamps.

### Why there are two ways of sending the events

I tried `wazuh-logtest` first, but it used the `json` decoder for [all 16 events](../evidence/logtest.csv) and never got to a rule (no Phase 3). The Windows rules start at 60000 and need the `windows_eventchannel` decoder. So the normal events "not matching" there doesn't mean anything.

For the second way I followed [how Wazuh tests Windows events](https://github.com/wazuh/wazuh/issues/40614). `replay.py` changes the samples to event XML and sends them to the EventChannel queue on the manager. Some things to know about it:

- The message says SYNTHETIC LAB TEST so you can tell them apart.
- They show up as agent 000 (the manager itself). LAB-WIN is only a name in the data, and nothing actually runs on Windows.
- The time in the event is different from the time the manager got it.

### Parent rules

- 61603, 61615 and 61612 are for Sysmon events 1, 13 and 10.
- 60109 covers both 4720 and 4722, so my rule also checks the event ID.
- 1102 comes from the Microsoft-Windows-Eventlog provider, so it goes through 60017 to 63103. I had 60117 at first and it never got the event.

ATT&CK now lists clearing the log as [T1685.005](https://attack.mitre.org/techniques/T1685/005/). I originally had T1070.001.

## 3. Real events

These are from the actual Windows VM. The numbers are the record IDs in Windows and on the manager.

| Event | What I did | Windows | Manager | Dashboard rule |
|---|---|---|---|---|
| Sysmon 1 | Listed local users in PowerShell | 24118 | 24118 | 100004 |
| Sysmon 3 | Connected to the dashboard port | 24434 | 24434 | No alert |
| Sysmon 11 | Made a temporary text file | 24357 | 24357 | No alert |
| Sysmon 13 | Set a temporary theme preference | 24432 | 24432 | No alert |
| Security 4624 | Successful logon | 1554 | 1554 | 60118 |
| Security 4625 | Failed logon | 1551 | 1551 | 60122 |
| Security 4688 | Listed local users in PowerShell | 1559 | 1559 | 67027 |
| Security 4720 | Made a disabled test account | 1538 | 1538 | 100003 |
| Sysmon 10 | Skipped, only sample 8 | | | |
| Security 1102 | Skipped, only sample 7 | | | |

More details are in [live.md](../evidence/live.md), including what the dashboard API returned for the Windows agent.

## What's in the evidence folder

- [hyperv.txt](../evidence/hyperv.txt): VM sizes, the internal switch, forwarding settings, and a ping to the Ubuntu installer
- [server.txt](../evidence/server.txt): checks on the Ubuntu server after installing it
- [initial-manager.csv](../evidence/initial-manager.csv), [intermediate.csv](../evidence/intermediate.csv), [manager.csv](../evidence/manager.csv): the three Wazuh runs with the sample events
- [indexed.csv](../evidence/indexed.csv): alerts in the indexer from the last run only, 04:34:51 to 04:35:02 UTC (this is the time the manager got them)

In that last run the account enable event matched the built in rule 60109, and the logon event matched 67022. The other six normal events didn't make an alert.
