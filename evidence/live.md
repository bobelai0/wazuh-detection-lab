# Real Events from the Windows VM

Both VMs were running on the DetectLab switch for this.

What I checked first:

- Each VM had one network adapter and no default route for IPv4 or IPv6.
- LAB-WIN could reach the dashboard on TCP 443.
- From the host, the login page gave HTTP 200 (with the server's public key pinned).
- Sysmon64 and WazuhSvc were running on LAB-WIN (Windows 11 Enterprise LTSC 2024 Evaluation).
- The manager showed LAB-WIN as active with agent version 4.14.12.
- The checkpoints are CleanWindows and CleanWazuh. CleanWazuh is from before I added the rules and the agent.

## Matching the events

I read the Windows events with `Get-WinEvent` and found the same ones in the manager's archive. The channel, event ID, record number and time were the same on both sides. Times are UTC. The last column is the rule I got when I searched for the Windows agent through the dashboard's API (logged in). A dash means it was in the archive but there was no alert.

| Channel | Event | Windows record | Manager record | Time | Rule |
|---|---|---|---|---|---|
| Security | 4720 | 1538 | 1538 | 04:33:20.2380241 | 100003 |
| Security | 4625 | 1551 | 1551 | 04:34:26.2116621 | 60122 |
| Security | 4624 | 1554 | 1554 | 04:34:26.2293630 | 60118 |
| Security | 4688 | 1559 | 1559 | 04:34:29.7737029 | 67027 |
| Sysmon | 1 | 24118 | 24118 | 04:34:29.7794167 | 100004 |
| Sysmon | 11 | 24357 | 24357 | 04:34:31.2883771 | - |
| Sysmon | 13 | 24432 | 24432 | 04:34:31.3953412 | - |
| Sysmon | 3 | 24434 | 24434 | 04:34:33.5225091 | - |

## Looking at one event

To find it in Event Viewer: Applications and Services Logs > Microsoft > Windows > Sysmon > Operational, record 24118, XML view (if it hasn't been overwritten yet).

The process and its parent were both powershell.exe, and the command line had Get-LocalUser in it. The manager had the same fields. Searching the dashboard for `agent.name:"LAB-WIN" AND rule.id:100004` also gave record 24118.

The Security log has the same command as record 1559. It's one command that got logged twice, so it shouldn't be counted as two.

The first time I tried this (record 20518) I got the built in rule 92027. I explained why and what I changed in [rule-tuning.md](../docs/rule-tuning.md).

## Other events

- 4720 is from a disabled local account that I made for the test and then removed.
- The 4625 and 4624 logons happened while I was checking things. A failed logon and then a successful one doesn't mean it was a password attack, and nothing connects them to the test account.
- For the others I made a temporary text file, set a temporary app preference, and connected to the dashboard port. I removed the file and the preference after.

I turned the full JSON archive off again when I was done. I only used the browser to check the login page. The searches were through the API.
