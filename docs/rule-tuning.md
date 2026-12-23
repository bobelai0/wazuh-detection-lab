# Changes I Made to the Rules

## Rule 100000 was too broad

My first version matched any time PowerShell started (Sysmon event 1 with the PowerShell image). In the [offline results](../evidence/offline.csv) the `BroadPowerShell` column shows what that would match, which is lines 1, 5, 9 and 13. Line 9 only gets the date and line 13 only lists groups, so those would be false alarms. Line 5 is for a different rule.

I added a check on the command line for `-encodedcommand` or `-enc`. Now it only matches line 1. [check.ps1](../tests/check.ps1) tests both versions every time. This is a really small sample, so I don't know how it would do on a real network.

## Notes for each rule

| Rule | Why look at it | Could be normal if | What it misses |
|---|---|---|---|
| 100000 | Encoding hides what the command does | It's a deployment script | Other short forms of the option |
| 100001 | Run keys can start programs at login | It's an updater | The Startup folder |
| 100002 | The task uses a temp folder that users can write to | It's an installer | Tasks made with the API, or arguments in a different order |
| 100003 | New local account on LAB-WIN | Help desk is setting up a new user | Other computers and domain accounts |
| 100004 | Someone listed the users | It's an inventory script | Commands typed into a PowerShell window that's already open |
| 100005 | A DLL in Downloads | It's a vendor's installer | DLLs in other folders |
| 100006 | Local logs may be gone | It's approved maintenance | Log forwarding that's missing or stopped |
| 100007 | The access rights include reading memory | It's security software | Other access masks and callers it doesn't know about |

For the levels, 4 and 6 are for things that happen a lot, like inventory or new accounts. 7 and 8 are for running code or starting at login, where you need more context. 12 is for possible password theft or lost logs. Before escalating any of them, check who signed the file, the account, the time and if there's a change ticket.

## Problems I found testing on Wazuh

The offline script passed, but the [first run on Wazuh](../evidence/initial-manager.csv) only matched 3 of the 8 (100000, 100003 and 100004). None of the normal events matched my rules. These were the problems:

1. **Double backslashes.** After Wazuh decoded the events, the paths in 802, 803 and 806 had two backslashes. I changed the patterns to accept one or more.
2. **Wrong parent for the log clear rule.** Event 807 went to the built in rule 63103 first, so I made that the parent of 100006.
3. **A built in rule already caught the LSASS event.** Event 808 matched 92900. I added it as a parent for 100007 and kept the level at 12. I also kept the general event 10 parent for other masks. I only tested the mask 0x1010, and 0x1000 for the normal one.

Before that run I also had a problem with the XML. It used double quotes around the attributes, and Wazuh gave a warning and only kept the message text. It worked with single quotes. That try isn't counted as the first run above.

The [second run](../evidence/intermediate.csv) got 7 of 8. Event 802 (the Run key) still didn't work, because the built in rule 92300 matches Run keys at level 0. I added 92300 as a parent next to 61615, and the [last run](../evidence/manager.csv) got all 8. None of the normal events matched my rules in any of these runs.

## Problem with a real event

When I listed the users on the real VM, I got the built in rule 92027 and not mine. That rule is for PowerShell started by another PowerShell, and my sample event had a different parent (explorer.exe). I changed 100004 to accept 61603 or 92027. It still has to be PowerShell with Get-LocalUser in the command.

The [next try](../evidence/live.md) gave me 100004, and all 16 samples still passed after the change. A normal inventory script would set this off too, so check the parent process and what the user was doing before escalating.
