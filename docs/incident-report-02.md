# Case 2: New account and missing logs

This is also a practice case with made up events on LAB-WIN. Times are UTC. The rule IDs are from the [offline test](../evidence/offline.csv#L5-L9), but here they're in order of time.

## What happened

| Time | Event | Details |
|---|---|---|
| 11:01:00 | [Security 4720, rule 100003](../tests/events.jsonl#L4) | The user operator created the account LAB-WIN\trainee |
| 11:03:00 | [Sysmon 1, rule 100004](../tests/events.jsonl#L5) | As trainee, explorer.exe started `powershell.exe -Command Get-LocalUser` |
| 11:04:00 | [Sysmon 10, rule 100007](../tests/events.jsonl#L8) | As trainee, C:\Lab\sample.exe accessed lsass.exe with the mask 0x1010. There's no parent or command line for sample.exe |
| 11:05:00 | [Security 1102, rule 100006](../tests/events.jsonl#L7) | The Security log was cleared by operator. It doesn't show what command was used |

Three minutes after the account was made, the same username shows up accessing LSASS, and then the log gets cleared. That could mean someone was after passwords and then tried to hide it.

## What I think it means

Making an account (T1136.001) and listing users (T1087.001) could just be setting up a new employee. The LSASS access (T1003.001) needs a closer look because that mask includes reading memory, but it doesn't prove any passwords were stolen. Clearing the Security log (T1685.005) may have removed evidence from that computer.

What I can't tell from this:

- if these processes were in the same login session, because there's no session ID (the 4624 event in the samples is for student, not trainee)
- which events were lost when the log was cleared
- who was really using the two accounts

## Response

1. Isolate the computer and save the logs that were already sent to the server.
2. Check if there's a ticket for the new account.
3. If it wasn't authorized, disable the access, end the sessions, and change any exposed passwords from a clean computer.
4. Remove accounts and software that are confirmed to be unauthorized. If you can't trust the computer anymore, rebuild it.
5. Make sure auditing and log forwarding work before connecting it again.

## What I learned

The same username doesn't mean it's the same session. Next I would look for 4624 events on the log server, and for the event where sample.exe was started so I can see its parent. I'd also check if the file is signed.

The [Wazuh test](../evidence/manager.csv) matched the same rules for these events. Record 801 there is line 1 of the sample file. The times above are from the samples.
