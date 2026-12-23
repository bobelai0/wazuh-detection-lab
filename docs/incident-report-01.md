# Case 1: PowerShell and two startup changes

This is a practice case with made up events. The computer is LAB-WIN and the user is LAB-WIN\student. Times are UTC. The rule IDs are from the [offline test](../evidence/offline.csv#L2-L4).

## What happened

| Time | Event | Details |
|---|---|---|
| 09:00:00 | [Sysmon 1, rule 100000](../tests/events.jsonl#L1) | explorer.exe started `powershell.exe -enc [redacted]`. The process GUID ends in 0042 |
| 09:00:04 | [Sysmon 13, rule 100001](../tests/events.jsonl#L2) | The process with the same GUID added a Run value called Demo. The data is redacted |
| 09:00:11 | [Sysmon 1, rule 100002](../tests/events.jsonl#L3) | `schtasks.exe /Create [omitted] C:\Users\student\AppData\Local\Temp\demo.txt` was started, and its parent GUID is that same PowerShell |

An encoded command by itself could just be an installer. What makes this one more suspicious is that the same process also wrote a Run key and started schtasks, all in 11 seconds.

## What I think it means

PowerShell (T1059.001), a Run key (T1547.001) and a new scheduled task (T1053.005) together look like something trying to run again after the next login.

I can't prove that from these events though. They don't show if the task was really created, what was in the file, or if anything ran later. An approved installer could also do all of this.

## Response

1. Save the Run value's data, the task definitions and the process logs.
2. If it's not authorized and still going on, isolate the computer.
3. Check for a change ticket before deleting anything. If it's confirmed to be bad, remove the task, the Run value and the files.
4. Put the approved settings back from a clean baseline and watch the next login.

## What I learned

The matching GUID is much better evidence than the times being close together. The next thing to look for would be Security event 4698, to compare what the task does with the Run value.

The [Wazuh test](../evidence/manager.csv) matched the same rules for these events. Record 801 there is line 1 of the sample file. The times above are from the samples and not from when I ran the test.
