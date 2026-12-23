# Checks the rules against the 16 sample events without needing Wazuh.
# It only compares the <field> patterns, not if_sid or the decoders.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot

# make sure all the config files are valid xml
foreach ($file in Get-ChildItem "$root/configs/*.xml") {
    [xml](Get-Content $file.FullName -Raw) | Out-Null
}

[xml]$xml = Get-Content "$root/configs/local_rules.xml" -Raw
$rules = $xml.group.rule
$lines = Get-Content "$PSScriptRoot/events.jsonl"

if ($rules.Count -ne 8) { throw "Expected 8 rules, got $($rules.Count)" }
if ($lines.Count -ne 16) { throw "Expected 16 events, got $($lines.Count)" }

# returns true if every field in the rule matches the event
function Test-Rule($rule, $evt, $skipCommandLine) {
    foreach ($field in $rule.field) {
        if ($skipCommandLine -and $field.name -eq 'win.eventdata.commandLine') { continue }

        # win.system.eventID -> $evt.win.system.eventID
        $value = $evt
        foreach ($part in $field.name.Split('.')) {
            $value = $value.$part
        }

        if ($null -eq $value) { return $false }
        if ($value -cnotmatch $field.InnerText) { return $false }
    }
    return $true
}

$results = @()
$lineNum = 0
foreach ($line in $lines) {
    $lineNum++
    $evt = $line | ConvertFrom-Json

    # lines 1-8 should match rules 100000-100007 in order, lines 9-16 shouldn't match anything
    if ($lineNum -le 8) {
        $expected = "$(100000 + $lineNum - 1)"
    } else {
        $expected = 'none'
    }

    $matched = @()
    foreach ($rule in $rules) {
        if (Test-Rule $rule $evt $false) { $matched += $rule.id }
    }
    if ($matched.Count -eq 0) { $actual = 'none' } else { $actual = $matched -join ',' }

    # what the first version of rule 100000 would have matched (any powershell)
    $broad = Test-Rule $rules[0] $evt $true

    $results += [pscustomobject]@{
        Line            = $lineNum
        Event           = $evt.win.system.eventID
        Expected        = $expected
        Actual          = $actual
        BroadPowerShell = $broad
        Pass            = ($actual -eq $expected)
    }
}

$results | Format-Table

if ($results.Pass -contains $false) { throw 'At least one event did not match what was expected' }

$results | Export-Csv "$root/evidence/offline.csv" -NoTypeInformation -Encoding UTF8
