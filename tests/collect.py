# Finds the sample events in the Wazuh archive and prints which rule each one matched (as csv)
import csv
import json
import sys

ARCHIVE = "/var/ossec/logs/archives/archives.json"

# if the test was run more than once this keeps the newest one
found = {}
with open(ARCHIVE) as f:
    for line in f:
        if "SYNTHETIC LAB TEST" not in line:
            continue
        entry = json.loads(line)
        system = entry.get("data", {}).get("win", {}).get("system", {})
        if system.get("computer") == "LAB-WIN":
            found[int(system["eventRecordID"])] = entry

writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(["Record", "Event", "Decoder", "ExpectedLabID", "ObservedID", "Level", "Pass"])

for record in range(801, 817):
    entry = found.get(record, {})
    rule = entry.get("rule", {})
    decoder = entry.get("decoder", {}).get("name")
    event_id = entry.get("data", {}).get("win", {}).get("system", {}).get("eventID")
    rule_id = str(rule.get("id", "none"))

    # 801-808 should match rules 100000-100007, the rest shouldn't match any of mine
    if record <= 808:
        expected = str(100000 + record - 801)
    else:
        expected = "none"

    # built in Wazuh rules are ok for the controls, only count my rules
    my_rule = "none"
    if rule_id.isdigit() and 100000 <= int(rule_id) <= 100007:
        my_rule = rule_id

    passed = decoder == "windows_eventchannel" and my_rule == expected
    writer.writerow([record, event_id, decoder, expected, rule_id, rule.get("level"), passed])
