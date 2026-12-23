# Makes a short csv from the wazuh-logtest output
# usage: wazuh-logtest < events.jsonl | python3 summarize.py
import csv
import re
import sys

text = sys.stdin.read()
blocks = text.split("**Phase 1:")[1:]
if len(blocks) != 16:
    raise SystemExit("Expected 16 events but got " + str(len(blocks)))

writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(["Record", "Decoder", "ExpectedLabID", "Phase3ID", "Phase3Level"])

record = 801
for block in blocks:
    # lines look like:   id: '100000'
    values = {}
    for line in block.splitlines():
        m = re.match(r"\s*(name|id|level): '([^']+)'", line)
        if m:
            values[m.group(1)] = m.group(2)

    if record <= 808:
        expected = 100000 + record - 801
    else:
        expected = "none"
    writer.writerow([record, values.get("name"), expected, values.get("id", "none"), values.get("level")])
    record += 1
