# Sends the 16 sample events to Wazuh. Run this on the Wazuh server with sudo.
# Only use a test server! These show up as real records in the manager.
# logall_json has to be on first or collect.py won't find anything.
import json
import socket
import time

from render_events import event_xml, load_events

events = load_events()
if len(events) != 16:
    raise SystemExit("Expected 16 events")

# check everything before sending anything
record = 801
for event in events:
    if event["system"]["computer"] != "LAB-WIN" or event["system"]["eventRecordID"] != str(record):
        raise SystemExit("Something is wrong with event " + str(record))
    record += 1

sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
sock.connect("/var/ossec/queue/sockets/queue")
for event in events:
    msg = json.dumps({"Event": event_xml(event), "Message": "SYNTHETIC LAB TEST"})
    sock.send(b"f:EventChannel:" + msg.encode())
    time.sleep(0.2)
sock.close()
