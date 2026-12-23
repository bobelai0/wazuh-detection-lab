# Turns the sample events into Windows event XML so Wazuh reads them like real ones
import json
import os
import xml.etree.ElementTree as ET


def event_xml(event):
    system = event["system"]

    # security audit events use different level and keyword values
    if system["severityValue"] == "AUDIT_SUCCESS":
        level = "0"
        keywords = "0x8020000000000000"
    else:
        level = "4"
        keywords = "0x8000000000000000"

    root = ET.Element("Event")
    sys_tag = ET.SubElement(root, "System")
    ET.SubElement(sys_tag, "Provider", Name=system["providerName"])
    ET.SubElement(sys_tag, "EventID").text = system["eventID"]
    ET.SubElement(sys_tag, "Level").text = level
    ET.SubElement(sys_tag, "Keywords").text = keywords
    ET.SubElement(sys_tag, "TimeCreated", SystemTime=system["systemTime"])
    ET.SubElement(sys_tag, "EventRecordID").text = system["eventRecordID"]
    ET.SubElement(sys_tag, "Channel").text = system["channel"]
    ET.SubElement(sys_tag, "Computer").text = system["computer"]

    data_tag = ET.SubElement(root, "EventData")
    for key, value in event["eventdata"].items():
        # commandLine -> CommandLine
        name = key[0].upper() + key[1:]
        ET.SubElement(data_tag, "Data", Name=name).text = value

    xml = ET.tostring(root, encoding="unicode")
    # Wazuh couldn't parse it with double quotes
    return xml.replace('"', "'")


def load_events():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "events.jsonl")
    events = []
    with open(path) as f:
        for line in f:
            events.append(json.loads(line)["win"])
    return events


if __name__ == "__main__":
    for event in load_events():
        print(json.dumps({"Event": event_xml(event), "Message": "SYNTHETIC LAB TEST"}))
