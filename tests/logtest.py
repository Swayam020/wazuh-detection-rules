#!/usr/bin/env python3
"""Replay one event through the manager's logtest socket and print the matched rule.

Runs inside the Wazuh manager container. usage: logtest.py LOG_FORMAT LOCATION EVENT_FILE
Prints one JSON line: {"id": ..., "level": ..., "description": ..., "decoder": ...}
"""
import json, socket, struct, sys

SOCK = "/var/ossec/queue/sockets/logtest"


def process(event, log_format, location):
    req = json.dumps({"version": 1, "origin": {"name": "tests", "module": "tests"},
                      "command": "log_processing",
                      "parameters": {"event": event, "log_format": log_format, "location": location}}).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(SOCK)
        s.sendall(struct.pack("<I", len(req)) + req)
        size = struct.unpack("<I", s.recv(4))[0]
        buf = b""
        while len(buf) < size:
            buf += s.recv(size - len(buf))
    return json.loads(buf)


if __name__ == "__main__":
    log_format, location, path = sys.argv[1:4]
    event = open(path).read().strip()
    try:  # event files are pretty-printed for review; logtest takes one line
        event = json.dumps(json.loads(event), separators=(",", ":"))
    except ValueError:
        pass  # plain-text log line
    reply = process(event, log_format, location)
    if reply.get("error"):
        sys.exit(f"logtest error: {reply}")
    out = reply["data"]["output"]
    rule = out.get("rule", {})
    print(json.dumps({"id": rule.get("id"), "level": rule.get("level"),
                      "description": rule.get("description"), "decoder": out.get("decoder", {}).get("name")}))
