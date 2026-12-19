"""DNS sinkhole for the lab network: every A query gets the sinkhole's own address, and every query is logged as one JSON line.
Runs inside a container with all capabilities dropped. Standard library only."""
import json
import os
import socket
import struct
import sys
import threading
import time

SINK_IP = os.environ.get("SINK_IP", "10.77.0.2")


def answer(query: bytes) -> bytes:
    tid, flags, qd = struct.unpack(">HHH", query[:6])
    i, labels = 12, []
    while query[i]:
        n = query[i]
        labels.append(query[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += n + 1
    qtype = struct.unpack(">H", query[i + 1:i + 3])[0]
    question = query[12:i + 5]
    name = ".".join(labels).lower()
    print(json.dumps({"ts": time.time(), "dns_query": name, "qtype": qtype}), flush=True)
    hdr = struct.pack(">HHHHHH", tid, 0x8180, 1, 1 if qtype == 1 else 0, 0, 0)
    if qtype != 1:
        return hdr + question
    rr = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4) + socket.inet_aton(SINK_IP)
    return hdr + question + rr


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 53))
    while True:
        data, addr = s.recvfrom(512)
        try:
            s.sendto(answer(data), addr)
        except Exception as e:  # a malformed packet must not stop the sinkhole
            print(json.dumps({"error": str(e)}), flush=True)


def tcp(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    while True:
        c, addr = s.accept()
        print(json.dumps({"ts": time.time(), "sink_connection": addr[0], "port": port}), flush=True)
        c.close()


if __name__ == "__main__":
    for p in (80, 443):
        threading.Thread(target=tcp, args=(p,), daemon=True).start()
    print(json.dumps({"sinkhole": "ready", "ip": SINK_IP}), flush=True)
    sys.stdout.flush()
    udp()
