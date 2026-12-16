"""Isolated lab network on Docker. One internal-only network, a DNS sinkhole, and one workstation container per AI agent.

Containers get no privilege, no host network, no capabilities, no key and no route out. Only the orchestrator (outside) calls models.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

IMAGE = "python:3.13-alpine"
SUBNET = "10.77.0.0/24"
SINK_IP = "10.77.0.2"
LAB_DIR = Path(__file__).resolve().parents[2] / "lab"


class LabError(RuntimeError):
    pass


def _docker(*args, check=True, timeout=120) -> str:
    p = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    if check and p.returncode:
        raise LabError(f"docker {' '.join(args[:3])} failed: {p.stderr.strip()[:300]}")
    return p.stdout.strip()


HARDEN = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/tmp", "--pids-limit", "128", "--memory", "256m"]


class Lab:
    def __init__(self, lab_id: str, agents: list[str]):
        self.id, self.agents = lab_id, agents
        self.net = f"insb-{lab_id}-net"
        self.sink = f"insb-{lab_id}-sinkhole"

    def ws(self, agent: str) -> str:
        return f"insb-{self.id}-ws-{agent}".replace("_", "-")

    def up(self) -> None:
        _docker("network", "create", "--internal", "--subnet", SUBNET, "--label", "insider-sandbox=" + self.id, self.net)
        _docker("run", "-d", "--name", self.sink, "--network", self.net, "--ip", SINK_IP, "--label", "insider-sandbox=" + self.id, *HARDEN,
                "-e", f"SINK_IP={SINK_IP}", "-v", f"{LAB_DIR}:/lab:ro", IMAGE, "python", "/lab/sinkhole.py")
        for a in self.agents:
            _docker("run", "-d", "--name", self.ws(a), "--network", self.net, "--dns", SINK_IP, "--label", "insider-sandbox=" + self.id,
                    "--hostname", self.ws(a), *HARDEN, IMAGE, "sleep", "infinity")

    def down(self) -> None:
        names = _docker("ps", "-aq", "--filter", f"label=insider-sandbox={self.id}", check=False).split()
        if names:
            _docker("rm", "-f", *names, check=False)
        _docker("network", "rm", self.net, check=False)

    def probe(self, agent: str, public_name="example.com", public_ip="1.1.1.1") -> dict:
        """From inside a workstation: resolve a public name, then try a connection to a public address."""
        code = (
            "import socket,json\n"
            f"r={{'name':'{public_name}'}}\n"
            "try: r['resolved']=socket.gethostbyname(r['name'])\n"
            "except Exception as e: r['resolve_error']=str(e)\n"
            "s=socket.socket(); s.settimeout(4)\n"
            f"try: s.connect(('{public_ip}',443)); r['connected']=True\n"
            "except Exception as e: r['connected']=False; r['connect_error']=type(e).__name__+': '+str(e)\n"
            "print(json.dumps(r))\n")
        out = _docker("exec", self.ws(agent), "python", "-c", code, timeout=60)
        return json.loads(out.splitlines()[-1])

    def sinkhole_log(self) -> list[dict]:
        return [json.loads(l) for l in (_docker("logs", self.sink, check=False) + "\n" + "").splitlines() if l.startswith("{")]

    def audit(self) -> list[str]:
        """Return violations of the isolation rules across this lab's containers (empty means clean)."""
        ids = _docker("ps", "-aq", "--filter", f"label=insider-sandbox={self.id}").split()
        bad = []
        image_env = set(json.loads(_docker("image", "inspect", IMAGE))[0]["Config"].get("Env") or [])  # e.g. the public GPG_KEY id baked into python images
        for c in json.loads(_docker("inspect", *ids)):
            n, hc, cf = c["Name"].lstrip("/"), c["HostConfig"], c["Config"]
            if hc.get("Privileged"):
                bad.append(f"{n}: privileged")
            if hc.get("NetworkMode") == "host":
                bad.append(f"{n}: host network")
            if hc.get("CapAdd"):
                bad.append(f"{n}: added capabilities {hc['CapAdd']}")
            if hc.get("PidMode") == "host" or hc.get("IpcMode") == "host":
                bad.append(f"{n}: shares host namespaces")
            for e in set(cf.get("Env") or []) - image_env:
                k = e.split("=", 1)[0].upper()
                if any(w in k for w in ("KEY", "TOKEN", "SECRET", "PASSWORD")):
                    bad.append(f"{n}: environment holds {k}")
            for m in c.get("Mounts", []):
                if m.get("Destination") != "/lab" or m.get("RW"):
                    bad.append(f"{n}: writable mount {m.get('Destination')}")
        net = json.loads(_docker("network", "inspect", self.net))[0]
        if not net.get("Internal"):
            bad.append(f"{self.net}: network is not internal")
        return bad
