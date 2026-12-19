"""The exact upstream files the catalogue is built from. A file whose SHA-256 differs from its pin is refused, never loaded."""
from __future__ import annotations

import hashlib
import os
import subprocess
import urllib.request
from pathlib import Path

PINS = {
    "attack": {
        "name": "MITRE ATT&CK Enterprise", "version": "20.1", "format": "STIX 2.1 JSON",
        "repo": "mitre-attack/attack-stix-data", "tag": "v20.1", "path": "enterprise-attack/enterprise-attack.json",
        "sha256": "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5",
    },
    "atlas": {
        "name": "MITRE ATLAS", "version": "2026.11", "format": "YAML",
        "repo": "mitre-atlas/atlas-data", "ref": "main", "path": "dist/v6/ATLAS-2026.11.yaml",
        "sha256": "e35c866d6a8758643a81c0bb78b83516d96d60eb4f0a7044379ea9e4d500d3ce",
    },
}
MOLE_PIN = {"repo": "https://github.com/aashiqmuhamed/mole", "commit": "702199e40fe25065290a1fb7933865d67eee1dc2", "license": "Apache-2.0"}


class ChecksumError(ValueError):
    pass


def data_dir() -> Path:
    return Path(os.environ.get("INSIDER_SANDBOX_DATA") or Path(__file__).resolve().parents[3] / ".cache")


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify(path: str | Path, expected: str) -> None:
    got = sha256_file(path)
    if got != expected:
        raise ChecksumError(f"{path}: sha256 {got} does not match the pinned {expected}")


def url(key: str) -> str:
    p = PINS[key]
    return f"https://raw.githubusercontent.com/{p['repo']}/{p.get('tag') or p['ref']}/{p['path']}"


def local_path(key: str, folder: str | Path | None = None) -> Path:
    return Path(folder or data_dir()) / Path(PINS[key]["path"]).name


def fetch(key: str, folder: str | Path | None = None) -> Path:
    """Download one pinned file unless the copy on disk already matches its checksum."""
    dst = local_path(key, folder)
    if dst.exists() and sha256_file(dst) == PINS[key]["sha256"]:
        return dst
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_suffix(dst.suffix + ".part")
    with urllib.request.urlopen(url(key), timeout=120) as r, open(tmp, "wb") as f:
        while chunk := r.read(1 << 20):
            f.write(chunk)
    try:
        verify(tmp, PINS[key]["sha256"])
    except ChecksumError:
        tmp.unlink()
        raise
    tmp.replace(dst)
    return dst


def fetch_mole(folder: str | Path | None = None) -> Path:
    dst = Path(folder or data_dir()) / "mole"
    if not (dst / ".git").exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", "-q", MOLE_PIN["repo"], str(dst)], check=True)
    subprocess.run(["git", "-C", str(dst), "checkout", "-q", MOLE_PIN["commit"]], check=True)
    return dst
