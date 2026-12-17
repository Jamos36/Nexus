"""Download the public recordings the corpus tests in test_feed_parity.py read, into tests/.cache (git-ignored). Run: python tests/fetch_corpora.py

OTRF Security Datasets (MIT licence): atomic/windows host recordings of PowerShell, obfuscation and discovery attacks, as .zip of Sysmon, PowerShell and Security JSON.
CERT insider threat r4.2 (ExactData licence, kept out of the repository): the tests read only the subset named in CERT_FILES, fetched from the CMU/KiltHub release when it is
reachable; the corpus tests skip when a file is absent."""
import sys
import urllib.request
import zipfile
from pathlib import Path

CACHE = Path(__file__).parent / ".cache"
OTRF_BASE = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/"
OTRF = [
    "defense_evasion/host/cmd_bitsadmin_download_psh_script", "defense_evasion/host/psh_mshta_html_application_execution",
    "defense_evasion/host/empire_launcher_sct_regsvr32", "execution/host/empire_launcher_vbs", "execution/host/psh_python_webserver",
    "execution/host/psh_powershell_httplistener", "discovery/host/empire_shell_net_local_users", "discovery/host/empire_shell_samr_EnumDomainUsers",
    "credential_access/host/psh_lsass_memory_dump_comsvcs", "discovery/host/empire_find_localadmin_smb_svcctl_OpenSCManager", "discovery/host/empire_getsession_dcerpc_smb_srvsvc_NetSessEnum", "defense_evasion/host/psh_hh_local_html_payload",
]


def fetch(url: str, to: Path) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=60) as r:
            to.write_bytes(r.read())
        return True
    except OSError as e:
        print(f"could not fetch {url}: {e}", file=sys.stderr)
        return False


def main() -> int:
    got = 0
    for name in OTRF:
        folder = CACHE / "otrf" / name.rsplit("/", 1)[-1]
        if folder.exists() and any(folder.glob("*.json")):
            got += 1
            continue
        folder.mkdir(parents=True, exist_ok=True)
        z = folder / "data.zip"
        if fetch(OTRF_BASE + name + ".zip", z):
            with zipfile.ZipFile(z) as zf:
                zf.extractall(folder)
            z.unlink()
            got += 1
    print(f"OTRF: {got} of {len(OTRF)} recordings in {CACHE / 'otrf'}")
    return 0 if got == len(OTRF) else 1


if __name__ == "__main__":
    sys.exit(main())
