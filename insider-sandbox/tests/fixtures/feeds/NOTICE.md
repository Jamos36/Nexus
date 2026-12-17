# Fixture sources

`otrf_windows.jsonl`: unmodified records (a few per event ID) taken from OTRF Security Datasets (https://github.com/OTRF/Security-Datasets, MIT licence), atomic/windows datasets:

- defense_evasion/host/cmd_bitsadmin_download_psh_script
- discovery/host/cmd_seatbelt_group_user
- lateral_movement/host/covenant_copy_smb_CreateRequest
- credential_access/host/cmd_dumping_ntds_dit_file_ntdsutil
- defense_evasion/host/empire_wmic_add_user_backdoor
- credential_access/host/rdp_interactive_taskmanager_lsass_dump

Event IDs: Sysmon 1, 3, 11, 22, 24; PowerShell 4104; Security 4624, 4634, 5140, 5145, 4728, 6416.

## Upstream licence, verbatim (OTRF/Security-Datasets, LICENSE)

    MIT License
    
    Copyright (c) 2021 Open Threat Research Forge
    
    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:
    
    The above copyright notice and this permission notice shall be included in all
    copies or substantial portions of the Software.
    
    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
    SOFTWARE.

## Hand-written samples

Every other file here is written for this project to the documented layout of its product, because no public recording of these formats exists in a form
that can be shipped: `uam.jsonl`, `uam.cef` (Teramind-style, field names best-effort), `sysmon_pc_fin.jsonl`, `sysmon_events.xml`, `powershell_pc_fin.jsonl`,
`security_extra.jsonl`, `printservice.jsonl`, `mail_trace.csv`, `mail_audit.jsonl`, `proxy_access.log`, `dlp_events.jsonl`, `pacs_badge.csv`, and the
`cert/` CSVs. The `cert/` files follow the column layout of the CERT Insider Threat Test Dataset r4.2 (logon, device, email, file, http) and hold six
invented rows; they are not rows of the published dataset. The people, hosts and addresses in them are made up. The `org/` and `org_cert/` folders are
invented HR, tasking and inventory files for the same people. The CERT r4.2 archive is published on the Carnegie Mellon KiltHub repository; its licence terms were not confirmed, so no row of it is copied here, and real CERT data is left to a later part.
