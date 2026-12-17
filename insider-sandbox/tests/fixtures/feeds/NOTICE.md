# Fixture sources

`otrf_windows.jsonl`: unmodified records (a few per event ID) taken from OTRF Security Datasets (https://github.com/OTRF/Security-Datasets, MIT licence), atomic/windows datasets:

- defense_evasion/host/cmd_bitsadmin_download_psh_script
- discovery/host/cmd_seatbelt_group_user
- lateral_movement/host/covenant_copy_smb_CreateRequest
- credential_access/host/cmd_dumping_ntds_dit_file_ntdsutil
- defense_evasion/host/empire_wmic_add_user_backdoor
- credential_access/host/rdp_interactive_taskmanager_lsass_dump

Event IDs: Sysmon 1, 3, 11, 22, 24; PowerShell 4104; Security 4624, 4634, 5140, 5145, 4728, 6416.
