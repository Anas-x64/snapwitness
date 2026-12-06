# Artifacts

Every artifact has a stable `id`. The same `id` means the same kind of
evidence on Windows and on Linux, even when the command behind it differs.
This is what lets an analyst compare two collections side by side.

Artifacts are collected in **order of volatility**: what disappears first
(processes, network state) is collected first; what persists on disk (logs,
configuration) comes last.

Status of each artifact: **planned** until a collector implements it, then
the platforms where it is implemented.

## context

| id | Why it matters | Windows source | Linux source | Status |
|---|---|---|---|---|
| `system_time` | Anchors the timeline; detects clock skew | `Get-Date`, `[TimeZoneInfo]::Local` | `date`, `timedatectl` (no `daylight_saving` field: the offset and timezone already give it) | windows, linux |
| `os_info` | OS version decides which artifacts exist | `Get-CimInstance Win32_OperatingSystem` | `uname -a`, `/etc/os-release` | planned |
| `uptime` | A recent reboot may have wiped volatile evidence | `LastBootUpTime` | `/proc/uptime` | planned |

## volatile

| id | Why it matters | Windows source | Linux source | Status |
|---|---|---|---|---|
| `process_list` | Malware running now; parent/child anomalies | `Win32_Process` (command line, parent PID, path); owner via `Get-Process -IncludeUserName`, admin only | `/proc/<pid>/stat`, `comm`, `cmdline`, `status`, `exe` | windows, linux |
| `process_executables` | Hash, size and signature of each running binary; on Linux, binaries deleted from disk or run from `memfd:` (fileless execution) | `Get-FileHash`, `Get-AuthenticodeSignature` on process paths | `sha256sum`, `stat -L` on `/proc/<pid>/exe` | windows, linux |
| `network_connections` | Command-and-control and lateral movement | `Get-NetTCPConnection`, `Get-NetUDPEndpoint` | `ss -tuanp` | windows, linux |
| `network_addresses` | Interfaces, IP and MAC addresses | `Get-NetIPAddress`, `Get-NetAdapter` | `ip -o link show`, `ip -o addr show` | windows, linux |
| `network_routes` | Unexpected routes or gateways | `Get-NetRoute` | `ip route show table all` (IPv4 and IPv6) | windows, linux |
| `network_neighbors` | Hosts recently reached on the local network (ARP/NDP cache) | `Get-NetNeighbor` | `ip neigh show` | windows, linux |
| `dns_cache` | Recently resolved domains | `Get-DnsClientCache` | not standard (skipped) | windows, linux |
| `logged_on_sessions` | Who is logged on, with which logon type | `Win32_LogonSession` + `Win32_Account` | `loginctl`, or `who` without systemd-logind | windows, linux |

Notes on Windows:

- Without admin rights, `executable_path`, `command_line` and `owner` are
  empty for other users' processes, so `process_executables` only covers
  the operator's own processes.
- Store (MSIX/AppX) apps often report `NotSigned`: they are signed at the
  package level, not with an Authenticode signature on each file. Not an
  indicator of compromise on its own.
- `HashMismatch` means the file changed after it was signed. Worth a look.
- Recent Windows builds need admin rights to read the DNS cache, and return
  an empty cache instead of an error. snapwitness reports `dns_cache` as an
  error in that case rather than an empty list.
- `logged_on_sessions` does not show where a remote session comes from.
  The source address of a logon is in the Security log (event 4624).

Notes on Linux:

- Without root, `executable_path` is empty for other users' processes, and
  `ss` shows no process for their sockets.
- `process_executables` hashes each binary through `/proc/<pid>/exe`, so it
  also works for binaries deleted from disk. `deleted` and `in_memory`
  (`/memfd:`, fileless execution) flag them. There are no signatures on
  Linux, so these replace `signature_status` and `signer`.
- `state` is the one `ss` prints (`ESTAB`, `LISTEN`, `UNCONN`...), and
  `created_utc` is always null: Linux does not record when a socket opened.
- `network_routes` adds `type` (`unicast`, `local`, `broadcast`...) and
  `table`, so the kernel's local routes are not mistaken for real ones.
- `logged_on_sessions` comes from systemd-logind when available and, unlike
  Windows, includes `remote_host`. `service` is the PAM service (`sshd`,
  `gdm-password`...). The `who` fallback has no session id or type.

## persistence

| id | Why it matters | Windows source | Linux source | Status |
|---|---|---|---|---|
| `services` | Malicious services survive reboots | `Win32_Service`, plus `ServiceDll` for services hosted by svchost | `systemctl list-unit-files`, `list-units`, `show` | windows, linux |
| `scheduled_tasks` | Scheduled re-execution | `Get-ScheduledTask` | crontabs, `/etc/cron.*` scripts, systemd timers, `at` spool | windows, linux |
| `autostart_entries` | Run at logon | Run/RunOnce keys, Winlogon `Shell`/`Userinit`, Startup folders | shell startup files (`/etc/profile.d`, `~/.bashrc`...), XDG autostart, `/etc/rc.local` | windows, linux |
| `preload_hooks` | Library injection into every process | `AppInit_DLLs`, `LoadAppInit_DLLs` | `/etc/ld.so.preload`, `LD_PRELOAD` in `/etc/environment` | windows, linux |

Notes on Windows:

- Registry values are kept as stored, with `%VARIABLES%` not expanded.
- `autostart_entries` only covers the `HKCU` hive of the user running the
  collector. Other users' Run keys are in their `NTUSER.DAT`, not loaded.
- Without admin rights, some service registry keys and some scheduled
  tasks cannot be read. Unreadable items are listed in `collection.log`
  and the artifact is marked as partial.

Notes on Linux:

- `services` needs systemd; on other init systems it is reported as an
  error. `unit_file` and `drop_ins` show where the service is defined:
  an `override.conf` can replace `ExecStart`. An empty `account` means
  root.
- `scheduled_tasks` has a `source` field (`crontab`, `cron_script`,
  `at_job`, `systemd_timer`). Users' crontabs and `at` jobs can only be
  read as root.
- `autostart_entries` includes the `content` of each file up to 64 KB,
  since a malicious line is usually appended to an existing file.

## accounts

| id | Why it matters | Windows source | Linux source | Status |
|---|---|---|---|---|
| `local_users` | Accounts created by an attacker | `Get-LocalUser` | `/etc/passwd`, `/etc/shadow` | windows, linux |
| `privileged_members` | Who holds admin or remote access rights | `Get-LocalGroupMember` on Administrators, Remote Desktop Users, Remote Management Users (by SID) | `root`, `sudo`, `wheel`, `admin`, `docker`, `lxd` groups; `/etc/sudoers*` | windows, linux |
| `ssh_authorized_keys` | Backdoor access by key | `<profile>\.ssh\authorized_keys`, `administrators_authorized_keys` | `~/.ssh/authorized_keys`, `authorized_keys2` | windows, linux |

Notes on Linux:

- `password_state` is `set`, `locked` or `empty` (no password needed), and
  is null without root, like `password_last_set_utc`: both come from
  `/etc/shadow`. Look for a second account with `uid` 0.
- `docker` and `lxd` are listed because their members can get a root
  shell through a container.
- `sudoers_rule` entries need root. Their `rule` is the line as written,
  aliases are not expanded.
- Only the default `authorized_keys` files are read: a custom
  `AuthorizedKeysFile` in `sshd_config` is not followed.

## history

| id | Why it matters | Windows source | Linux source | Status |
|---|---|---|---|---|
| `shell_history` | What was typed | PSReadLine `*_history.txt` per user profile | bash, zsh, sh, fish, Python, MySQL, PostgreSQL history files per user | windows, linux |

Notes on Windows:

- Groups are looked up by their built-in SID, because group names are
  translated on non-English Windows.
- Without admin rights, other users' profiles cannot be read, so their
  SSH keys and PowerShell history are missing. Folders that are denied
  are listed in `collection.log`; folders hidden deeper in a profile may
  simply look absent.
- PSReadLine does not save commands that look like they contain secrets
  (e.g. `password`, `token`), and keeps no timestamps.

Notes on Linux:

- `timestamp_utc` is filled for bash when `HISTTIMEFORMAT` was set, and for
  zsh with `EXTENDED_HISTORY`. Other files have no timestamps.
- bash writes its history when the shell exits: commands of sessions still
  open are not in the file yet.

## logs

| id | Why it matters | Windows source | Linux source | Status |
|---|---|---|---|---|
| `auth_logs` | Logons, privilege use | `Security` exported as `.evtx` (`wevtutil epl`), admin only | `auth.log*` / `secure*`, `wtmp`, `btmp`, `lastlog` as `.tar.gz` | windows, linux |
| `system_logs` | Service installs, crashes | `System` exported as `.evtx` | `syslog*` / `messages*`, `kern.log*`, raw journal files as `.tar.gz` | windows, linux |
| `sysmon_logs` | Process, network and file telemetry | `Microsoft-Windows-Sysmon/Operational` as `.evtx`; skipped if Sysmon is not installed | skipped: Sysmon for Linux writes to syslog | windows, linux |
| `powershell_logs` | Script block logging | `Microsoft-Windows-PowerShell/Operational` as `.evtx` | skipped: `pwsh` writes to syslog | windows, linux |

Event logs are exported as raw `.evtx` files rather than parsed: they keep
every field of every event and open in the usual tools (Event Viewer,
EvtxECmd, Chainsaw, Hayabusa...). They can be large: tens of megabytes each.

On Linux, log files are archived as they are with `tar`, keeping their
dates and owners. Read `wtmp` and `btmp` with `last -f` and `lastb -f`,
and the journal with `journalctl --directory=<folder>`. The journal can be
large: up to several gigabytes on a busy host. Debian 12 and later have no
`auth.log` by default: their logons are only in the journal, in
`system_logs`. Without root, `btmp` and most logs cannot be read and are
listed in `collection.log`.

## files

| id | Why it matters | Windows source | Linux source | Status |
|---|---|---|---|---|
| `staging_dirs_listing` | Common drop locations for tools | Each profile's `AppData\Local\Temp`, `C:\Windows\Temp`, `C:\Users\Public`; 2 levels deep; SHA-256 of runnable files up to 50 MB | `/tmp`, `/var/tmp`, `/dev/shm`; 3 levels deep; SHA-256 of executable files, scripts and libraries up to 50 MB | windows, linux |
