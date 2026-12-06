# snapwitness

Live-response evidence collection for Windows and Linux, with a single
verifiable output format.

> **Status: early development.** Both collectors cover every artifact in
> the list. The Windows collector has been tested as Administrator; the
> Linux collector has not been run on a real Linux host yet. See
> [`docs/ARTIFACTS.md`](docs/ARTIFACTS.md) for details.

## Usage

### Windows

Run from an elevated PowerShell prompt for a full collection:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\windows\Invoke-SnapWitness.ps1 -OutputPath E:\cases
```

### Linux

Run as root for a full collection. Needs Bash 4.2 or later, the usual GNU
tools (`date`, `find`, `sha256sum`, `stat`, `tar`) and `iproute2` (`ip`,
`ss`); `services` and timers need systemd:

```sh
sudo ./linux/snapwitness.sh -o /mnt/usb/cases
```

On both platforms, without admin or root rights the collection runs in
degraded mode and reports what it could not collect. The script prints the
path of the collection folder when it finishes.

## Why

During an incident, the first evidence to disappear is the volatile state of
a machine: running processes, network connections, logged-on users.
snapwitness captures that state, then persistence mechanisms, accounts and
logs, in order of volatility.

It follows a few rules:

- **Read-only.** It never modifies, kills or cleans anything on the host.
- **Nothing to install.** PowerShell 5.1 on Windows, Bash and standard tools
  on Linux.
- **Verifiable.** Every output file is hashed (SHA-256) and listed in a
  manifest with the exact command that produced it.
- **One format for both platforms.** The same artifact id means the same kind
  of evidence on Windows and Linux.
- **Timestamps in UTC.**

## Output

```
<hostname>_<YYYYMMDDTHHMMSSZ>/
├── manifest.json      # what was collected, how, and the SHA-256 of each file
├── manifest.sha256    # hash of manifest.json
├── collection.log     # timestamped log of every step
├── context/
├── volatile/
├── persistence/
├── accounts/
├── history/
├── logs/
└── files/
```

The manifest format is defined in
[`schema/manifest.schema.json`](schema/manifest.schema.json). The list of
artifacts and the reason for each one is in
[`docs/ARTIFACTS.md`](docs/ARTIFACTS.md).

## Limitations

snapwitness trusts the operating system it runs on. A rootkit can hide
evidence from it. Memory and full disk images are out of scope. See
[`THREAT_MODEL.md`](THREAT_MODEL.md).

## AI assistance

This project is developed with the help of an AI assistant (Claude). Every
change is reviewed, tested and understood by the author before it is
committed.

## License

MIT. See [`LICENSE`](LICENSE).
