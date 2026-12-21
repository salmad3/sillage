# Sillage for Windows development

This archive contains the shared analysis engine, the packed dashboard and the Windows TCP adapter. It has no desktop launcher, background service or browser registration.

Extract the archive into an empty directory. In PowerShell, run the checks from that directory with a native x64 or ARM64 build of Python 3.12 or later.

```powershell
python -X utf8 -IB tests/test_windows_tcp.py
```

The checks open a temporary database, load the bundled routing index and verify the dashboard. They open IPv4 and IPv6 connections on loopback and use IP Helper to confirm that the test process owns both ends. They save no socket data. The adapter reports endpoints, connection state and process IDs. Traffic rates require a separate source of byte counts.

The project license is in `LICENSE`. The dashboard embeds the Instrument Sans and Lucide notices. The local routing index uses [IPtoASN](https://iptoasn.com/) data under [PDDL 1.0](https://opendatacommons.org/licenses/pddl/1-0/).
