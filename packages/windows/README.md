# Sillage TCP monitor

Run the monitor on Windows x64 or ARM64 with Python 3.12 or later. The window uses the Tcl/Tk component of Python. The terminal view needs only the standard library.

Extract `sillage-windows.zip` to a folder you trust. In that folder, open PowerShell and run

```powershell
python -X utf8 -IB sillage.py
```

If you see **Admin required**, Windows has withheld the byte counters. Close the monitor and reopen PowerShell as administrator if you want to enable them. Verify the source before running it with elevated rights. Sillage never elevates itself.

## Follow a transfer

Select an app to see its TCP connections, the process that owns each one and its upload and download rates. Switch to **Processes** to follow a single process. Use **Ctrl+F** to search by executable name or PID.

The app view groups processes that run from the same executable path. Two executables with the same filename in different folders stay separate. The monitor keeps the executable name and a temporary identifier in memory. It omits full paths from the display and output.

The first reading establishes a baseline. A dash means there is no measurement. **0 B/s** means two valid readings showed no change. **Measured / established** shows how many established connections contributed to the rates. When coverage is partial, the totals include only those connections. Listeners have no transfer rates.

**Pause** stops polling. **Resume** starts a new baseline. Closing the window ends the session. Sillage keeps no history file and starts no service. Windows can keep data counters enabled until the connection closes, so a second reader can continue using them.

## Take a bounded sample

To read ten samples of one process at one-second intervals, substitute its PID below. Repeat `--pid` for additional processes. A PID filter follows the number, so check the creation time if the operating system reuses that number.

```powershell
python -X utf8 -IB sillage.py --json --pid 4560 --interval 1 --samples 10
```

Each line has schema `sillage.tcp/v1`. The `applications` array contains app totals and PIDs. The `processes` array lists individual processes and their connections. Match an app’s `id` to a process’s `image_id` within one run. An unknown owner has no verified identifier.

The `rx` and `tx` values are TCP data bytes received and sent during the interval. Divide each by `elapsed` in seconds for the displayed rates. Missing values are `null`. Process and socket `created` values are decimal strings of Windows FILETIME ticks. Output includes process names and IP addresses. Treat any redirected output as private.

For each established connection, `rtt` gives the smoothed round-trip time in milliseconds. A reading of zero can occur on a local connection. The `retrans` field counts bytes retransmitted during the interval. App and process totals include only sockets with two comparable readings. These bytes already count toward `tx`. A missing reading, counter reset or wrap leaves the affected interval unknown.

## What the numbers cover

Windows TCP data counters exclude TCP headers and include retransmitted data. They can include encrypted protocol overhead. Connections that open and close between polls and transfers before the first reading or after the last one can go unmeasured. UDP, including HTTP/3 over QUIC, is outside this view.

Traffic belongs to the process that owns the socket. A proxy or browser helper may own it on behalf of another application or tab. Both ends of a local transfer appear under their respective owners. Adding those rows together counts the same transfer twice.
