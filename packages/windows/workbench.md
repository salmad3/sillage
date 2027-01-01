# Sillage 1.0.0 Beta 4 for Windows

Extract the whole ZIP to a folder you control and open **Sillage.exe**. Keep the files together. Choose the x64 build for an Intel or AMD PC and ARM64 for Windows 11 on Arm. Each build includes Python. The window uses .NET Framework 4.8 or later and the [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/).

To upgrade from an earlier beta or Sillage 2.x, wait for **Graph only** to clear, then quit Sillage. If you may need to switch back, [back up the data folder](https://github.com/salmad3/sillage/blob/v1.0.0-beta.4/docs/compatibility.md#beta-upgrades) while the app is closed.

Extract Beta 4 into a new folder. If you use the full Packet Lab, run **Set up Packet Lab.cmd** there before opening Sillage. Open the app under the same account to keep your history. The first launch can take longer while Sillage reorganizes older records.

If you use Site Inspector, choose **Settings → Request sources → Set up again** and reload the extension. Keep any folder your browser still uses for Precision. Before removing the old folder, update any `PATH` entry and the Python and adapter paths in your MCP clients.

## First reading

Sillage starts with the apps and connections it can see. Rates follow on the next sample, normally three seconds later. Select an app to see its peers. Open **Connections** to inspect a process, local port, remote address and observed transfer.

Windows can restrict TCP counters and UDP tracing. Check the coverage notices first. To enable restricted counters, verify the build and choose **Run as administrator** under the same account. Sillage never requests elevation. If you enter a different administrator’s credentials, the workbench uses that account’s history and browser registrations.

- A dash means the counter was unavailable. A zero rate means the measured interval was idle. An asterisk marks an app with partial readings.
- Upload counts bytes this computer sent, even on a TCP connection it accepted. A large upload alone cannot tell you which side opened the connection.
- For established TCP connections, the inspector shows smoothed round-trip time and observed retransmitted bytes. A local peer can register 0 ms. Retransmissions already count toward uploads.
- UDP rows group datagrams by process and endpoint pair. An idle peer can disappear between bursts. A new row need not mean a new handshake.
- Network totals come from physical adapters. Per-app totals can include loopback, VPN layers and retransmissions. Protected processes and activity before the first reading can be missing.
- With administrator access, a connection that opens and closes between samples appears as **Closed** with its total transfer. Without it, short transfers can be missing. **Settings → Visibility limits** shows which applies.

## Investigate a spike or alert

Pin a point in **Site traffic** and choose **Investigate** to compare earlier peaks. In **Review**, select an alert and choose **Open evidence** beside the assessment. Select a finding to open the process, destination or browser records behind it.

For an explanation of an individual alert, [set up local AI](https://github.com/salmad3/sillage/blob/v1.0.0-beta.4/docs/guide.md#use-the-local-investigator) and choose **Run local AI**. Ollama and Qwen3 8B are optional and installed separately. You can follow the original findings without either.

## Record a command

Open PowerShell as administrator in this folder. The command you record also runs as administrator. This example requests the headers of a public page.

```powershell
.\sillage.com run -- curl.exe -I https://example.com/
```

Open **Runs** to compare it with earlier runs of the same command. Arguments and the working folder are never saved. UDP traffic, including HTTP/3, is not recorded. The [user guide](https://github.com/salmad3/sillage/blob/v1.0.0-beta.4/docs/guide.md#record-a-command) covers names, scripts, traces and agent access.

## Packet Lab

For full analysis, quit Sillage and run **Set up Packet Lab.cmd** beside **Sillage.exe** as your regular user. Reopen Sillage and choose **Packet Lab → Try synthetic sample**. Look for **Wireshark and Zeek** beside the packet count. Follow the DNS answer for `hello.example` to the HTTP request that came next.

The ZIP includes Zeek 9.0.2. Setup downloads Wireshark 5.0.1 and the 7-Zip extraction tools, verifies their SHA-256 digests and extracts the offline tools into `Packet Lab\Wireshark`. The extractors are temporary. No packet driver, service or administrator access is needed. Zeek for Windows is experimental. On ARM64, Wireshark runs natively and Zeek uses Windows 11’s x64 emulation.

**Open capture** reads one uncompressed PCAP or PCAPNG file from a local fixed drive, up to 50 MiB and 250,000 packets. The analyzers run in isolation. Sillage removes its temporary copy and logs after the import. App names require process records in the file. Results stay out of history.

**Built-in reader** works without a download. It can show connection totals and visible DNS, HTTP/1 and TLS details. It skips fragments and examines the first 16 KiB in each TCP direction starting at the handshake.

If setup fails, check that the extracted folder is writable and that you can reach GitHub and wireshark.org. Setup leaves an existing Wireshark folder alone. For a changed or incomplete installation, extract a fresh copy of the ZIP to a new folder and run setup there. A failed full analysis reports the error without retrying in the built-in reader.

## Browser activity

In **Settings → Request sources**, choose **Set up**. The workbench registers a helper for the current account and opens the standard extension folder. In your browser’s Extensions page, turn on **Developer mode**, choose **Load unpacked** and select that folder. Grant access to the sites you want to inspect. Open a public page and check **Link** in the popup.

For per-tab downloads, load **Sillage Precision** from this package in place of the standard extension. The two builds share an ID. Precision needs debugger permission. Start it only on the tabs you want to measure. In **Site traffic → Measured**, select the site and match the tab and profile labels to the popup. The HTTP/3 figure is the portion of completed download bytes the browser reported over QUIC. Uploads and shared connection costs stay outside the tab totals.

## Local data

**Ctrl Shift P** pauses monitoring. **Ctrl Shift F** freezes the display while collection continues. The first time you close the window, choose whether Sillage keeps recording in the notification area. If it does, right-click its icon and choose **Quit Sillage** to stop.

Sillage stores `history.sqlite` and its recovery journal, `history.pending.sqlite`, in `%LOCALAPPDATA%\Sillage`. Both can contain process names and network addresses. When you reopen Sillage, it restores pending readings saved in the recovery journal. **Pause** discards pending readings.

Choose an hour, a day or seven days of retention in Settings. With seven days, a [smaller daily record](https://github.com/salmad3/sillage/blob/v1.0.0-beta.4/docs/guide.md#what-the-daily-record-holds) for Changes stays for 90 days. **Clear history** removes both pending and saved readings and pauses sampling.

To uninstall, turn off request sources, remove the extension from each browser and quit Sillage. You can then remove the application folder. Removing `%LOCALAPPDATA%\Sillage` deletes the local history and helper files. Display preferences live under `HKEY_CURRENT_USER\Software\Sillage\Workbench`.

## Packet Lab sources

The full package includes [Zeek 9.0.2](https://github.com/zeek/zeek/releases/tag/v9.0.2) and [ZeroMQ 4.3.5](https://github.com/zeromq/libzmq/tree/v4.3.5). The [build script](https://github.com/salmad3/sillage/blob/v1.0.0-beta.4/scripts/zeek.ps1) records the source hashes and the change to Zeek’s internal notification pipe. See `Packet Lab\Zeek` and `Packet Lab\Notices` for the third-party notices.

[User guide](https://github.com/salmad3/sillage/blob/v1.0.0-beta.4/docs/guide.md) · [Build and test](https://github.com/salmad3/sillage/blob/v1.0.0-beta.4/docs/development.md#windows)
