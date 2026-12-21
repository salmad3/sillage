# Sillage for Windows

Extract the whole ZIP to a folder you control and open **Sillage.exe**. Keep the files together. Choose the x64 build for an Intel or AMD PC and ARM64 for Windows on Arm. Each build includes Python. The window uses .NET Framework 4.8 or later and the [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/).

## First reading

Sillage starts with the apps and connections it can see. Rates follow on the next sample, normally three seconds later. Select an app to see its peers. Open **Connections** to inspect a process, local port, remote address and observed transfer.

Windows can restrict TCP counters and UDP tracing. Check the coverage notices first. To enable restricted counters, verify the build and choose **Run as administrator** under the same account. Sillage never requests elevation. If you enter a different administrator’s credentials, the workbench uses that account’s history and browser registrations.

- A dash means the counter was unavailable. A zero rate means the measured interval was idle. An asterisk marks an app with partial readings.
- For established TCP connections, the inspector shows smoothed round-trip time and observed retransmitted bytes. A local peer can register 0 ms. Retransmissions already count toward uploads.
- UDP rows group datagrams by process and endpoint pair. An idle peer can disappear between bursts. A new row need not mean a new handshake.
- Network totals come from physical adapters. Per-app totals can include loopback, VPN layers and retransmissions. Short transfers, protected processes and activity before the first reading can be missing.

## Packet Lab

Choose **Packet Lab → Try synthetic sample** to see the DNS answer and the HTTP request that followed it. **Open capture** reads one uncompressed PCAP or PCAPNG file from a local fixed drive. The limits are 50 MiB and 250,000 packets. The included reader runs in an isolated Windows process and needs no packet driver. It reads TCP and UDP conversations, ICMP echo exchanges, DNS, HTTP/1 and visible TLS hello fields. Missing handshakes, fragments or gaps can leave the protocol tables incomplete. App names require process records in the file. Capture results stay out of history.

## Browser activity

In **Settings → Request sources**, choose **Set up**. The workbench registers a helper for the current account and opens the standard extension folder. In your browser’s Extensions page, turn on **Developer mode**, choose **Load unpacked** and select that folder. Grant access to the sites you want to inspect. Open a public page and check **Link** in the popup.

For per-tab downloads, load **Sillage Precision** from this package in place of the standard extension. The two builds share an ID. Precision needs debugger permission. Start it only on the tabs you want to measure. In **Site traffic → Measured**, select the site and match the tab and profile labels to the popup. The HTTP/3 figure is the portion of completed download bytes the browser reported over QUIC. Uploads and shared connection costs stay outside the tab totals.

## Local data

**Ctrl Shift P** pauses monitoring. **Ctrl Shift F** freezes the display while collection continues. Close the window to stop. The database at `%LOCALAPPDATA%\Sillage\history.sqlite` contains sensitive metadata. Choose an hour, a day or seven days of retention in Settings. **Clear history** also pauses sampling.

To uninstall, turn off request sources, remove the extension from each browser and close Sillage. You can then remove the application folder. Removing `%LOCALAPPDATA%\Sillage` deletes the local history and helper files. Display preferences live under `HKEY_CURRENT_USER\Software\Sillage\Workbench`.

[User guide](https://github.com/salmad3/sillage/blob/main/docs/guide.md) · [Build and test](https://github.com/salmad3/sillage/blob/main/docs/development.md#windows)
