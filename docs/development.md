# Developing Sillage

## Platform support

| Target | What you can run | Requirements |
| --- | --- | --- |
| [Desktop workbench](#desktop-build) | Live monitoring, local history and optional [browser](guide.md#set-up-site-inspector) and [packet tools](#packet-lab) | macOS 13 or later with Xcode Command Line Tools |
| [Windows workbench](#windows) | Live TCP and UDP monitoring, history, Site Inspector, Precision and [Packet Lab](#packet-lab) | Windows x64 or ARM64, .NET Framework 4.8 or later and WebView2 |
| [TCP monitor](#standalone-tcp-monitor) | Live app and process rates, connection ownership and JSON output | Windows x64 or ARM64 with Python 3.12 or later. The window also uses Tcl/Tk |
| [Development archive](../packages/windows/development.md) | Offline analysis and TCP ownership checks | Windows x64 or ARM64 with Python 3.12 or later |

### Desktop build

```sh
git clone https://github.com/salmad3/sillage.git
cd sillage
make build
open release/Sillage.app
```

The build compiles the [Swift host](../scope/Sillage.swift) for the local architecture, stages its resources and verifies the ad hoc signature. Opening the app starts monitoring. Press **⇧⌘P** to pause or **⌘Q** to quit. Closing the window can [leave it recording](guide.md#close-the-window). The database stays at `~/Library/Application Support/MacScope/history.sqlite` so an upgrade can reopen existing history.

The engine uses the Python standard library. The app looks for `/opt/homebrew/bin/python3` and falls back to `/usr/bin/python3`. The native messaging helper uses the system interpreter. A regular build uses the bundled [dashboard](../scope/index.html). To change the interface, edit [web](../web/), then run `make deps`, `make pack` and `make build`. Commit the regenerated page with its source.

Open [the workbench primitives](design.html) locally to try the selection, focus and approval states with synthetic data. The reference and dashboard share [the same styles](../web/primitives.css).

The [Mac release script](../scripts/macos.py) builds a universal executable for Apple silicon and Intel. It signs the combined app, packages Precision beside it and verifies both architectures after extraction. Run `make macos-release` for the same ZIP format as the public download. If verification reports incorrect executable permissions, check your shell’s file creation mask. The release build expects `022`.

### Windows

For a packaged build, [download the Windows ZIP](../README.md#install) for your processor. The [Windows guide](../packages/windows/workbench.md) covers permissions and setup. If you use a development artifact from [GitHub Actions](https://github.com/salmad3/sillage/actions/workflows/ci.yml), extract the inner ZIP too.

To build locally, use a native 64-bit Python 3.12 or later, the .NET 10 SDK and the .NET Framework 4.8 targeting pack on Windows. The [build script](../scripts/windows.py) checks the SHA-256 digests of the WebView2 SDK and the matching embedded Python archive. It compiles the desktop and the browser helper, then packages both extensions in separate directories.

```powershell
python -X utf8 -IB scripts/windows.py release
Expand-Archive release/sillage-workbench-windows.zip release/workbench
Start-Process release/workbench/Sillage.exe
```

The [Windows desktop](../packages/windows/Workbench.cs) loads the same packed page as the Swift host. It permits one local document, blocks external navigation and passes JSON through inherited pipes. The [engine process](../scope/windows_workbench.py) waits for the dashboard’s first read before starting the collector. A byte-range lock permits one writer to `%LOCALAPPDATA%\Sillage\history.sqlite`. Pausing stops the trace and browser receiver. Resuming starts a new baseline.

The [collector](../scope/platforms/windows/collector.py) combines TCP counters with [UDP events](../scope/platforms/windows/udp_etw.py) from Microsoft-Windows-Kernel-Network. The [UDP reader](../scope/platforms/windows/udp.py) uses the event payload’s owner PID, validates its creation time against the event and groups payload bytes by local and remote endpoint. Lost events or a full table invalidate the interval. Batching can shift bytes across sample boundaries. Windows exposes active peers here. It cannot supply idle UDP bindings, a QUIC stream ID or a tab from these events.

The [close events](../scope/platforms/windows/tcp_events.py) cover TCP connections that polling misses. A second [private trace](../scope/platforms/windows/tcp_etw.py) requests completed connections and closing summaries from Microsoft-Windows-TCPIP, along with process starts from Microsoft-Windows-Kernel-Process. ETW filters them by event ID, so data transfer adds no events. A process start supplies the image path of a command that exits before its events arrive. The summary holds the connection’s data byte totals. Sillage credits the difference from the bytes it already counted. It skips connections opened before the baseline. For one that lasted over a minute it keeps the polled total, because its earliest bytes would otherwise appear long after they were sent. Lost events discard the interval and every open owner. Both traces need administrator rights.

For an established TCP socket the [EStats reader](../scope/platforms/windows/estats.py) requests data and [path statistics](https://learn.microsoft.com/en-us/windows/win32/api/tcpestats/ns-tcpestats-tcp_estats_path_rod_v0) separately. A path read can fail while byte counts remain available. The monitor checks the endpoint pair, socket creation time and process identity on both sides of the read. It accepts `SmoothedRtt` only after an RTT observation. A missing baseline, re-enabled counter or decrease in the 32-bit `BytesRetrans` counter breaks the interval. The next good pair starts measuring again.

Windows history originally used zero for an unavailable RTT. The first upgrade converts those placeholders to SQL NULL. Later readings preserve measured zeros.

### Standalone TCP monitor

Run the [TCP monitor](../packages/windows/README.md) from the repository root in PowerShell. The first command opens the viewer. The second prints ten samples to the terminal.

```powershell
python -X utf8 -IB scope/windows_live.py
python -X utf8 -IB scope/windows_live.py --json --samples 10
```

The monitor uses [Windows IP Helper](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable) to identify TCP sockets and their owners. [Enabling TCP data counters](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-setpertcpconnectionestats) can require administrator rights. An inaccessible counter leaves a gap. The monitor never requests elevation or resets another reader’s counters.

The [sampler](../scope/platforms/windows/monitor.py) checks each endpoint pair before and after reading the counters. Both snapshots must agree on the owner PID, process creation time and socket creation time. If two sockets have the same endpoint pair, neither gets the bytes. Each process total sums the measured connections before the viewer rounds the rate.

The [process lookup](../scope/platforms/windows/process.py) uses the executable path to group processes. It returns a basename and a keyed identifier that changes each time the program starts. Two programs called `client.exe` in different directories remain separate. The full path stays out of the samples and JSON output.

[DataBytesIn and DataBytesOut](https://learn.microsoft.com/en-us/windows/win32/api/tcpestats/ns-tcpestats-tcp_estats_data_rod_v0) count TCP data, including retransmissions. Polling can miss short connections. This standalone viewer excludes UDP and QUIC. It keeps no history and has no browser integration.

To build the live package and run the tests, use

```powershell
python -X utf8 -IB scripts/bundle.py windows release
python -X utf8 -IB scripts/qa.py portable
python -X utf8 -IB tests/test_windows_live.py
```

The [integration test](../tests/test_windows_live.py) requires Node.js, Tcl/Tk and permission to enable TCP counters. It holds three connections to one loopback port, two from a Python process and one from Node. The listener runs in a second Python process. The test compares exact upload and download counts for each connection, process and executable over two transfers and an idle interval. The test also renders those counts in a hidden window and switches between applications and individual processes. The [Windows jobs](../.github/workflows/ci.yml) repeat the test over IPv4 and IPv6 against the extracted package on x64 and ARM64.

For offline engine work, build the [development archive](../packages/windows/development.md) with `python -X utf8 -IB scripts/bundle.py windows-dev release`. Both packages use the same architecture-independent Python sources for socket ownership.

## Runtime and packaging

The [engine](../scope/engine.py) owns the history schema, retention rules and traffic reports. The [macOS](../scope/platforms/macos.py) and [Windows](../scope/platforms/windows/host.py) adapters supply storage, session locking, sampling and process inspection. Their browser receivers use a [Unix socket](../scope/platforms/macos_browser.py) and a [local named pipe](../scope/platforms/windows/native.py), respectively. [Browser history](../scope/browserlink.py) validates observations and matches them to transfers independently of the receiver.

Tests select [replay](../scope/platforms/replay.py) explicitly. Synthetic observations go through the same analysis, with a separate `replay.sqlite` and no browser listener. On an unsupported system the live entry point stops before opening a database.

The [packager](../scripts/bundle.py) lists shared files once and adds only the files for the requested target. The desktop app includes the standard [Site Inspector files](../scope/components.py). The standalone monitor contains the live TCP modules and viewer. The development archive includes the shared engine and replay. The Mac build produces Precision separately. The Windows workbench ZIP keeps Precision beside the standard extension. Only the selected build runs in a browser profile.

## Desktop releases

[`VERSION`](../VERSION) holds the release number. For example, `1.0.0-beta.4` appears as **Sillage 1.0.0 Beta 4** in both title bars. Increment the last number for each beta.

Set `VERSION` to `1.0.0` on the unpublished candidate before building it. Tag that commit only after it meets the [first stable release criteria](compatibility.md#first-stable-release). If the candidate changes, repeat verification on the new commit.

For each later 1.x release, run the saved compatibility examples and test upgrades from 1.0.0 and the previous stable release. Add examples for new interfaces and choose the [version increment](compatibility.md#version-numbers) before packaging.

The Mac bundle and Windows file versions use the numeric part. Increment the Mac build number in [build.sh](../scripts/build.sh) for each distribution.

The Windows workbench packages [its guide](../packages/windows/workbench.md) as `README.md`. Update it alongside the [download links](../README.md#install) and [checksums](guide.md#verify-a-download) before building a release. Use the three desktop ZIPs from a single successful [Actions run](../.github/workflows/ci.yml) and tag the exact commit it tested. Publish the inner ZIPs under their versioned filenames and calculate `SHA256SUMS` over those files. For a beta, include the suffix in the tag and filenames and mark the GitHub release as a prerelease.

The standard build uses an ad hoc signature on macOS and leaves the Windows launchers unsigned. For Developer ID notarization or Authenticode, follow [Signing the desktop builds](signing.md) and use the verified output of that workflow.

## Build and test

Use one Conventional Commit subject per commit and leave the body empty. Put any rationale and test results in the pull request.

On macOS, install Node.js 20 or later for the browser tests. Run these commands in a clean checkout to check the core components without enabling monitoring.

```sh
make test
make deps
make check-pack
./qa/node_modules/.bin/playwright-core install chromium
make test-companion test-traffic
make figures
```

To use an existing Chrome installation for the interface tests and screenshots, skip the Chromium install command and set the same executable path as CI before running the tests.

```sh
export MACSCOPE_CHROMIUM="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
```

| Target | What it checks |
| --- | --- |
| `make test` | SHA-256 sums for both packet samples and the routing index, synthetic Python tests and the extension worker |
| `make macos-release` | Builds and verifies `release/sillage-macos-universal.zip` |
| `make windows` | Builds `release/sillage-windows.zip` with the live TCP monitor |
| `make windows-dev` | Builds `release/sillage-windows-dev.zip` from the same inputs as the PowerShell command |
| `make test-portable` | Exercises the shared engine, process attribution, TCP counters and viewer. Windows also runs native checks |
| `make check-pack` | Rebuilds the dashboard in a temporary directory and compares it byte for byte with the bundled page |
| `make test-companion` | Renders the standard and Precision popups and the options page with synthetic responses in both themes |
| `make test-traffic` | Exercises Site traffic, Measured, linked investigations, local AI controls, Runs and Changes with offline fixtures through both desktop message formats. Requires Chromium and the QA dependencies |
| `make figures` | Checks the [displayed measurements](#screenshots) and renders both themes in `figures/` |
| `make test-import` | Exercises Wireshark and Zeek with the bundled examples and generated protocol and reassembly tests |
| `make test-ui` | Regenerates the ignored `qa/fixture.json` and tests the dashboard and companion. Requires the packet tools |
| `make test-native` | Runs the real helper and extension in an isolated browser profile. Requires a volume that supports file cloning |
| `make precision` | Builds an unpacked copy with debugger and local storage permissions in `release/Sillage Precision` |
| `make test-precision` | Tests two tabs on one HTTP/2 connection and a second profile. Uses the same cached browser as `make test-native` and an ephemeral loopback server |

The [test runner](../scripts/qa.py) gives Python a temporary home and disables both live smoke tests. The [macOS job](../.github/workflows/ci.yml) runs on Intel for pushes to `main` and `release/**` branches and on Apple silicon for pull requests and manual runs. Both hosts build the universal app and Precision. They run the core tests, Site traffic, investigations, the companion and the published examples. A manual run adds the packet parsers and the rest of the dashboard tests.

The two native macOS browser tests run locally. To check the close events in a built app, set `MAC_EVENTS_SMOKE` to `Sillage.app/Contents/MacOS/SillageEvents` and run `python3 -IB tests/test_macos_events_live.py`. To check closing, reopening and quitting, set `SILLAGE_APP` to the app and run `python3 -IB tests/test_closing_live.py`. The [test](../tests/test_closing_live.py) drives a copy with its own identifier and home folder.

The Windows jobs check Packet Lab twice in each extracted x64 and ARM64 workbench. They run the [built-in reader](../qa/windows_lab.py), invoke the same setup command a user would run, then [check the full analyzers](../qa/windows_deep.py) against the Mac reference. Both passes exercise the desktop with `--verify`, which also hides the window, waits for a new reading and opens Sillage a second time to bring it back. The [Zeek workflow](../.github/workflows/zeek.yml) builds the x64 runtime once and caches it by the build script digest. A first build can take about an hour.

Both desktop tests hide the open Monitor with menu bar or tray rates off and watch the time axis advance twice without requesting a snapshot. CI also runs two [five-minute sampling tests](../qa/closing/sampling.py) on macOS, Windows x64 and Windows ARM64. Each keeps the native window minimized with rates off, sends TCP traffic over loopback and repeatedly reads and flushes a scratch file.

In the first run, a second SQLite connection holds the write lock for 127 seconds. That stall once left 31 seconds unobserved when the queue filled. The second run starts with [seven days of synthetic readings](../qa/closing/populated.py), 100,000 process records and 500,000 connections. Each poll adds synthetic records to force both tables to drop old rows. Those records contribute no bytes to the measured traffic. The writer runs without an injected lock.

A read-only connection checks for new timestamps twice a second. Each reading must appear in history within 12 seconds, allowing for whole-second timestamps and any overlap with the deliberate lock. A late batch can fill every interval and still fail this check. The observer releases its read lock between checks. After the load ends, the ownership check starts with each sample’s socket deltas so it can skip older connections to the same loopback address.

Once the writer catches up, the test checks every interval from the last reading before the load through the first one after it. The target is three seconds. A single interval over 4.5 seconds, average drift above 5%, a reset or missing coverage fails the job. Each interval must include bytes sent by the test process over the same loopback connection. The test matches both addresses and ports, checks elapsed time against the clock at every reading and reports gaps in socket coverage separately from missing transfers. The test checks physical counters where the runner exposes a hardware adapter.

During the [populated history test](compatibility.md#populated-history-test), a [dashboard observer](../qa/closing/graph.js) records each new sample, even when two share a time label. The test compares both rates in order with the saved counters. On a Windows runner with only virtual adapters, it checks missing values and timing. The [Mac window test](../tests/test_closing_live.py) times native refresh callbacks arriving in WebKit and changes to the graph in the page. These measurements show when the page updated. They cannot establish when the display drew the pixels.

To repeat the lock test, use the Mac closing test above. On Windows, set `SILLAGE_DESKTOP` to the extracted workbench directory and run `python -X utf8 -uIB qa/closing/sampling.py`. To test populated history on Windows, set `SILLAGE_POPULATED_HISTORY=1` for that command. On macOS, run the minimized test alone after `make build`. Both platforms use disposable copies and keep the temporary histories out of build artifacts.

```sh
SILLAGE_APP=release/Sillage.app SILLAGE_POPULATED_HISTORY=1 \
  /usr/bin/python3 -uIB tests/test_closing_live.py \
  ClosingTests.test_minimized_recording_stays_current_without_menu_bar_rates -v
```

For a 30-minute run, add `SILLAGE_STRESS_SECONDS=1800` to the Mac command. The driver accepts 300 to 1,800 seconds and defaults to 300.

The jobs also replay alert investigations with scripted model replies and require no Ollama installation.

Other Windows checks cover live IPv4 and IPv6 [TCP path counters](../tests/test_windows_collector.py), [UDP transfers](../tests/test_windows_udp.py), [closed connections](../tests/test_windows_closed_live.py), [history](../tests/test_windows_history.py), the dashboard, native messaging and both extensions. The [browser test](../qa/windows.cjs) runs Chrome for Testing in disposable profiles against a [local HTTP/3 server](../qa/h3/Program.cs). The server checks that the two responses share a connection. An independent browser observer checks the encoded lengths. The test verifies loopback exclusion first, then maps the fixture peer to a public address in the test worker and, for the standard extension, the test sampler. All transfers stay on loopback. The workflow uploads the Zeek runtime, the universal Mac ZIP and both Windows workbench ZIPs. It excludes captures, analyzer logs and browser profiles.

`make test-native` and `make test-precision` require a separate Apple silicon build of Chrome for Testing at `~/Library/Caches/ms-playwright/chromium-1243/chrome-mac-arm64/Google Chrome for Testing.app`. Both tests ignore `MACSCOPE_CHROMIUM`. The Playwright version in the lockfile installs a different build.

### Checking the installed Mac graph

To measure the graph against your own history, quit Sillage and launch it once with the [WebKit probe](../scope/GraphProbe.swift). The command below creates a private report in your temporary folder. Sillage continues recording under your existing settings. The probe generates no test traffic or disk load.

```sh
report=$(mktemp -t sillage-graph) &&
  open --stdout "$report" "$HOME/Applications/Sillage.app" --args --graph-probe=1840
```

On Monitor, leave the five-minute graph live with both rate tracks visible and menu bar rates off. Wait for the first reading, then minimize within two minutes. The next background refresh starts the timer. Restoring the window, closing it, pausing or enabling menu bar rates cancels the check. The option accepts 10 to 2,100 seconds. A normal launch leaves the observer unloaded.

Read `"$report"` locally. The first JSON line confirms the start. A completed run adds a second line with each update’s wall time, sample second, download and upload in bytes per second, plus elapsed times for native refreshes and graph changes. A missing report or a cancellation leaves the check unverified. The timestamps and rates can reveal activity patterns. Remove the file after comparing the frames with [saved rates](../qa/closing/sampling.py).

## Screenshots

Run `make figures` after installing the test dependencies and Chromium. You can also set `MACSCOPE_CHROMIUM` to the absolute path of a browser executable. The renderer uses isolated browser contexts, a fixed clock and a 2× pixel scale. It never opens a personal browser profile or reads an existing history database.

The [dashboard fixture](../qa/dashboard-fixture.py) sends synthetic samples through the local engine. It replaces names and addresses with fictional apps and documentation addresses before the [renderer](../qa/dashboard-examples.cjs) opens the dashboard. The renderer checks the visible readings against the engine output. The **Live** indicator reflects the simulated session.

The [Site traffic fixture](../qa/traffic_examples.py) builds seven minutes of socket samples in a temporary database. Precision records begin two minutes later. The renderer pins the peak, checks the upload finding against its destination row and verifies the selected tab’s downloads by host. All three views use the same session.

## Linked investigations

Both desktop hosts use the [investigation module](../scope/investigations.py). Each `sillage.investigation/v1` response carries a kind, an anchor, a revision, observation times and findings. A finding names an evidence section. Its optional row index refers only to the array in that response. A request source can link several rows when one initiator contacted several hosts. A missing index leaves the whole section available for inspection. A client must discard the links when it replaces the response.

- `eventDetail` checks the note ID, app and event time. The [alert checks](../scope/alert_findings.py) read the same report as Review, including its coverage and truncation flags. On Windows, **Verify** requires a match between the recorded task and the current process creation time. If Windows reuses a PID between the socket and process snapshots, Sillage keeps the observed bytes and withholds verification for the conflicting interval.
- `siteTraffic` retains the displayed graph and one replacement in memory. `spikeDetail` accepts its revision, a plotted timestamp and an optional track. The [comparison](../scope/spike.py) uses those points directly. Running the socket query again over a shorter interval could hide a competing site on a reused connection.
- Precision uses a separate, bounded [query](../scope/tabtraffic.py) for response completions. Individual polls end at the plotted second. A longer bin starts at the plotted second and ends just before the next boundary, clipped to the report. The response includes a separate read time and uses profile and tab numbers local to that sample.

The desktop owns the data and runs the checks locally. A revision identifies a graph inside the running app and grants no external access. An agent activity record would need its own anchor and a verified link to a process or request before attributing traffic to it. Overlapping times alone establish only coincidence.

The [offline replay](../qa/investigations.cjs) opens findings in the packed dashboard using both desktop message formats. It exercises a delayed reply after navigation, an earlier peak without tab measurements and a certificate warning among nearby successful transfers.

The [site fixture](../qa/site-fixture.py) calls the same report query as Site Inspector on an in-memory database. Only the test accepts documentation addresses as public peers. The [popup test](../qa/site-popup.cjs) checks the totals, opens a warning and simulates a response that arrived between samples.

## Workbench MCP server

The [stdio adapter](../scope/sillage_mcp.py) accepts only the [workbench tools](../scope/agent_tools.py). Each process has its own random credential. The [local transport](../scope/agent_ipc.py) uses a private Unix socket and peer checks on macOS or a local named pipe restricted to the account on Windows. Neither endpoint accepts desktop commands. The separate [saved-run server](../scope/run_mcp.py) has its own registration and store.

The [desktop](../scope/agent_access.py) checks the credential, approval, time and arguments before reading. Only the native dashboard can approve a request. The engine returns [selected fields](../scope/agent_views.py), with aliases scoped to a grant or case snapshot. If the same client process hosts multiple chats, the approval covers all of them. The most recent 32 access events stay in memory. See the [setup guide](mcp.md) for the privacy limits.

The engine builds a separate [redacted view](../scope/snapshot_evidence.py) for a saved alert. Each desktop reply freezes the measurements under a new revision. The exclusive `snapshot` scope binds one client to that view. The engine checks the grant and the underlying record before and after each read. A policy change, deletion or expiry invalidates the view. Later samples require a new revision and approval.

Run `make test-portable` for authorization, transport and protocol tests. `make test-traffic` exercises the [approval dialog](../qa/agent.cjs) with both desktop message formats. The [package test](../qa/agent_roundtrip.py) starts two adapter processes against a temporary replay, grants different permissions, checks the measurements and revokes access. CI runs it from the extracted Mac and Windows packages.

## Local alert investigator

The [investigator](../scope/investigator.py) accepts an alert revision from the workbench. The workbench uses `start`, `poll` and `cancel` for inference. The last two also require the job identifier. A separate `watch` read checks for a later alert of the same kind and app. The engine derives both from the revision, permits at most a 30-minute lookback and returns only the first matching time and rule. Refreshing calls `eventDetail` with the original identity and replaces the revision. Neither the bridge nor model can supply SQL, a prompt, an endpoint or an executable.

After confirmation, `startSnapshot` runs once against the saved view. The model receives only facts derived from that view. Its citations use index `-1` to return to **Saved snapshot**. Ordinary findings use nonnegative indices. Automatic analysis and repeat watches cannot request the saved checks.

The [checks](../scope/alert_tools.py) take a bounded snapshot while the engine holds its lock. The socket check reconciles the full send total and both leaders’ totals before reporting their overlap. Each model request includes the alert context and the redacted results of the checks selected so far. It can follow up on a recipient after checking the rankings, and test the socket link after examining both parties. Required checks depend on the evidence available. Each check runs at most once. The model can stop early when only optional checks remain. The two-minute deadline covers the whole run.

The [Ollama client](../scope/local_model.py) accepts two [local model tags](guide.md#use-the-local-investigator), checks the reported format, architecture, size and remote flags, and requests [structured responses](https://docs.ollama.com/capabilities/structured-outputs). An unknown check, missing citation or invalid answer cannot replace an assessment. The model writes the interpretation and uncertainty. Sillage supplies the measurements, priority, next step and navigation targets. Model metadata alone cannot authenticate the weights. A valid response can still misinterpret the records.

Run `make test-portable` for the scripted decision loop, cancellation, redaction and model protocol tests. `make test-traffic` runs the [interface replay](../qa/advisor.cjs) with both host message formats. Neither requires Ollama or a user profile.

## Reconstructing the alert minute

The [engine](../scope/engine.py) reads counters every three seconds. A separate worker saves each poll to [a recovery journal](../scope/pending.py) beside the history database. A lock on `history.sqlite` leaves `history.pending.sqlite` available. Its [field list](../scope/poll_codec.py) covers physical counters, processes and sockets. Browser events, command lines, executable paths and diagnostic messages stay out of the journal.

During catch-up, committing every eight polls can make SQLite copy the same pages into its rollback journal several times. The history writer can extend a batch of eight to 48 ready polls. It stops adding extra polls when their combined compressed size would take the batch over 2 MiB or one sampling period has passed since the first write. A slow write or commit can take longer. The extra polls count against the queue limits until the transaction commits.

The next journal write retires committed timestamps. If Sillage exits between those commits, startup skips the timestamps already in history and restores the remaining measurements in order, eight at a time. Recovery observes the current retention window and finishes before live collection starts. The first live poll establishes a fresh baseline. The [crash test](../tests/test_history_recovery.py) exits a child process with the history database locked and checks the totals across two restarts.

New socket and process records use adjacent keys in a randomly chosen, unused range. This limits how many index pages SQLite has to copy to its rollback journal during a burst. The writer tracks table sizes in memory with temporary triggers, so a rollback also restores the counts. It trims excess sockets and processes with each batch.

Older releases assigned a random key to each row. At capacity, removing a few seconds of records can touch hundreds of index pages. If Sillage finds widely scattered legacy keys in two samples of older rows at startup, it rewrites the table’s keys once in eviction order. The same transaction updates the references linking byte counts to sockets. If the database is busy or the disk fills, Sillage defers the rewrite until the next launch and proceeds to recovery.

Up to 100 polls can wait in memory. The first can stay unpacked and the rest share 16 MiB of compressed data. The journal holds up to 108 polls or 16 MiB of payload, whichever comes first. The eight extra slots cover polls the writer can take out of the queue before committing. At capacity the oldest records give way to new ones. After a gap, sampling starts a new baseline. Pause and Clear discard waiting polls. Quit leaves journaled measurements available for recovery.

When a dashboard read runs late, Monitor requests `liveGraph` through the desktop pipe. A separate worker returns up to 101 sets of aggregate counters, enough to cover a full queue and the poll being written. The graph uses only readings from the current recording after the last saved sample. As history catches up, saved readings replace them. App details, peak searches, exports and investigations use saved data throughout.

For a single reading, the [engine](../scope/engine.py) sums the physical interfaces and rounds each rate to whole bytes per second, with ties going to the even integer. Monitor uses that value for the live label, the saved label and the selected point. For longer intervals it divides total bytes by measured time before rounding.

The saved graph carries the first 102 poll timestamps and individual counters for any of those polls grouped together. The [live graph](../web/tracks.js) trims expired polls from the first interval before adding new polls at the other end. If a delay outlasts that prefix and the cutoff splits an interval, the graph omits the uncertain interval until history catches up. The [regression fixture](../qa/graph-fixture.py) compares the merged graph to a fresh SQLite query at the same time on both desktop bridges.

On macOS, the [Swift shell](../scope/Sillage.swift) owns the native window, file picker and process pipe. The [collector](../scope/collector.py) reads processes, sockets and interfaces in parallel with a shared 1.2-second deadline. It measures live socket and interface rates over their own intervals. The next poll skips any command still running.

If the full process listing is late, the collector reads a fresh table of owners directly from the kernel without waiting for socket counters. It still prefers either full or abbreviated `ps` output within the same deadline because those listings include CPU and memory. With only kernel names, Sillage marks those two values unavailable in the live process list. It reuses an app label only when the process ID, start time and accounting name match. If no owner table arrives, socket rates stay unavailable until two valid samples establish the change.

The collector builds a fresh process table before it asks the kernel to confirm [executable names and system services](../scope/procnames.py). If a lookup runs late, the collector can reuse a name only when the process ID, start time and shortened name still match. Otherwise it keeps the shortened name. An unconfirmed system service stays unclassified. It no longer holds up the next process snapshot or discards socket readings for unrelated apps. A late answer cannot change an earlier sample.

A small [helper process](../scope/SillageEvents.m) reports each TCP or connected UDP socket as it closes, using the private NetworkStatistics framework behind `nettop`. It needs no entitlement or administrator access. It exits when its input closes. If the framework changes or the helper stops, polling continues alone. The [ledger](../scope/closures.py) matches each close to the last poll and credits only the bytes that poll had not seen. The [engine](../scope/engine.py) stores those readings, evaluates rules and prunes history. The app reads the same history when the user returns to an alert.

The collector and [executable inspector](../scope/identity.py) both ask `ps` for process start times in UTC. A local timestamp can occur twice when clocks go back. Comparing UTC seconds lets the inspector distinguish those processes and reject a reused process ID. The dashboard still displays local time.

[Review](../scope/triage.py) groups events by app and time. [Evidence](../scope/evidence.py) reconstructs the individual windows from socket sessions and counter changes. The [case report](../scope/casefile.py) combines them with nearby events and network operators. Keep missing polls distinct from measured zeroes. An interval without usable detail can change whether a comparison is justified.

## Daily record

Seven days of socket records are too few to learn what an app normally does, and keeping more of them would store far more than the question needs. The [daily record](../scope/habits.py) holds one row per app, network and day. The engine adds to it in the same transaction as each sample. A socket whose process could not be verified is left out, because its label can be a truncated name or a PID. On macOS, a process can replace the name that `ps` prints, often with its arguments, and a closing process has only a short name in brackets. [procnames.py](../scope/procnames.py) asks the kernel for the executable in the first case and keeps the name from the previous sample in the second. The same call confirms that a macOS service runs from a folder that System Integrity Protection guards. On the first launch after an upgrade the record starts from the sessions already in the history. A session has one total for its whole life, so those days are marked inexact and their byte counts are never shown or compared.

The [company list](../scope/companies.py) groups the networks of one operator under a single name. Large operators answer from several, and treating each as a separate place reported moves between them as news. Grouping happens when the record is read, so a correction applies to days already stored. Networks outside the list are grouped only if they are registered under the same name. The [version reader](../scope/versions.py) runs between samples and outside the engine lock, once per process. It uses the process start time, and returns nothing if the file changed after the process started. A bundle identifier or product name is stored with each version, because unrelated programs can share a file name.

The [comparison](../scope/changes.py) reads the record when the page asks and stores no findings. A changed rule therefore applies to past days as well. Days are local calendar days numbered from year 1, which the page formats without a time zone.

The [tests](../tests/test_changes.py) cover both sides of each threshold, days without a record, side-by-side versions and clock changes. The [example](../qa/change_examples.py) writes two synthetic weeks through the same functions, and the [page test](../qa/changes.cjs) replays them in both desktop message formats.

## Live map

The [map](../scope/pathmap.py) joins the byte changes of recent samples by app and company when the page asks. It stores nothing. The [tracer](../scope/tracer.py) decides which distances to probe and stops when the destination answers, a router refuses the message or a group of eight stays silent. Public addresses in the same range as this computer are left out, because IPv6 gives nearby devices one too. One module per platform sends the probes. On macOS it uses the [datagram ICMP socket](../scope/platforms/macos_route.py), which needs no administrator access. That socket also receives answers meant for other programs, so each one is matched by identifier, sequence number and destination. On Windows, [IP Helper](../scope/platforms/windows/route.py) owns the socket and returns one reply for each call.

A silent router between two routers of one company is counted as part of it. Every other gap stays unknown. The provider needs two routes and a majority. A route has no vote if a router before the first public network stays silent, or if private addresses beyond a second home router come first, because the provider could be hidden there. Routes are traced outside the engine lock and belong to the local address they started from.

The [packet tests](../tests/test_route_packets.py) read answers from raw bytes and send real probes to the loopback address. The [example](../qa/map_examples.py) puts fictional routes through the same functions, and the [page test](../qa/map.cjs) replays them in both desktop message formats.

## Slowness check

The [check](../scope/check.py) runs in its own threads, outside the engine lock, and keeps one result in memory. It reuses the routes of the map and traces the missing ones. Each company gets two messages a second. The router and the provider get one, because many routers answer no faster. Both are reached by a message to a company that expires on the way, so nothing is addressed to a device on the local network. A result belongs to the network it was measured on.

The [rules](../scope/verdict.py) are pure functions from answer times to a place. Lost answers never blame a router, because rate limits look the same. A late router is blamed only if it shows at least a third of the delay behind it. The provider is named only if its own first router is late. An app is blamed only while most companies are slow and it moves most of the data. Its rate has to reach 40% of the best on record once the record covers a day.

The [rule tests](../tests/test_verdict.py) cover each place and the cases that must stay undecided. The [check tests](../tests/test_check.py) run the threads against a made-up network, including stopping, a lost connection and a change of network. The [example](../qa/check_examples.py) judges fictional answers with the same rules, and the [page test](../qa/check.cjs) shows every result in both desktop message formats.

## Provider history

The [recorder](../scope/watch.py) runs in one thread while the user has it on. It asks up to three companies, the router and the provider's first router in one round, every 30 seconds or every 5 seconds after a surprise. A delay between two rounds that nobody asked for means the computer slept. The recorder then waits a minute, because a connection that is still coming back looks like an outage. It uses the routes from before if the same router answers on the same address. Many homes share those addresses, so it holds its results until the provider's router answers with a known owner.

The [rules](../scope/spells.py) turn rounds into spells without reading a clock or the network. A spell needs three bad rounds in a row, or a quarter of the messages to several companies late or lost. One company in trouble never makes one. The place depends only on the rounds that went wrong, so good moments in between can't move the blame. The [record](../scope/provider.py) keeps watched stretches and spells for 90 days and never an address. Both tables are part of clearing history.

The [recorder tests](../tests/test_watch.py) replace the clock and the network, so hours of sleep, moves, outages and VPNs pass in a moment. The [example](../qa/provider_examples.py) reads a fictional record with the same rules, and the [page test](../qa/provider.cjs) covers every state in both desktop message formats.

## Recorded runs

[`sillage run`](../scope/run_cli.py) works without the app and shares no process or port with it. The [runner](../scope/runner.py) starts capture first, then runs the command in the same terminal and process group. It leaves keyboard interrupts to the command, which also receives them, and forwards other signals. If a signal ends the command, Sillage ends itself the same way, so a shell loop stops. The [Mac launcher](../scope/sillage) calls the installed Python interpreter directly. Apple’s `python3` shim adds SDK variables that the command would inherit, which can change a build.

On macOS, the [helper](../scope/SillageEvents.m) receives the runner’s process ID with `--tree` and follows each fork through a dispatch process source. It identifies processes by the unique ID in XNU’s `proc_uniqidentifierinfo`. macOS never reuses that number, and an orphan keeps the number of its original parent. A socket can then be assigned after its process and parent have exited, while the next command in a shell pipeline stays outside the tree. Each reading ends with a numbered marker that also counts what the helper could not place. On Windows, the [watcher](../scope/platforms/windows/runs.py) builds the same tree from process starts in the [close event trace](../scope/platforms/windows/tcp_events.py). The [`sillage` command](../packages/windows/Launcher.cs) there is a small program, because a batch file would interpret characters such as `&` in the arguments. Commands that are batch files themselves get the [quoting](../scope/run_batch.py) that `cmd.exe` needs. Windows delivers those events in order but up to a few seconds late. When the command ends, the watcher makes one local connection of its own and waits until the trace reports it. If that report never arrives, the run is marked incomplete.

The [store](../scope/runs.py) writes one file per run in a `runs` folder beside the history. Its first line is a summary, so a list never reads the connections. The runner checks every five seconds and replaces the file when something changed. A record that stops changing for a minute is shown as interrupted. Every field is checked again when a record is read. The [comparison](../scope/run_compare.py) resolves operators from the current [routing snapshot](#bundled-assets), so an update applies to old and new runs alike.

The [trace export](../scope/run_trace.py) follows the [W3C trace context](https://www.w3.org/TR/trace-context/) and the OTLP JSON encoding. The [agent server](../scope/run_mcp.py) speaks MCP over standard input and output with the Python standard library.

To check a build, set `SILLAGE_CLI` to `Sillage.app/Contents/Resources/sillage` or `sillage.com` and run `python3 -IB tests/test_run_live.py`. The [test](../tests/test_run_live.py) records short local transfers from a process tree in which half the clients outlive their parent, then compares every byte count.

## Estimating traffic by hostname

The [extension worker](../scope/BraveSource/worker.js) reduces browser events to eligible metadata. The [macOS native host](../scope/brave_host) checks the extension origin and [identifies the launching browser](../scope/browsers.py) from the parent executable, bundle name and identifier. It tags each batch before sending it to a private socket. Unknown parents and untagged batches are rejected. This separates browsers in ordinary use. A process running as the same user could still forge local metadata. [Browser matching](../scope/browserlink.py) and [connection checks](../scope/transport.py) use separate records. A certificate error can arrive before a socket has any measurable transfer.

The worker buffers up to 512 observations including the batch in flight. It sends at most 64 at a time and drops stale records before sending. When macOS rejects a local datagram because the receive buffer is full, the helper retries only the rejected datagram with a 100 ms budget for the batch. A lost acknowledgement never causes a replay.

A response must agree with the socket sample on browser, poll, public address and port. Parallel sockets in one browser stay ambiguous. A socket in a second browser has its own accounting. Checks, patterns and alert cooldowns also stay within a browser. The first launch after upgrading migrates the two previous tables together, preserving the original Brave attribution and alert links.

Source attribution can reconcile a direct visit to a host with a request from that same host to itself in one matching poll. The original visit keeps its empty initiator. An unknown source, a different navigation target or a competing initiator still disqualifies the session. The reason totals partition shared bytes. A consistent name alongside parallel sockets is context only and never enters the graph.

Range selection and retention use the same rule at a partial poll. An earlier observation can disqualify an owner but never supply a name or add a match. When the retention cutoff splits a poll, `browser_clips` keeps the source ambiguity reason and a destination conflict flag against the surviving browser, poll and endpoint. Expired names are deleted. The flags expire with the last observation for that endpoint in the poll.

The [ranking query](../scope/traffic.py) groups evidence by source or destination. The [popup query](../scope/popup_site.py) runs on a read-only connection and accepts one public hostname. It returns at most 64 destinations over 300 seconds. The worker verifies the active tab before and after the query. The helper restricts the query to its parent browser. The estimate can include other regular tabs and profiles in that browser on the same hostname. The supplementary **Seen** rows come from the active tab only.

On Windows, [setup](../scope/platforms/windows/browser.py) registers a [relay](../packages/windows/SiteInspector.cs) under the current user’s Chrome, Chromium and Edge native messaging keys. The receiver verifies the helper image and [launching browser](../scope/platforms/windows/browsers.py) from the pipe client process. Both the sampler and receiver recognize standard installation paths under Program Files and Local AppData. Chrome derivatives need compatible native messaging lookup. Unknown images cannot contribute browser evidence. Only the owning account can connect to the local pipe. Same-user software can still interfere with local evidence.

On macOS, [Brave](https://github.com/brave/brave-core/blob/master/app/brave_main_delegate.cc#L847-L888) shares [Chrome’s native host directory](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging). Chromium and [Edge](https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/native-messaging) have their own locations. Setup also checks for existing data directories for Vivaldi, Arc, Dia and Chrome for Testing. Support for a derivative depends on the bundle and the browser’s native messaging policy. Use **Check link** to verify an installation.

The manifest contains the public key that fixes the extension ID. Existing installations keep the same local data directory, native host name, application identifier and diagnostic schemas. The helper accepts a previous registration only if its bundle path and description match a known pair and the allowed origin is unchanged. After updating or moving the app, choose **Set up again** in Sillage and reload the unpacked companion in each browser. [Installation and permissions](guide.md#set-up-site-inspector) covers the complete procedure.

## Per-tab measurements

The [alternate build](../scripts/precision.py) keeps the standard extension and its manifest intact. The [popup](../scope/Precision/panel.js) obtains a short-lived confirmation for the active tab. The [relay](../scope/Precision/relay.js) checks the popup, window, hostname and selected tab again before starting. The native helper must acknowledge a dedicated port. An idle heartbeat checks that the same receiver still exists. A failed acknowledgement ends the measurements.

The [meter](../scope/Precision/meter.js) keeps pending request IDs within one debugger target. It uses the final [Network.loadingFinished encodedDataLength](https://chromedevtools.github.io/devtools-protocol/tot/Network/#event-loadingFinished) once per completed response. Adding chunk lengths would duplicate bytes. Each start gets a fresh 96-bit session identifier. A separate random identifier in [local extension storage](https://developer.chrome.com/docs/extensions/reference/api/storage) survives worker restarts in that profile. Profile copies that duplicate extension storage can also duplicate this identifier.

The [tab report](../scope/tabtraffic.py) groups by browser, profile and session before calculating totals. It stores one row per response, independent of the socket sampler. **Tabs** shows the largest 200 groups and the popup shows up to 64 destinations. **Site traffic → Measured** reads the same responses by top-level site, session and host in pages of 60. All three levels use the same inclusive period and browser filter. The receiver queues up to 2,048 records and retains up to 100,000. A full queue or a history interval reaching the cap can make the saved view incomplete. See [measurement scope](guide.md#measure-one-tab).

The receiver records detected loss in `tab_request_gaps` at most once per completion second. Queue eviction, stale rows and failed poll transactions can each leave a gap. The table has no browser or request identifiers. A warning applies to the whole interval. The receiver cannot detect responses that never reached it.

The [HTTP/2 test](../qa/precision.cjs) runs Chrome for Testing in disposable profiles. The sandbox permits only the local test server and Unix sockets. The test first verifies that the unmodified extension excludes loopback. It then maps the fixture’s loopback address to a synthetic public peer in the disposable worker. Two different streams must overlap on one server session. An independent protocol observer checks each completion against the saved tab count. The test also checks profile separation and detachment after the receiver disappears.

## File check

The desktop picker hands one path directly to the [engine](../scope/engine.py). The page can start a picker, ask for status or cancel. It cannot supply a path or scanner options. A separate queue keeps those controls responsive during history writes. The [worker](../scope/protection.py) checks the file identity before and after copying it, runs one local job and checks the original again before returning a verdict.

| Platform | Engine | Definitions |
| --- | --- | --- |
| macOS | Cisco’s signed `/usr/local/clamav/bin/clamscan` | `/usr/local/clamav/share/clamav` |
| Windows x64 and ARM64 | Official ZIP under `C:\Program Files\ClamAV` | `C:\Program Files\ClamAV\database` |

Use a [supported, patched ClamAV release](https://docs.clamav.net/faq/faq-eol.html). The Mac worker accepts 1.4 from 1.4.7 and 1.5 from 1.5.5. Windows checks the [runtime inventory](../scope/platforms/windows/clamav.py) from the official 1.4.7 x64 and 1.5.5 ARM64 ZIPs. Review each new ZIP and refresh the inventory before enabling it. ClamAV and its databases stay outside the Sillage packages.

The worker requires both the main and daily databases. On Windows, the isolated job also needs temporary space for the engine and a read-only copy of the definitions. Staging stops if the definitions exceed 512 MiB. The worker rejects changes during a check, contradictory output and empty signature sets. [ClamAV can skip oversized files](https://docs.clamav.net/manual/Usage/Scanning.html#clamscan), so the worker checks size before scanning. Reported encryption and limit warnings produce an incomplete result. A no-match result describes only what ClamAV reported.

On macOS the worker runs the scanner in a restricted process. Windows uses an AppContainer with no network capabilities. Scratch files live under `Sillage-FileCheck` in the Darwin user cache or `%LOCALAPPDATA%\Temp` on Windows. The worker removes its workspace when the job ends. After an interruption, Sillage checks a private marker on launch and before the next job to recover the unfinished workspace. A cleanup warning means a copy may still exist.

To verify a configured machine, set `SILLAGE_FILE_CHECK_LIVE=1` and run `python -X utf8 -IB tests/test_protection_live.py -v` with the platform’s Python. The [test](../tests/test_protection_live.py) creates its own text document and checks the original, the result and cleanup. In GitHub Actions, run **Sillage** with **File check** enabled to exercise [pinned packages](../qa/clamav.py) on disposable runners. A failed signature download leaves that platform unverified. The test measures integration only. A comparative detection claim requires an independent test design, including false positives, under a published [testing protocol](https://www.amtso.org/standards/).

## Packet Lab

Both desktops use the [same commands and summary code](../scope/capture_summary.py). Wireshark reads the file statistics and, for PCAPNG, extracts process records before conversion to PCAP. A process match needs one unambiguous pair of endpoints and a transport. Zeek reassembles streams and identifies services. The workbench reads selected fields from `conn.log`, `dns.log`, `ssl.log` and `http.log`. The projection accepts up to 1,000 connections and 250 events from each other log. A service can appear under Connections without a separate protocol table.

### Windows tools

For the same package CI builds, download the `zeek-windows-x64` artifact from the same revision and extract it to `release/Zeek`. To compile it yourself, run [scripts/zeek.ps1](../scripts/zeek.ps1) in an x64 Visual Studio Developer PowerShell 7.4 or later with the Windows SDK, CMake, Ninja and Git for Windows. Use a new, short build directory on a drive with room for the source tree and intermediate objects.

```powershell
./scripts/zeek.ps1 -OutputDirectory release -BuildDirectory D:\sz
```

The build restores five Spicy include directories as Windows junctions. It also changes the name of libkqueue’s internal close notification pipe to use the [AppContainer namespace](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createnamedpipea). Both ends belong to the same process. The build stops if the expected source line changes.

With either runtime, run these commands in place of the [basic build](#windows). The x64 Zeek build runs under x64 emulation on Windows 11 on Arm. [Zeek describes Windows support as experimental](https://docs.zeek.org/en/current/building-from-source.html).

```powershell
python -X utf8 -IB scripts/windows.py release --zeek release/Zeek
Expand-Archive release/sillage-workbench-windows.zip release/workbench
& './release/workbench/Set up Packet Lab.cmd'
& ./release/workbench/runtime/python.exe -X utf8 -IB qa/windows_deep.py
```

Without `--zeek`, the developer build includes only the built-in reader. In the full package, [setup](../scripts/wireshark.py) downloads pinned Wireshark and 7-Zip archives. It verifies each digest before extraction and keeps only the offline analysis tools, libraries, protocol resources and notices. The app never searches the system path for analyzers.

The [Windows importer](../scope/platforms/windows/lab.py) opens a regular file on a local fixed drive and rejects reparse points and alternate streams. Each import gets a new [AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer) with no capabilities. The [launcher](../scope/platforms/windows/sandbox.py) checks the suspended process token before resuming it. Each job permits one process and 25 CPU seconds. The private memory limit is 384 MiB for the built-in reader and 768 MiB per external tool.

For [full analysis](../scope/platforms/windows/analyzers.py), Sillage copies only files in the installed inventories, checks the hashes and keeps the input and tools read-only to the parsers. Zeek gets a writable log directory. Sillage checks for oversized output, links and unexpected directories, then removes the workspace. The time limit is 40 seconds for the whole import. The built-in reader receives the capture over a pipe and has 35 seconds to return up to 4 MiB of JSON.

The [built-in reader](../scope/platforms/windows/packet.py) handles Ethernet, VLAN, loopback, raw IP and Linux cooked captures. It separates interfaces and sections even when endpoints overlap. It counts original packet lengths for the file and IP bytes for each TCP, UDP or ICMP echo conversation. It skips fragmented and unsupported traffic. The [protocol reader](../scope/platforms/windows/protocols.py) handles DNS, HTTP/1 and visible TLS hello fields. TCP parsing starts at the SYN in each direction and stops at a gap or the first 16 KiB.

### macOS tools

On macOS, the app expects `capinfos`, `editcap` and `tshark` in `/Applications/Wireshark.app/Contents/MacOS` and Zeek at `~/.local/opt/zeek-9.0.2/bin/zeek`. Each parser runs under the macOS sandbox. If your installation differs, adjust [the parser paths](../scope/trace.py) and [the availability checks](../scope/platforms/macos.py) together before building.

For tests alone you can point the runner at other installations. With both Homebrew formulae installed, run the following from the repository root.

```sh
export WG_TEST_WIRESHARK="$(brew --prefix wireshark)/bin"
export WG_TEST_ZEEK="$(brew --prefix zeek)/bin/zeek"
make test-import test-ui
```

[Network-demo.pcapng](../scope/Network-demo.pcapng) contains a synthetic DNS exchange and HTTP request. [hello.pcap](../test-tls/hello.pcap) exercises the TLS parser. The [generated traces](../qa/deep_captures.py) cover SMTP on an unusual port, FTP, POP3, an unconfirmed SSH banner, fragmented DNS and a second HTTP request after an 18,000-byte body. Keep real traffic out of issues, pull requests and fixtures.

Run `python3 -IB qa/packet_catalog.py` on a Mac with Wireshark 5.0.1 and Zeek 9.0.2 in the default locations. The [registry check](../qa/packet_catalog.py) compares sorted TShark filter names and enabled Zeek analyzers with the same reference digests used on Windows. Review any differences before updating a version. A registry match checks availability. The capture tests check actual analysis.

## Bundled assets

- The Windows workbench includes [embedded CPython 3.14.11](https://www.python.org/downloads/release/python-31411/) and [Microsoft.Web.WebView2 1.0.4402.50](https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.4402.50). The archive carries the upstream terms in `runtime/LICENSE.txt` and `WebView2/`.
- The full Windows package carries [Zeek 9.0.2](https://github.com/zeek/zeek/releases/tag/v9.0.2) and its notices under `Packet Lab/Zeek/`. The [supplemental notices](../packages/windows/notices/) include the PCRE 8.45 license and notices from Zeek’s bundled dependencies. The optional setup extracts [Wireshark](https://www.wireshark.org/) separately and keeps `COPYING.txt` with the tools.
- The [MIT license](../LICENSE) covers Sillage. The build includes it in the app.
- [Instrument Sans](../fonts/instrument-sans-LICENSE.txt) ships under the SIL Open Font License 1.1. The [extension](../scope/BraveSource/OFL.txt) carries its own copy of that notice.
- [Lucide](../Lucide-LICENSE) supplies the dashboard icons. The page includes the upstream notices from the version in the [lockfile](../qa/package-lock.json).
- [IPtoASN](https://iptoasn.com/) by Frank Denis supplies the November 1, 2026 routing snapshot under [PDDL 1.0](https://opendatacommons.org/licenses/pddl/1-0/). The [builder](../build_routes.py) converts a local copy of `ip2asn-combined.tsv.gz` into the offline range index. A fresh download may describe different routes. To update the index, run `python3 -IB build_routes.py /path/to/ip2asn-combined.tsv.gz`, review the change and update [the checksum](../scripts/assets.sha256) and snapshot date.

## Companion diagnostics for developers and agents

The installation checker expects the app at `~/Applications/Sillage.app`. A build in `release/` alone will report a missing installation.

`python3 -IB scripts/doctor.py --json` reads fixed installation files and receiver metadata. The report uses schema `macscope.doctor/v1`. Check `status`, `exitCode`, the per-component `checks` and the suggested `actions`.

| Exit code | Interpretation |
| ---: | --- |
| 0 | Installed files match and the socket exists. A stale socket can remain after a session. |
| 1 | Installation or connection incomplete. The app may be stopped. |
| 2 | An integrity, ownership or read check needs attention. |
| 64 | Incorrect command usage. |

The checker compares the prepared standard extension with the installed app and checks the native host registration Chrome shares with Brave. It cannot establish code provenance or verify Precision, other browsers’ registrations or which extension a profile loaded. Run **Link → Check link** in each profile to confirm that the helper responds.

In the companion choose **Diagnostics → Preview JSON**. **Copy status JSON** exports schema `macscope.companion/v1` on demand. No remote API, listener or automatic sharing is required. A consumer should validate the schema and treat an unknown version as unsupported.

| Field | Interpretation |
| --- | --- |
| `version`, `sampledAt` | Companion version and UTC snapshot time |
| `code` | `waiting`, `idle`, `connecting`, `ready`, `missing`, `denied`, `timeout`, `unavailable` or `worker_unavailable` |
| `counters.responses`, `eligible` | Regular-window responses seen and those eligible for public matching |
| `counters.checks`, `sent` | Supplemental records sent and total records dispatched including those checks |
| `counters.acks`, `delivered` | Acknowledged batches and records in them. Neither confirms retention or an IP match. |
| `counters.pending`, `dropped` | Queued or in-flight records and skipped or unconfirmed records. Never retry an uncertain batch. |
| `times.startedAt`, `lastAck`, `checkedAt`, `retryAfter` | UTC ISO timestamps or null. A changed start time begins a fresh counter series. |

Unavailable fields can be null. `ready` indicates a recent local handshake or delivery and does not certify the network. The popup can perform a fresh handshake using **Check link**. A successful manual check adds no records to the history. Browser permissions determine which HTTP and HTTPS requests the extension can observe. The worker keeps aggregate status only in memory.
