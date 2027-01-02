# Sillage 1.0.0 Beta 4

Sillage is a local network monitor that shows where your apps connect and how much they send and receive. You can trace a spike back to the connections that carried the traffic, even after the app has quit.

[Download and install](#install) · [Investigations](#investigate-a-spike-or-alert) · [Site Inspector](#site-inspector) · [Site traffic](#live-site-traffic) · [Measured](#measured-downloads) · [Changes](#what-changed-today) · [Map](#where-your-traffic-goes) · [Runs](#record-a-command) · [User guide](docs/guide.md) · [Build from source](docs/development.md#platform-support)

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/monitor-dark.png">
    <img src="figures/monitor-light.png" alt="Sillage with Loam Browser selected in the app list. The inspector shows its connections alongside the traffic graph.">
  </picture>
</p>

*The screenshots use fictional apps and synthetic traffic. You can [render them locally](docs/development.md#screenshots) without using a personal browser profile or recording a session.*

## Install

[Sillage 1.0.0 Beta 4](https://github.com/salmad3/sillage/releases/tag/v1.0.0-beta.4) includes the desktop app, Site Inspector and the optional Precision extension. On both platforms, you can investigate spikes and alerts or [record a command](docs/guide.md#record-a-command). Only [Run local AI](docs/guide.md#use-the-local-investigator) needs a separate model.

| Download | System |
| --- | --- |
| [Mac · Universal](https://github.com/salmad3/sillage/releases/download/v1.0.0-beta.4/Sillage-1.0.0-beta.4-macos-universal.zip) | Apple silicon or Intel, macOS 13 or later |
| [Windows · x64](https://github.com/salmad3/sillage/releases/download/v1.0.0-beta.4/Sillage-1.0.0-beta.4-windows-x64.zip) | Intel or AMD |
| [Windows · ARM64](https://github.com/salmad3/sillage/releases/download/v1.0.0-beta.4/Sillage-1.0.0-beta.4-windows-arm64.zip) | Windows 11 on Arm |

[Verify your ZIP](docs/guide.md#verify-a-download) against the [SHA-256 checksums](https://github.com/salmad3/sillage/releases/download/v1.0.0-beta.4/SHA256SUMS). If you already use Sillage, [check the upgrade steps](docs/guide.md#upgrade-sillage) before quitting. Open Beta 4 under the same account to keep your local history.

During the beta, a script or agent integration may need changes after an update. The [compatibility policy](docs/compatibility.md) explains what 1.x will preserve and [what must pass before 1.0.0](docs/compatibility.md#first-stable-release).

### macOS

1. If you don’t have Apple’s [Command Line Tools](https://developer.apple.com/documentation/xcode/installing-the-command-line-tools/), run `xcode-select --install` in Terminal. Sillage uses the Python interpreter they provide.
2. Unzip the download and move **Sillage.app** to the Applications folder in your home folder (`~/Applications`). Create the folder if needed.
3. Open **Sillage.app**. The app is ad hoc signed and hasn’t been notarized by Apple. If macOS blocks it, review [Apple’s guidance](https://support.apple.com/en-us/102445) before deciding whether to open it.

### Windows

1. Right-click the ZIP and choose **Extract All**. Keep the files together in a folder you control.
2. Open **Sillage.exe** from that folder with your regular account. Sillage.exe is unsigned. If a counter is unavailable, check the [Windows coverage notes](packages/windows/workbench.md#first-reading).

Python is included. The desktop uses .NET Framework 4.8 or later and the [WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/).

### First launch

On the first launch after an upgrade, Sillage may take a little longer to [prepare older history](docs/guide.md#upgrade-sillage). Monitoring starts automatically. Rates appear with the second sample, about three seconds after the first. Sillage keeps up to seven days of detailed metadata on your device. [Changes](#what-changed-today) adds a [smaller daily record](docs/guide.md#what-the-daily-record-holds) that lasts 90 days. You can pause collection, [shorten retention or clear history](docs/guide.md#coverage-and-privacy).

- To see which sites initiate requests, choose **Settings → Request sources → Set up**, then [load Site Inspector](docs/guide.md#set-up-site-inspector) in your browser.
- To inspect a saved capture, open [Packet Lab](docs/guide.md#analyze-a-capture). For full analysis on Windows, quit Sillage and run **Set up Packet Lab.cmd** once in each new installation folder. On macOS, [install Wireshark and Zeek separately](docs/development.md#macos-tools). The live monitor records no packet contents.

## Follow a transfer

The graph keeps updating while the window is minimized, even with menu bar or tray rates off. [**Graph only**](docs/guide.md#start-with-an-unexpected-transfer) means the graph is ahead of saved history. Wait for history to catch up before checking which apps caused the spike. If Sillage closes in the meantime, it restores the readings that reached the [local recovery journal](docs/guide.md#coverage-and-privacy) on the next launch.

Drag across the traffic graph to open [Investigate](docs/guide.md#start-with-an-unexpected-transfer). Sillage compares the selection with the previous interval of the same length. Select an app to see which addresses accounted for the change, then follow an address back to the processes that used it.

**Review** groups alerts for the same app within a ten-minute window. A group that includes both an upload spike and an alert for many public addresses gets the **Check now** label. Open the alert to compare the minutes before, during and after it. The **Detail** column tells you how much of each minute the sampler could observe.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/review-dark.png">
    <img src="figures/review-light.png" alt="Review shows two related alerts for the same app and compares its traffic before, during and after the upload.">
  </picture>
</p>

## What changed today

Open [Changes](docs/guide.md#see-what-changed) for a plain account of the day. Sillage learns which companies each app usually contacts and how much it sends. Once it knows an app, it points out a new company, an unusually large upload or an app it has never seen online.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/changes-dark.png">
    <img src="figures/changes-light.png" alt="Three fictional apps did something new today. Prism Roll contacted two new companies after an update from 4.1 to 4.2.">
  </picture>
</p>

In this example, Prism Roll began contacting `Meridian Audience Network` half an hour after an update and sent it 39.9 MiB. Its earlier days show how little it usually sends. Choose **Connections** to see the records, or another day to see what was new then.

## Where your traffic goes

Open [Map](docs/guide.md#see-where-your-traffic-goes) to see which companies your apps are in touch with right now. Choose **Trace the routes** to find your internet provider and the networks in between.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/map-dark.png">
    <img src="figures/map-light.png" alt="Seven fictional apps reach eight companies through a router and the provider Maple Cable. The line from Rook Sync to Parcel Cloud is selected and passes Long Haul Transit.">
  </picture>
</p>

In this example, most of what goes to `Parcel Cloud` comes from Rook Sync. It passes the provider and `Long Haul Transit`. The dashed part marks a router that did not answer.

When something feels slow, choose [Is something slow?](docs/guide.md#find-out-why-something-is-slow) on the map. In about 15 seconds, Sillage times your router, your provider and a few companies that your apps use. Then it says where the delay is and what to try.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/slow-dark.png">
    <img src="figures/slow-light.png" alt="The delay is at Maple Cable. The router answers in 4 ms. The provider and five of six fictional companies answer late, and each company shows its usual time.">
  </picture>
</p>

If trouble comes and goes, turn on [Provider history](docs/guide.md#keep-a-provider-history). Sillage then records when your internet was slow or down, and whether that began at home or beyond your router. You can copy the list for your provider. It is off until you start it.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/provider-dark.png">
    <img src="figures/provider-light.png" alt="The internet went down 3 times in the last 14 days. Each day is a row of 24 hours, and the trouble of a fictional provider gathers between 19:00 and 23:00.">
  </picture>
</p>

## Site Inspector

Open [Site Inspector](docs/guide.md#set-up-site-inspector) to see which hosts the current site contacts. The popup estimates traffic for the last five minutes. If you have the same site open in several tabs or profiles of that browser, they can all contribute. Select a destination to inspect its connections and warnings.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/popup-dark.png">
    <img width="46%" src="figures/popup-light.png" alt="Site Inspector lists destinations for studio.example with estimated traffic by host.">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/detail-dark.png">
    <img width="46%" src="figures/detail-light.png" alt="A destination’s details show an HTTPS redirect toward HTTP and the observations behind the warning.">
  </picture>
</p>

A request can finish between two samples. If the active tab saw a response and Sillage missed the connection, the popup can still list its destination as **Seen**. A dash in the traffic column means the byte count is unknown.

## Live site traffic

Open **Site traffic** from the toolbar, select a site and [pin a spike](docs/guide.md#inspect-a-spike). The graph keeps moving while the destination list holds the download rate, upload rate and new connections for the selected sample.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/site-traffic-dark.png">
    <img src="figures/site-traffic-light.png" alt="Live traffic for atlas.example with the peak pinned at 14:28:15. The graph shows 2.33 MiB/s down, 109 KiB/s up and two new connections.">
  </picture>
</p>

The upload and download peak together. The destination list shows that most of the download came from `imagery.example` while most of the upload went to `sync.example`.

When several tabs share a connection, its byte count alone can’t tell you which tab received a download. Select **Shared / unclear** to see [why traffic stayed unassigned](docs/guide.md#how-to-read-the-numbers).

## Investigate a spike or alert

Does `sync.example` usually receive most of the upload when downloads peak? Pin the spike in **Site traffic** and choose **Investigate**. In this example, `imagery.example` received the largest share of the upload at each of nine earlier download peaks. Select [Earlier peaks](docs/guide.md#compare-earlier-peaks) to open any of those samples and see what changed.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/investigation-dark.png">
    <img src="figures/investigation-light.png" alt="The upload finding highlights sync.example in the destination table. It received 281 KiB of the 326 KiB sent during the sample.">
  </picture>
</p>

In [Review](docs/guide.md#investigate-one-alert), select an alert and choose **Open evidence** beside the assessment. Each finding takes you to the records behind it. If several processes could account for a transfer, Sillage shows the candidates and leaves the question open.

[**Saved snapshot**](docs/guide.md#saved-alert-snapshots) keeps the flagged minute’s totals available when individual connections have dropped out of history. For future uploads, choose **Settings → Alert snapshots → Details** to save the leading recipients and senders. You can approve a local AI run or share a redacted copy with an MCP client. Each needs your permission for that alert.

An app’s busiest process and its largest recipient can appear in the same minute without exchanging a single byte. For an upload alert, choose [**Run local AI**](docs/guide.md#use-the-local-investigator). The investigator can check how much the process sent to that address on the sampled sockets. Open a citation to see the records behind the explanation.

The investigator uses Qwen3 8B in Ollama on your computer. It runs only on alerts you select. After a completed analysis, **Watch for a repeat** can follow the same app and rule for up to 30 minutes without calling the model again.

Choose **Share this case** to let [Codex or Claude](docs/mcp.md) check the evidence behind a single alert or spike. You can also approve live traffic, recent history or alerts in **Settings → Agent access**. Access starts off. Your client may send approved results to its model provider.

## Measured downloads

[Precision](docs/guide.md#measure-one-tab) is an optional build of Site Inspector that requires debugger permission. Start measuring in each tab, then reload the pages you want to compare. Under **Site traffic → Measured**, select a site and a tab to see how many bytes the browser reported for each host’s completed responses.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/measured-dark.png">
    <img src="figures/measured-light.png" alt="Measured downloads for atlas.example across three tabs in two fictional profiles. The selected tab received 23.6 MiB in 82 responses, grouped by destination.">
  </picture>
</p>

Here, Precision started two minutes into the seven-minute interval. The 47.7 MiB shown for `atlas.example` covers completed downloads in three tabs over the last five minutes. Uploads and connection overhead stay outside that total. When Chromium reports HTTP/3, the destination row shows how much of its download used QUIC.

## Record a command

A build script or a coding agent can start dozens of programs that connect and exit within a second. Put `sillage run --` in front of the command to record the connections of every program it starts. The command keeps its terminal, input and exit status.

```sh
sillage run -- npm install
```

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/runs-dark.png">
    <img src="figures/runs-light.png" alt="A recorded npm run reached two destinations that three earlier runs never contacted. The first is expanded to show that node started a shell, which started curl.">
  </picture>
</p>

Run the same command again to compare it with earlier runs. In this example, an install script started `curl` and reached a network that the last three installs never contacted. [Runs](docs/guide.md#record-a-command) shows when each connection happened, which program made it and how much it moved. A script can stop on a new destination with `--fail-on-new`, and an agent can [read the records itself](docs/guide.md#let-an-agent-read-runs).

## File check

If a download gives you pause, keep it closed. In a build from source, **[File check](docs/guide.md#check-a-file)** can ask a separately installed ClamAV engine for a second opinion on one local file. Sillage leaves the original alone. This experimental feature runs only when you choose a file. Keep your usual antivirus enabled.

## Monorepo

The [engine](scope/engine.py) records samples and reconstructs transfers for the [dashboard](web/). [Platform adapters](scope/platforms/) read connection data from the operating system. [Site Inspector](scope/BraveSource/) and [Precision](scope/Precision/) share a popup and request filters. Precision adds per-tab measurements with a separate permission.

The [development guide](docs/development.md) covers the packages, test suites and browser diagnostics.

[MIT license](LICENSE) · [Third-party notices](docs/development.md#bundled-assets)
