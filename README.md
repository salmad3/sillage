# Sillage

Sillage is a local network monitor that shows where your apps connect and how much they send and receive. You can trace a spike back to the connections that carried the traffic, even after the app has quit.

[Download and install](#install) · [User guide](docs/guide.md) · [Site Inspector](#site-inspector) · [Site traffic](#live-site-traffic) · [Measured](#measured-downloads) · [Build from source](docs/development.md#platform-support)

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/monitor-dark.png">
    <img src="figures/monitor-light.png" alt="Sillage with Loam Browser selected in the app list. The inspector shows its connections alongside the traffic graph.">
  </picture>
</p>

*The screenshots use fictional apps and synthetic traffic. You can [render them locally](docs/development.md#screenshots) without using a personal browser profile or recording a session.*

## Install

Choose a ZIP for your computer. [Sillage 2.14.0](https://github.com/salmad3/sillage/releases/tag/v2.14.0) includes the desktop app, Site Inspector and the optional Precision extension.

| Download | System |
| --- | --- |
| [Mac · Universal](https://github.com/salmad3/sillage/releases/download/v2.14.0/Sillage-2.14.0-macos-universal.zip) | Apple silicon or Intel, macOS 13 or later |
| [Windows · x64](https://github.com/salmad3/sillage/releases/download/v2.14.0/Sillage-2.14.0-windows-x64.zip) | Intel or AMD |
| [Windows · ARM64](https://github.com/salmad3/sillage/releases/download/v2.14.0/Sillage-2.14.0-windows-arm64.zip) | Windows 11 on Arm |

You can [verify the download](docs/guide.md#verify-a-download) against the release [SHA-256 checksums](https://github.com/salmad3/sillage/releases/download/v2.14.0/SHA256SUMS).

### macOS

1. If you don’t have Apple’s [Command Line Tools](https://developer.apple.com/documentation/xcode/installing-the-command-line-tools/), run `xcode-select --install` in Terminal. Sillage uses the Python interpreter they provide.
2. Unzip the download and move **Sillage.app** to the Applications folder in your home folder (`~/Applications`). Create the folder if needed.
3. Open **Sillage.app**. The app is ad hoc signed and hasn’t been notarized by Apple. If macOS blocks it, review [Apple’s guidance](https://support.apple.com/en-us/102445) before deciding whether to open it.

### Windows

1. Right-click the ZIP and choose **Extract All**. Keep the files together in a folder you control.
2. Open **Sillage.exe** from that folder with your regular account. The executables are unsigned. If a counter is unavailable, check the [Windows coverage notes](packages/windows/workbench.md#first-reading).

Python is included. The desktop uses .NET Framework 4.8 or later and the [WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/).

### First launch

Opening Sillage starts monitoring. Rates appear after the second sample, about three seconds later. Sillage keeps up to seven days of metadata on your device. You can pause collection, [shorten retention or clear history](docs/guide.md#coverage-and-privacy).

- To see which sites initiate requests, choose **Settings → Request sources → Set up**, then [load Site Inspector](docs/guide.md#set-up-site-inspector) in your browser.
- To inspect a saved capture, open [Packet Lab](docs/guide.md#analyze-a-capture). On Windows, run **Set up Packet Lab.cmd** once for full analysis. On macOS, install Wireshark and Zeek separately. The live monitor records no packet contents.

## Follow a transfer

Drag across the traffic graph to open [Investigate](docs/guide.md#start-with-an-unexpected-transfer). Sillage compares the selection with the previous interval of the same length. Select an app to see which addresses accounted for the change, then follow an address back to the processes that used it.

**Review** groups related alerts by app. An upload spike and a sudden increase in destinations appear together. Open the alert to compare the minutes before, during and after it. The **Detail** column tells you how much of each minute the sampler could observe.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/review-dark.png">
    <img src="figures/review-light.png" alt="Review shows two related alerts for the same app and compares its traffic before, during and after the upload.">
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

The **Investigate** button in Site traffic and Review is available in [builds from source](docs/development.md#platform-support) on macOS and Windows. The 2.14.0 downloads predate it.

In the example above, is it usual for `sync.example` to receive most of the upload? Pin the spike and choose **Investigate**. At each of nine earlier download peaks, `imagery.example` received the largest share of the upload. Select the comparison to open any of those samples and see what changed.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/investigation-dark.png">
    <img src="figures/investigation-light.png" alt="The upload finding highlights sync.example in the destination table. It received 281 KiB of the 326 KiB sent during the sample.">
  </picture>
</p>

In [Review](docs/guide.md#investigate-one-alert), open an alert and choose **Investigate** beside the assessment. Each finding takes you to the records behind it. If several processes could account for a transfer, Sillage shows the candidates and leaves the question open.

For a second look at an alert, choose [**Run local AI**](docs/guide.md#use-the-local-investigator). The investigator chooses what to check next, follows the evidence and explains what it can’t establish. For example, the busiest process and the largest recipient can appear in the same minute without exchanging a single byte. Sillage checks the socket counters for that pair.

This option uses Qwen3 8B in Ollama on your computer. It starts on request. The ordinary workbench runs without a model.

## Measured downloads

[Precision](docs/guide.md#measure-one-tab) is an optional build of Site Inspector that requires debugger permission. Start measuring in each tab, then reload the pages you want to compare. Under **Site traffic → Measured**, select a site and a tab to see how many bytes the browser reported for each host’s completed responses.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/measured-dark.png">
    <img src="figures/measured-light.png" alt="Measured downloads for atlas.example across three tabs in two fictional profiles. The selected tab received 23.6 MiB in 82 responses, grouped by destination.">
  </picture>
</p>

Here, Precision started two minutes into the seven-minute interval. The 47.7 MiB shown for `atlas.example` covers completed downloads in three tabs over the last five minutes. Uploads and connection overhead stay outside that total. When Chromium reports HTTP/3, the destination row shows how much of its download used QUIC.

## Monorepo

The [engine](scope/engine.py) records samples and reconstructs transfers for the [dashboard](web/). [Platform adapters](scope/platforms/) read connection data from the operating system. [Site Inspector](scope/BraveSource/) and [Precision](scope/Precision/) share a popup and request filters. Precision adds per-tab measurements with a separate permission.

The [development guide](docs/development.md) covers the packages, test suites and browser diagnostics.

[MIT license](LICENSE) · [Third-party notices](docs/development.md#bundled-assets)
