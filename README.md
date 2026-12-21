# Sillage

Sillage is a local network monitor that shows where your apps connect and how much they send and receive. You can trace a spike back to the connections that carried the traffic, even after the app has quit.

[Build from source](docs/development.md#platform-support) · [User guide](docs/guide.md) · [Site Inspector](#site-inspector) · [Site traffic](#live-site-traffic) · [Measured](#measured-downloads) · [Development](docs/development.md)

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/monitor-dark.png">
    <img src="figures/monitor-light.png" alt="Sillage with Loam Browser selected in the app list. The inspector shows its connections alongside the traffic graph.">
  </picture>
</p>

*The screenshots use fictional apps and synthetic traffic. You can [render them locally](docs/development.md#screenshots) without using a personal browser profile or recording a session.*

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

## Measured downloads

[Precision](docs/guide.md#measure-one-tab) is an optional build of Site Inspector that requires debugger permission. Start measuring in each tab, then reload the pages you want to compare. Under **Site traffic → Measured**, select a site and a tab to see how many bytes the browser reported for each host’s completed responses.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/measured-dark.png">
    <img src="figures/measured-light.png" alt="Measured downloads for atlas.example across three tabs in two fictional profiles. The selected tab received 23.6 MiB in 82 responses, grouped by destination.">
  </picture>
</p>

Here, Precision started two minutes into the seven-minute interval. The 47.7 MiB shown for `atlas.example` covers completed downloads in three tabs over the last five minutes. Uploads and connection overhead stay outside that total. When Chromium reports HTTP/3, the destination row shows how much of its download used QUIC.

## Run locally

[Choose a build](docs/development.md#platform-support) for your system. The desktop workbench runs on macOS and [Windows x64 and ARM64](packages/windows/workbench.md). On Windows, extract the ZIP and open **Sillage.exe**. The smaller [TCP monitor](packages/windows/README.md) runs without a history file.

The workbench samples every three seconds and keeps up to seven days of metadata on your device. You can pause collection, [shorten retention or clear history](docs/guide.md#coverage-and-privacy).

For a closer look at a connection, start with the browser or a saved capture.

- [Site Inspector](docs/guide.md#set-up-site-inspector) runs in Chrome, Brave, Edge, Chromium and Vivaldi. Load it in each browser you use and choose which sites it can observe.
- [Packet Lab](docs/guide.md#analyze-a-capture) reads saved PCAP and PCAPNG files with Wireshark and Zeek. On Windows, run **Set up Packet Lab.cmd** once for full analysis. The live monitor records no packet contents.

## Monorepo

The [engine](scope/engine.py) records samples and reconstructs transfers for the [dashboard](web/). [Platform adapters](scope/platforms/) read connection data from the operating system. [Site Inspector](scope/BraveSource/) and [Precision](scope/Precision/) share a popup and request filters. Precision adds per-tab measurements with a separate permission.

The [development guide](docs/development.md) covers the packages, test suites and browser diagnostics.

[MIT license](LICENSE) · [Third-party notices](docs/development.md#bundled-assets)
