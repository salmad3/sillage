# Sillage

Sillage is a network monitor for macOS. It shows where your apps connect and how much they send and receive. You can trace a spike on the graph back to the connections that carried the traffic, even after the app has quit.

[Build from source](#run-locally) · [User guide](docs/guide.md) · [Site Inspector](#site-inspector) · [Site traffic](#live-site-traffic) · [Measured](#measured-downloads) · [Development](docs/development.md)

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/monitor-dark.png">
    <img src="figures/monitor-light.png" alt="Sillage on macOS with Loam Browser selected in the app list. The inspector shows its connections alongside the traffic graph.">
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

When tabs share a connection, the Mac can count the bytes without knowing which tab received them. Select **Shared / unclear** to see [why traffic stayed unassigned](docs/guide.md#how-to-read-the-numbers).

## Measured downloads

[Precision](docs/guide.md#measure-one-tab) is an optional build of Site Inspector that requires debugger permission. Start measuring in each tab, then reload the pages you want to compare. Under **Site traffic → Measured**, select a site and a tab to see how many bytes the browser reported for each host’s completed responses.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/measured-dark.png">
    <img src="figures/measured-light.png" alt="Measured downloads for atlas.example across three tabs in two fictional profiles. The selected tab received 23.6 MiB in 82 responses, grouped by destination.">
  </picture>
</p>

Here, Precision started two minutes into the seven-minute interval. The 47.7 MiB shown for `atlas.example` covers completed downloads in three tabs over the last five minutes. Uploads and connection overhead stay outside that total.

## Run locally

Build on macOS 13 or later with the Xcode Command Line Tools. The repository includes the bundled dashboard. We test on Apple silicon.

```sh
git clone https://github.com/salmad3/sillage.git
cd sillage
make build
open release/Sillage.app
```

Opening Sillage starts a session. Press **⇧⌘P** to pause or **⌘Q** to stop. Sillage samples every three seconds and keeps up to seven days of metadata on your Mac. You can [shorten retention or clear history](docs/guide.md#coverage-and-privacy) in Settings.

Two features need separate setup.

- [Site Inspector](docs/guide.md#set-up-site-inspector) runs in Chrome, Brave, Edge, Chromium and Vivaldi. Load it in each browser you use and choose which sites it can observe.
- [Packet Lab](docs/guide.md#analyze-a-capture) uses Wireshark and Zeek to open saved captures. The live monitor records no packet contents.

## Monorepo

The [Mac app](scope/Sillage.swift) hosts the [dashboard](web/) and starts the [local engine](scope/engine.py). [Site Inspector](scope/BraveSource/) and its optional [Precision build](scope/Precision/) share a [native messaging helper](scope/brave_host). See the [development guide](docs/development.md) for build targets, tests and diagnostics.

[Windows development](docs/development.md#windows) covers the shared engine and TCP socket ownership on x64 and ARM64. The desktop app still requires macOS.

[MIT license](LICENSE) · [Third-party notices](docs/development.md#bundled-assets)
