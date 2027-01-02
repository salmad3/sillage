# Using Sillage

[Monitor](#start-with-an-unexpected-transfer) · [Changes](#see-what-changed) · [Review](#review-unusual-activity) · [Local AI](#use-the-local-investigator) · [Site Inspector](#set-up-site-inspector) · [Packet Lab](#analyze-a-capture) · [Runs](#record-a-command) · [Privacy](#coverage-and-privacy)

[Download and install Sillage](../README.md#install) for macOS or Windows. This guide covers Sillage 1.0.0 Beta 4, Site Inspector 1.5.3 and [Precision 1.6.5](#measure-one-tab). Windows also offers a [standalone TCP monitor](../packages/windows/README.md) without history.

Screenshots in this guide use fictional apps and simulated traffic.

**Monitoring runs on demand.** Opening Sillage starts a session. The first sample establishes a baseline. For the shortcuts in this guide, use **Ctrl** in place of **⌘** on Windows. Press **⇧⌘P** to pause or resume collection. Press **⇧⌘F** to freeze a moving table while sampling continues. Minimizing the window keeps the session running. Sillage doesn’t start at login.

## Upgrade Sillage

Install Beta 4 manually if you use an earlier beta or Sillage 2.x. The first beta restarted the version series at 1.0.0, so the new build has a lower number than 2.x.

[Verify the new ZIP](#verify-a-download). If you see **Graph only**, wait for history to catch up before upgrading. Quitting Beta 2 discards readings still waiting in memory.

Quit Sillage before replacing the app. If you might need to return to the older version, [back up the data folder](compatibility.md#beta-upgrades) now. Open the new version under the same account to continue using your local history.

- On macOS, replace `Sillage.app` in `~/Applications`.
- On Windows, extract the entire ZIP into a new folder and open `Sillage.exe` there. If you use the full [Packet Lab](../packages/windows/workbench.md#packet-lab), run **Set up Packet Lab.cmd** in the new folder with Sillage closed. Before removing the old folder, update any `PATH` entry and the Python and adapter paths in your MCP clients.

Leave your history in place. On the first launch, Beta 4 may reorganize older process and connection records so it can retire them more efficiently when [history reaches its limits](#coverage-and-privacy). Monitoring starts once Sillage finishes preparing your history.

If you use Site Inspector, choose **Settings → Request sources → Set up again** and reload the extension in each browser. For [Precision](#measure-one-tab), load the folder from the new download before deleting the old copy.

Use the MCP adapter from the new download. Restarting Sillage ends [workbench approvals](mcp.md#ending-access). The separately registered [saved runs server](#let-an-agent-read-runs) keeps its access.

## Close the window

The first time you close the window, Sillage asks whether to keep recording. **Settings → When you close the window** changes the answer.

- **Keep recording.** The window goes away and Sillage stays in the Mac menu bar or the Windows notification area. On Windows, the icon may be behind the arrow beside the clock. Use its menu to show the window, pause or quit. Opening Sillage again also brings the window back.
- **Quit.** Recording stops with the window.

**Quit Sillage** always stops recording, as does signing out or shutting down. Sleep leaves a gap in the record.

## Start with an unexpected transfer

The physical traffic graph keeps updating while the window is minimized, even with menu bar or tray rates off. Each reading shows the same rate live and in history. A longer interval shows the total bytes transferred divided by the measured time.

**Graph only** means the graph is ahead of saved history. Hover over the status to compare the two times. App details, peak searches, exports and investigations use saved readings.

Sillage keeps a [recovery journal](#coverage-and-privacy) beside your history. When you reopen Sillage, it restores readings from the journal, even after an unexpected exit. If you see **Recovery unavailable**, wait for history to catch up before quitting. **Pause** discards pending readings. Use **Freeze view** to hold a value on screen while recording continues.

The queue holds up to 100 readings, about five minutes at the usual pace. A busy computer can reach the size limit sooner. If the queue fills, older readings can be lost. If the disk itself stalls, the live graph can briefly show a reading before the journal has saved it.

1. In **Monitor**, move across either time track. Both readouts follow the same instant. The copper edge represents measured values. The gray lines show increasingly smoothed versions of the same data. Each track has its own vertical scale. Compare rates using the numbers on the right.
2. Drag horizontally across a spike to open **Investigate**. Selecting a track label opens its peak. Clicking an alert marker opens the event investigation. With keyboard focus on the timeline, use **←** and **→** to scrub, hold **Shift** to extend and press **Return** to inspect.
3. Compare the selected window with the immediately preceding window of equal length. Check both coverage figures. Gaps, pauses and short sessions can distort percentage changes. Sillage withholds relative changes when either window has under 90% coverage for that measurement. The date button accepts exact local times.
4. In **Investigate**, open the **Changes** tab to rank applications by the absolute change in bytes transferred. **New IPs** means addresses absent in the preceding window. A new address may be a different host for a familiar service. Both windows need at least 90% socket coverage for that tab and New IPs. A change in direction or destination count can matter even when the total byte count stays the same.
5. Select an application or IP to narrow the results. **Map** connects the busiest app and IP pairs. Select a band to focus on those sockets. Band width scales with the square root of traffic volume. The map uses the returned socket list and shows up to nine applications, nine addresses and eighteen pairs. Use the back arrow to reverse a selection.
6. The **Sockets**, **Processes** and **Alerts** tabs show related records. Each list can include up to 150 results. With an IP filter, process and alert matches are associated by application. A single process may span both sides of the selected window, so a process peak can come from outside it.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../figures/investigate-dark.png">
    <img src="../figures/investigate-light.png" alt="Investigate compares two adjacent intervals and lists the apps and destinations that contributed to the selected interval.">
  </picture>
</p>

## See what changed

**Changes** compares each app with its own past and lists what it did for the first time that day.

- **A new company.** The app contacted a company that it had not contacted on any recorded day. The table shows the time of the first contact and how much moved.
- **A large upload.** The app sent at least 50 MB to the internet and at least three times as much as on a typical day. Only days that Sillage watched for about as long are compared.
- **A new app.** The app is absent from the whole record, which starts on the date under the heading. An app that you use twice a year can appear here again.

Sillage judges an app once it has used the network on three earlier days, each watched for half an hour or more. [Keep it recording with the window closed](#close-the-window) to cover more of the day. Shorter days still count as contact. Until then, the app is under **Still learning**. Browsers and similar apps meet new companies on most days, so a new one there means little. They are under **New companies most days**, and only a large upload brings them to the top. **As usual** lists the rest.

macOS runs many services of its own, and one can appear or reach a new network on any day. They share one line, **New in macOS services**, with the companies they contacted. A service that sends at least 50 MB is listed with the apps. Some services work for other apps, so a download that an app asked for can appear under a service such as `nsurlsessiond`. Windows services are judged like any other app.

The bars show how much the app sent to the internet on each of the last 14 days. They line up with the days at the top. After an upgrade, the record starts from your saved history. Those days show who was contacted and leave the amounts out. An orange bar after the first marks a day on which the app returned to the new contact. Select a day at the top to see what was new then. A day without a record says so.

### Changes after an update

Sillage notes the version of an app the first time it sees one of its processes connect. When a new contact follows an update by no more than three days, the row shows both versions and the time the new one first started. That establishes the order of events. An app can also change what it does without an update, so the update may be a coincidence.

On a Mac, the product and version come from the app itself. On Windows, they come from the program file. Sillage shows an update only when the product stays the same and the version number rises. Some programs leave these details out, so an update can go unnoticed.

### Company names

A name comes from the owner of the network behind an address. Networks that belong to one large company count as one place, so a move between Google’s networks is not a new contact. A site or app can run on a network that someone else owns. `Amazon` often means a service hosted at Amazon. **Unlisted network** means Sillage has no owner for the address. Ranges shared by VPNs and proxies, including Tailscale’s, are listed there too. **Local network** covers every device near you.

Most new contacts have an ordinary reason, such as a new feature or a service that moved. Choose **Connections** to see the addresses, times and processes behind it while the detailed history lasts.

### What the daily record holds

The detailed history lasts at most seven days, which is too short to learn a habit. For Changes, Sillage keeps one line for each app, network and day. It holds the network’s registered owner, the first and last time of contact and the bytes received and sent. A second list holds each app’s product name, versions and when they were seen. A third holds how long Sillage ran each day. On a Mac, a fourth notes which apps are part of macOS. None of them contains addresses, ports, sites or process details.

The record stays on your computer for 90 days. It needs the seven-day history setting. A shorter setting turns Changes off and erases the record. **Settings → Clear history** erases it too.

## See where your traffic goes

**Map** draws the traffic of the last five minutes, or the last hour. Your apps are on the left and the companies they reached are on the right. A thicker line carried more data. Dots move along a line that is in use, toward the company when most of the traffic is going out.

Select an app, a company or a network to follow its lines. The details below the map list its connections.

### Trace the routes

Your own traffic doesn’t show which networks carry it, so Sillage has to ask. **Trace the routes** sends test messages to one address of each company on the map, up to 24 of them. They are the kind that `ping` sends, at most 48 for each address, and hold no information about you. Each router on the way can reply that a message stopped there. Its address shows who runs it.

Opening the map sends no probes. Sillage traces routes to addresses your apps have used when you choose **Trace the routes**, [start a slowness check](#find-out-why-something-is-slow) or [enable Provider history](#keep-a-provider-history).

The routes stay in memory. Sillage forgets them when you quit, clear the history, pause, sleep or switch to a network with different local addresses or adapters. If your route changes without either signal, choose **Trace again**. A failed trace leaves that address without a route. Pausing stops a trace that is still running.

### What a route can tell you

- **Your ISP** is the network that most routes enter after your own router. When the routes disagree or too few of them answer, Sillage names no provider. On a shared connection, at work or in a hotel, it can be the provider of that place.
- A dashed line means that a router didn’t answer, has no listed owner or hasn’t been traced. Many routers never answer, and a firewall can block the replies.
- The route belongs to the one address shown. Another address of the same company, or the same one tomorrow, can take a different way. Replies can also return by another path.
- Times cover the round trip from your computer to that point. A router often answers slowly when it is busy, so a high time in the middle means little if the next stop is faster.
- A VPN hides your provider and everything before its exit. Sillage marks routes that it recognizes as a VPN or tunnel. Some VPNs look like an ordinary network adapter, and their operator can then appear as the provider.
- The map shows networks, not places. The registered owner of an address says little about where a router stands.

Sillage sees the traffic of this computer only. Other devices on your network don’t appear. On Windows, byte counts need administrator access. Without it, a dash replaces the amount and the lines still show who is in touch with whom.

## Find out why something is slow

1. Open **Map** and choose **Is something slow?** You can also select a company on the map and choose **Is it slow?**
2. Choose the company that feels slow, or **Everything**.
3. Choose **Start the check** and keep using your computer as you were.

The check sends small test messages for about 15 seconds. They go to one address of each company, for up to six companies that your apps used in the last hour. Some stop at your router or your provider on the way, which shows how long that part takes. Sillage traces the route if it has no route for that address on this network or if traffic to the address has switched into or out of a tunnel. Nothing is sent until you start the check, and **Stop** or pausing ends it.

| Result | What the answers showed | What to try |
|---|---|---|
| The delay is at home | Your router answers late, and so do most companies behind it | Move closer to the router, restart it or try a cable |
| An app is filling your connection | Most companies answer late while one app moves most of the data | Pause that app and check again |
| The delay is at your provider | Your router is quick. Your provider’s first router and most companies are late | Restart the modem, then send the results to your provider |
| The delay is beyond your router | Your router is quick and most companies are late, but your provider’s first router is quick too or doesn’t answer | The same |
| The delay is on your side | Most companies answer late, but a VPN or a silent router hides which part is to blame | Turn off the VPN or restart the router, then check again |
| The delay is at one company | That company answers late, and most others answer as usual | Wait. Nothing at home will speed it up |
| The way to the company is clear | The company answers as usual | Its own servers may be busy. The check can’t see inside them |

**Copy results** puts the answer and its times on the clipboard as text, for example for a message to your provider. It includes the names of the companies that were checked.

### How the check decides

- *Usual* is the middle round trip of earlier connections to that company, once at least 20 are on record. An answer is late when it takes clearly longer than that. Without a record, only a change during the check or a time above 300 ms stands out.
- A company is slow when a quarter of its answers are late or lost.
- Routers often answer test messages late, or not at all, while they pass other traffic on at full speed. Sillage therefore blames a router only when most companies behind it are slow and its own delay is large enough to explain theirs.
- Some companies ignore test messages. Their row then shows the round trips of your own connections, if there are enough, or **No answer**.
- The check measures how long answers take. It doesn’t measure download speed, DNS lookups or how long a server needs to build a page.
- It describes the moment it ran. If the trouble comes and goes, check again while you notice it.

## Keep a provider history

Trouble that comes and goes is hard to show to a provider. Provider history records when it happened, for how long and where it began.

1. Open **Map** and choose **Provider history**.
2. Choose **Start recording** and leave Sillage running. [It can keep recording](#close-the-window) after you close the window.
3. Come back after a few days. Each day is one row of 24 hours, so trouble that returns at the same time forms a column.
4. Choose **Copy for your provider** to put the times on the clipboard as text.

Provider history is off until you start it. While it is on, Sillage sends small test messages to your router, your provider and a few companies that your apps already use. A round goes out every 30 seconds, or every 5 seconds when something looks wrong. The first round on a network also traces the routes. **Stop recording**, pausing or quitting ends it, and the record stays.

| Entry | What the answers showed |
|---|---|
| **Down** | None of the companies answered at least three rounds in a row, and no app received data |
| **Slow** | Most companies answered late for a minute or more, or a quarter of the messages to several companies were late or lost |
| Began beyond your router | Your router kept answering normally |
| Began at home | Your router was silent or late too, or one app was filling the connection |
| May have begun at home | Your router ignores test messages, so its part is unknown |

### Limits of the history

- *Beyond your router* includes your modem and the cable to your home as well as your provider. Restart the modem before you call.
- If your modem and router are one device, a fault in its modem part also counts as beyond your router.
- Sillage records only while it runs and your computer is awake. The chart joins gaps of up to two minutes for readability. The total time watched excludes those gaps. Local test failures leave gaps too.
- If your computer wakes during an outage, the outage is added once your provider answers again. Until then Sillage can’t tell whether it is still on the same network.
- Start and end times can be off by about half a minute.
- It doesn’t measure download speed. A connection can answer quickly and still be slower than the plan you pay for.
- It holds while a VPN is on, because the VPN hides your provider.
- Each provider has its own record, so a laptop can keep home and work apart.
- The record stays on your computer for 90 days and needs the seven-day history setting. Shortening history erases the record and suspends checks. Choosing seven days again lets you resume them. **Clear history** erases the record and pauses monitoring. Use **Stop recording** to turn off future checks.

## Work with linked panes

- Select a row in **Applications**, **Connections**, **Processes** or **Interfaces**. The right pane follows the selected row. Use **↑** and **↓** to move, then **Return**, double-click or the expand button for more detail. **Esc** closes the inspector drawer.
- Right-click a row or press **Shift + F10** to see actions for that app, process, interface or connection. Use the arrow keys and Return, or Esc to dismiss. The menu holds the displayed row still while sampling continues.
- In the inspector, select **Public**, **Local** or **Other** to filter sockets. The bar shows shares of combined incoming and outgoing rate across the app, and the counts describe visible sockets. Private, loopback and link-local peers appear under Local. Other includes listeners and multicast. Public describes the address range, without inferring who operates the service.
- On macOS, in **Connections**, use the filter button and **UDP bound** to find datagram sockets with a local port and no fixed peer. A binding alone cannot show whether a remote host can reach it. **TCP listen** is a separate view.
- Select **Isolate traffic** for one app’s latest 30 samples. Select another app to follow it, or **Show totals** to return to all physical interfaces. Isolating an app changes the display only. The app inspector’s observed outgoing bytes cover the peer sockets currently visible since their individual baselines.
- Open **System** or **Review** in the right pane. The bottom status bar also links to processes, peers, listeners and health details.
- The sliders beside **7d** control the tracks, right pane, compact rows and chart surface. Drag either pane divider to resize it. Double-click a divider to reset its position. Sillage saves these choices locally between sessions. **Settings** offers system, light and dark themes and an optional throughput display in the Mac menu bar or Windows notification area.
- Click a sortable heading to sort. Drag header edges to resize columns and right-click a header to hide or restore fields. **Option + ←/→** resizes a focused header. **Shift + F10** opens its menu. Column choices last for the current session. Narrow panes hide some lower priority columns until you restore them from the header menu or widen the pane.
- **⌘K** finds apps, PIDs, IPs, saved views and commands. **⌘F** opens the table search. In Connections, the sliders beside search filter by interface, scope, state, port, minimum rate, round trip time and pinned apps.
- Pin up to 30 apps. Find them in the application filter. Save up to 12 named views using the bookmark with a plus. Open the top bookmark to recall or remove a view.
- The download arrow exports the current page or selected analysis list as CSV, including underlying fields even if their columns are hidden. Times are Unix seconds and byte counts use raw bytes. Choose a private, unsynced local folder. Exported files and clipboard copies are outside history cleanup.

## Interpret totals

**Partial** means one or more rate sources have no reliable comparison yet. A dash means unavailable. A zero transfer rate means the sampled counters showed no measurable change. The charts leave gaps for unavailable rates. Sillage cannot verify coverage for readings saved before the original 2.2 release. Those builds did not record whether physical counters were available.

If a sample contains only part of the socket list, Sillage displays the rows it could read. It withholds unreliable rates and restarts measurement after a clean baseline. Transfers during the gap can go unmeasured. The burst detector needs time to learn again after a restart or failed source. A second live collector cannot share the same history folder.

**Monitor** and unfiltered **Investigate** measure physical network interfaces. The interface list separates tunnels, loopback and other links. App totals and filtered investigations use socket bytes, including local or VPN layers. Avoid adding those layers to physical totals. Bytes count at the poll ending within the selected window.

**History** shows retained socket sessions, process records and per-minute app totals. The connection list selects sessions by the last time Sillage saw them. Their totals can include bytes from before the selected period. When the start of a session ages out of retained history, Sillage resets its counters. Use **Investigate** to count bytes within a specific interval.

## Review unusual activity

1. Press **⌘7** to open **Review**. **To review** groups unreviewed events for the same app within a span of up to 10 minutes. When several apps first go online, expand **first public connections** to see the individual groups on that page. **All events** lists individual alerts, including reviewed ones. From **Monitor**, select an app and choose **Alerts → Review this app** in the inspector, or open the compact **Review** pane.
2. Start with the highest priority. The labels help you decide what to check first. They cannot establish whether an app is unsafe.
   - **Check now** pairs an unusual public-IP upload with a newly observed TCP listener or many public addresses. A first connection combined with an upload spike alone remains at Investigate.
   - **Investigate** covers a new listener, many public addresses, sustained outgoing traffic, an unusual public-IP upload or high CPU and memory together.
   - **For context** includes a first public connection or a CPU or memory alert on its own.
3. Read the timestamps and measurements in **Summary**. In **Wider view**, the timeline includes up to two minutes before and after the group. Check coverage for gaps. The last 15 minutes can have overall readings even when socket and process details are missing. **Inspect app** takes you to the app in Sillage.
4. In **Wider view** for a transfer or a large number of connections, the orange line shows outgoing traffic. Vertical marks indicate events. Select an address to focus on that peer. Use **← Review** to return. “Before” compares the same app name over the preceding window, with at least 90% socket coverage in both equal periods. The filter above the figures identifies the traffic included. Public upload spikes, many public addresses and isolated first connections default to **Public IPs**. **All sockets** includes local traffic. The filter follows you into the timeline. Recorded events keep their original definitions. Use **↑** and **↓** to move between groups.
5. Choose **Mark reviewed** to remove the group from the queue. The button shows how many events you’ll mark together. **Undo review** brings the group back. Reviewing leaves future alerts, traffic and firewall settings unchanged.

If a port opened unexpectedly, check the app and its [incoming connection settings](https://support.apple.com/en-euro/guide/mac-help/mh34041/mac). For sustained CPU or memory use, compare the process with [Activity Monitor](https://support.apple.com/en-ca/guide/activity-monitor/actmntr1006/mac).

### Default alert rules

Change individual rules, thresholds or durations in **Settings → Alert rules**.

- The first sample establishes which apps and listeners are already present. Later samples flag new non-loopback TCP listeners and apps newly observed with a public IP peer.
- After the first minute, Sillage alerts when it observes at least 40 distinct public IPs for one app in 60 seconds. Transfers in either direction and newly connected sockets count. An idle socket does not renew its timestamp. The count alone cannot tell you which side opened a connection. Browsers, video and sync tools can reach this threshold during normal use.
- One rule detects sustained outgoing traffic of at least 5 MiB/s for 6 seconds across all of an app’s sockets. Another looks for public-IP uploads at least 8 times the app’s recent average and at least 1 MiB/s for 9 seconds. The baseline needs 3 minutes of history and at least 45 earlier samples. It uses up to 5 minutes of the current session, excluding the latest 15 seconds.
- CPU at 85% of one core for at least 45 seconds and summed resident memory of 3 GiB for a minute also trigger alerts. Per-process CPU can exceed 100% on multiple cores. Shared memory can appear in several processes.
- Each rule limits repeat alerts for the same app. Marking a group reviewed does not change these intervals.

## Investigate one alert

Choose an item in **Review**. A group can contain several events. Select the event by rule and time above the tabs. The default is the most actionable rule in the group. Click an alert marker in a timeline, an app’s recent alert in Monitor, or a row in **All events** for an individual investigation. Escape closes that view. Reading evidence leaves review status unchanged.

Choose **Open evidence** beside the assessment. **Largest recipient** and **Process evidence** rank addresses and processes separately for the flagged minute. The busiest process may have sent its data elsewhere.

When one public IP clearly received the most data, open **Upload trace** to see which processes sent bytes to that address. **At flag** covers the minute ending at the alert. **Later** counts subsequent samples for the same app and IP. The combined total can include several transfers. Select **By process ID** to see individual senders and any recorded parent. **Verify signature** checks the executable on disk if Sillage can still match the running process.

**Earlier uploads** compares the flagged minute and the combined period separately. Each row counts how often the same app sent at least that much to the same IP in earlier periods of equal length. Sillage ranks the volume only with at least ten active periods spanning an hour. Periods with less than 90% poll coverage drop out. The median includes only periods with a recorded upload. A successful poll can still miss individual sockets. If the volume stands out, check what the app was doing at the time.

Several services can share an IP. **Request hostnames** shows what Site Inspector saw for the same browser, address and port during samples with uploads. A match can suggest where to look, but it cannot establish which service received the bytes. Process names, hostnames and signature results stay out of the local model’s input. Sharing a case over MCP excludes the upload trace.

For a connection warning, Sillage looks for the browser report that triggered the alert. If that report has expired, another connection to the same host can’t explain the warning. The table shows the remaining observations without highlighting a replacement.

- **Summary** explains the assessment, preserves the original measurement and compares the app’s traffic before, during and after the event. “At flag” is the 60 seconds ending at the alert. Each byte estimate belongs to the sample at the end of its polling interval. Public-IP traffic is the default. The sustained outgoing traffic rule includes local sockets. A CPU or memory alert can coincide with traffic that had a completely different cause.
- **Visible** counts addresses on overlapping socket sessions. **Active** counts addresses with a nonzero byte change. **New** counts addresses absent from this app’s earlier retained socket history. Each comparison needs at least 90% detail in that minute and the preceding minute. The percentages reflect sampled time. Gaps can change these counts, and so can very short connections if [close reports](#coverage-and-privacy) are unavailable. The original rule reading can differ from reconstructed visibility, particularly for alerts recorded before 2.2.
- **Destinations** groups addresses by network operator. Filter to **At flag** for IPs that appeared in the last sample of this minute. Expand a network for ports, observed bytes and later activity at those same addresses. Select an IP for the app and time in **Investigate**. Follow-up can span up to 30 minutes. Recent alerts, gaps in sampling and heavy system load can shorten coverage. An absent later sample does not prove an exchange stopped. Refresh to include newly acquired samples. Each main list shows up to 150 records. A linked connection check can show up to 60 browser observations.
- Sillage looks up addresses locally in the November 1, 2026 [IPtoASN](https://iptoasn.com/) routing snapshot. Routes change and many unrelated sites can share an operator. A match to AS30286 includes a privacy note based on [LexisNexis ThreatMetrix](https://risk.lexisnexis.com/global/en/products/threatmetrix). Provider capabilities cannot establish which feature a site used.
- **Processes** identifies observed processes and their parent IDs when available. Session peaks can come from outside the minute. **Verify** checks the executable on disk for a matching live process. Windows also checks the exact process creation time against the active session. A signature check cannot verify past code or browsing intent.
- **Wider view** in the review queue retains the wider group timeline, public versus all-socket switch and app inspection. **Mark reviewed** acts on the whole selected group. Use **All events** to review one event at a time.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../figures/destinations-dark.png">
    <img src="../figures/destinations-light.png" alt="The New filter shows addresses the app had not contacted earlier in the retained history.">
  </picture>
</p>

### Saved alert snapshots

On a busy computer, connection records can reach their limit while the alert is still in Review. Open the alert and choose **Saved snapshot** to see what Sillage recorded when the rule fired. The snapshot covers new app, traffic, listener and resource alerts. Browser connection warnings use the original Site Inspector records. Sillage cannot rebuild an expired minute for an older alert.

Choose **Settings → Alert snapshots** to control what survives.

- **Totals** keeps the app’s sampled bytes, active address count and coverage for the minute ending at the alert. This is the default. The alert itself still names the app.
- **Details** can also save up to five public IPs for a traffic alert, process names and IDs for a resource alert, or ports and process IDs for a listener.
- **Off** deletes the snapshots and stops saving new ones. Switching from **Details** to **Totals** deletes detailed snapshots. **Clear snapshots** removes all snapshots and leaves your setting, alerts and other history intact.

With **Details** on, a saved **Upload trace** requires at least 54 seconds of coverage, a valid final sample and one public IP that received the most bytes. Sillage keeps up to five sender labels and their byte counts. For up to 30 minutes, it adds later uploads by the same app to that IP. **Other or unknown** includes senders outside the original list. A matching name and ID cannot prove the same process kept running.

Sillage keeps at most 256 snapshots in the local history database. Each expires when the start of its minute leaves the history window, or sooner if the alert is removed. Shortening the window also shortens existing deadlines. Lengthening it cannot restore or extend them. **Clear history** removes snapshots too.

Snapshots exclude browser reports, file paths and packet contents. If the minute contains more than 60,000 socket changes across the computer, Sillage marks the totals unavailable and omits the ranking.

### Investigate a saved snapshot

With monitoring active, open **Review**, select the alert and choose **Saved snapshot**. If you want to know how much the leading sender uploaded after the alert, check the **Later** column. The total includes only the samples Sillage collected for that recipient.

- Choose **Run local AI** and confirm one run on this snapshot. Citations lead back to the saved measurements. Each retry needs fresh approval, even if automatic analysis is on for ordinary alerts.
- Choose **Share snapshot** to [pair an MCP client](mcp.md#approval). Confirm the code and choose how long the client can read this snapshot. Leaving the snapshot ends access. The client may keep results or send them to its model provider.

The approvals are independent. Sillage sends the rule and measurements from the view you approved, including any saved sender counts, resource readings or listener protocols. It omits app and process names, process IDs, addresses, network operators, ports and exact times. To include later samples, reopen the alert with fresh evidence and approve the new view.

### Use the local investigator

On macOS and Windows, you can ask a local model to investigate one alert in **Review**. The investigator chooses checks based on what it finds and links its explanation to the records you can inspect. The workbench, including [earlier peak comparisons](#compare-earlier-peaks), works without a model.

1. Install and start [Ollama](https://ollama.com/download) on the same computer. In Terminal or PowerShell, run `ollama pull qwen3:8b` to download [Qwen3 8B](https://ollama.com/library/qwen3:8b) separately. If you already have `qwen3:8b-q4_K_M`, Sillage can use that copy.
2. Open **Review**, select the event and choose **Open evidence → Run local AI**. The first run can take longer while Ollama loads the model. Each run has a two-minute limit. Monitoring continues. **Stop** ends the run and leaves the original evidence open.
3. Read the explanation and what remains unclear. Select a citation to see the corresponding records, then **Back to AI** to return. Expand **evidence checks** to see which checks ran and what each found. Sillage’s rules determine the priority and next step. The model can misinterpret the evidence, so check the measurements before acting.

For an upload, start with **Socket check** when it’s available. Suppose one process sent most of the data and one address received most of it. Sillage checks their intersection on the same sockets in the flagged minute. Tied leaders, a reused process ID or incomplete records can leave that link unresolved. Even an exact match says nothing about the contents or purpose of a transfer.

After an analysis finishes, **Run again** uses the same records. In an ordinary investigation, **Refresh evidence** reads the alert again, clears the previous interpretation and highlights changes in the recorded minutes or nearby alerts. You can then request a new analysis.

For an ordinary alert, choose **Watch for a repeat → Start watch** while monitoring is active. Sillage looks for the next alert from the same app and rule for up to 30 minutes while the investigation stays open. The watch makes no model calls. You can pause, resume or stop it. Paused time counts toward expiry and appears as a gap. A match shows the time to look for in Review. Refreshing the evidence or closing the investigation ends the watch.

To run the investigator on alerts you open this session, check the option at the bottom of the dialog. Opening the queue alone never starts a run. Closing the investigation stops unfinished work. Pausing monitoring, changing retention or switching Request sources on or off resets the option. The investigator cannot mark an alert reviewed, change a rule, start a capture or block traffic.

Sillage sends the alert category, rule priority and selected observations, including counts, amounts, relative times and coverage, to local Ollama at `127.0.0.1:11434`. It omits app and process names, addresses, domains, identifiers, exact timestamps, page contents and packet data. Sillage keeps the analysis in memory and writes no AI reports to history. Use a local Ollama service you control. The service runs separately and has its own logging settings.

If you see **AI unavailable**, check that Ollama is running and [list the installed models](https://docs.ollama.com/cli) with `ollama ls`. Look for one of the two local model names above, then choose **Retry**.

### How much concern is warranted?

The assessment uses local rules. It cannot determine whether content was sensitive or whether an app is trustworthy. A public upload spike together with a new listener or a high public address count within ten minutes gets the most attention. Previously reviewed nearby events can still inform the assessment. The queue itself counts pending events only.

For a destination-count flag, Sillage shows **Lower concern if expected** only when all of the following hold.

- The alert sample is valid, the lists are complete and all three minutes have at least 90% detail. A full minute has passed since the alert.
- During the alert minute, the app received more than it sent and sent at most 1 MiB.
- In the following minute, the number of active IPs fell and the outgoing byte count did not increase.
- No nearby upload or listener warning raised the priority.

The 1 MiB cutoff is a display heuristic. A small transfer can still matter. Resource-only alerts primarily warrant a performance check. If you were idle or do not recognize an app, inspect the recipient and process before marking the event reviewed.

## Agent access to the workbench

[Set up Codex or Claude](mcp.md) on the computer running Sillage. In **Settings → Agent access**, approve live traffic, recent history or alerts for one connection. To share just the evidence on screen, open an investigation and choose **Share this case**. The client can send results to its model provider.

## Read Windows counters

Open **Connections** and select a peer to check the counter status. A dash means Sillage lacks a measurement. An asterisk means the app total covers only some connections. If Windows withholds counters, verify the build before running it as administrator under the same account. Limited access can leave large gaps even when the sampler runs on schedule.

For an established TCP connection, **Round trip** shows the smoothed time between a transmission and its acknowledgment. A nearby peer can register 0 ms. The monitor summarizes the current readings across sockets. **Retransmitted** counts bytes sent again since the last sample. The connection inspector shows the total observed on that socket. Uploads already include those bytes. Check for a sustained increase alongside rising round-trip times before drawing a conclusion from one burst.

UDP rows describe active peers. An idle interval can separate two bursts into different rows. A peer on UDP port 443 alone cannot establish that a browser used QUIC. For a confirmed HTTP/3 download, follow the site into **Measured**. The HTTP/3 amount under a destination is part of that destination’s total.

## Investigate an executable

Select **Processes** or a running socket. Expand the inspector to follow parents and children. **Check signature** inspects the file on disk. Windows checks the embedded Authenticode signature using cached trust information. A file signed through a catalog can lack an embedded signature. The macOS inspection worker runs with network access disabled. It can show the path, bundle, signing identity, architecture and a SHA-256 digest for executables up to 32 MiB. The signature result checks executable integrity. It does not verify the entire bundle, notarization, current revocation status or safety. An ad hoc signature can be valid. Sillage runs the check on demand and leaves the results out of the activity database.

## Check a file

**File check** is experimental and available in builds from source. Use it before opening a download or attachment. It checks one local file up to 64 MiB. It cannot tell whether a program has already run or whether a past connection was harmful.

1. Install the [official ClamAV package](https://docs.clamav.net/manual/Installing.html) separately. On Mac, use the macOS installer. On Windows, extract the 1.4.7 x64 or 1.5.5 ARM64 ZIP so that `clamscan.exe` sits directly in `C:\Program Files\ClamAV`. See the [supported builds and signature locations](development.md#file-check).
2. Configure [FreshClam](https://docs.clamav.net/manual/Usage/SignatureManagement.html) and keep it running on a regular schedule. It downloads the signature databases from ClamAV. Sillage requires daily signatures published within the last three days. It never starts the updater.
3. Open **File check** from the toolbar or command search. Select a local file. On Mac, choose a file outside iCloud Drive. Folders, links, network shares and cloud placeholders are outside the check. Leave the page open until you see the result.

| Result | Next step |
| --- | --- |
| ClamAV found a match | Keep the file closed. Check the signature name with your security team or antivirus provider. A match can be a false alarm. |
| ClamAV reported no match | Verify the source before opening the file. New threats and content the scanner could not interpret can go undetected. |
| File check incomplete | Follow the reason shown. Update stale signatures, wait for a file to finish saving or ask your security team to inspect content the scanner could not read. |

Sillage checks a private temporary copy. It never opens the file as a program, uploads it, deletes the original or moves it to quarantine. Leaving the page clears the result and requests cancellation. File check keeps the selected path and verdict out of traffic history, exports, the local AI investigator and MCP. An interrupted check can leave a temporary copy until the next launch or check. See [cleanup and verification](development.md#file-check).

## Set up Site Inspector

Sillage can measure a browser’s connections on its own. To see which sites initiated requests, load Site Inspector in **Chrome, Brave, Edge, Chromium or Vivaldi**. The extension can only report requests made after setup. Sillage never reads browser history.

1. Launch each browser once. In Sillage, choose **Settings → Request sources → Set up**. Review the prompt. Sillage registers its helper for your account and opens the extension folder.
2. Open `chrome://extensions` in Chrome or Chromium, `brave://extensions` in Brave, `edge://extensions` in Edge or `vivaldi://extensions` in Vivaldi. Enable **Developer mode**, choose **Load unpacked** and select the folder Sillage opened. On Windows it is `%LOCALAPPDATA%\Sillage\BraveSource`. On macOS you can press **⇧⌘G** and enter `~/Library/Application Support/MacScope/BraveSource`.
3. Choose which sites the extension can observe. Repeat the second step in each browser, using the same folder. Leave it in place. After adding a browser, moving Sillage or updating the app, choose **Set up again**. This refreshes the helper registrations and the standard extension. Reload Site Inspector in each browser. [Precision updates separately](#measure-one-tab).
4. With Sillage running, open a public website and check **Link** in the extension. Allow up to 30 seconds to reconnect after a pause. In **Browser activity**, choose a browser to see its traffic and connection checks. On a new alert, open **Request sources** to examine the matches for that app.

To revoke access in one browser, remove the extension there. **Turn off** in Sillage removes the helper registrations and erases saved matches, connection checks, related alerts and Precision measurements for every browser. Remove Site Inspector from each browser to revoke its permissions. **Clear history** deletes recordings and pauses monitoring while keeping the setup preference.

The companion has permission to observe HTTP(S) requests on allowed sites. It sends a reduced record through [native messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging). Matched responses can store sensitive hostnames, a reported initiator host or extension ID, IP, effective port and timestamps. No cookies, URL paths, query strings, headers, page contents or tab titles are saved. Browser rows use the same history window as socket metadata with limits of 100,000 matched responses and 20,000 connection checks. The receiver uses a local socket on macOS and a named pipe on Windows. It listens only while collection and Request sources are enabled. The helper can remain idle briefly while disconnected. Standard Sillage socket sampling still covers the browser as a whole, including private windows.

The [browser request API](https://developer.chrome.com/docs/extensions/reference/api/webRequest) can report the initiator of a response. A frame, background worker or extension may originate it. The API restricts access to other extensions’ requests and can omit the initiator. When an extension ID is supplied, compare it with the IDs on that browser’s Extensions page in Developer mode. The companion skips private windows, cached responses, missing server IPs and local server addresses. Many responses will have no matching socket sample.

An “Arriving IP” match means a response correlated with an address first seen in that minute’s final sample. Other “At flag” matches share the sample time. Both require a change in the same browser’s socket counters for that public IP and port during the same poll. Each poll covers up to three seconds. Timestamps have one-second precision. Identical observations within a second merge only within the same browser. Sillage shows up to 100 matches. Different requests, tabs or profiles may share connections. Matches can suggest an explanation but cannot allocate an exact byte count, prove a specific tab caused the flag or reveal the payload. Same-account local processes can affect this metadata. Treat it as an investigative lead.

## Inspect the current site

Open **Sillage · Site Inspector** in the browser’s Extensions menu. The popup uses the public hostname of your active tab. Its five-minute estimate covers that hostname in the current browser, including direct navigations. Other tabs and profiles in the same browser can contribute. The estimate cannot isolate one tab, frame or document. Activity from a different subdomain or worker can have a different reported source.

- Click **Review** for destinations with a recorded connection problem, HTTPS redirect toward HTTP, or optional HTTP observation. A diamond marks those rows. Click a destination for a snapshot of the evidence, next steps, address and port samples and first and last times. Some checks never reach a public socket. A warning on a resource does not automatically implicate the whole site.
- **Seen** marks a public response the browser observed in this tab without a matching socket. These supplementary records stay in the extension’s memory for up to five minutes while the local link is active. They include the tab ID, source and destination hostnames, port and time. No extra history is written. A worker restart or link reset can clear them earlier. Their bytes are unknown and excluded from the estimate.
- Sort by **Host**, **Matches** or **Est. traffic**. Press **/** to filter. The list shows up to 64 destinations with warning patterns prioritized. The chart and totals include all qualifying destinations, even while you filter the list.
- Hover or use arrow keys on the chart to inspect ten seconds at a time. The orange line traces estimates and the fine lines show smoothed values. Press **Escape** to return to five minutes. The overview refreshes about every eight seconds while the popup stays open. Details hold their timestamp until you go back.
- A dash means Sillage has no byte estimate. Each estimate requires a single matching socket and a consistent destination. Several requests can use that socket. **Matches** counts distinct observations, so requests that look identical within a second can count as one.
- Choose **Link** for delivery counters or **Diagnostics** for the developer report. Neither exports site observations. The popup queries only the active public hostname using the existing helper. No additional permissions are required. Paths, queries, cookies, page contents and tab IDs are excluded from that query. Internal pages, IP literals, local hostnames and private windows are outside its scope.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../figures/seen-dark.png">
    <img width="390" src="../figures/seen-light.png" alt="Site Inspector shows a response between samples with no matched connection or byte estimate.">
  </picture>
</p>

### Why the popup and dashboard can differ

The popup covers five minutes. **Site traffic → Sources** defaults to seven. Even if you align the intervals, the popup can count a direct visit that Sources lists under **Page navigation**. Sources needs a [matching request from the site](#how-to-read-the-numbers) to assign those bytes. When the source is clear but the destination is ambiguous, the site can receive credit in Sources. The popup needs both names.

## Measure one tab

Two tabs can load the same site over one HTTP/2 or HTTP/3 connection. The network sampler sees a single socket. **Site Inspector Precision** asks Chromium for each completed response in the tabs you choose. This works even when both tabs use the same server at the same time.

Precision is a separate build for Chromium 125 or later with [debugger support](https://developer.chrome.com/docs/extensions/reference/api/debugger). Chrome requires the [debugger permission at installation](https://developer.chrome.com/docs/extensions/reference/api/permissions). That permission gives an extension broad access to a tab, including sensitive request details. The standard build leaves it out.

1. Each desktop ZIP includes the `Sillage Precision` folder. If you build from source on macOS, run `make build precision`. Open Sillage and choose **Settings → Request sources → Set up**. Resume monitoring. If you already use the standard extension, you can try Precision in a separate regular profile.
2. Open that profile’s Extensions page. With **Developer mode** on, choose **Load unpacked** and select `Sillage Precision` in the extracted folder or `release/Sillage Precision` for a local Mac build. Keep the folder in place. Both builds use the same extension ID, so each profile can load only one. To switch builds within a profile, remove the existing extension first.
3. On a public site, open the popup and choose **This tab → Start measuring**. Use the page or reload it to measure a fresh load. Choose **Site** to return to the site overview. The measurement continues there and when you close the popup. The **REC** badge marks the tab. Repeat in a second tab to compare them.
4. In Sillage, open **Browser activity → Site traffic → Measured**. Select the site, then match the profile and tab labels to the popup. The destination list updates as responses finish. To filter by profile or compare protocols, open **Browser activity → Tabs** and choose **Refresh** after the next sample.
5. Choose **This tab → Stop measuring** or cancel the browser’s debugger session. Each measurement lasts up to five minutes. Changing hostnames, moving the tab to another window, closing it or pausing Sillage ends the session. Up to eight tabs can run at once in each profile.

To update, replace the contents of the folder you originally loaded with the new `Sillage Precision` files, then reload the extension in the browser.

**What the reading means.** The popup counts encoded bytes Chromium reports for completed public responses in the main tab target. It skips cache hits, service worker responses, failed loads and earlier hops in a redirect. Separate frame targets, workers, streaming connections and requests already underway at Start can be missing. A session without a qualifying response has no saved row. The dashboard shows responses delivered to Sillage, so a gap in delivery can leave its count lower.

**What stays shared.** Uploads, TLS handshakes, retransmissions and connection overhead have no per-tab allocation. The socket estimates in **Sources** and **Destinations** still cover the browser. Adding them to measured downloads would count some traffic twice.

**Local storage.** The extension keeps a random profile label in local extension storage and makes a fresh tab label on every Start. Removing the extension resets that profile label. Sillage stores random identifiers for the profile, session and response along with the browser, time, site and destination hostnames, protocol and byte count. The labels can link sessions in a profile without recording its name, email address or browser tab number. The debugger can deliver URLs and headers while attached. Precision discards these details and never requests response bodies. Private windows are excluded.

**Some responses may be missing** appears when the selected interval reaches the 100,000-response limit or includes a known gap. The limit applies across browsers and profiles. For a dropped measurement, Sillage records only the affected second, so the warning cannot identify which tab lost data. Responses that never reach the receiver can be missing without a warning.

Measurements and gap times follow your retention setting and survive a pause or restart. Turning off Request sources or clearing history erases both. The profile label stays in the extension until removal.

## Rank sites and destinations

Choose **Site traffic** in the toolbar or press **⌘K** and search for it. Press **Esc** to return to the page you were on.

Use **Tab** to reach the current Browser activity view, then **←** or **→** to switch views. The same keys move between **Sources**, **Destinations** and **Measured**. **Home** and **End** jump to the first or last choice in either group.

Site traffic matches reports from Site Inspector to sampled connections with public addresses. Use the browser menu to focus on one app or see them together. If Chrome and Brave contact the same server at once, Sillage checks each browser’s sockets separately before adding their estimates.

Site traffic opens on the last seven minutes. The time under **Browser activity** advances about every three seconds, even when your browser covers the window. Minimizing Sillage holds the view until you restore it. Longer periods can take more time to update. As older samples leave the window, totals can fall.

1. Choose **Sources** to see who initiated requests or **Destinations** to see which hosts answered. Click a column heading to sort. Click again to reverse the order.
2. Select a site to follow it, even if it moves to another page. If the site goes quiet and its last match drops out of the window, its name stays in the inspector. The figures return with the next match. You can also widen the period to see earlier activity.
3. Select a name in the right pane to follow the other end of a request. Use **Back** to return. Search filters the list without changing the totals above it. **Find checks in retained history** looks for errors and protocol changes across the entire history.
4. Use **Pause live updates** beside Refresh to hold the view while monitoring continues. **Resume live updates** catches up. For a fixed interval, choose **Custom**, enter both local times to the second and click **Apply**. Both endpoints are included. Choose a rolling period to follow traffic again.

### Compare downloads across tabs

Choose **Measured** after [starting Precision](#measure-one-tab) in the tabs you want to compare. Select a site to see its tab sessions, then select a session to narrow the destination list. **All tabs** restores the site's full list. The browser and profile appear below each tab label. The selection follows the session as its rank changes.

Measured groups completed responses by the hostname in the tab's address bar. In **Sources**, an embedded frame can appear as the initiator instead. The two views answer different questions. A download can appear in Measured even if the connection opened and closed between samples. A recording starts when you choose **Start measuring**. Earlier socket history cannot identify individual tabs.

### Inspect a spike

Select a site in **Sources**. The graph follows that site as you browse. The three tracks share a clock, and each has its own scale. A small upload can be easy to miss next to a large download.

- Click **Peak** to find the highest combined transfer rate. Click **Download**, **Upload** or **New connections** to jump to the peak of that track.
- Move across the graph to read the nearest sample. Click to pin its time while new readings arrive. Use the arrow keys to step between samples. **Latest** or the **End** key returns to the newest reading. The graph also returns to the latest reading when a pin leaves the window.
- Read **Destinations** beside the graph for that sample’s estimated rates and new connections. When the latest sample is quiet, **Last active** identifies the earlier sample shown in this list. Click it to bring the graph to that time. Select a destination in the table below to see its sources instead.

The graph shows up to five names per sample, including the leaders for both directions and for new connections. **Other** combines the remaining known names. **Unresolved** covers traffic attributable to the site when a shared socket makes the destination unclear. Traffic that can’t be assigned to the site stays out of its graph.

The seven-minute view shows individual polls. Longer views group them into time intervals. Rates divide the bytes in each interval by the seconds actually sampled, including quiet polls. Stripes mark missing samples. **New connections** counts attributable socket sessions first observed in that sample. A session already open when its first site match arrives won’t count as new. Gaps in monitoring can make a continuing session appear new.

### Compare earlier peaks

In **Site traffic**, pin a sample and choose **Investigate**. Without a pin, the button opens the latest sample, even when **Last active** shows an earlier transfer. The investigation holds the graph still while monitoring continues. Press **Escape** to return to Site traffic.

Select a finding to highlight its source row. **Earlier peaks** lists comparable moments on the same graph. Select a time to open that sample and **Back** to return. A connection that several sites used during the original interval stays shared when you look at a single sample.

If you selected a track, Sillage compares peaks on that track. For a pin on the graph or **Peak**, Sillage uses the direction with the higher rate. An earlier peak must exceed the two samples on each side. All five samples must precede the pin and have sufficient coverage. Sillage compares only peaks with the same leading destination or source on that track. Once three peaks qualify, the comparison includes their median upload rate.

Shared connections can change the ranking. If the unassigned traffic could put a different destination in first place, Sillage leaves the leader open. The investigation shows those bytes separately and skips comparisons that depend on the affected samples.

For a reported site, select **Tab evidence** or the completed response count to check [Precision](#measure-one-tab). The list covers monitored tabs on that top-level site within the browser filter. A response counts in full when it finishes, even if the download began earlier. A tab can use a different connection, and a frame can report a different site. Keep these totals separate from the graph. They cannot tell you which tab sent an upload.

### How to read the numbers

**Traffic** is an estimate based on bytes received plus bytes sent in matching polls. **Connections** counts distinct sampled socket sessions that contributed to that estimate. A reused connection can carry multiple requests. A reporting gap can split one session into two. **Matches** counts stored response observations. Identical observations in the same second can merge. **Peers** counts distinct names on the other side. A source may be a frame, worker or reported extension. Saved matches do not include a tab ID or the active page.

The top bar separates the browser’s sampled public traffic by how confidently Sillage can assign it to a site.

- **Matched estimate** requires one active socket for that browser, public IP, port and poll. The session must have one consistent source throughout the selected period. A direct visit can appear beside a request the page makes to its own hostname. Sillage treats them as compatible only when that exact hostname appears on both sides of a request in the same poll at the same endpoint. The visit still appears under **Page navigation**. Destination rankings require a consistent destination instead. The right pane requires both ends to agree, so its subtotals can be lower.
- Select **Shared / unclear** to see how much traffic each reason explains. Parallel sockets take precedence. For a single active socket, Sillage distinguishes missing sources, uncorroborated visits, competing names in one poll and conflicts elsewhere in the session. When only one name appears consistently alongside parallel sockets, the inspector shows how many bytes moved at the same time. Those bytes stay outside the site's estimate and graph. A zero estimate can still mean a busy page.
- **Unmatched** includes the rest of the browser’s sampled public traffic, including activity before the companion was enabled and transfers between browser observations. The same connection can contribute different polls to different categories. The byte totals add up. Connection counts across categories can overlap.

If your selection starts halfway through a sample, the byte count still covers the entire sample. A competing request just before the start can keep those bytes shared. Sillage shows only names observed inside the selection.

These measurements can miss short-lived traffic or combine activity from several tabs. They exclude periods without valid socket data. No transfer is assigned solely because an IP belongs to an organization. The tool cannot recover request contents, determine what information a site sent or prove a specific extension caused a request.

## Review connection checks

Open **Review → Browser activity** or **Settings → Browser activity** while monitoring runs. Use **Refresh** to update **Connection checks** and **Request sources**. Both use observations from Site Inspector.

**Request sources** shows up to the latest 100 matching response observations in the chosen range. Filter by site, extension ID, navigation or unknown origin. Select one to see its initiator, destination, public IP, port and time. One page can generate several records, and the saved matches alone cannot identify a tab. Browsers restrict visibility of other extensions. The main Review queue can also include native apps without a browser source.

**Connection checks** records selected [browser request events](https://developer.chrome.com/docs/extensions/reference/api/webRequest) even when a secure connection fails before an IP becomes available. These records contain a time, hostname, port, an initiator if available, and an allowlisted status label. Failed responses can lack a verifiable public endpoint. Obvious local domains and literal addresses are skipped for these checks. There is no interception, active probing, decryption or certificate capture. The browser’s error code is evidence of what the browser reported. It cannot establish malicious intent or show that encryption was defeated.

- **Certificate** covers issuer, name, date, revocation and other validation failures reported by the browser. A revoked certificate, a blocked known interception certificate or an unexpected pinned key can trigger a review immediately. Keep the warning in place and confirm the destination through a trusted channel before sharing private information.
- **TLS** covers reported protocol or version negotiation failures. A failed connection can have several causes. Compare the timing across affected sites before drawing conclusions.
- **Redirect** means an HTTPS response asked to send the browser to HTTP. The browser may block or upgrade the next request. The redirect target is discarded.
- **HTTP responses** is optional and off by default. If enabled, Sillage can flag a public HTTP response on the same host after a recent HTTPS failure. The two requests might be unrelated. A recorded HTTP response alone cannot reveal what data was sent.
- **Patterns** include repeated failures in distinct seconds for the same category on a host and certificate failures across distinct hostnames. Multiple subdomains of one service count separately. The defaults are three distinct seconds or three hostnames within five minutes. An alert links to the samples behind it. A pattern can remain visible even if a recent alert for that pattern prevented another notification. Sillage evaluates each browser separately. At most one connection warning per browser enters the queue in a sample.

**Controls** lets you change the categories, turn off new alerts or all checks, and adjust the pattern thresholds from 2 to 20 and the window from 30 to 1,800 seconds. Save changes explicitly. These controls affect future storage and alerts. Turning off checks leaves ordinary source matching enabled. Older records remain subject to retention. Turning off the entire companion in Settings removes both browser datasets and the companion’s connection alerts. Standard socket and process monitoring remains separate. Clear history removes all recordings and pauses the collector.

The **Link** panel reports local delivery. A match also requires the network sampler to see the connection. Cold starts, browser permissions, short-lived sockets, gaps and different error labels can all reduce coverage.

The [BadSSL project](https://github.com/chromium/badssl.com) provides public test hosts with intentionally invalid certificates. Sillage identifies a linked alert confined to the expired, host-mismatch and self-signed test hosts. It leaves the alert in Review and respects the browser’s warnings.

For a connection alert, **Request sources** shows only the browser reports linked to that alert. Expand **traffic around this alert** under the browser’s name or open **Destinations** for browser-wide context. Other tabs and background requests may be active at the same time. A page navigation can lack a reported initiating site.

## Check the extension link

Choose **Link** in the Sillage popup. **Check link** makes a separate local connection to the registered helper and waits up to four seconds for the Sillage receiver. It sends no sample and makes no web request. If it fails, first open Sillage and resume monitoring. For a missing helper, choose **Set up again** in Sillage, then reload the companion in the affected browser.

**Records delivered** counts items acknowledged by the local helper in the last minute. **Session total** counts them since the current extension worker started. The chart covers thirty two-second intervals, including the current interval. Select bars to see each count separately, or use the surface to follow the trend. Move over the graph or focus it and press the arrow keys. Press Home or End to reach the first or last interval. The selected reading stays fixed as new samples arrive. Press Escape to resume the live display.

Each item is a response observation or a connection check. Acknowledgment confirms the helper completed the batch. Sillage can still filter it out or find no matching socket. A failed acknowledgment can leave delivery uncertain. Pauses, timeouts, queue limits and missing access can reduce coverage.

Open **Diagnostics** for session times, total batches, skipped records and recovery guidance. **Copy status JSON** puts a versioned snapshot on your clipboard only when clicked. Review its contents first in **Diagnostics → Preview JSON**. While the preview is open, Copy uses that exact snapshot. Close and reopen it to refresh. The snapshot includes times and counts, which can reveal periods of activity. No destination names, request details, extension IDs or file paths are exported. Keep it local unless you intend to share it.

If you installed Sillage in `~/Applications`, run `python3 -IB scripts/doctor.py` from the repository root for a read-only check. Add `--json` for a machine-readable report. This command reads fixed installation files and socket metadata. It cannot confirm that the browser loaded the extension. Use the popup’s **Link → Check link** for that final check and **Site traffic** to verify observations.

## Analyze a capture

On Windows, quit Sillage and run [**Set up Packet Lab.cmd**](../packages/windows/workbench.md#packet-lab) next to **Sillage.exe**. Setup downloads Wireshark into the same folder as the bundled Packet Lab tools. Reopen Sillage to use Wireshark and the included copy of Zeek. On macOS, [install Wireshark and Zeek](development.md#macos-tools) separately. Look for **Wireshark and Zeek** beside the packet count after an import.

Open **Packet Lab → Try synthetic sample**. The example starts with a lookup for `hello.example`. In **DNS**, follow the answer `203.0.113.80` back to **Connections**. The browser contacted that address and received a reply. **HTTP** shows the GET and its response code. **TLS** is empty because the example used plain HTTP.

Choose **Open capture** to read one local, uncompressed PCAP or PCAPNG file. The limits are 50 MiB and 250,000 packets. If the capture mixes link types, export one interface first. The workbench shows up to 1,000 connections and 250 records per protocol. Only captures with usable process metadata can identify an app. Select a connection to look up its responder IP in local history. An address match alone cannot identify the process that made the earlier connection.

With Wireshark and Zeek, **Connections** shows the service Zeek recognized, even when it ran on an unusual port. A mail exchange on port 8025, for example, can show up as SMTP. If Zeek only saw an opening banner, you might see TCP instead. **DNS**, **HTTP** and **TLS** show selected fields. Packet Lab does not decrypt traffic.

Before setup, Windows shows **Built-in reader**. It counts TCP and UDP conversations and ICMP echo exchanges. Its DNS, HTTP/1 and TLS tables can miss fragments and requests late in a stream. It needs the opening SYN and reads up to 16 KiB in each TCP direction.

The original file stays in place. The tools work locally on a temporary copy. Their temporary logs can contain more detail than the workbench shows. Sillage removes the working files after processing and keeps the results out of monitoring history.

## Record a command

`sillage run` records connections from a command and the programs it starts while the command runs. The desktop app can be open or closed.

On macOS, the command is inside the app. Open Sillage once before you use it, because macOS holds a new download until you have approved the app. Then add a short name to your shell profile.

```sh
alias sillage=~/Applications/Sillage.app/Contents/Resources/sillage
```

On Windows, open PowerShell as administrator in the extracted folder. The recorder needs administrator access, and the command you record runs with the same privileges. Only run commands you trust.

```powershell
.\sillage.com run -- curl.exe -I https://example.com/
```

Add the folder to `PATH` to use `sillage.com` anywhere.

The command uses your terminal as usual. Afterward, Sillage prints the destinations and saves the run. Use `--quiet` to skip the summary.

### Compare runs

Sillage recognizes a command by its arguments and working folder. If an argument changes each time, such as a version number, give the runs a shared name with `--name`.

Open **Runs** to see each destination on the run’s own timeline. The **Earlier** column counts how many of the last ten runs reached it. Expand a destination to see the chain of programs that led to the connection, the addresses and the typical volume.

- Only earlier runs that Sillage followed to the end are compared.
- A destination is a network operator, a protocol and a port. Large services answer from many addresses, so a different address in the same network does not count as new. An operator can host unrelated services. Check the addresses and the program before drawing a conclusion.
- **New program** marks a known destination that a different program reached this time.
- **Usually reached, absent this time** lists destinations that most earlier runs contacted. A cached download is a common reason.

In a script, `sillage run --fail-on-new` preserves the command’s own failure status. If the command succeeds, Sillage returns 3 for a new destination, even if some reports were lost. When it finds no new destination, it returns 125 if recording or comparison failed, reports were lost or the list was truncated. A successful first run with no such gaps returns 0. For other [coverage limits](#what-a-run-can-miss), check `run.complete` in `sillage show last --json`.

```sh
sillage run --name install --fail-on-new -- npm ci
sillage list
sillage show last
sillage compare last 7e61b9
```

### Link a run to a trace

If a build tool or agent sets the standard `TRACEPARENT` variable, Sillage saves its trace ID with the run. `sillage export last` prints the run and its connections as OpenTelemetry spans in OTLP JSON under that trace. Sillage never sends them. Import the output into the tracing tool of your choice.

### Let an agent read runs

`sillage mcp` gives an agent read access to saved runs over the [Model Context Protocol](https://modelcontextprotocol.io/). It can list runs, read one and compare two. It cannot start commands, change records or read the rest of your history. Add it to an agent’s configuration with the full path to the command.

```json
{
  "mcpServers": {
    "sillage": {
      "command": "/Users/you/Applications/Sillage.app/Contents/Resources/sillage",
      "args": ["mcp"]
    }
  }
}
```

This registration gives the client continuing access to saved runs. It may send program names and addresses to its model provider. Remove the registration to stop access. The workbench’s **Revoke** control applies only to [workbench tools](mcp.md).

### What a run can miss

- Work handed to a program that was already running belongs to that program. Docker, an open SSH connection and a package manager’s background service are common examples. Name lookups usually go through the system’s own resolver.
- On Windows, runs cover TCP. UDP traffic, including HTTP/3, and failed connection attempts are absent.
- Recording stops when the command ends. If it leaves a program running, the run says so. Connections still open keep the byte counts they had at that moment. Windows supplies byte counts only after a connection closes.
- A UDP socket can choose a destination for each packet. macOS then reports no address, so the run only counts those sockets.
- If Sillage loses reports or cannot identify a process in time, the run says so next to its result.

Sillage saves program names, addresses, ports, times and byte counts. It never saves arguments or the working folder. A digest made with a private key on your computer lets it recognize the same command. It keeps the latest 500 runs. Delete one from **Runs**, or remove them all with **Settings → Clear history**.

## Verify a download

Save [SHA256SUMS](https://github.com/salmad3/sillage/releases/download/v1.0.0-beta.4/SHA256SUMS) alongside the ZIP and open a terminal in that folder. On a Mac, calculate the checksum with `shasum`.

```sh
shasum -a 256 Sillage-1.0.0-beta.4-macos-universal.zip
```

On Windows, run the PowerShell command for the ZIP you downloaded.

```powershell
# Intel or AMD
Get-FileHash -Algorithm SHA256 .\Sillage-1.0.0-beta.4-windows-x64.zip

# Windows on Arm
Get-FileHash -Algorithm SHA256 .\Sillage-1.0.0-beta.4-windows-arm64.zip
```

Compare all 64 characters with the line for your filename in `SHA256SUMS`, ignoring letter case. If the values differ, discard the ZIP. A match confirms that your file agrees with the published checksum. It cannot authenticate the publisher.

## Coverage and privacy

- Every three seconds, Sillage samples the processes and sockets visible to your account. Between samples, macOS and Windows report connections as they close, with their owner and final byte counts. A connection that lasts a fraction of a second can appear as **Closed** in a later sample. On Windows these reports need administrator access and cover TCP. **Settings → Visibility limits** shows whether they are active. Without them, a short connection can start and end between samples. Protected processes and some UDP peers may be missing.
- On macOS, if the full process list arrives late, Sillage can still identify socket owners from a shorter listing or the kernel. Some app names may be abbreviated. When only the kernel list is available, the live process list lacks CPU and memory readings for that sample.
- **Monitor** measures physical network interfaces. **Interfaces** separates tunnels, loopback and other links. An app's socket activity can include local traffic and VPN layers, so the totals can differ. Avoid adding physical and VPN totals together.
- Live collection saves metadata such as process names, IDs, endpoint IPs, ports, timing and byte counts. It does not record raw packets, command-line arguments or decrypted content. The dashboard uses a local process pipe with no listening web server. Sillage sends nothing to the internet unless you choose [Trace the routes](#trace-the-routes), [start a check](#find-out-why-something-is-slow) or turn on [Provider history](#keep-a-provider-history). It does not change the VPN, firewall, DNS or proxy settings.
- [Workbench access](mcp.md) is off by default. Approved clients can retain results and send them to a model provider. A separate [saved-run connection](#let-an-agent-read-runs) can read command records independently.
- The optional [local investigator](#use-the-local-investigator) uses a separate loopback connection to Ollama. The model receives a limited description of the chosen alert.
- **Settings** offers one hour, one day or seven days of history. The default is seven days. Old data is pruned while open and on the next launch. There is no cleanup job while the app is closed. Row limits can shorten history. They are 2,000,000 nonzero socket changes, 500,000 socket records, 100,000 process records, 250,000 app-minute records, 210,000 overall readings and 10,000 alerts.
- [Changes](#see-what-changed) keeps a separate daily record for 90 days. It holds app and product names, network owners, times, byte counts and versions, without addresses. [Clearing history or choosing a shorter setting](#what-the-daily-record-holds) erases it.
- [Provider history](#keep-a-provider-history) holds the times it watched, the times of trouble, how long answers took, your provider’s name and the name of an app that filled the connection. It holds no addresses, sites or companies.
- Sillage stores [`history.sqlite`](development.md#desktop-build) and its recovery journal, `history.pending.sqlite`, in the same folder. On macOS, the folder is `~/Library/Application Support/MacScope`. On Windows, the folder is `%LOCALAPPDATA%\Sillage` with access for the account, administrators and SYSTEM. Neither file has separate encryption. The journal follows your retention setting and can contain process names, addresses, ports, times and counters. It excludes browser events and command lines.
- **Settings → Clear history** deletes pending readings, saved activity, the daily record, [recorded runs](#record-a-command), pins and saved views, discards the open trace and pauses collection. Pins and saved views otherwise stay until removed. Alert rules and display preferences survive clearing. If Sillage reports that it cleared history but could not reclaim disk space, the deletion succeeded. Existing backups remain untouched.
- To remove Sillage, first turn off the extension link and remove its extension if installed. Quit the app, then remove the application and its data folder. The Windows packet tools live inside the extracted application folder. On macOS, Wireshark and Zeek remain separate.
