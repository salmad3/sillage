// Drives the real Mac host through closing, reopening and quitting. This file
// takes the place of scope/main.swift in a disposable copy of the app.
// tests/test_closing_live.py builds that copy and reads the lines printed here.
import AppKit

signal(SIGPIPE, SIG_IGN)
setvbuf(stdout, nil, _IOLBF, 0)
let app = NSApplication.shared
let host = AppDelegate()
let plan = CommandLine.arguments.dropFirst().first ?? "keep"
app.setActivationPolicy(plan == "minimized" || plan.hasPrefix("--graph-probe=") ? .regular : .accessory)
app.delegate = host

@MainActor private func until(_ what: String, _ seconds: Double = 30, _ test: @MainActor () async -> Bool) async {
    let limit = Date().addingTimeInterval(seconds)
    while Date() < limit {
        if await test() { print("ok", what); return }
        try? await Task.sleep(nanoseconds: 100_000_000)
    }
    print("failed", what)
    exit(1)
}

@MainActor private func page(_ script: String) async -> Any? {
    try? await host.web.callAsyncJavaScript(script, arguments: [:], in: nil, contentWorld: .page)
}

@MainActor private func choose(_ response: NSApplication.ModalResponse) async {
    await until("asks before the first close") { host.window.attachedSheet != nil }
    host.window.endSheet(host.window.attachedSheet!, returnCode: response)
}

@MainActor private func checkPicker() async throws {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: folder) }
    let file = folder.appendingPathComponent("brief.txt")
    let link = folder.appendingPathComponent("link")
    let alias = folder.appendingPathComponent("alias")
    let fifo = folder.appendingPathComponent("fifo")
    try Data([1]).write(to: file)
    try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
    try URL.writeBookmarkData(file.bookmarkData(options: .suitableForBookmarkFile), to: alias)
    guard mkfifo(fifo.path, 0o600) == 0, isScanFile(file),
          ![folder, link, alias, fifo, URL(string: "https://example.invalid/")!].contains(where: isScanFile),
          await page("""
            for (const action of ['pickScan', 'scanStatus', 'cancelScan']) {
              for (const data of [{path:'blocked'}, {options:{target:'blocked'}}]) {
                if (await request(action, data).then(() => true, () => false)) return false;
              }
            }
            if (await request('pickScan') !== null) return false;
            const state = (await request('scanStatus')).state;
            return ['idle','unavailable'].includes(state) && !!(await request('cancelScan')).state;
            """) as? Bool == true, host.window.attachedSheet == nil else {
        print("failed native scan picker restrictions")
        exit(1)
    }
}

@MainActor private func check(_ plan: String) async {
    // The main queue can drain before applicationDidFinishLaunching.
    await until("native window ready") { host.window != nil && host.web != nil }
    guard let title = Bundle.main.object(forInfoDictionaryKey: "SillageWindowTitle") as? String,
          host.window.title == title else { print("failed desktop title"); exit(1) }
    let populated = ProcessInfo.processInfo.environment["SILLAGE_POPULATED_HISTORY"] == "1"
    await until("dashboard ready", populated ? 90 : 30) { await page("return !!S?.sample") as? Bool == true }
    if plan.hasPrefix("--graph-probe=") {
        for arguments in [[], ["--graph-probe=9"], ["--graph-probe=2101"], ["--graph-probe=012"],
                          ["--graph-probe=12", "--review"], ["--graph-probe=12", "--graph-probe=13"]] {
            guard GraphProbe(arguments: arguments) == nil else { exit(1) }
        }
        // Remove the test harness hook. This run must use the installed resource.
        guard await page("return delete window.watchGraph") as? Bool == true else { exit(1) }
        await until("ready to probe") { await page("return S.live && S.sample.elapsed > 0") as? Bool == true }
        host.window.miniaturize(nil)
        await until("probe running") { await page("return !!window.endGraphCheck") as? Bool == true }
        if plan == "--graph-probe=30" {
            host.showWindow()
        } else {
            try? await Task.sleep(nanoseconds: 13_000_000_000)
            guard host.window.isMiniaturized, host.menuBar == nil else { exit(1) }
        }
        await until("probe detached") { await page("return !window.endGraphCheck && !window.watchGraph") as? Bool == true }
        // Allow the asynchronous stdout writer to finish before quitting.
        try? await Task.sleep(nanoseconds: 500_000_000)
        print("ok probe stopped")
        NSApp.terminate(nil)
        return
    }
    if plan == "minimized" {
        let seconds = ProcessInfo.processInfo.environment["SILLAGE_STRESS_SECONDS"] ?? "300"
        guard let duration = Int(seconds), (300...1800).contains(duration) else {
            print("failed invalid stress duration")
            exit(1)
        }
        await until("recording past the initial baseline") {
            await page("return S.live && S.sample?.elapsed > 0") as? Bool == true
        }
        guard let activity = host.recordingActivity else { print("failed recording activity"); exit(1) }
        host.window.miniaturize(nil)
        let restore = NotificationCenter.default.addObserver(
            forName: NSWindow.didDeminiaturizeNotification, object: host.window, queue: .main
        ) { _ in
            print("failed window restored during measurement")
            exit(1)
        }
        await until("minimized with rates off") {
            guard host.window.isMiniaturized, host.menuBar == nil else { return false }
            return await page("return window.watchGraph()") as? Bool == true
        }
        // The driver owns the load and waits for the last reading to reach
        // history. Check native state without waking WebKit or requesting data.
        guard let home = ProcessInfo.processInfo.environment["HOME"] else { exit(1) }
        let folder = home + "/Library/Application Support/MacScope/"
        print("minimized", Date().timeIntervalSince1970)
        guard FileManager.default.createFile(atPath: folder + "minimized", contents: nil) else {
            print("failed to signal minimized window")
            exit(1)
        }
        let deadline = ProcessInfo.processInfo.systemUptime + Double(duration) + 90
        while !FileManager.default.fileExists(atPath: folder + "finished") {
            guard host.window.isMiniaturized, host.menuBar == nil, host.recordingActivity === activity,
                  ProcessInfo.processInfo.systemUptime < deadline else {
                print("failed to finish recording while minimized with rates off")
                exit(1)
            }
            try? await Task.sleep(nanoseconds: 1_000_000_000)
        }
        print("checked", Date().timeIntervalSince1970)
        guard host.window.isMiniaturized, host.menuBar == nil, host.recordingActivity === activity,
              let report = await page("return window.endGraphCheck()") as? [String: Any],
              let gap = report["gap"] as? Double, let ages = report["ages"] as? [Double] else {
            print("failed minimized graph")
            exit(1)
        }
        print("graphGap", gap)
        for age in ages { print("graphAge", age) }
        for (key, name) in [("frames", "graph.json"), ("timing", "graph-timing.json")] {
            guard let series = report[key],
                  let data = try? JSONSerialization.data(withJSONObject: series),
                  FileManager.default.createFile(atPath: home + "/" + name, contents: data) else {
                print("failed to save graph", key)
                exit(1)
            }
        }
        NotificationCenter.default.removeObserver(restore)
        host.showWindow()
        await until("restored without restarting recording") {
            !host.window.isMiniaturized && host.recordingActivity === activity
        }
        await until("pause releases the activity") {
            await page("if (S.live) await refresh('pause'); return !S.live") as? Bool == true &&
                host.recordingActivity == nil
        }
        await until("resume starts a new activity") {
            await page("if (!S.live) await refresh('resume'); return S.live") as? Bool == true &&
                host.recordingActivity != nil && host.recordingActivity !== activity
        }
        app.terminate(nil)
        return
    }
    if plan == "background" {
        // Hide the open workbench without closing it to the menu bar.
        host.window.orderOut(nil)
        do { try await checkPicker() }
        catch { print("failed to prepare scan picker fixtures"); exit(1) }
        // A slow reply can land just before the next native tick. Deliver
        // that tick immediately, without relying on a particular disk speed.
        await until("hidden with a fresh reply") {
            guard !host.window.occlusionState.contains(.visible) else { return false }
            return await page("""
                if (!document.hidden || reading || !(await refresh())) return false;
                const poll = window.__backgroundRefresh;
                window.__backgroundRefresh = () => {
                  window.__backgroundRefresh = poll;
                  window.sawTick = true;
                  return poll();
                };
                return true;
                """) as? Bool == true
        }
        host.refreshTimer?.fire()
        await until("hidden tick immediately after a reply", 1) {
            await page("return !!window.sawTick") as? Bool == true
        }
        // From here on, read only the rendered chart so the test cannot
        // trigger a snapshot.
        let axis = """
            if (!document.hidden || !S.live || S.menuBar || reading) return null;
            return Array.from(document.querySelectorAll('#sharedPlot svg text')).at(-1)?.textContent;
            """
        var previous = ""
        for step in 0...2 {
            await until("hidden graph reading \(step) without menu bar rates", 20) {
                // Let two refresh intervals pass without waking WebKit.
                if step > 0 { try? await Task.sleep(nanoseconds: 6_000_000_000) }
                guard host.menuBar == nil, let label = await page(axis) as? String,
                      !label.isEmpty, label != previous else { return false }
                previous = label
                return true
            }
        }
        app.terminate(nil)
        return
    }
    if plan == "quit" {
        host.window.performClose(nil)
        await choose(.alertSecondButtonReturn)
        await until("quits") { false }
    }
    if plan == "interrupt" {
        host.window.performClose(nil)
        await until("asks before the first close") { host.window.attachedSheet != nil }
        app.terminate(nil)
        await until("quits", 10) { false }
    }
    await until("file check opens") {
        await page("""
            if (view !== 'protection') go('protection');
            return !!el('scanControls')?.firstElementChild;
            """) as? Bool == true
    }
    host.window.performClose(nil)
    await choose(.alertThirdButtonReturn)
    await until("cancel leaves the window open") { host.window.isVisible && host.window.attachedSheet == nil }
    await until("cancel leaves file check open") { await page("return view === 'protection'") as? Bool == true }
    host.window.performClose(nil)
    await choose(.alertFirstButtonReturn)
    await until("closes to the menu bar") { !host.window.isVisible && host.menuBar != nil }
    await until("page knows it is hidden") { await page("return document.hidden") as? Bool == true }
    await until("closing clears file check") {
        await page("return view === 'overview' && !el('scanControls')") as? Bool == true
    }
    await until("page knows the choice") {
        await page("return (await request('snapshot')).onClose") as? String == "keep"
    }
    print("closed", Date().timeIntervalSince1970)
    try? await Task.sleep(nanoseconds: 14_000_000_000)
    print("reopened", Date().timeIntervalSince1970)
    _ = host.applicationShouldHandleReopen(app, hasVisibleWindows: false)
    await until("reopens") { host.window.isVisible && host.menuBar == nil }
    await until("page is live again") {
        await page("return !document.hidden && Date.now() / 1000 - S.sample.ts < 8") as? Bool == true
    }
    host.window.performClose(nil)
    await until("closes again without asking") { !host.window.isVisible && host.window.attachedSheet == nil }
    _ = await page("await request('menuBar', {enabled: true}); return true")
    await until("shows rates while closed") { host.menuBar?.title.contains("↓") == true }
    _ = await page("await request('menuBar', {enabled: false}); return true")
    await until("keeps its mark without rates") { host.menuBar?.title == "" }
    _ = await page("await request('onClose', {mode: 'quit'}); return true")
    host.showWindow()
    await until("reopens again") { host.window.isVisible }
    host.window.performClose(nil)
    await until("quits") { false }
}

DispatchQueue.main.async {
    Task { @MainActor in await check(plan) }
}
app.run()
