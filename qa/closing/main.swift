// Drives the real Mac host through closing, reopening and quitting. This file
// takes the place of scope/main.swift in a disposable copy of the app.
// tests/test_closing_live.py builds that copy and reads the lines printed here.
import AppKit

signal(SIGPIPE, SIG_IGN)
setvbuf(stdout, nil, _IOLBF, 0)
let app = NSApplication.shared
let host = AppDelegate()
let plan = CommandLine.arguments.dropFirst().first ?? "keep"
app.setActivationPolicy(plan == "minimized" ? .regular : .accessory)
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

@MainActor private func check(_ plan: String) async {
    guard let title = Bundle.main.object(forInfoDictionaryKey: "SillageWindowTitle") as? String,
          host.window.title == title else { print("failed desktop title"); exit(1) }
    await until("dashboard ready") { await page("return !!S?.sample") as? Bool == true }
    if plan == "minimized" {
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
            // Observe actual axis changes. Polling from the test could wake WebKit.
            return await page("""
                const axis = () => Array.from(document.querySelectorAll('#sharedPlot svg text')).at(-1)?.textContent;
                const ages = [];
                let label = axis(), last = performance.now(), longest = 0;
                if (!label || !document.hidden || !S.live || S.menuBar) return false;
                const observer = new MutationObserver(() => {
                  const next = axis();
                  if (!next || next === label) return;
                  const now = performance.now();
                  // The axis labels a time bucket. Use the sample drawn in it.
                  const sample = graphTail().at(-1)?.t ?? Math.floor(S.sample.ts);
                  ages.push(Date.now() / 1000 - sample);
                  longest = Math.max(longest, now - last);
                  last = now;
                  label = next;
                });
                observer.observe(el('tape'), {childList: true, subtree: true});
                window.endGraphCheck = () => {
                  observer.disconnect();
                  const fresh = Date.now() / 1000 - S.sample.ts <= 12;
                  if (!document.hidden || !S.live || S.menuBar || !fresh) return null;
                  return {gap: Math.max(longest, performance.now() - last) / 1000, ages};
                };
                return true;
                """) as? Bool == true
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
        let deadline = ProcessInfo.processInfo.systemUptime + 390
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
    host.window.performClose(nil)
    await choose(.alertThirdButtonReturn)
    await until("cancel leaves the window open") { host.window.isVisible && host.window.attachedSheet == nil }
    host.window.performClose(nil)
    await choose(.alertFirstButtonReturn)
    await until("closes to the menu bar") { !host.window.isVisible && host.menuBar != nil }
    await until("page knows it is hidden") { await page("return document.hidden") as? Bool == true }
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
