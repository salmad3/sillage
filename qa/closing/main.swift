// Drives the real Mac host through closing, reopening and quitting. This file
// takes the place of scope/main.swift in a disposable copy of the app.
// tests/test_closing_live.py builds that copy and reads the lines printed here.
import AppKit

signal(SIGPIPE, SIG_IGN)
setvbuf(stdout, nil, _IOLBF, 0)
let app = NSApplication.shared
let host = AppDelegate()
app.setActivationPolicy(.accessory)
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
    await until("dashboard ready") { await page("return !!S?.sample") as? Bool == true }
    if plan == "background" {
        // Hide the open workbench without closing it to the menu bar. Read
        // only the rendered chart so the test cannot trigger a snapshot.
        host.window.orderOut(nil)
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
    Task { @MainActor in await check(CommandLine.arguments.dropFirst().first ?? "keep") }
}
app.run()
