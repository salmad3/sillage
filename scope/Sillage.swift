// A self-contained, on-demand macOS host. Only a local JSON pipe connects the
// dashboard to its engine. No HTTP server, shell command or URL handler.
import AppKit
import Foundation
import WebKit
import UniformTypeIdentifiers
import Darwin

typealias Packet = [String: Any]

private enum ReportError: Error { case invalidDestination, writeFailed }

// Check the picker selection without downloading a placeholder or following
// an alias. The worker checks the file again when it opens it for scanning.
func isScanFile(_ url: URL) -> Bool {
    var info = stat()
    guard url.isFileURL, (url.host ?? "").isEmpty, url.path.hasPrefix("/"),
          lstat(url.path, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
          info.st_flags & UInt32(SF_DATALESS) == 0,
          let file = try? url.resourceValues(forKeys: [.volumeIsLocalKey, .isAliasFileKey, .isUbiquitousItemKey]),
          file.volumeIsLocal == true, file.isAliasFile == false, file.isUbiquitousItem != true else { return false }
    return true
}

// Stage the bytes privately on the destination volume. If writing fails, a
// pre-existing report stays intact. Never open a symlink for writing.
private func savePrivateReport(_ data: Data, to url: URL, format: String) throws {
    let dir = url.deletingLastPathComponent()
    guard url.isFileURL, ["tsv", "csv"].contains(format), url.pathExtension.lowercased() == format,
          let place = try? dir.resourceValues(forKeys: [.volumeIsLocalKey, .isUbiquitousItemKey]),
          place.volumeIsLocal == true, place.isUbiquitousItem != true else {
        throw ReportError.invalidDestination
    }
    var old = stat()
    let replace = lstat(url.path, &old) == 0
    if replace && old.st_mode & S_IFMT != S_IFREG { throw ReportError.invalidDestination }
    let staging = dir.appendingPathComponent(".Sillage-" + UUID().uuidString)
    let fd = Darwin.open(staging.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { throw ReportError.writeFailed }
    defer { _ = Darwin.unlink(staging.path) }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    try handle.write(contentsOf: data)
    try handle.synchronize()
    try handle.close()
    guard renamex_np(staging.path, url.path, replace ? 0 : UInt32(RENAME_EXCL)) == 0 else {
        throw ReportError.writeFailed
    }
}

private func conciseRate(_ bytes: Double) -> String {
    let unit = ["B", "K", "M", "G", "T"]
    var n = max(0, bytes), i = 0
    while n >= 1024 && i < unit.count - 1 {
        n /= 1024
        i += 1
    }
    return String(format: n < 10 && i > 0 ? "%.1f" : "%.0f", n) + unit[i]
}

private func consumeLines(_ source: FileHandle, deliver: @escaping (Packet?) -> Void) {
    var partial = Data()
    var buffer = [UInt8](repeating: 0, count: 65536)
    while true {
        let count = buffer.withUnsafeMutableBytes {
            Darwin.read(source.fileDescriptor, $0.baseAddress!, $0.count)
        }
        if count < 0 && errno == EINTR { continue }
        if count <= 0 { break }
        var pos = 0
        while pos < count {
            let end = buffer[pos..<count].firstIndex(of: 10) ?? count
            partial.append(contentsOf: buffer[pos..<end])
            if partial.count > (32 << 20) {
                deliver(nil)
                return
            }
            if end < count && !partial.isEmpty {
                guard let object = try? JSONSerialization.jsonObject(with: partial) as? Packet,
                      object["id"] is NSNumber, object["ok"] is Bool else {
                    deliver(nil)
                    return
                }
                deliver(object)
                partial.removeAll(keepingCapacity: true)
            }
            pos = end + 1
        }
    }
    deliver(nil)
}

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate,
                                 WKScriptMessageHandler, WKNavigationDelegate, WKUIDelegate {
    private(set) var window: NSWindow!
    private(set) var web: WKWebView!
    private(set) var menuBar: MenuBarItem?
    private let engine = Process()
    private let input = Pipe()
    private let output = Pipe()
    private let writer = DispatchQueue(label: "local.macscope.engine.send")
    private let reader = DispatchQueue(label: "local.macscope.engine.read")
    private var closing = false
    private var failed = false
    private var selectingFile = false
    private var scanPanel: NSOpenPanel?
    private var loadingLocalPage = true
    private var theme = Theme(rawValue: UserDefaults.standard.string(forKey: Theme.preference) ?? "") ?? .system
    private var layout = DashboardLayout.load()
    private var appearanceObservation: NSKeyValueObservation?
    private static let ratesPreference = "MacScope.ShowRates"
    private var showsRates = UserDefaults.standard.bool(forKey: AppDelegate.ratesPreference)
    private var onClose = OnClose(rawValue: UserDefaults.standard.string(forKey: OnClose.preference) ?? "")
    private var windowClosed = false
    private let graphProbe = GraphProbe(arguments: Array(CommandLine.arguments.dropFirst()))
    private(set) var recordingActivity: NSObjectProtocol?
    private(set) var refreshTimer: Timer?
    private var trafficTimer: Timer?
    private var deferredTrafficTick: NSNumber?
    private var pauseMenu: NSMenuItem?
    private var live: Bool { recordingActivity != nil }
    private var statusTitle = "Sillage"
    private var statusDetail = "Sillage is starting"
    private var rateTimestamp: Date?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.disableRelaunchOnLogin()
        NSApp.appearance = theme.overrideAppearance
        configureMenus()
        let bounds = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 930)
        let size = NSSize(width: min(1340, bounds.width - 20), height: min(875, bounds.height - 48))
        window = NSWindow(contentRect: NSRect(origin: .zero, size: size),
                          styleMask: [.titled, .closable, .resizable, .miniaturizable],
                          backing: .buffered, defer: false)
        window.contentMinSize = NSSize(width: 880, height: 600)
        window.title = Bundle.main.object(forInfoDictionaryKey: "SillageWindowTitle") as? String ?? "Sillage"
        // A standard, draggable title bar stays above the WebKit content area.
        window.titlebarAppearsTransparent = true
        window.titlebarSeparatorStyle = .none
        window.isRestorable = false
        window.isReleasedWhenClosed = false
        window.tabbingMode = .disallowed
        window.delegate = self
        window.center()
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        config.userContentController.add(self, name: "bridge")
        web = WKWebView(frame: NSRect(origin: .zero, size: size), configuration: config)
        web.navigationDelegate = self
        web.uiDelegate = self
        web.allowsBackForwardNavigationGestures = false
        window.contentView = web
        appearanceObservation = window.observe(\.effectiveAppearance, options: [.initial, .new]) { [weak self] window, _ in
            let dark = window.effectiveAppearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            let background = dark
                ? NSColor(srgbRed: 13.0/255, green: 17.0/255, blue: 23.0/255, alpha: 1)
                : NSColor(srgbRed: 1, green: 1, blue: 1, alpha: 1)
            window.backgroundColor = background
            self?.web.underPageBackgroundColor = background
        }
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)

        guard let resources = Bundle.main.resourceURL,
              var html = try? String(contentsOf: resources.appendingPathComponent("index.html"), encoding: .utf8)
              else { fail("Sillage could not read its bundled dashboard. Reinstall the application."); return }
        let csp = """
        <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; font-src data:; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'">
        <meta name="format-detection" content="telephone=no">
        """
        if CommandLine.arguments.contains("--review") {
            html = html.replacingOccurrences(of: "<head>", with: "<head><meta name='macscope-review'>")
        }
        let head = html.range(of: #"<head\b[^>]*>"#, options: [.caseInsensitive, .regularExpression])
        html.insert(contentsOf: csp, at: head?.upperBound ?? html.startIndex)
        do {
            try runEngine(resources)
            setRecording(true)
            startRefreshTimer()
            updateMenuBar()
            web.loadHTMLString(html, baseURL: nil)
        } catch {
            fail("The local analysis engine could not start. Confirm Python 3 is available and reopen Sillage. " + error.localizedDescription)
        }
    }

    private func configureMenus() {
        let bar = NSMenu()
        func menu(_ name: String) -> NSMenu {
            let parent = NSMenuItem(title: name, action: nil, keyEquivalent: "")
            bar.addItem(parent)
            let m = NSMenu(title: name)
            parent.submenu = m
            return m
        }
        let app = menu("Sillage")
        app.addItem(withTitle: "About Sillage", action: #selector(showAbout), keyEquivalent: "").target = self
        app.addItem(.separator())
        app.addItem(withTitle: "Hide Sillage", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        app.addItem(withTitle: "Hide Others", action: #selector(NSApplication.hideOtherApplications(_:)), keyEquivalent: "h").keyEquivalentModifierMask = [.option, .command]
        app.addItem(withTitle: "Show All", action: #selector(NSApplication.unhideAllApplications(_:)), keyEquivalent: "")
        app.addItem(.separator())
        app.addItem(withTitle: "Quit Sillage", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        let edit = menu("Edit")
        edit.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        edit.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "Z")
        edit.addItem(.separator())
        edit.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        let view = menu("View")
        view.addItem(withTitle: "Command Palette…", action: #selector(commands(_:)), keyEquivalent: "k").target = self
        view.addItem(.separator())
        let pages = ["Monitor", "Applications", "Connections", "Interfaces", "Investigate",
                     "History", "Review", "Packet Lab", "Settings", "Runs", "Changes", "Map", "File check"]
        for (index, label) in pages.enumerated() {
            let item = view.addItem(withTitle: label, action: #selector(go(_:)), keyEquivalent: index < 10 ? String((index + 1) % 10) : "")
            item.tag = index + 1
            item.target = self
        }
        view.addItem(.separator())
        let pause = view.addItem(withTitle: "Pause Monitoring", action: #selector(toggleMonitoring(_:)), keyEquivalent: "p")
        pause.target = self
        pause.keyEquivalentModifierMask = [.command, .shift]
        pauseMenu = pause
        let freeze = view.addItem(withTitle: "Freeze or Unfreeze View", action: #selector(toggleFreeze(_:)), keyEquivalent: "f")
        freeze.target = self
        freeze.keyEquivalentModifierMask = [.command, .shift]
        let win = menu("Window")
        win.addItem(withTitle: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        win.addItem(withTitle: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        win.addItem(withTitle: "Zoom", action: #selector(NSWindow.performZoom(_:)), keyEquivalent: "")
        win.addItem(withTitle: "Enter Full Screen", action: #selector(NSWindow.toggleFullScreen(_:)), keyEquivalent: "f").keyEquivalentModifierMask = [.control, .command]
        win.addItem(.separator())
        win.addItem(withTitle: "Bring All to Front", action: #selector(NSApplication.arrangeInFront(_:)), keyEquivalent: "")
        NSApp.mainMenu = bar
        NSApp.windowsMenu = win
    }

    // Only local menu actions are forwarded. The JS function names are static,
    // with command arguments passed as values instead of executable source.
    private func invoke(_ command: String, page: Int = 0) {
        guard !closing, !failed, !loadingLocalPage, !selectingFile || command == "closed" else { return }
        web.callAsyncJavaScript("""
            if (command === 'palette') window.__command?.();
            if (command === 'go') window.__go?.(page);
            if (command === 'pause') window.__pause?.();
            if (command === 'freeze') window.__freeze?.();
            if (command === 'closed') window.__protectionClosed?.();
            if (command === 'refresh' && document.hidden) window.__backgroundRefresh?.();
            return true;
            """, arguments: ["command": command, "page": page], in: nil, in: .page,
            completionHandler: nil)
    }

    @objc private func commands(_ sender: NSMenuItem) { reopen(); invoke("palette") }
    @objc private func go(_ sender: NSMenuItem) { reopen(); invoke("go", page: sender.tag) }
    @objc private func toggleFreeze(_ sender: NSMenuItem) { reopen(); invoke("freeze") }
    @objc private func toggleMonitoring(_ sender: NSMenuItem) { invoke("pause") }
    @objc private func showDashboard(_ sender: NSMenuItem) { showWindow() }

    func showWindow() {
        NSApp.unhide(nil)
        if window.isMiniaturized { window.deminiaturize(nil) }
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        guard windowClosed else { return }
        windowClosed = false
        updateMenuBar()
        deliverTrafficTick()
    }

    private func reopen() {
        if windowClosed { showWindow() }
    }

    // Recording continues when the window is minimized, covered or closed.
    // Keep one activity per live session. The Mac can still sleep normally.
    private func setRecording(_ running: Bool) {
        guard running != live else { return }
        if running {
            recordingActivity = ProcessInfo.processInfo.beginActivity(
                options: .userInitiatedAllowingIdleSystemSleep, reason: "Recording network activity")
        } else if let activity = recordingActivity {
            graphProbe?.cancel()
            ProcessInfo.processInfo.endActivity(activity)
            recordingActivity = nil
        }
    }

    // A closed dashboard always leaves a visible sign that Sillage is recording.
    private func updateMenuBar() {
        guard showsRates || windowClosed else {
            menuBar?.remove()
            menuBar = nil
            return
        }
        menuBar = menuBar ?? MenuBarItem(target: self, show: #selector(showDashboard(_:)), toggle: #selector(toggleMonitoring(_:)))
        renderRates()
    }

    @objc private func showAbout() {
        let release = Bundle.main.object(forInfoDictionaryKey: "SillageReleaseVersion") as? String ?? ""
        NSApp.orderFrontStandardAboutPanel(options: [.applicationVersion: release.replacingOccurrences(of: "-beta.", with: " Beta ")])
    }

    // WebKit stops polling when the workbench is covered or minimized.
    // The open graph and the optional menu bar rates share one fallback.
    private func startRefreshTimer() {
        let timer = Timer(timeInterval: 3, target: self, selector: #selector(refreshHidden(_:)), userInfo: nil, repeats: true)
        timer.tolerance = 0.4
        refreshTimer = timer
        RunLoop.main.add(timer, forMode: .common)
    }

    @objc private func refreshHidden(_ timer: Timer) {
        guard live, !windowClosed || showsRates else { return }
        // A suspended web view or busy engine must not leave a stale rate
        // displayed as current, even if the next request never returns.
        if showsRates, let stamp = rateTimestamp, !Self.fresh(stamp) {
            markDelayed()
            renderRates()
        }
        // A slow snapshot can finish just before this tick. The dashboard
        // coalesces overlapping reads and can still advance the live graph.
        if NSApp.isHidden || window.isMiniaturized || !window.occlusionState.contains(.visible) {
            if window.isMiniaturized && !windowClosed && !showsRates { graphProbe?.start(in: web) }
            invoke("refresh")
        }
    }

    // A covered WKWebView can be hidden to WebKit even as the user browses
    // in the window above it. Deliver one wake-up, without a repeating timer
    // or another engine request. Hold a minimized window's tick until restore.
    private func scheduleTrafficTick(_ id: NSNumber, delay: Int) {
        trafficTimer?.invalidate()
        deferredTrafficTick = nil
        let seconds = Double(min(60000, max(500, delay))) / 1000
        let timer = Timer(timeInterval: seconds, target: self, selector: #selector(trafficDue(_:)),
                          userInfo: id, repeats: false)
        timer.tolerance = 0.15
        trafficTimer = timer
        RunLoop.main.add(timer, forMode: .common)
    }

    @objc private func trafficDue(_ timer: Timer) {
        guard timer === trafficTimer else { return }
        trafficTimer = nil
        deferredTrafficTick = timer.userInfo as? NSNumber
        deliverTrafficTick()
    }

    private func deliverTrafficTick() {
        guard let id = deferredTrafficTick, !closing, !failed,
              !window.isMiniaturized, !windowClosed else { return }
        deferredTrafficTick = nil
        web.callAsyncJavaScript("window.__siteTrafficTick?.(id); return true;", arguments: ["id": id],
                                in: nil, in: .page, completionHandler: nil)
    }

    func windowDidDeminiaturize(_ notification: Notification) {
        graphProbe?.cancel()
        deliverTrafficTick()
    }

    private static func fresh(_ stamp: Date) -> Bool {
        (-1.0...12.0).contains(Date().timeIntervalSince(stamp))
    }

    private func markDelayed() {
        rateTimestamp = nil
        statusTitle = "Delayed"
        statusDetail = "Sillage is waiting for a fresh reading"
    }

    private func renderRates() {
        pauseMenu?.title = live ? "Pause Monitoring" : "Resume Monitoring"
        let detail = showsRates || !live ? statusDetail : "Sillage is recording"
        menuBar?.render(rates: showsRates ? statusTitle : nil, detail: detail, live: live)
    }

    private func observeSnapshot(_ data: Packet) {
        guard let running = data["live"] as? Bool else { return }
        setRecording(running)
        rateTimestamp = nil
        if !running {
            statusTitle = "Ⅱ Paused"
            statusDetail = "Sillage monitoring is paused"
        } else if let error = data["error"] as? String, !error.isEmpty {
            markDelayed()
        } else if let sample = data["sample"] as? Packet, let ts = sample["ts"] as? NSNumber {
            let stamp = Date(timeIntervalSince1970: ts.doubleValue)
            let sources = sample["sources"] as? Packet
            if !Self.fresh(stamp) {
                markDelayed()
            } else if sources?["physicalRates"] as? Bool == true,
                      let rx = sample["down"] as? NSNumber, let tx = sample["up"] as? NSNumber {
                rateTimestamp = stamp
                statusTitle = "↓" + conciseRate(rx.doubleValue) + " ↑" + conciseRate(tx.doubleValue)
                statusDetail = "Sillage · Download \(rx.int64Value) B/s · Upload \(tx.int64Value) B/s"
            } else {
                statusTitle = "↓— ↑—"
                statusDetail = "Waiting for valid physical interface counters"
            }
        } else {
            statusTitle = "Sillage"
            statusDetail = "Waiting for a network sample"
        }
        renderRates()
    }

    private func runEngine(_ resources: URL) throws {
        let python = FileManager.default.isExecutableFile(atPath: "/opt/homebrew/bin/python3")
            ? "/opt/homebrew/bin/python3" : "/usr/bin/python3"
        engine.executableURL = URL(fileURLWithPath: python)
        engine.arguments = ["-I", "-u", "-B", resources.appendingPathComponent("engine.py").path]
        engine.currentDirectoryURL = resources
        var env = ProcessInfo.processInfo.environment.filter { ["HOME","USER","LOGNAME","TMPDIR","LANG","__CF_USER_TEXT_ENCODING"].contains($0.key) }
        env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:" + NSHomeDirectory() + "/.local/bin"
        env["LC_ALL"] = "en_US.UTF-8"
        engine.environment = env
        engine.standardInput = input
        engine.standardOutput = output
        engine.standardError = FileHandle.nullDevice
        try engine.run()
        let handle = output.fileHandleForReading
        reader.async { [weak self] in
            consumeLines(handle) { [weak self] object in
                DispatchQueue.main.async { [weak self] in
                    if let value = object { self?.sendToPage(value) }
                    else { self?.fail("The local engine stopped or returned an unreadable response. Reopen Sillage to restart monitoring.") }
                }
            }
        }
    }

    private func sendToEngine(_ message: Packet) {
        guard !closing && !failed else { return }
        guard JSONSerialization.isValidJSONObject(message),
              var line = try? JSONSerialization.data(withJSONObject: message),
              line.count <= 65536 else {
            if let id = message["id"] { sendToPage(["id": id, "ok": false, "error": "Invalid or oversized request."]) }
            return
        }
        line.append(10)
        let bytes = line
        let handle = input.fileHandleForWriting
        writer.async { [weak self] in
            do {
                try handle.write(contentsOf: bytes)
            } catch {
                DispatchQueue.main.async { [weak self] in
                    self?.fail("The local engine cannot receive requests. Reopen Sillage to restart monitoring.")
                }
            }
        }
    }

    private func sendToPage(_ response: Packet) {
        guard !closing && !failed else { return }
        if response["id"] as? Int == 0, response["code"] as? String == "already_running" {
            fail("Sillage is already using this history folder. Switch to the open window or quit the other copy before starting a new session.")
            return
        }
        var packet = response
        if var data = packet["data"] as? Packet, data["live"] is Bool, data["tick"] != nil {
            observeSnapshot(data)
            data["menuBar"] = showsRates
            data["onClose"] = onClose?.rawValue
            data["appearance"] = theme.rawValue
            data["layout"] = layout
            packet["data"] = data
        } else if packet["ok"] as? Bool == false, packet["live"] is Bool {
            // A pause can stop the sampler before history maintenance fails.
            observeSnapshot(packet)
        }
        // Bind untrusted strings as structured arguments, never as source code.
        web.callAsyncJavaScript("window.receive(packet); return true;", arguments: ["packet": packet],
                                in: nil, in: .page) { [weak self] result in
            if case .failure(_) = result {
                self?.fail("Sillage could not deliver the latest data to the dashboard. Reopen the application.")
            }
        }
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard !closing, !failed, message.frameInfo.isMainFrame, message.webView === web,
              let packet = message.body as? Packet, let id = packet["id"] as? NSNumber,
              let action = packet["action"] as? String else { return }
        guard !packet.keys.contains(where: { $0.lowercased().contains("path") }) else {
            sendToPage(["id": id, "ok": false, "error": "Select files through a native file dialog."])
            return
        }
        if action == "siteTrafficTick", let delay = packet["delay"] as? Int {
            scheduleTrafficTick(id, delay: delay)
            return
        }
        if action == "layout" {
            if let value = packet["layout"] {
                guard let choice = DashboardLayout.validated(value) else {
                    sendToPage(["id": id, "ok": false, "error": "The selected dashboard layout is invalid."])
                    return
                }
                layout = choice
                UserDefaults.standard.set(choice, forKey: DashboardLayout.preference)
            }
            sendToPage(["id": id, "ok": true, "data": layout])
            return
        }
        if action == "appearance" {
            if let value = packet["mode"] {
                guard let name = value as? String, let choice = Theme(rawValue: name) else {
                    sendToPage(["id": id, "ok": false, "error": "Choose System, Light or Dark."])
                    return
                }
                theme = choice
                UserDefaults.standard.set(choice.rawValue, forKey: Theme.preference)
                NSApp.appearance = choice.overrideAppearance
            }
            sendToPage(["id": id, "ok": true, "data": theme.rawValue])
            return
        }
        if action == "menuBar" {
            if let value = packet["enabled"] {
                guard let flag = value as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID() else {
                    sendToPage(["id": id, "ok": false, "error": "Choose whether to show the menu bar item."])
                    return
                }
                UserDefaults.standard.set(flag.boolValue, forKey: Self.ratesPreference)
                showsRates = flag.boolValue
                if showsRates { graphProbe?.cancel() }
                updateMenuBar()
            }
            sendToPage(["id": id, "ok": true, "data": showsRates])
            return
        }
        if action == "onClose" {
            guard let name = packet["mode"] as? String, let choice = OnClose(rawValue: name) else {
                sendToPage(["id": id, "ok": false, "error": "Choose whether to keep recording or quit."])
                return
            }
            remember(choice)
            sendToPage(["id": id, "ok": true, "data": name])
            return
        }
        if action == "saveReport" || action == "copy" {
            let copy = action == "copy"
            guard let text = packet["text"] as? String, !text.isEmpty, !text.utf8.contains(0),
                  text.utf8.count <= (copy ? 1 : 8) * 1024 * 1024 else {
                let detail = copy ? "Provide text up to 1 MiB." : "Provide a CSV or TSV report up to 8 MiB."
                sendToPage(["id": id, "ok": false, "error": detail])
                return
            }
            if copy {
                let board = NSPasteboard.general
                board.prepareForNewContents(with: .currentHostOnly)
                if board.setString(text, forType: .string) {
                    sendToPage(["id": id, "ok": true, "data": true])
                } else {
                    sendToPage(["id": id, "ok": false, "error": "macOS could not copy this text."])
                }
            } else {
                let inferred = text.prefix(while: { !$0.isNewline }).contains("\t") ? "tsv" : "csv"
                let format = (packet["format"] as? String)?.lowercased() ?? inferred
                guard ["csv", "tsv"].contains(format) else {
                    sendToPage(["id": id, "ok": false, "error": "Unsupported report format."])
                    return
                }
                chooseReportDestination(id, text: text, format: format)
            }
            return
        }
        if action == "pickScan" || action == "scanStatus" || action == "cancelScan" {
            guard packet.count == 2, CFGetTypeID(id) != CFBooleanGetTypeID(), id.int32Value > 0,
                  Double(id.int32Value) == id.doubleValue else {
                sendToPage(["id": id, "ok": false, "error": "Invalid file check request."])
                return
            }
            if action == "pickScan" { selectScanFile(id); return }
            if action == "cancelScan" { cancelScanPanel() }
        }
        if action == "pickTrace" { selectTrace(id); return }
        if action == "icons" {
            let values = (packet["pids"] as? [Any] ?? []).prefix(40)
            var icons: [String: String] = [:]
            for raw in values {
                guard let number = raw as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
                      number.int32Value > 0, Double(number.int32Value) == number.doubleValue else { continue }
                let pid = number.int32Value
                let key = String(pid)
                guard icons[key] == nil, let image = NSRunningApplication(processIdentifier: pid)?.icon else { continue }
                if let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 40, pixelsHigh: 40,
                                               bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
                                               isPlanar: false, colorSpaceName: .deviceRGB,
                                               bytesPerRow: 0, bitsPerPixel: 0),
                   let context = NSGraphicsContext(bitmapImageRep: rep) {
                    NSGraphicsContext.saveGraphicsState()
                    NSGraphicsContext.current = context
                    context.imageInterpolation = .high
                    image.draw(in: NSRect(x: 0, y: 0, width: 40, height: 40),
                               from: .zero, operation: .copy, fraction: 1)
                    NSGraphicsContext.restoreGraphicsState()
                    if let png = rep.representation(using: .png, properties: [:]) {
                        icons[key] = "data:image/png;base64," + png.base64EncodedString()
                    }
                }
            }
            sendToPage(["id": id, "ok": true, "data": icons])
            return
        }
        if action == "showBrave" {
            let url = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/MacScope/BraveSource", isDirectory: true)
            let ready = FileManager.default.fileExists(atPath: url.appendingPathComponent("manifest.json").path)
            if ready {
                NSWorkspace.shared.activateFileViewerSelecting([url])
            }
            sendToPage(["id": id, "ok": true, "data": ready])
            return
        }
        if action == "braveLink" {
            guard let value = packet["enabled"] as? NSNumber, CFGetTypeID(value) == CFBooleanGetTypeID(), !selectingFile else {
                sendToPage(["id": id, "ok": false, "error": "Finish other dialogs first."])
                return
            }
            let enabling = value.boolValue
            let alert = NSAlert()
            alert.messageText = enabling ? "Set up Site Inspector?" : "Turn off request sources and erase saved matches?"
            alert.informativeText = enabling
                ? "Sillage will register a local helper for supported browsers on this account. Choose where to load the extension and grant site access in each browser. While monitoring, Sillage saves matched request metadata and selected connection warnings for up to your history limit. These can include sensitive hostnames, initiators or extension IDs, IPs, ports, times and HTTPS errors. The optional Precision build can also save per-tab response sizes with anonymous profile and session labels. The companion excludes private windows. Ordinary socket monitoring still covers each browser as a whole. No paths, query strings, page content or cookies are saved."
                : "This removes the local registrations and saved browser matches, connection checks and their alerts. Other alert history stays intact. Remove Site Inspector separately from each browser’s Extensions page."
            alert.addButton(withTitle: enabling ? "Prepare companion" : "Turn off and erase")
            alert.addButton(withTitle: "Cancel").keyEquivalent = "\u{1b}"
            selectingFile = true
            alert.beginSheetModal(for: window) { [weak self] result in
                guard let self = self else { return }
                self.selectingFile = false
                if result == .alertFirstButtonReturn {
                    self.sendToEngine(["id": id, "action": "braveLink", "enabled": enabling])
                } else {
                    self.sendToPage(["id": id, "ok": true, "data": false])
                }
            }
            return
        }
        let allowed = ["demoTrace", "snapshot", "liveGraph", "history", "clear", "retention", "alertSnapshots", "pause", "resume", "review",
                       "investigate", "rules", "preferences", "identity", "triage", "ackGroup", "eventDetail", "investigator", "agentAccess",
                       "transportReport", "transportOptions", "siteTraffic", "spikeDetail", "tabTraffic", "runs", "run", "removeRun", "changes", "map", "check", "provider",
                       "scanStatus", "cancelScan"]
        guard allowed.contains(action) else {
            sendToPage(["id": id, "ok": false, "error": "Unsupported dashboard request."])
            return
        }
        sendToEngine(packet)
    }

    private func chooseReportDestination(_ id: NSNumber, text: String, format: String) {
        guard !selectingFile else {
            sendToPage(["id": id, "ok": true, "data": false])
            return
        }
        let panel = NSSavePanel()
        panel.title = "Save Sillage report"
        panel.nameFieldStringValue = "Sillage-report." + format
        panel.message = "Reports may include private app names, IP addresses and activity times. Choose a local folder you do not sync or share."
        panel.directoryURL = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first
        panel.canCreateDirectories = true
        panel.isExtensionHidden = false
        panel.allowsOtherFileTypes = false
        panel.allowedContentTypes = [format == "tsv" ? .tabSeparatedText : .commaSeparatedText]
        selectingFile = true
        panel.beginSheetModal(for: window) { [weak self] choice in
            guard let self = self else { return }
            self.selectingFile = false
            guard choice == .OK, let url = panel.url else {
                self.sendToPage(["id": id, "ok": true, "data": false])
                return
            }
            do {
                try savePrivateReport(Data(text.utf8), to: url, format: format)
                self.sendToPage(["id": id, "ok": true, "data": true])
            } catch ReportError.invalidDestination {
                self.sendToPage(["id": id, "ok": false, "error": "Choose a local .\(format) file outside iCloud Drive."])
            } catch {
                self.sendToPage(["id": id, "ok": false, "error": "The report could not be saved. Choose a writable local folder and try again."])
            }
        }
    }

    private func cancelScanPanel() {
        let panel = scanPanel
        scanPanel = nil
        panel?.cancel(nil)
    }

    private func selectScanFile(_ id: NSNumber) {
        let cancelled: Packet = ["id": id, "ok": true, "data": NSNull()]
        guard !selectingFile, !windowClosed, !loadingLocalPage, window.isKeyWindow,
              window.isVisible, !window.isMiniaturized, window.attachedSheet == nil else {
            sendToPage(cancelled)
            return
        }
        let panel = NSOpenPanel()
        panel.title = "Check a file with ClamAV"
        panel.prompt = "Check file"
        panel.message = "Choose one local file. Sillage will check it on this Mac and leave the original in place."
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.allowsMultipleSelection = false
        panel.resolvesAliases = false
        panel.canDownloadUbiquitousContents = false
        panel.canResolveUbiquitousConflicts = false
        selectingFile = true
        scanPanel = panel
        panel.beginSheetModal(for: window) { [weak self, weak panel] choice in
            guard let self = self else { return }
            self.selectingFile = false
            defer { self.scanPanel = nil }
            guard choice == .OK, let panel = panel, self.scanPanel === panel,
                  !self.windowClosed, let url = panel.url else {
                self.sendToPage(cancelled)
                return
            }
            guard isScanFile(url) else {
                self.sendToPage(["id": id, "ok": true, "data": ["state": "incomplete", "reason": "invalid_file"]])
                return
            }
            self.sendToEngine(["id": id, "action": "pickScan", "path": url.path])
        }
    }

    private func selectTrace(_ id: NSNumber) {
        guard !selectingFile else { sendToPage(["id": id, "ok": true, "data": NSNull()]); return }
        let panel = NSOpenPanel()
        panel.title = "Select a saved packet trace"
        panel.prompt = "Analyze"
        panel.message = "Choose one local .pcap or .pcapng trace for offline analysis."
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.allowsMultipleSelection = false
        panel.resolvesAliases = false
        panel.allowsOtherFileTypes = false
        panel.allowedContentTypes = ["pcap", "pcapng"].compactMap { UTType(filenameExtension: $0) }
        selectingFile = true
        panel.beginSheetModal(for: window) { [weak self] choice in
            guard let self = self else { return }
            self.selectingFile = false
            guard choice == .OK, let url = panel.url else {
                self.sendToPage(["id": id, "ok": true, "data": NSNull()])
                return
            }
            guard url.isFileURL, ["pcap", "pcapng"].contains(url.pathExtension.lowercased()),
                  let properties = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .volumeIsLocalKey]),
                  properties.isRegularFile == true, properties.isSymbolicLink != true, properties.volumeIsLocal == true else {
                self.sendToPage(["id": id, "ok": false, "error": "Select a local .pcap or .pcapng file."])
                return
            }
            self.sendToEngine(["id": id, "action": "pickTrace", "path": url.path])
        }
    }

    private func fail(_ reason: String) {
        guard !closing && !failed else { return }
        failed = true
        stopEngine()
        if windowClosed { NSApp.activate(ignoringOtherApps: true) }
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = "Sillage stopped"
        alert.informativeText = reason
        alert.addButton(withTitle: "Quit")
        alert.runModal()
        NSApp.terminate(nil)
    }

    private func stopEngine() {
        setRecording(false)
        guard engine.isRunning else { return }
        let file = input.fileHandleForWriting
        writer.async { try? file.close() }
        // Give the engine time to see EOF, close SQLite and cancel a pending
        // trace parser, including removal of its private working copy.
        for _ in 0..<200 where engine.isRunning { usleep(10000) }
        if engine.isRunning {
            engine.terminate()
            for _ in 0..<40 where engine.isRunning { usleep(10000) }
        }
        if engine.isRunning { Darwin.kill(engine.processIdentifier, SIGKILL) }
    }

    private func remember(_ choice: OnClose) {
        onClose = choice
        UserDefaults.standard.set(choice.rawValue, forKey: OnClose.preference)
    }

    private func askAboutClosing() {
        let alert = NSAlert()
        alert.messageText = "Keep recording after you close the window?"
        alert.informativeText = "Sillage can stay in the menu bar and keep recording. To stop, choose Quit Sillage. You can change this in Settings."
        alert.addButton(withTitle: "Keep Recording")
        alert.addButton(withTitle: "Quit Sillage")
        alert.addButton(withTitle: "Cancel").keyEquivalent = "\u{1b}"
        // An unanswered question must not hold up Quit or a shutdown.
        alert.window.preventsApplicationTerminationWhenModal = false
        alert.beginSheetModal(for: window) { [weak self] result in
            guard let self = self, result != .alertThirdButtonReturn, result != .cancel else { return }
            self.remember(result == .alertFirstButtonReturn ? .keep : .quit)
            self.window.close()
        }
    }

    // Removing an NSStatusItem also closes an AppKit window, so windowWillClose
    // decides whether the session ends.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
    func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool { true }
    func applicationWillTerminate(_ notification: Notification) {
        closing = true
        cancelScanPanel()
        appearanceObservation = nil
        trafficTimer?.invalidate()
        refreshTimer?.invalidate()
        menuBar?.remove()
        menuBar = nil
        web?.configuration.userContentController.removeScriptMessageHandler(forName: "bridge")
        stopEngine()
    }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if !failed { reopen() }
        return true
    }
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        guard onClose == nil, !closing, !failed, !loadingLocalPage else { return true }
        askAboutClosing()
        return false
    }
    func windowWillClose(_ notification: Notification) {
        guard !closing, (notification.object as? NSWindow) === window else { return }
        graphProbe?.cancel()
        cancelScanPanel()
        if onClose == .keep, !failed, !loadingLocalPage {
            sendToEngine(["action": "windowClosed"])
            invoke("closed")
            windowClosed = true
            updateMenuBar()
            return
        }
        closing = true
        DispatchQueue.main.async { NSApp.terminate(nil) }
    }
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let initial = loadingLocalPage && action.targetFrame?.isMainFrame == true &&
            action.navigationType == .other && action.request.url?.absoluteString == "about:blank"
        decisionHandler(initial ? .allow : .cancel)
    }
    // The page works as soon as it commits. WebKit can report the end of loading much later.
    func webView(_ webView: WKWebView, didCommit navigation: WKNavigation!) {
        loadingLocalPage = false
    }
    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        fail("The dashboard could not open. " + error.localizedDescription)
    }
    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        if (error as NSError).code != NSURLErrorCancelled {
            fail("The dashboard could not open. " + error.localizedDescription)
        }
    }
    func webViewWebContentProcessDidTerminate(_ view: WKWebView) {
        fail("The dashboard stopped responding. Reopen Sillage to restart monitoring.")
    }
    func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
        let alert = NSAlert()
        alert.messageText = "Sillage"
        alert.informativeText = String(message.prefix(2000))
        alert.addButton(withTitle: "OK")
        alert.beginSheetModal(for: window) { _ in completionHandler() }
    }
    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
        let alert = NSAlert()
        alert.messageText = "Sillage"
        alert.informativeText = String(message.prefix(2000))
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Continue")
        alert.beginSheetModal(for: window) { response in completionHandler(response == .alertSecondButtonReturn) }
    }
}
