import WebKit

// A local, one-shot diagnostic. No bridge command or saved preference can
// enable it. Only the launching process chooses where stdout goes.
final class GraphProbe {
    private enum State { case armed, starting, running, finished }
    private var state = State.armed
    private let seconds: Int
    private weak var web: WKWebView?
    private let output = DispatchQueue(label: "Sillage.graph-probe")

    init?(arguments: [String]) {
        let prefix = "--graph-probe="
        guard arguments.count == 1, let argument = arguments.first, argument.hasPrefix(prefix),
              let seconds = Int(argument.dropFirst(prefix.count)), (10...2100).contains(seconds),
              argument == prefix + String(seconds) else { return nil }
        self.seconds = seconds
        DispatchQueue.main.asyncAfter(deadline: .now() + 120) { [weak self] in
            if self?.state == .armed || self?.state == .starting { self?.cancel() }
        }
    }

    // Enter on a normal background tick. Leave the renderer alone until
    // the deadline so the observation cannot keep a stalled graph awake.
    func start(in web: WKWebView) {
        guard state == .armed else { return }
        guard let url = Bundle.main.url(forResource: "graph", withExtension: "js"),
              let source = try? String(contentsOf: url, encoding: .utf8) else { cancel(); return }
        self.web = web
        state = .starting
        web.callAsyncJavaScript(source + "\nreturn window.watchGraph()", arguments: [:],
                                in: nil, in: .page) { [weak self] result in
            guard let self, self.state == .starting else { return }
            guard (try? result.get()) as? Bool == true else { self.cancel(); return }
            self.state = .running
            self.write(Data("{\"state\":\"started\",\"seconds\":\(self.seconds)}".utf8))
            DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(self.seconds)) { [weak self] in
                self?.finish()
            }
        }
    }

    func cancel() {
        guard state != .finished else { return }
        state = .finished
        web?.callAsyncJavaScript("window.endGraphCheck?.(); delete window.watchGraph",
                                 arguments: [:], in: nil, in: .page, completionHandler: nil)
        write(Data("{\"state\":\"cancelled\"}".utf8))
    }

    // Re-encode only the numeric series. Extra page fields, names, URLs
    // and diagnostic exceptions never reach the caller.
    private struct Report: Codable {
        struct Timing: Codable {
            let updates: [Double]
            let refreshes: [Double]
            let duration: Double
        }
        let timing: Timing
        let frames: [[Double?]]
    }

    private func finish() {
        guard state == .running else { return }
        web?.callAsyncJavaScript("delete window.watchGraph; return window.endGraphCheck?.()",
                                 arguments: [:], in: nil, in: .page) { [weak self] result in
            guard let self, self.state == .running else { return }
            guard let raw = (try? result.get()) as? [String: Any],
                  let data = try? JSONSerialization.data(withJSONObject: raw),
                  let report = try? JSONDecoder().decode(Report.self, from: data),
                  (1...4096).contains(report.frames.count),
                  report.frames.allSatisfy({ $0.count == 4 && $0[0] != nil && $0[1] != nil }),
                  report.frames.count == report.timing.updates.count,
                  (1...4096).contains(report.timing.refreshes.count),
                  report.timing.duration >= Double(self.seconds),
                  let encoded = try? JSONEncoder().encode(report) else { self.cancel(); return }
            self.state = .finished
            self.write(encoded)
        }
    }

    private func write(_ data: Data) {
        output.async { try? FileHandle.standardOutput.write(contentsOf: data + Data([10])) }
    }
}
