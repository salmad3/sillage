import AppKit

signal(SIGPIPE, SIG_IGN)
let app = NSApplication.shared
private let delegate = AppDelegate()
app.setActivationPolicy(.regular)
app.delegate = delegate
app.run()
