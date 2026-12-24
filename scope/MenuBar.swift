// The menu bar item. It shows the current rates when they are turned on. When
// they are off and the dashboard is closed, it shows the Sillage mark.
import AppKit

final class MenuBarItem {
    private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private let pause: NSMenuItem

    var title: String { item.button?.title ?? "" }

    init(target: AnyObject, show: Selector, toggle: Selector) {
        let menu = NSMenu(title: "Sillage")
        menu.addItem(withTitle: "Show Sillage", action: show, keyEquivalent: "").target = target
        pause = menu.addItem(withTitle: "Pause Monitoring", action: toggle, keyEquivalent: "")
        pause.target = target
        menu.addItem(.separator())
        menu.addItem(withTitle: "Quit Sillage", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "").target = NSApp
        item.menu = menu
        item.button?.font = .monospacedDigitSystemFont(ofSize: 11.5, weight: .medium)
        item.button?.imagePosition = .imageLeading
    }

    func render(rates: String?, detail: String, live: Bool) {
        pause.title = live ? "Pause Monitoring" : "Resume Monitoring"
        item.button?.image = rates == nil ? Self.mark : nil
        item.button?.title = rates ?? (live ? "" : "Ⅱ")
        item.button?.toolTip = detail
        item.button?.setAccessibilityLabel(detail)
    }

    func remove() {
        NSStatusBar.system.removeStatusItem(item)
    }

    // The lines and point of icon-source.svg, as a template that follows the
    // color of the menu bar.
    private static let mark: NSImage = {
        let image = NSImage(size: NSSize(width: 23, height: 14), flipped: true) { _ in
            guard let context = NSGraphicsContext.current?.cgContext else { return false }
            func at(_ x: Double, _ y: Double) -> CGPoint { CGPoint(x: x, y: y) }
            let lines = CGMutablePath()
            lines.move(to: at(1, 17)); lines.addLine(to: at(3, 17))
            lines.addQuadCurve(to: at(8, 12), control: at(6, 17)); lines.addLine(to: at(11, 5))
            lines.move(to: at(5, 21)); lines.addQuadCurve(to: at(11, 16), control: at(9, 21)); lines.addLine(to: at(16, 4))
            lines.move(to: at(10, 22)); lines.addQuadCurve(to: at(16, 17), control: at(14, 22)); lines.addLine(to: at(21, 4))
            lines.move(to: at(18, 22)); lines.addLine(to: at(23, 9)); lines.addQuadCurve(to: at(29, 4), control: at(25, 4))
            lines.move(to: at(23, 22)); lines.addLine(to: at(28, 10)); lines.addQuadCurve(to: at(34, 5), control: at(30, 5))
            lines.move(to: at(28, 21)); lines.addLine(to: at(31, 14)); lines.addQuadCurve(to: at(36, 9), control: at(33, 9))
            lines.addLine(to: at(37.5, 9))
            context.scaleBy(x: 0.52, y: 0.52)
            context.setLineWidth(2.5)
            context.setStrokeColor(.black)
            context.addPath(lines)
            context.strokePath()
            context.setFillColor(.black)
            context.fillEllipse(in: CGRect(x: 37.6, y: 6.1, width: 5.8, height: 5.8))
            return true
        }
        image.isTemplate = true
        return image
    }()
}
