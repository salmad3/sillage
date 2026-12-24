// Choices that macOS keeps for the app between launches.
import AppKit

enum Theme: String {
    case system, light, dark

    static let preference = "MacScope.Appearance"

    var overrideAppearance: NSAppearance? {
        switch self {
        case .system: return nil
        case .light: return NSAppearance(named: .aqua)
        case .dark: return NSAppearance(named: .darkAqua)
        }
    }
}

// Persist only display choices. Search terms, process names and samples never
// belong in the app's UserDefaults layout.
enum DashboardLayout {
    static let preference = "MacScope.Layout"
    static let defaults: Packet = [
        "tracks": ["down", "up"], "pane": "selection", "split": 34,
        "height": 248, "project": "mesh", "dense": true
    ]

    static func validated(_ value: Any?) -> Packet? {
        guard let layout = value as? Packet, layout.count == defaults.count,
              let tracks = layout["tracks"] as? [String], (1...4).contains(tracks.count),
              Set(tracks).count == tracks.count,
              tracks.allSatisfy({ ["down", "up", "cpu", "peers"].contains($0) }),
              let pane = layout["pane"] as? String, ["selection", "alerts", "system", "hidden"].contains(pane),
              let split = layout["split"] as? NSNumber, CFGetTypeID(split) != CFBooleanGetTypeID(),
              (23.0...52.0).contains(split.doubleValue), split.doubleValue.rounded() == split.doubleValue,
              let height = layout["height"] as? NSNumber, CFGetTypeID(height) != CFBooleanGetTypeID(),
              (120.0...620.0).contains(height.doubleValue),
              let project = layout["project"] as? String, ["mesh", "flat"].contains(project),
              let dense = layout["dense"] as? NSNumber, CFGetTypeID(dense) == CFBooleanGetTypeID()
              else { return nil }
        return ["tracks": tracks, "pane": pane, "split": split.intValue,
                "height": height.doubleValue, "project": project, "dense": dense.boolValue]
    }

    static func load() -> Packet {
        validated(UserDefaults.standard.dictionary(forKey: preference)) ?? defaults
    }
}

// What closing the dashboard does. Sillage asks the first time.
enum OnClose: String {
    case keep, quit

    static let preference = "MacScope.OnClose"
}
