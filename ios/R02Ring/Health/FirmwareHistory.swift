import Foundation

/// One hardware/firmware identity a ring reported over Device Information.
struct FirmwareSighting: Codable, Equatable, Identifiable {
    var hardware: String
    var firmware: String
    /// How the app classified the identity when it was last seen.
    var classification: String
    var firstSeen: Date
    var lastSeen: Date
    var connections: Int

    var id: String { hardware + "|" + firmware }
}

/// Per-ring record of every identity observed on connect. Rings sold under one
/// name ship with different boards and factory firmware, so the app keeps what
/// each ring actually reported rather than assuming it.
struct FirmwareHistory {
    enum Change: Equatable {
        case firstSeen
        case unchanged
        case changed(from: String, to: String)
    }

    private let defaults: UserDefaults
    private static let prefix = "firmwareHistory."
    static let maxSightings = 32

    init(defaults: UserDefaults = .standard) { self.defaults = defaults }

    func sightings(deviceID: String) -> [FirmwareSighting] {
        guard let data = defaults.data(forKey: Self.prefix + deviceID),
              let decoded = try? JSONDecoder().decode([FirmwareSighting].self, from: data)
        else { return [] }
        return decoded
    }

    /// Records an identity and reports whether it differs from the most recent one.
    @discardableResult
    func record(deviceID: String, hardware: String, firmware: String,
                classification: String, at date: Date = .now) -> Change {
        var all = sightings(deviceID: deviceID)
        let latest = all.max(by: { $0.lastSeen < $1.lastSeen })
        let change: Change
        if let latest {
            change = latest.hardware == hardware && latest.firmware == firmware
                ? .unchanged
                : .changed(from: latest.firmware, to: firmware)
        } else {
            change = .firstSeen
        }
        if let index = all.firstIndex(where: { $0.hardware == hardware && $0.firmware == firmware }) {
            all[index].lastSeen = max(all[index].lastSeen, date)
            all[index].connections += 1
            all[index].classification = classification
        } else {
            all.append(FirmwareSighting(hardware: hardware, firmware: firmware,
                                        classification: classification,
                                        firstSeen: date, lastSeen: date, connections: 1))
        }
        all.sort { $0.lastSeen > $1.lastSeen }
        if all.count > Self.maxSightings { all.removeLast(all.count - Self.maxSightings) }
        if let data = try? JSONEncoder().encode(all) {
            defaults.set(data, forKey: Self.prefix + deviceID)
        }
        return change
    }
}
