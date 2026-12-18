import XCTest
@testable import R02Ring

final class FirmwareHistoryTests: XCTestCase {
    private var defaults: UserDefaults!
    private var history: FirmwareHistory!

    override func setUp() {
        defaults = UserDefaults(suiteName: "FirmwareHistoryTests.\(UUID().uuidString)")
        history = FirmwareHistory(defaults: defaults)
    }

    func testFirstSightingThenUnchanged() {
        let t0 = Date(timeIntervalSince1970: 1_000)
        XCTAssertEqual(history.record(deviceID: "a", hardware: "RT02CR_V3.1", firmware: "RT02CR_3.12.01_260428",
                                      classification: "x", at: t0), .firstSeen)
        XCTAssertEqual(history.record(deviceID: "a", hardware: "RT02CR_V3.1", firmware: "RT02CR_3.12.01_260428",
                                      classification: "y", at: t0.addingTimeInterval(60)), .unchanged)
        let all = history.sightings(deviceID: "a")
        XCTAssertEqual(all.count, 1)
        XCTAssertEqual(all[0].connections, 2)
        XCTAssertEqual(all[0].classification, "y")
        XCTAssertEqual(all[0].firstSeen, t0)
        XCTAssertEqual(all[0].lastSeen, t0.addingTimeInterval(60))
    }

    func testVersionChangeIsReportedAndNewestFirst() {
        let t0 = Date(timeIntervalSince1970: 1_000)
        history.record(deviceID: "a", hardware: "RT02CR_V3.1", firmware: "old", classification: "", at: t0)
        XCTAssertEqual(history.record(deviceID: "a", hardware: "RT02CR_V3.1", firmware: "new",
                                      classification: "", at: t0.addingTimeInterval(10)),
                       .changed(from: "old", to: "new"))
        XCTAssertEqual(history.sightings(deviceID: "a").map(\.firmware), ["new", "old"])
        // Returning to an earlier image is a change too, and does not duplicate it.
        XCTAssertEqual(history.record(deviceID: "a", hardware: "RT02CR_V3.1", firmware: "old",
                                      classification: "", at: t0.addingTimeInterval(20)),
                       .changed(from: "new", to: "old"))
        XCTAssertEqual(history.sightings(deviceID: "a").map(\.firmware), ["old", "new"])
    }

    func testRingsAreSeparateAndBounded() {
        history.record(deviceID: "a", hardware: "h", firmware: "f", classification: "")
        XCTAssertTrue(history.sightings(deviceID: "b").isEmpty)
        for i in 0..<(FirmwareHistory.maxSightings + 5) {
            history.record(deviceID: "c", hardware: "h", firmware: "f\(i)", classification: "",
                           at: Date(timeIntervalSince1970: Double(i)))
        }
        let all = history.sightings(deviceID: "c")
        XCTAssertEqual(all.count, FirmwareHistory.maxSightings)
        XCTAssertEqual(all.first?.firmware, "f\(FirmwareHistory.maxSightings + 4)")
    }
}
