import XCTest
@testable import R02Ring

/// R02_D507 3.12.92: factory A1 handling with host 3B hold and VC30F STOP.
@MainActor
final class D507GestureTests: XCTestCase {
    private func makeTransport(_ link: D507RecordingLink) -> A1UnifiedModeTransport {
        A1UnifiedModeTransport(link: link, charging: { false }, requiresMotionHold: true,
                               stopsOpticsOnEntry: true, firmwareLeaseSeconds: 0, connectionID: 11)
    }

    private let stops = [
        ColmiR02Protocol.rawSensorPacket(0x05),
        ColmiR02Protocol.rawSensorPacket(0x02),
        ColmiR02Protocol.gestureMotionHoldPacket(enabled: false),
    ]

    func testOpticalStopIsTheMeasuredCEWrite() {
        // probe.ledcheck's optical_stop_packet, the one measured dark on the ring.
        XCTAssertEqual(ColmiR02Protocol.opticalStopPacket.map { String(format: "%02x", $0) }.joined(),
                       "ce02337b01000000000000000000007f")
    }

    func testEntryAndReturnWriteExactlyTheMeasuredSequence() async throws {
        let link = D507RecordingLink()
        let transport = makeTransport(link)
        let coordinator = UnifiedModeCoordinator(gate: RingOperationGate())
        try await coordinator.attach(transport)
        XCTAssertEqual(link.writes, stops)

        let start = Task { try await coordinator.setGesture(true) }
        let wrote = await GestureIntentLogic.waitUntil(timeout: 3, poll: .milliseconds(10)) {
            link.writes.count >= self.stops.count + 3
        }
        XCTAssertTrue(wrote, "writes: \(link.writes.count)")
        let now = ProcessInfo.processInfo.systemUptime
        for value: UInt8 in 1...3 {
            transport.receiveMotion(ColmiR02Protocol.packet(command: 0xa1, payload: [0x03, value]),
                                    at: now + Double(value) * 0.04)
        }
        _ = try await start.value
        XCTAssertEqual(coordinator.status?.mode, .gesture)
        XCTAssertEqual(Array(link.writes.dropFirst(stops.count)), [
            ColmiR02Protocol.startRawMotionPacket,
            ColmiR02Protocol.gestureMotionHoldPacket(enabled: true),
            ColmiR02Protocol.opticalStopPacket,
        ])

        let before = link.writes.count
        _ = try await coordinator.setGesture(false)
        XCTAssertEqual(Array(link.writes.dropFirst(before)), stops)
        XCTAssertEqual(coordinator.status?.mode, .health)
    }

    func testNoLeaseMeansRenewalWritesNothingMidSession() async throws {
        let link = D507RecordingLink()
        let transport = makeTransport(link)
        XCTAssertEqual(transport.leaseSeconds, 0)
        let coordinator = UnifiedModeCoordinator(gate: RingOperationGate())
        try await coordinator.attach(transport)
        let start = Task { try await coordinator.setGesture(true) }
        _ = await GestureIntentLogic.waitUntil(timeout: 3, poll: .milliseconds(10)) { link.writes.count >= 6 }
        let now = ProcessInfo.processInfo.systemUptime
        for value: UInt8 in 1...12 {
            transport.receiveMotion(ColmiR02Protocol.packet(command: 0xa1, payload: [0x03, value]),
                                    at: now + Double(value) * 0.04)
        }
        _ = try await start.value
        let before = link.writes.count
        let session = coordinator.status?.session ?? 0
        _ = try? await transport.renew(session: session, processedSequence: 12, requestID: 9)
        XCTAssertEqual(link.writes.count, before, "a factory A1 04 would restart the stream")
    }

    func testFingerprintCoversEveryChangedByte() {
        // File offsets changed from the 3.12.01 restore image to 3.12.92.
        let changed = [0x1E50, 0x1E51, 0x1E52, 0x1E53, 0x1EAA, 0x1EAB, 0x1EAC, 0x1EAD, 0x1F01, 0x1F02,
                       0x1F68, 0x1F69, 0x1F6A, 0x1F6B, 0x2246, 0x7741, 0x7742, 0x90B9, 0x90BA]
        let covered = Set(FirmwareIdentity.d507GestureSites.flatMap { entry in
            (entry.site.offset..<(entry.site.offset + entry.site.length))
        })
        XCTAssertTrue(Set(changed).isSubset(of: covered))
        for entry in FirmwareIdentity.d507GestureSites {
            XCTAssertEqual(entry.bytes.count, entry.site.length)
        }
        XCTAssertTrue(FirmwareIdentity.syncOnlyStockVersions.contains(FirmwareIdentity.d507GestureVersion),
                      "firmware installs must stay locked on this lineage")
    }

    func testAdapterFingerprintCoversEveryChangedByte() {
        // File offsets changed from the 3.12.01 restore image to adapter build 3.12.95.
        let changed = [0x1E50, 0x1E51, 0x1E52, 0x1E53, 0x1EAA, 0x1EAB, 0x1EAC, 0x1EAD, 0x1F01, 0x1F02, 0x1F68, 0x1F69, 0x1F6A, 0x1F6B, 0x21D2, 0x21D4, 0x21D5, 0x21D6, 0x21D8, 0x21D9, 0x2246, 0x690E, 0x6910, 0x6911, 0x7741, 0x7742, 0x90B9, 0x90BA, 0x93F4, 0x93F5, 0x93F6, 0x93F7, 0xBD5E, 0xBDE0, 0xBDE1, 0xBDE2, 0xBDE3, 0xBDE4, 0xBDE5, 0xBDE6, 0xBDE7, 0xBDE8, 0xBDE9, 0xBDEA, 0xBDEB, 0xBDEC, 0xBDEE, 0xBDEF, 0xBDF0, 0xBDF1, 0xBDF2, 0xBDF3, 0xBDF4, 0xBDF5, 0xBDF6, 0xBDF7, 0xBDF8, 0xBDF9, 0xBDFA, 0xBDFB, 0xBDFC, 0xBDFD, 0xBDFE, 0xBDFF, 0xBE00, 0xBE01, 0xBE02, 0xBE03, 0xBE04, 0xBE05, 0xBE06, 0xBE07, 0xBE08, 0xBE09, 0xBE0A, 0xBE0B, 0xBE0C, 0xBE0D, 0xBE0E, 0xBE0F, 0xBE10, 0xBE11, 0xBE12, 0xBE13, 0xBE14, 0xBE15, 0xBE16, 0xBE17, 0xBE18, 0xBE19, 0xBE1A, 0xBE1B, 0xBE1C, 0xBE1D, 0xBE1E, 0xBE1F, 0xBE20, 0xBE21, 0xBE22, 0xBE23, 0xBE24, 0xBE25, 0xBE26, 0xBE27, 0xBE28, 0xBE29, 0xBE2A, 0xBE2B, 0xBE2C, 0xBE2D, 0xBE2E, 0xBE2F, 0xBE30, 0xBE31, 0xBE32, 0xBE33, 0xBE34, 0xBE35, 0xBE36, 0xBE37, 0xBE38, 0xBE39, 0xBE3A, 0xBE3B, 0xBE3C, 0xBE3D, 0xBE3E, 0xBE3F, 0xBE40, 0xBE41, 0xBE42, 0xBE43, 0xBE45, 0xBE46, 0xBE47, 0xBE48, 0xBE49, 0xBE4A, 0xBE4B, 0xBE4C, 0xBE4D, 0xBE4E, 0xBE4F, 0xBE50, 0xBE51, 0xBE52, 0xBE53, 0xBE54, 0xBE55, 0xBE56, 0xBE57, 0xBE58, 0xBE59, 0xBE5A, 0xBE5B, 0xBE5C, 0xBE5D, 0xBE5E, 0xBE5F, 0xBE60, 0xBE61, 0xBE62, 0xBE63, 0xBE64, 0xBE65, 0xBE66, 0xBE67, 0xBE68, 0xBE69, 0xBE6A, 0xBE6B, 0xBE6C, 0xBE6D, 0xBE6E, 0xBE6F, 0xBE70, 0xBE71, 0xBE72, 0xBE73, 0xBE74, 0xBE75, 0xBE76, 0xBE77, 0xBE78, 0xBE79, 0xBE7A, 0xBE7B, 0xBE7C, 0xBE7D, 0xBE7E, 0xBE7F, 0xBE80, 0xBE81, 0xBE82, 0xBE83, 0xBE84, 0xBE85, 0xBE86, 0xBE87, 0xBE88, 0xBE89, 0xBE8A, 0xBE8B, 0xBE8C, 0xBE8D, 0xBE8E, 0xBE8F, 0xBE90, 0xBE91, 0xBE92, 0xBE93, 0xBE94, 0xBE95, 0xBE96, 0xBE97, 0xBE98, 0xBE99, 0xBE9A, 0xBE9B, 0xC886, 0xC887, 0xC888, 0xC889, 0xF45C, 0xF45D, 0xF45E, 0xF45F, 0xF460, 0xF461, 0x120CE, 0x120CF, 0x120D0, 0x120D1, 0x120D2, 0x120D3]
        let covered = Set(FirmwareIdentity.d507AdapterSites.flatMap { entry in
            (entry.site.offset..<(entry.site.offset + entry.site.length))
        })
        XCTAssertEqual(changed.count, 235)
        XCTAssertTrue(Set(changed).isSubset(of: covered))
        for entry in FirmwareIdentity.d507AdapterSites {
            XCTAssertEqual(entry.bytes.count, entry.site.length)
        }
        XCTAssertTrue(FirmwareIdentity.syncOnlyStockVersions.contains(FirmwareIdentity.d507AdapterVersion),
                      "firmware installs must stay locked on this lineage")
    }
}

@MainActor
private final class D507RecordingLink: A1ModeLink {
    var isReady = true
    var writes: [Data] = []
    func writeUART(_ data: Data) throws {
        guard isReady else { throw RingProtocolError.notReady }
        writes.append(data)
    }
}
