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
