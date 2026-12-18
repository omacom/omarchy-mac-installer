#if os(macOS)
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class MacOSVMTransferPartitionClientTests: XCTestCase {
    private func reply(_ value: MacOSVMTransferPartitionReply) throws -> Data {
      try JSONEncoder().encode(value)
    }

    private func ensure(
      _ physicalStore: String = "disk0s2",
      timeout: Duration = .seconds(30),
      request: @escaping @Sendable () async throws -> Data,
      abandon: @escaping @Sendable () -> Void = {}
    ) async throws -> MacOSVMTransferPartitionReply {
      try await AuthenticatedEngineXPCSubmitter.awaitTransferPartition(
        physicalStore: physicalStore, timeout: timeout, request: request, abandon: abandon)
    }

    func testTheAppWaitsLongerThanTheHelpersOwnBound() {
      XCTAssertGreaterThan(
        AuthenticatedEngineXPCSubmitter.transferPartitionTimeout,
        MacOSVMTransferPartitionPlanner.overallDeadline + .seconds(60))
    }

    func testAValidReplyOnTheSameDiskIsReturned() async throws {
      let data = try reply(.init(deviceIdentifier: "disk0s5", created: true))
      let answer = try await ensure(request: { data })
      XCTAssertEqual(answer, .init(deviceIdentifier: "disk0s5", created: true))
    }

    func testASliceOnAnotherDiskIsRefused() async throws {
      for bad in [
        MacOSVMTransferPartitionReply(deviceIdentifier: "disk1s5", created: true),
        MacOSVMTransferPartitionReply(deviceIdentifier: "disk0", created: true),
        MacOSVMTransferPartitionReply(deviceIdentifier: "/dev/disk0s5", created: true),
        MacOSVMTransferPartitionReply(deviceIdentifier: nil, created: false),
      ] {
        let data = try reply(bad)
        do {
          _ = try await ensure(request: { data })
          XCTFail("accepted \(bad)")
        } catch let failure as MacOSVMTransferPartitionFailure {
          XCTAssertEqual(failure.message, "The helper returned an invalid VMXFER partition.")
        }
      }
    }

    func testUndecodableReplyIsRefused() async throws {
      do {
        _ = try await ensure(request: { Data("not json".utf8) })
        XCTFail("accepted garbage")
      } catch let failure as MacOSVMTransferPartitionFailure {
        XCTAssertEqual(failure.message, "The helper returned an invalid VMXFER partition.")
      }
    }

    func testTheHelpersOwnMessageIsShown() async throws {
      let data = try reply(.init(message: "No room for VMXFER."))
      do {
        _ = try await ensure(request: { data })
        XCTFail("accepted a refusal")
      } catch let failure as MacOSVMTransferPartitionFailure {
        XCTAssertEqual(failure.message, "No room for VMXFER.")
      }
    }

    func testAHelperThatNeverAnswersTimesOutWithItsOwnMessage() async throws {
      let abandoned = expectation(description: "abandoned")
      let gate = AbandonGate()
      do {
        _ = try await ensure(
          timeout: .milliseconds(50),
          request: {
            await gate.wait()
            throw EngineXPCSubmissionError.connectionFailed
          },
          abandon: {
            abandoned.fulfill()
            gate.open()
          })
        XCTFail("a silent helper must time out")
      } catch let failure as MacOSVMTransferPartitionFailure {
        XCTAssertTrue(failure.message.hasPrefix("The helper didn’t answer within 1 minutes"))
      }
      await fulfillment(of: [abandoned], timeout: 5)
    }

    func testAConnectionFailureBeforeTheTimeoutIsNotCalledATimeout() async throws {
      do {
        _ = try await ensure(request: { throw EngineXPCSubmissionError.connectionFailed })
        XCTFail("expected the connection failure")
      } catch let error as EngineXPCSubmissionError {
        XCTAssertEqual(error, .connectionFailed)
      }
    }

    func testAMalformedPhysicalStoreNeverReachesTheHelper() async throws {
      let asked = AbandonGate()
      do {
        _ = try await ensure(
          "disk0",
          request: {
            asked.open()
            return Data()
          })
        XCTFail("accepted a whole disk as the physical store")
      } catch {
        XCTAssertFalse(asked.isOpen)
      }
    }
  }

  private final class AbandonGate: @unchecked Sendable {
    private let lock = NSLock()
    private var opened = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    var isOpen: Bool { lock.withLock { opened } }

    func open() {
      let pending = lock.withLock { () -> [CheckedContinuation<Void, Never>] in
        opened = true
        defer { waiters = [] }
        return waiters
      }
      for waiter in pending { waiter.resume() }
    }

    func wait() async {
      await withCheckedContinuation { continuation in
        let ready = lock.withLock { () -> Bool in
          if opened { return true }
          waiters.append(continuation)
          return false
        }
        if ready { continuation.resume() }
      }
    }
  }
#endif
