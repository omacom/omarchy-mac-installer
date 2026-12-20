#if os(macOS)
  import Darwin
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class StorageKitIdleExitGuardTests: XCTestCase {
    private final class MockStorageKitHost: @unchecked Sendable {
      private let lock = NSLock()
      private var processes: [pid_t: StorageKitProcessIdentity] = [:]
      private var jetsamStates: [pid_t: StorageKitJetsamState] = [:]
      private var setPriorityCalls:
        [(pid: pid_t, priority: Int32, userData: UInt64, result: Int32)] =
          []
      private var logs: [String] = []
      private var injectedError: Int32?

      func setProcess(
        _ identity: StorageKitProcessIdentity,
        priority: Int32 = StorageKitIdleExitGuard.idleJetsamPriority,
        userData: UInt64 = 0
      ) {
        lock.withLock {
          processes[identity.pid] = identity
          jetsamStates[identity.pid] = StorageKitJetsamState(priority: priority, userData: userData)
        }
      }

      func setPriorityOverride(_ pid: pid_t, priority: Int32) {
        lock.withLock {
          if let existing = jetsamStates[pid] {
            jetsamStates[pid] = StorageKitJetsamState(
              priority: priority, userData: existing.userData)
          }
        }
      }

      func setInjectedError(_ err: Int32?) {
        lock.withLock { injectedError = err }
      }

      func list() -> [StorageKitProcessIdentity] {
        lock.withLock { processes.values.sorted { $0.pid < $1.pid } }
      }

      func inspect(_ pid: pid_t) -> StorageKitProcessIdentity? {
        lock.withLock { processes[pid] }
      }

      func readJetsam(_ pid: pid_t) -> StorageKitJetsamState? {
        lock.withLock { jetsamStates[pid] }
      }

      func setJetsam(_ pid: pid_t, _ priority: Int32, _ userData: UInt64) -> Int32 {
        lock.withLock {
          if let err = injectedError {
            setPriorityCalls.append((pid, priority, userData, err))
            return err
          }
          guard processes[pid] != nil else {
            setPriorityCalls.append((pid, priority, userData, ESRCH))
            return ESRCH
          }
          jetsamStates[pid] = StorageKitJetsamState(priority: priority, userData: userData)
          setPriorityCalls.append((pid, priority, userData, 0))
          return 0
        }
      }

      func log(_ message: String) {
        lock.withLock { logs.append(message) }
      }

      func priority(of pid: pid_t) -> Int32? {
        lock.withLock { jetsamStates[pid]?.priority }
      }

      func snapshotCalls() -> [(pid: pid_t, priority: Int32, userData: UInt64, result: Int32)] {
        lock.withLock { setPriorityCalls }
      }

      func snapshotLogs() -> [String] {
        lock.withLock { logs }
      }
    }

    private func storageKit(
      pid: pid_t,
      startSec: UInt64 = 1_800_000_000,
      startUsec: UInt64 = 1234,
      uid: uid_t = 0,
      path: String = StorageKitIdleExitGuard.expectedExecutablePath
    ) -> StorageKitProcessIdentity {
      StorageKitProcessIdentity(
        pid: pid,
        startTimeSeconds: startSec,
        startTimeMicroseconds: startUsec,
        uid: uid,
        executablePath: path
      )
    }

    func testRawMemoryStatusStructLayoutsMatchDarwinABI() {
      XCTAssertEqual(MemoryLayout<StorageKitIdleExitGuard.RawPriorityEntry>.size, 24)
      XCTAssertEqual(MemoryLayout<StorageKitIdleExitGuard.RawPriorityEntry>.stride, 24)
      XCTAssertEqual(MemoryLayout<StorageKitIdleExitGuard.RawPriorityProperties>.size, 16)
      XCTAssertEqual(MemoryLayout<StorageKitIdleExitGuard.RawPriorityProperties>.stride, 16)
    }

    func testElevatesIdleStorageKitPreservingUserDataAndStopsHeartbeatWithoutWritingBandZero() {
      let host = MockStorageKitHost()
      host.setProcess(storageKit(pid: 305), priority: 0, userData: 0x1234)

      let guardObj = StorageKitIdleExitGuard(
        findStorageKitProcesses: { host.list() },
        inspectProcess: { host.inspect($0) },
        readJetsamState: { host.readJetsam($0) },
        setJetsamPriority: { host.setJetsam($0, $1, $2) },
        logFailure: { host.log($0) },
        heartbeatIntervalSeconds: 0.05,
        initialRescanDelaySeconds: 0.02
      )

      guardObj.acquire()
      XCTAssertTrue(guardObj.isGuardActive)
      XCTAssertEqual(host.priority(of: 305), StorageKitIdleExitGuard.protectedJetsamPriority)

      // Nested acquire/release keeps the guard active until final release.
      guardObj.acquire()
      guardObj.release()
      XCTAssertTrue(guardObj.isGuardActive)

      guardObj.release()
      XCTAssertFalse(guardObj.isGuardActive)
      // Release must NEVER write band 0 (which would clobber requested priority 40).
      let calls = host.snapshotCalls()
      XCTAssertEqual(calls.count, 1)
      XCTAssertEqual(calls[0].priority, StorageKitIdleExitGuard.protectedJetsamPriority)
      XCTAssertEqual(calls[0].userData, 0x1234)

      // After release, dropping to band 0 is no longer re-elevated (heartbeat stopped).
      host.setPriorityOverride(305, priority: 0)
      Thread.sleep(forTimeInterval: 0.12)
      XCTAssertEqual(host.priority(of: 305), 0)
      XCTAssertEqual(host.snapshotCalls().count, 1)

      // Extra release is an idempotent no-op.
      guardObj.release()
    }

    func testDoesNotAlterAlreadyElevatedStorageKit() {
      let host = MockStorageKitHost()
      host.setProcess(storageKit(pid: 410), priority: 40)

      let guardObj = StorageKitIdleExitGuard(
        findStorageKitProcesses: { host.list() },
        inspectProcess: { host.inspect($0) },
        readJetsamState: { host.readJetsam($0) },
        setJetsamPriority: { host.setJetsam($0, $1, $2) },
        heartbeatIntervalSeconds: 60,
        initialRescanDelaySeconds: 60
      )

      guardObj.acquire()
      guardObj.release()
      XCTAssertEqual(host.priority(of: 410), 40)
      XCTAssertTrue(host.snapshotCalls().isEmpty)
    }

    func testHeartbeatCatchesLateSpawnAndReElevatesAfterInterveningIdleDrop() {
      let host = MockStorageKitHost()
      let guardObj = StorageKitIdleExitGuard(
        findStorageKitProcesses: { host.list() },
        inspectProcess: { host.inspect($0) },
        readJetsamState: { host.readJetsam($0) },
        setJetsamPriority: { host.setJetsam($0, $1, $2) },
        heartbeatIntervalSeconds: 0.05,
        initialRescanDelaySeconds: 0.02
      )

      guardObj.acquire()

      // Late spawn after acquire() when diskutil invokes storagekitd.
      host.setProcess(storageKit(pid: 901), priority: 0, userData: 0x55)
      let deadline = Date().addingTimeInterval(2.0)
      while host.priority(of: 901) != 40 && Date() < deadline {
        Thread.sleep(forTimeInterval: 0.01)
      }
      XCTAssertEqual(host.priority(of: 901), 40)

      // Simulate an intervening XPC cycle dropping effective band back to 0 -> heartbeat re-elevates.
      host.setPriorityOverride(901, priority: 0)
      let reElevateDeadline = Date().addingTimeInterval(2.0)
      while host.priority(of: 901) != 40 && Date() < reElevateDeadline {
        Thread.sleep(forTimeInterval: 0.01)
      }
      XCTAssertEqual(host.priority(of: 901), 40)
      XCTAssertEqual(host.snapshotCalls().last?.userData, 0x55)

      guardObj.release()
    }

    func testIgnoresNonRootUnrelatedBinariesAndIdentityMismatch() {
      let host = MockStorageKitHost()
      host.setProcess(storageKit(pid: 500, uid: 501), priority: 0)
      host.setProcess(storageKit(pid: 501, path: "/tmp/storagekitd"), priority: 0)
      host.setProcess(storageKit(pid: 502, startSec: 1_800_000_001), priority: 0)

      let guardObj = StorageKitIdleExitGuard(
        findStorageKitProcesses: { host.list() },
        inspectProcess: { pid in
          // Simulate PID 502 changing start timestamp before elevation.
          if pid == 502 {
            return StorageKitProcessIdentity(
              pid: 502,
              startTimeSeconds: 1_800_000_999,
              startTimeMicroseconds: 1234,
              uid: 0,
              executablePath: StorageKitIdleExitGuard.expectedExecutablePath
            )
          }
          return host.inspect(pid)
        },
        readJetsamState: { host.readJetsam($0) },
        setJetsamPriority: { host.setJetsam($0, $1, $2) },
        heartbeatIntervalSeconds: 60,
        initialRescanDelaySeconds: 60
      )

      guardObj.acquire()
      guardObj.release()
      XCTAssertTrue(host.snapshotCalls().isEmpty)
    }

    func testLogsEPERMOnceWithoutThrowingAndCompositeOrderMatches() {
      let host = MockStorageKitHost()
      host.setProcess(storageKit(pid: 700), priority: 0)
      host.setInjectedError(EPERM)

      let guardObj = StorageKitIdleExitGuard(
        findStorageKitProcesses: { host.list() },
        inspectProcess: { host.inspect($0) },
        readJetsamState: { host.readJetsam($0) },
        setJetsamPriority: { host.setJetsam($0, $1, $2) },
        logFailure: { host.log($0) },
        heartbeatIntervalSeconds: 0.05,
        initialRescanDelaySeconds: 0.02
      )
      guardObj.acquire()
      Thread.sleep(forTimeInterval: 0.12)
      guardObj.release()
      XCTAssertEqual(host.snapshotLogs().count, 1)

      final class RecordingHolder: InstallerKeepAwakeHolding, @unchecked Sendable {
        let name: String
        let log: @Sendable (String) -> Void
        init(_ name: String, log: @escaping @Sendable (String) -> Void) {
          self.name = name
          self.log = log
        }
        func acquire() { log("acquire:\(name)") }
        func release() { log("release:\(name)") }
      }
      final class EventLog: @unchecked Sendable {
        private let lock = NSLock()
        private var entries: [String] = []
        func append(_ entry: String) { lock.withLock { entries.append(entry) } }
        func snapshot() -> [String] { lock.withLock { entries } }
      }
      let eventLog = EventLog()
      let composite = CompositeInstallerKeepAwake([
        RecordingHolder("iopm", log: { eventLog.append($0) }),
        RecordingHolder("storagekitd", log: { eventLog.append($0) }),
      ])
      composite.acquire()
      composite.release()
      XCTAssertEqual(
        eventLog.snapshot(),
        ["acquire:iopm", "acquire:storagekitd", "release:storagekitd", "release:iopm"]
      )
    }
  }
#endif
