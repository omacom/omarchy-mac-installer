#if os(macOS)
  import Darwin
  import Foundation

  /// Verified identity of a live `/usr/libexec/storagekitd` process. Matching
  /// PID, UID, executable path, and process start timestamp together narrows
  /// PID-reuse risk before elevating its jetsam band.
  struct StorageKitProcessIdentity: Hashable, Sendable {
    let pid: pid_t
    let startTimeSeconds: UInt64
    let startTimeMicroseconds: UInt64
    let uid: uid_t
    let executablePath: String
  }

  /// Snapshot of a process's jetsam priority entry returned by
  /// `memorystatus_control(MEMORYSTATUS_CMD_GET_PRIORITY_LIST, pid, ...)`.
  struct StorageKitJetsamState: Equatable, Sendable {
    let priority: Int32
    let userData: UInt64
  }

  /// Holds multiple `InstallerKeepAwakeHolding` guards as one logical guard,
  /// acquiring in order and releasing in reverse order.
  final class CompositeInstallerKeepAwake: InstallerKeepAwakeHolding, @unchecked Sendable {
    private let holders: [any InstallerKeepAwakeHolding]

    init(_ holders: [any InstallerKeepAwakeHolding]) {
      self.holders = holders
    }

    func acquire() {
      for holder in holders {
        holder.acquire()
      }
    }

    func release() {
      for holder in holders.reversed() {
        holder.release()
      }
    }
  }

  /// Mitigates macOS `memorystatus` killing `/usr/libexec/storagekitd` via
  /// `idle-exit (9)` during long APFS container resizes.
  ///
  /// On macOS 27.2.1 (`com.apple.storagekitd.plist` enables `EnableTransactions`
  /// and `EnablePressuredExit`, with launchd `jetsam priority = 40`),
  /// `/usr/libexec/storagekitd` remains in jetsam band 0 (`JETSAM_PRIORITY_IDLE`)
  /// while its worker thread is blocked inside a long kernel
  /// `APFSContainerResize` eviction. If `memorystatus` sweeps idle daemons
  /// during that window, `storagekitd` is SIGKILLed mid-resize, leaving
  /// `diskutil` hung at 0% CPU and the container trapped (`CapacityCeiling < P`).
  ///
  /// While held, a periodic heartbeat queries `/usr/libexec/storagekitd`'s
  /// single-PID jetsam entry (`MEMORYSTATUS_CMD_GET_PRIORITY_LIST`) and, when
  /// its effective band is `0` (`JETSAM_PRIORITY_IDLE`), elevates it via
  /// `MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES` to band `40`
  /// (`JETSAM_PRIORITY_ELEVATED_INACTIVE`, matching `com.apple.storagekitd`'s
  /// own launchd requested priority) while preserving its `user_data`.
  ///
  /// On `release()`, the guard simply stops its heartbeat timer without writing
  /// band `0`: writing band `0` would clobber `storagekitd`'s requested active
  /// priority (`40`), whereas leaving `requested == 40` lets XNU return
  /// `storagekitd` to idle band `0` automatically after the next normal XPC
  /// transaction completes and keeps its active priority at `40` with zero risk
  /// of `P_DIRTY_SHUTDOWN` / `SIGKILL`.
  public final class StorageKitIdleExitGuard: InstallerKeepAwakeHolding, @unchecked Sendable {
    public static let expectedExecutablePath = "/usr/libexec/storagekitd"
    /// `JETSAM_PRIORITY_IDLE` (band 0) in XNU `sys/kern_memorystatus.h`.
    public static let idleJetsamPriority: Int32 = 0
    /// `JETSAM_PRIORITY_ELEVATED_INACTIVE` (band 40) in XNU `sys/kern_memorystatus.h`,
    /// matching `com.apple.storagekitd`'s launchd `jetsam priority = 40`.
    public static let protectedJetsamPriority: Int32 = 40
    /// Polls every 2 seconds (after an initial 0.5-second rescan) to catch
    /// newly spawned `storagekitd` instances quickly and narrow the window in
    /// which an intervening XPC cycle can leave `storagekitd` in band 0
    /// (`JETSAM_PRIORITY_IDLE`). This is a best-effort mitigation that reduces
    /// idle-exit exposure rather than a hard guarantee against XNU's kernel
    /// idle-exit deadline.
    public static let defaultHeartbeatIntervalSeconds: TimeInterval = 2.0
    public static let defaultInitialRescanDelaySeconds: TimeInterval = 0.5

    private static let cmdGetPriorityList: UInt32 = 1
    private static let cmdSetPriorityProperties: UInt32 = 2

    /// Matches XNU `memorystatus_priority_entry_t` (24 bytes on 64-bit Darwin).
    struct RawPriorityEntry {
      var pid: Int32 = 0
      var priority: Int32 = 0
      var userData: UInt64 = 0
      var limit: Int32 = 0
      var state: UInt32 = 0
    }

    /// Matches XNU `memorystatus_priority_properties_t` (16 bytes on 64-bit Darwin).
    struct RawPriorityProperties {
      var priority: Int32
      var userData: UInt64
    }

    private typealias MemoryStatusControlFn =
      @convention(c) (
        UInt32, Int32, UInt32, UnsafeMutableRawPointer?, Int
      ) -> Int32

    private static let resolvedMemoryStatusControl: MemoryStatusControlFn? = {
      guard
        let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "memorystatus_control")
      else {
        return nil
      }
      return unsafeBitCast(symbol, to: MemoryStatusControlFn.self)
    }()

    private let queue = DispatchQueue(
      label: InstallerProductIdentity.helperIdentifier + ".storagekit-idle-exit-guard")
    private let findStorageKitProcesses: @Sendable () -> [StorageKitProcessIdentity]
    private let inspectProcess: @Sendable (pid_t) -> StorageKitProcessIdentity?
    private let readJetsamState: @Sendable (pid_t) -> StorageKitJetsamState?
    private let setJetsamPriority: @Sendable (pid_t, Int32, UInt64) -> Int32
    private let logFailure: @Sendable (String) -> Void
    private let heartbeatIntervalSeconds: TimeInterval
    private let initialRescanDelaySeconds: TimeInterval

    private var holdCount = 0
    private var active = false
    private var loggedError = false
    private var heartbeatTimer: DispatchSourceTimer?

    public convenience init() {
      self.init(
        findStorageKitProcesses: { Self.liveStorageKitProcesses() },
        inspectProcess: { Self.liveInspectProcess($0) },
        readJetsamState: { Self.liveReadJetsamState($0) },
        setJetsamPriority: { Self.liveSetJetsamPriority($0, priority: $1, userData: $2) },
        logFailure: { message in fputs("\(message)\n", stderr) },
        heartbeatIntervalSeconds: Self.defaultHeartbeatIntervalSeconds,
        initialRescanDelaySeconds: Self.defaultInitialRescanDelaySeconds
      )
    }

    init(
      findStorageKitProcesses: @escaping @Sendable () -> [StorageKitProcessIdentity],
      inspectProcess: @escaping @Sendable (pid_t) -> StorageKitProcessIdentity?,
      readJetsamState: @escaping @Sendable (pid_t) -> StorageKitJetsamState?,
      setJetsamPriority: @escaping @Sendable (pid_t, Int32, UInt64) -> Int32,
      logFailure: @escaping @Sendable (String) -> Void = { _ in },
      heartbeatIntervalSeconds: TimeInterval = StorageKitIdleExitGuard
        .defaultHeartbeatIntervalSeconds,
      initialRescanDelaySeconds: TimeInterval = StorageKitIdleExitGuard
        .defaultInitialRescanDelaySeconds
    ) {
      self.findStorageKitProcesses = findStorageKitProcesses
      self.inspectProcess = inspectProcess
      self.readJetsamState = readJetsamState
      self.setJetsamPriority = setJetsamPriority
      self.logFailure = logFailure
      self.heartbeatIntervalSeconds = max(0.05, heartbeatIntervalSeconds)
      self.initialRescanDelaySeconds = max(0.01, initialRescanDelaySeconds)
    }

    deinit {
      heartbeatTimer?.cancel()
      heartbeatTimer = nil
      active = false
    }

    var isGuardActive: Bool {
      queue.sync { active }
    }

    public func acquire() {
      queue.sync {
        holdCount += 1
        guard holdCount == 1 else { return }
        active = true
        scanAndProtectLocked()
        startHeartbeatLocked()
      }
    }

    public func release() {
      queue.sync {
        guard holdCount > 0 else { return }
        holdCount -= 1
        guard holdCount == 0 else { return }
        active = false
        heartbeatTimer?.cancel()
        heartbeatTimer = nil
      }
    }

    private func startHeartbeatLocked() {
      heartbeatTimer?.cancel()
      let timer = DispatchSource.makeTimerSource(queue: queue)
      let initialDelay = DispatchTimeInterval.milliseconds(
        max(10, Int((initialRescanDelaySeconds * 1000).rounded()))
      )
      let repeatInterval = DispatchTimeInterval.milliseconds(
        max(50, Int((heartbeatIntervalSeconds * 1000).rounded()))
      )
      timer.schedule(deadline: .now() + initialDelay, repeating: repeatInterval)
      timer.setEventHandler { [weak self] in
        guard let self, self.active else { return }
        self.scanAndProtectLocked()
      }
      heartbeatTimer = timer
      timer.resume()
    }

    private func scanAndProtectLocked() {
      let live = findStorageKitProcesses().filter(Self.isVerifiedStorageKitProcess)
      for candidate in live {
        guard let verifiedBefore = inspectProcess(candidate.pid), verifiedBefore == candidate else {
          continue
        }
        guard let state = readJetsamState(candidate.pid) else {
          recordFailureOnce(
            "StorageKitIdleExitGuard: unable to read jetsam state for pid \(candidate.pid)"
          )
          continue
        }
        guard state.priority == Self.idleJetsamPriority else {
          continue
        }
        // `memorystatus_control` takes a numeric pid_t (inherent Darwin API
        // boundary). Elevating an idle band-0 daemon to band 40 is
        // non-destructive and never signals or terminates a process.
        let result = setJetsamPriority(candidate.pid, Self.protectedJetsamPriority, state.userData)
        if result != 0, result != ESRCH {
          recordFailureOnce(
            "StorageKitIdleExitGuard: failed to elevate storagekitd pid \(candidate.pid) (errno \(result))"
          )
        }
      }
    }

    private func recordFailureOnce(_ message: String) {
      guard !loggedError else { return }
      loggedError = true
      logFailure(message)
    }

    private static func isVerifiedStorageKitProcess(_ identity: StorageKitProcessIdentity) -> Bool {
      identity.pid > 0
        && identity.uid == 0
        && identity.executablePath == expectedExecutablePath
    }

    static func liveStorageKitProcesses() -> [StorageKitProcessIdentity] {
      // Match PackageInstalledAppRetirement.runningProcesses: proc_listallpids
      // takes byte capacity and returns a PID count (not byte count).
      let capacity = proc_listallpids(nil, 0)
      guard capacity > 0 else { return [] }
      var pids = [pid_t](repeating: 0, count: Int(capacity) * 2)
      let listed = pids.withUnsafeMutableBytes { buffer in
        proc_listallpids(buffer.baseAddress, Int32(buffer.count))
      }
      guard listed > 0 else { return [] }
      var matches: [StorageKitProcessIdentity] = []
      for pid in pids.prefix(min(Int(listed), pids.count)) where pid > 0 {
        guard let identity = liveInspectProcess(pid),
          isVerifiedStorageKitProcess(identity)
        else { continue }
        matches.append(identity)
      }
      return matches
    }

    static func liveInspectProcess(_ pid: pid_t) -> StorageKitProcessIdentity? {
      guard pid > 0 else { return nil }
      var pathBuffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
      let pathLen = proc_pidpath(pid, &pathBuffer, UInt32(pathBuffer.count))
      guard pathLen > 0 else { return nil }
      let path = String(
        bytes: pathBuffer.prefix(Int(pathLen)).map { UInt8(bitPattern: $0) },
        encoding: .utf8
      )
      guard let path, path == expectedExecutablePath else { return nil }

      var bsdInfo = proc_bsdinfo()
      let infoSize = Int32(MemoryLayout<proc_bsdinfo>.size)
      let returned = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsdInfo, infoSize)
      guard returned == infoSize else { return nil }
      return StorageKitProcessIdentity(
        pid: pid,
        startTimeSeconds: bsdInfo.pbi_start_tvsec,
        startTimeMicroseconds: bsdInfo.pbi_start_tvusec,
        uid: bsdInfo.pbi_uid,
        executablePath: path
      )
    }

    /// Queries a single PID's 24-byte `memorystatus_priority_entry_t` directly
    /// (avoiding XNU's 65,536-byte full-list cap).
    static func liveReadJetsamState(_ pid: pid_t) -> StorageKitJetsamState? {
      guard pid > 0, let fn = resolvedMemoryStatusControl else { return nil }
      var entry = RawPriorityEntry()
      let actualBytes = withUnsafeMutableBytes(of: &entry) { buffer in
        fn(cmdGetPriorityList, pid, 0, buffer.baseAddress, buffer.count)
      }
      guard actualBytes == MemoryLayout<RawPriorityEntry>.size, entry.pid == pid else {
        return nil
      }
      return StorageKitJetsamState(priority: entry.priority, userData: entry.userData)
    }

    static func liveSetJetsamPriority(_ pid: pid_t, priority: Int32, userData: UInt64) -> Int32 {
      guard pid > 0, let fn = resolvedMemoryStatusControl else { return ENOSYS }
      var props = RawPriorityProperties(priority: priority, userData: userData)
      let rc = withUnsafeMutableBytes(of: &props) { buffer in
        fn(cmdSetPriorityProperties, pid, 0, buffer.baseAddress, buffer.count)
      }
      return rc == 0 ? 0 : errno
    }
  }
#endif
