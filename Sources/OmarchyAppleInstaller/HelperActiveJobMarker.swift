#if os(macOS)
  import Darwin
  import Foundation

  /// Durable root-owned marker and cross-process lock written while the
  /// privileged helper holds an active job (`HelperWorkState.beginJob()` ->
  /// `endJob()`).
  ///
  /// The authoritative `0600` marker (`<workingDirectory>/active-job.json`)
  /// lives inside the helper's private `0700` `workingDirectory`, serialized
  /// across helper processes by an exclusive `flock` held directly on the
  /// `workingDirectory` descriptor (avoiding lockfile clutter and any
  /// `flock`+`unlink` inode-split race). Because `workingDirectory` is `0700`
  /// root-only in production, a non-secret `0644` root-owned status mirror is
  /// also maintained beside it (`<parent>/<workingDirectoryName>.active-job.json`)
  /// so unprivileged callers (`SystemInstallerHelperProbe.observeWork()`) can
  /// distinguish an unreachable helper performing in-process mutations (with
  /// zero child processes) from an idle helper.
  ///
  /// Note on reverse `v2.4.2` compatibility: an older `v2.4.2` app does not read
  /// `active-job.json` in its unreachable-helper fallback (it inspects only
  /// other installer processes and `launchctl` helper children). Live
  /// `SMJobBless` downgrade qualification against a childless newer helper
  /// therefore gates Phase 4's in-process mutation cutover.
  struct HelperActiveJobMarker: Codable, Equatable, Sendable {
    static let currentFormat = 1
    static let fileName = "active-job.json"
    static let mirrorSuffix = ".active-job.json"
    static let maximumMarkerBytes = 4096

    struct ProcessStartTime: Equatable, Sendable {
      let seconds: Int64
      let microseconds: Int32
    }

    struct KernelProcessInfo: Equatable, Sendable {
      let uid: uid_t
      let startTime: ProcessStartTime
      let kernelComm: String
    }

    enum KernelProcessLookup: Equatable, Sendable {
      case gone
      case live(KernelProcessInfo)
      case unreadable
    }

    let format: Int
    let pid: Int32
    let bootSessionUUID: String
    let startedAtUnixSeconds: Double
    let processStartTimeSeconds: Int64?
    let processStartTimeMicroseconds: Int32?

    enum CodingKeys: String, CodingKey {
      case format
      case pid
      case bootSessionUUID = "boot_session_uuid"
      case startedAtUnixSeconds = "started_at_unix_seconds"
      case processStartTimeSeconds = "process_start_time_sec"
      case processStartTimeMicroseconds = "process_start_time_usec"
    }

    init(
      format: Int = Self.currentFormat,
      pid: Int32,
      bootSessionUUID: String,
      startedAtUnixSeconds: Double,
      processStartTime: ProcessStartTime? = nil
    ) {
      self.format = format
      self.pid = pid
      self.bootSessionUUID = bootSessionUUID
      self.startedAtUnixSeconds = startedAtUnixSeconds
      self.processStartTimeSeconds = processStartTime?.seconds
      self.processStartTimeMicroseconds = processStartTime?.microseconds
    }

    var processStartTime: ProcessStartTime? {
      guard let sec = processStartTimeSeconds, let usec = processStartTimeMicroseconds else {
        return nil
      }
      return ProcessStartTime(seconds: sec, microseconds: usec)
    }

    enum ReadResult: Equatable, Sendable {
      case present(HelperActiveJobMarker)
      case absent
      case unreadable
    }

    enum WriteError: Error, Equatable {
      case invalidMarker
      case unsafeDirectory
      case writeFailed(Int32)
    }

    enum LockError: Error, Equatable {
      case heldByAnotherProcess
      case unsafeDirectory
      case lockFailed(Int32)
    }

    static func markerURL(in workingDirectory: URL) -> URL {
      workingDirectory.appendingPathComponent(fileName, isDirectory: false)
    }

    static func readableMirrorURL(for workingDirectory: URL) -> URL? {
      let standardized = workingDirectory.standardizedFileURL
      let name = standardized.lastPathComponent
      guard standardized.path != "/", !name.isEmpty, name != ".", name != ".." else {
        return nil
      }
      return standardized.deletingLastPathComponent().appendingPathComponent(
        name + mirrorSuffix,
        isDirectory: false
      )
    }

    /// Acquires a non-blocking cross-process exclusive `flock` directly on the
    /// strictly private (`0700`) owner-only `workingDirectory` descriptor.
    /// Locking the directory inode itself leaves no lockfile behind and is
    /// immune to the `flock`+`unlink` inode-split race.
    static func acquireJobLock(
      in workingDirectory: URL,
      expectedOwner: uid_t = geteuid()
    ) throws -> Int32 {
      let dirFD = Darwin.open(
        workingDirectory.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard dirFD >= 0 else {
        throw LockError.unsafeDirectory
      }

      var dirStat = stat()
      guard fstat(dirFD, &dirStat) == 0,
        (dirStat.st_mode & S_IFMT) == S_IFDIR,
        dirStat.st_uid == expectedOwner,
        dirStat.st_mode & 0o077 == 0
      else {
        _ = Darwin.close(dirFD)
        throw LockError.unsafeDirectory
      }

      if flock(dirFD, LOCK_EX | LOCK_NB) == 0 {
        return dirFD
      }
      let code = errno
      _ = Darwin.close(dirFD)
      if code == EWOULDBLOCK {
        throw LockError.heldByAnotherProcess
      }
      throw LockError.lockFailed(code)
    }

    static func releaseJobLock(_ fd: Int32) {
      _ = flock(fd, LOCK_UN)
      _ = Darwin.close(fd)
    }

    /// Probes whether another process currently holds the exclusive job `flock`
    /// on `workingDirectory`. Returns `true` if held, `false` if free or
    /// absent, and `nil` on unsafe directory permissions or I/O errors.
    static func isJobLockHeldByAnotherProcess(
      in workingDirectory: URL,
      expectedOwner: uid_t = geteuid()
    ) -> Bool? {
      let dirFD = Darwin.open(
        workingDirectory.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard dirFD >= 0 else {
        return errno == ENOENT ? false : nil
      }
      defer { Darwin.close(dirFD) }

      var dirStat = stat()
      guard fstat(dirFD, &dirStat) == 0,
        (dirStat.st_mode & S_IFMT) == S_IFDIR,
        dirStat.st_uid == expectedOwner,
        dirStat.st_mode & 0o077 == 0
      else {
        return nil
      }

      if flock(dirFD, LOCK_EX | LOCK_NB) == 0 {
        _ = flock(dirFD, LOCK_UN)
        return false
      }
      return errno == EWOULDBLOCK ? true : nil
    }

    /// Durably writes the active-job marker inside a strictly private (`0700`)
    /// `workingDirectory` (`0600`) and its unprivileged-readable owner-only
    /// status mirror (`0644`).
    static func write(
      _ marker: HelperActiveJobMarker,
      in workingDirectory: URL,
      writeReadableMirror: Bool = true
    ) throws {
      guard let canonical = canonicalized(marker) else {
        throw WriteError.invalidMarker
      }
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys]
      let data = try encoder.encode(canonical)

      try writeAtomically(
        data,
        named: fileName,
        in: workingDirectory,
        mode: S_IRUSR | S_IWUSR,
        requireOwner: geteuid(),
        requirePrivateDirectory: true
      )

      if writeReadableMirror, let mirrorURL = readableMirrorURL(for: workingDirectory) {
        let euid = geteuid()
        do {
          try writeAtomically(
            data,
            named: mirrorURL.lastPathComponent,
            in: mirrorURL.deletingLastPathComponent(),
            mode: S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH,
            requireOwner: euid == 0 ? 0 : nil,
            requirePrivateDirectory: false,
            requireSafeMirrorParent: true
          )
        } catch {
          clear(in: workingDirectory, clearReadableMirror: false)
          throw error
        }
      }
    }

    /// Removes the status mirror and authoritative marker only when the on-disk
    /// marker still belongs to `expected`, preventing a helper from clearing
    /// another helper instance's active marker.
    static func clearIfMatching(
      _ expected: HelperActiveJobMarker,
      in workingDirectory: URL,
      expectedOwner: uid_t = geteuid(),
      clearReadableMirror: Bool = true
    ) {
      guard
        case .present(let current) = read(in: workingDirectory, expectedOwner: expectedOwner),
        current.pid == expected.pid,
        current.bootSessionUUID == expected.bootSessionUUID,
        current.processStartTime == expected.processStartTime
      else {
        return
      }
      clear(in: workingDirectory, clearReadableMirror: clearReadableMirror)
    }

    /// Removes the status mirror first and then the authoritative primary
    /// marker under `workingDirectory`, synchronizing each modified directory.
    static func clear(
      in workingDirectory: URL,
      clearReadableMirror: Bool = true
    ) {
      if clearReadableMirror, let mirrorURL = readableMirrorURL(for: workingDirectory) {
        unlinkAtomically(
          named: mirrorURL.lastPathComponent,
          in: mirrorURL.deletingLastPathComponent()
        )
      }
      unlinkAtomically(named: fileName, in: workingDirectory)
    }

    /// Reads and validates the active-job marker without following symlinks.
    /// Always enforces strict `0700` privacy on the primary `workingDirectory`
    /// when accessible; when inaccessible (`EACCES`/`EPERM`, as when an
    /// unprivileged app inspects root-owned `0700` `/var/db/...`), falls back
    /// to the root-owned non-writable status mirror.
    static func read(
      in workingDirectory: URL,
      expectedOwner: uid_t = 0
    ) -> ReadResult {
      let dirFD = Darwin.open(
        workingDirectory.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      if dirFD >= 0 {
        defer { Darwin.close(dirFD) }
        var dirStat = stat()
        guard fstat(dirFD, &dirStat) == 0,
          (dirStat.st_mode & S_IFMT) == S_IFDIR,
          dirStat.st_uid == expectedOwner,
          dirStat.st_mode & 0o077 == 0
        else {
          return .unreadable
        }
        switch readFromOpenDirectory(
          dirFD: dirFD,
          name: fileName,
          expectedOwner: expectedOwner,
          forbiddenModeMask: 0o077
        ) {
        case .present(let marker):
          return .present(marker)
        case .unreadable:
          return .unreadable
        case .absent:
          break
        }
      } else {
        let code = errno
        guard code == ENOENT || code == EACCES || code == EPERM else {
          return .unreadable
        }
      }

      guard let mirrorURL = readableMirrorURL(for: workingDirectory) else {
        return .absent
      }
      let parentFD = Darwin.open(
        mirrorURL.deletingLastPathComponent().path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard parentFD >= 0 else {
        return errno == ENOENT ? .absent : .unreadable
      }
      defer { Darwin.close(parentFD) }
      var parentStat = stat()
      guard fstat(parentFD, &parentStat) == 0,
        (parentStat.st_mode & S_IFMT) == S_IFDIR,
        isSafeMirrorParentStat(parentStat, expectedOwner: expectedOwner)
      else {
        return .unreadable
      }
      return readFromOpenDirectory(
        dirFD: parentFD,
        name: mirrorURL.lastPathComponent,
        expectedOwner: expectedOwner,
        forbiddenModeMask: 0o022
      )
    }

    private static func isSafeMirrorParentStat(
      _ parentStat: stat,
      expectedOwner: uid_t
    ) -> Bool {
      parentStat.st_uid == expectedOwner
        && parentStat.st_mode & (S_IWGRP | S_IWOTH) == 0
    }

    /// Classifies durable active-job state against the current boot session and
    /// live helper process.
    ///
    /// - Absent marker -> `.idle` (including legacy `v2.4.2` helpers that never
    ///   wrote a marker).
    /// - Unreadable, symlinked, wrong-owner, writable, or corrupt marker, or
    ///   unavailable boot session UUID -> `.unknown` (fail closed).
    /// - Marker from an earlier boot session -> `.idle` (stale after reboot).
    /// - Marker from this boot session matching a live helper process (verified
    ///   via `kinfo_proc` UID + start time + executable path) -> `.working`.
    /// - Marker from this boot session whose PID is dead, zombie, or reused by
    ///   a different process/start-time/UID -> `.idle` (stale after crash).
    /// - Marker whose live PID's comm name is truncated/parenthesized without a
    ///   verified matching start time -> `.unknown` (fail closed).
    static func observeWork(
      in workingDirectory: URL,
      helperPID: pid_t?,
      expectedOwner: uid_t = 0,
      currentBootSessionUUID: () -> String? = {
        try? InstallBootSessionMarker.currentBootSessionUUID()
      },
      isHelperProcessAlive: ((pid_t, pid_t?) -> Bool?)? = nil
    ) -> InstallerHelperWorkObservation {
      switch read(in: workingDirectory, expectedOwner: expectedOwner) {
      case .absent:
        return .idle
      case .unreadable:
        return .unknown
      case .present(let marker):
        guard
          let currentBoot = currentBootSessionUUID().flatMap(InstallBootSessionMarker.normalizeUUID)
        else {
          return .unknown
        }
        guard marker.bootSessionUUID == currentBoot else {
          return .idle
        }
        if let customCheck = isHelperProcessAlive {
          switch customCheck(marker.pid, helperPID) {
          case true?:
            return .working
          case false?:
            return .idle
          case nil:
            return .unknown
          }
        }
        switch Self.isHelperProcessAlive(
          marker,
          liveHelperPID: helperPID,
          expectedOwner: expectedOwner
        ) {
        case true?:
          return .working
        case false?:
          return .idle
        case nil:
          return .unknown
        }
      }
    }

    /// Unprivileged kernel record lookup (`sysctl` `KERN_PROC_PID`), readable
    /// for root-owned helper processes even from an unprivileged app.
    static func kernelProcessInfo(for pid: pid_t) -> KernelProcessLookup {
      guard pid > 0 else { return .gone }
      var info = kinfo_proc()
      var size = MemoryLayout<kinfo_proc>.stride
      var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
      guard sysctl(&mib, 4, &info, &size, nil, 0) == 0 else {
        return errno == ESRCH ? .gone : .unreadable
      }
      guard size > 0, info.kp_proc.p_stat != SZOMB else {
        return .gone
      }
      let comm = withUnsafeBytes(of: info.kp_proc.p_comm) { bytes in
        String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
      }
      return .live(
        KernelProcessInfo(
          uid: info.kp_eproc.e_ucred.cr_uid,
          startTime: ProcessStartTime(
            seconds: Int64(info.kp_proc.p_starttime.tv_sec),
            microseconds: Int32(info.kp_proc.p_starttime.tv_usec)
          ),
          kernelComm: comm
        )
      )
    }

    static func processStartTime(for pid: pid_t) -> ProcessStartTime? {
      if case .live(let info) = kernelProcessInfo(for: pid) {
        return info.startTime
      }
      return nil
    }

    static func executablePath(for pid: pid_t) -> String? {
      guard pid > 0 else { return nil }
      var path = [CChar](repeating: 0, count: 4096)
      let length = proc_pidpath(pid, &path, UInt32(path.count))
      guard length > 0 else { return nil }
      let bytes = path.prefix(Int(length)).map { UInt8(bitPattern: $0) }
      return String(decoding: bytes, as: UTF8.self)
    }

    static func psCommand(for pid: pid_t) -> String? {
      guard pid > 0 else { return nil }
      guard
        let data = try? BoundedProcessRunner.run(
          executable: "/bin/ps",
          arguments: ["-p", String(pid), "-o", "comm="],
          timeout: 5,
          outputLimit: 65_536
        )
      else {
        return nil
      }
      return String(decoding: data, as: UTF8.self)
    }

    /// Verifies whether the process described by `marker` is still the live
    /// helper process using `kinfo_proc` UID + start-time matching and
    /// fail-closed command verification.
    static func isHelperProcessAlive(
      _ marker: HelperActiveJobMarker,
      liveHelperPID: pid_t?,
      expectedOwner: uid_t = 0,
      kernelLookup: (pid_t) -> KernelProcessLookup = HelperActiveJobMarker.kernelProcessInfo(for:),
      pidPathLookup: (pid_t) -> String? = HelperActiveJobMarker.executablePath(for:),
      psCommLookup: (pid_t) -> String? = HelperActiveJobMarker.psCommand(for:)
    ) -> Bool? {
      guard marker.pid > 0 else { return false }
      let kernel: KernelProcessInfo
      switch kernelLookup(marker.pid) {
      case .gone:
        return false
      case .unreadable:
        return nil
      case .live(let info):
        kernel = info
      }

      guard kernel.uid == expectedOwner else {
        return false
      }

      var verifiedStartTime = false
      if let expectedStart = marker.processStartTime {
        guard kernel.startTime == expectedStart else {
          return false
        }
        verifiedStartTime = true
      }

      if let liveHelperPID, marker.pid == liveHelperPID {
        return true
      }

      if let path = pidPathLookup(marker.pid), !path.isEmpty {
        let executableName = URL(fileURLWithPath: path).lastPathComponent
        return executableName == InstallerProductIdentity.helperIdentifier
          || executableName == "OmarchyAppleInstallerHelper"
      }

      guard
        let rawComm = psCommLookup(marker.pid)?
          .trimmingCharacters(in: .whitespacesAndNewlines),
        !rawComm.isEmpty
      else {
        if case .gone = kernelLookup(marker.pid) {
          return false
        }
        return verifiedStartTime ? true : nil
      }

      // Parenthesized kernel fallback names (e.g. `(OmarchyAppleInst)` or
      // `(com.omarchy.appl)`) cannot prove non-helper identity: when exact
      // (pid, uid, p_starttime) matched, this is the helper incarnation;
      // otherwise fail closed (`nil` -> `.unknown`) instead of `.idle`.
      if rawComm.hasPrefix("(") {
        return verifiedStartTime ? true : nil
      }

      if rawComm.contains("/") {
        let executableName = URL(fileURLWithPath: rawComm).lastPathComponent
        return executableName == InstallerProductIdentity.helperIdentifier
          || executableName == "OmarchyAppleInstallerHelper"
      }

      if rawComm == InstallerProductIdentity.helperIdentifier
        || rawComm == "OmarchyAppleInstallerHelper"
      {
        return true
      }

      if verifiedStartTime {
        return true
      }

      // Bare/16-char truncated kernel comm name without a full path cannot
      // reliably prove an unrelated executable: fail closed (`nil`).
      return nil
    }

    private static func canonicalized(_ marker: HelperActiveJobMarker) -> HelperActiveJobMarker? {
      guard marker.format == currentFormat,
        marker.pid > 0,
        let normalizedUUID = InstallBootSessionMarker.normalizeUUID(marker.bootSessionUUID),
        marker.startedAtUnixSeconds.isFinite,
        marker.startedAtUnixSeconds > 0
      else {
        return nil
      }
      let startTime: ProcessStartTime?
      switch (marker.processStartTimeSeconds, marker.processStartTimeMicroseconds) {
      case (nil, nil):
        startTime = nil
      case (let sec?, let usec?):
        guard sec >= 0, usec >= 0, usec < 1_000_000 else {
          return nil
        }
        startTime = ProcessStartTime(seconds: sec, microseconds: usec)
      default:
        return nil
      }
      return HelperActiveJobMarker(
        format: currentFormat,
        pid: marker.pid,
        bootSessionUUID: normalizedUUID,
        startedAtUnixSeconds: marker.startedAtUnixSeconds,
        processStartTime: startTime
      )
    }

    private static func writeAtomically(
      _ data: Data,
      named name: String,
      in directory: URL,
      mode: mode_t,
      requireOwner: uid_t?,
      requirePrivateDirectory: Bool,
      requireSafeMirrorParent: Bool = false
    ) throws {
      let dirFD = Darwin.open(
        directory.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard dirFD >= 0 else {
        throw WriteError.unsafeDirectory
      }
      defer { Darwin.close(dirFD) }

      var dirStat = stat()
      guard fstat(dirFD, &dirStat) == 0,
        (dirStat.st_mode & S_IFMT) == S_IFDIR,
        requireOwner == nil || dirStat.st_uid == requireOwner,
        !requirePrivateDirectory || dirStat.st_mode & 0o077 == 0,
        !requireSafeMirrorParent || isSafeMirrorParentStat(dirStat, expectedOwner: geteuid())
      else {
        throw WriteError.unsafeDirectory
      }

      let tempName = ".\(name).\(getpid()).\(UUID().uuidString).tmp"
      let fileFD = openat(
        dirFD,
        tempName,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        mode
      )
      guard fileFD >= 0 else {
        throw WriteError.writeFailed(errno)
      }

      var tempLinked = true
      var fdOpen = true
      defer {
        if fdOpen {
          _ = Darwin.close(fileFD)
        }
        if tempLinked {
          _ = unlinkat(dirFD, tempName, 0)
        }
      }

      guard fchmod(fileFD, mode) == 0 else {
        throw WriteError.writeFailed(errno)
      }
      try data.withUnsafeBytes { raw in
        guard let base = raw.baseAddress else { return }
        var written = 0
        while written < raw.count {
          let count = Darwin.write(fileFD, base.advanced(by: written), raw.count - written)
          if count < 0 {
            if errno == EINTR { continue }
            throw WriteError.writeFailed(errno)
          }
          if count == 0 {
            throw WriteError.writeFailed(EIO)
          }
          written += count
        }
      }
      guard fsync(fileFD) == 0 else {
        throw WriteError.writeFailed(errno)
      }
      fdOpen = false
      guard Darwin.close(fileFD) == 0 else {
        throw WriteError.writeFailed(errno)
      }

      guard renameat(dirFD, tempName, dirFD, name) == 0 else {
        throw WriteError.writeFailed(errno)
      }
      tempLinked = false

      guard fsync(dirFD) == 0 else {
        throw WriteError.writeFailed(errno)
      }
    }

    private static func unlinkAtomically(named name: String, in directory: URL) {
      let dirFD = Darwin.open(
        directory.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard dirFD >= 0 else { return }
      defer { Darwin.close(dirFD) }
      if unlinkat(dirFD, name, 0) == 0 {
        _ = fsync(dirFD)
      }
    }

    private static func readFromOpenDirectory(
      dirFD: Int32,
      name: String,
      expectedOwner: uid_t,
      forbiddenModeMask: mode_t
    ) -> ReadResult {
      let fileFD = openat(dirFD, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
      guard fileFD >= 0 else {
        return errno == ENOENT ? .absent : .unreadable
      }
      defer { Darwin.close(fileFD) }

      var fileStat = stat()
      guard fstat(fileFD, &fileStat) == 0,
        (fileStat.st_mode & S_IFMT) == S_IFREG,
        fileStat.st_uid == expectedOwner,
        fileStat.st_mode & forbiddenModeMask == 0,
        fileStat.st_size > 0,
        fileStat.st_size <= maximumMarkerBytes
      else {
        return .unreadable
      }

      let expected = Int(fileStat.st_size)
      var buffer = [UInt8](repeating: 0, count: expected)
      var offset = 0
      while offset < expected {
        let count = buffer.withUnsafeMutableBytes { raw -> Int in
          guard let base = raw.baseAddress else { return -1 }
          return Darwin.read(fileFD, base.advanced(by: offset), expected - offset)
        }
        if count <= 0 {
          if count < 0 && errno == EINTR { continue }
          return .unreadable
        }
        offset += count
      }

      guard let decoded = try? JSONDecoder().decode(HelperActiveJobMarker.self, from: Data(buffer)),
        let canonical = canonicalized(decoded)
      else {
        return .unreadable
      }
      return .present(canonical)
    }
  }
#endif
