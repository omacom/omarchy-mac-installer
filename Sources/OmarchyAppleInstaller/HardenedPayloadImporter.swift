#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import Security

  public enum HardenedPayloadImportStrategy: String, Codable, Equatable, Sendable {
    case apfsClone = "apfs_clone"
    case streamingCopyFallback = "streaming_copy_fallback"
  }

  public enum HardenedPayloadImportError: Error, Equatable, Sendable {
    case unsafeDestinationDirectory
    case invalidFileName(String)
    case invalidExpectedIdentity(String)
    case unsafeSourceFile(String)
    case nonRegularSource(String)
    case hardlinkedSource(String)
    case sizeMismatch(String)
    case digestMismatch(String)
    case cloneFailed(role: String, errno: Int32)
    case insufficientDiskSpace(String)
    case destinationIdentityMismatch(String)
    case flagSanitizationFailed(String)
    case xattrSanitizationFailed(String)
    case aclSanitizationFailed(String)
    case permissionEnforcementFailed(String)
    case publishFailed(String)
  }

  public struct HardenedImportedArtifact: Sendable {
    public let role: String
    public let fileName: String
    public let fileURL: URL
    /// The exact hardened, verified read-only descriptor for this private
    /// artifact, rewound to byte offset 0 so consumers can read directly
    /// without re-opening by path.
    public let verifiedFileHandle: FileHandle
    public let deviceID: dev_t
    public let inode: ino_t
    public let sizeBytes: UInt64
    public let digest: String
    public let strategy: HardenedPayloadImportStrategy

    public init(
      role: String,
      fileName: String,
      fileURL: URL,
      verifiedFileHandle: FileHandle,
      deviceID: dev_t,
      inode: ino_t,
      sizeBytes: UInt64,
      digest: String,
      strategy: HardenedPayloadImportStrategy
    ) {
      self.role = role
      self.fileName = fileName
      self.fileURL = fileURL
      self.verifiedFileHandle = verifiedFileHandle
      self.deviceID = deviceID
      self.inode = inode
      self.sizeBytes = sizeBytes
      self.digest = digest
      self.strategy = strategy
    }
  }

  /// Imports artifacts from an unprivileged app-supplied readable descriptor
  /// into a root-owned `0700` helper directory using cross-UID APFS
  /// `fclonefileat(..., CLONE_NOFOLLOW | CLONE_NOOWNERCOPY)` with helper-enforced
  /// safety policies and a bounded 1 MiB streaming-copy fallback on
  /// `EXDEV`/`ENOTSUP`.
  ///
  /// XNU verifies descriptor readability during `fclonefileat`, while this
  /// importer explicitly enforces every additional trust-boundary invariant:
  /// - Source descriptor must be opened strictly read-only (`O_RDONLY`),
  ///   point to a regular file (`S_IFREG`), be non-hardlinked (`st_nlink == 1`),
  ///   not be group/other writable (`st_mode & 0o022 == 0`), and match exact
  ///   expected byte length.
  /// - Clones via a trusted `O_DIRECTORY | O_NOFOLLOW` destination directory FD
  ///   to an unpredictable single-component temporary name.
  /// - Reopens the clone descriptor-relative (`openat(..., O_RDONLY | O_NOFOLLOW)`),
  ///   verifies a distinct private destination `(st_dev, st_ino)`, regular file,
  ///   expected owner, and `st_nlink == 1`.
  /// - Strips and verifies BSD flags (`fchflags(fd, 0)`, tolerating only
  ///   kernel-managed `UF_COMPRESSED`), extended attributes
  ///   (`flistxattr`/`fremovexattr`, explicitly clearing `com.apple.ResourceFork`
  ///   and `com.apple.quarantine` while tolerating only SIP-protected
  ///   `com.apple.provenance`), and extended ACLs (`acl_set_fd_np` +
  ///   `acl_get_fd_np`), alongside `fchmod(fd, permissions)` verified against
  ///   `0o7777`.
  /// - Verifies exact byte length and SHA-256 directly on the private clone
  ///   without copying bytes again, atomically publishes it under `fileName` via
  ///   `renameatx_np(..., RENAME_EXCL)` + `fsync(destDirFD)`, and returns the
  ///   exact verified read-only descriptor and `(deviceID, inode)` for downstream
  ///   consumption.
  public struct HardenedPayloadImporter: Sendable {
    public static let streamingChunkBytes = 1_048_576
    public static let cloneHashChunkBytes = 4 * 1_048_576
    public static let cloneFlags = UInt32(CLONE_NOFOLLOW | CLONE_NOOWNERCOPY)
    private static let maximumXattrListBytes = 65_536
    /// macOS SIP/EndpointSecurity attaches `com.apple.provenance` at the kernel
    /// layer and may retain it even when `fremovexattr` returns 0. Every other
    /// extended attribute (including `com.apple.ResourceFork` and
    /// `com.apple.quarantine`) must be absent after sanitization.
    private static let kernelProtectedXattrs: Set<String> = [
      "com.apple.provenance"
    ]

    private let expectedOwner: uid_t
    private let cloneFile: @Sendable (Int32, Int32, String, UInt32) -> Int32
    private let readChunk: @Sendable (String, FileHandle, Int) throws -> Data?
    private let writeChunk: @Sendable (Int32, Data) -> Int32
    private let renameExclusive: @Sendable (Int32, String, Int32, String) -> Int32
    private let beforeHardeningHook: (@Sendable (Int32, String) -> Void)?

    public init(expectedOwner: uid_t = geteuid()) {
      self.expectedOwner = expectedOwner
      cloneFile = Self.defaultCloneFile
      readChunk = { _, handle, limit in try handle.read(upToCount: limit) }
      writeChunk = Self.defaultWriteChunk
      renameExclusive = Self.defaultRenameExclusive
      beforeHardeningHook = nil
    }

    init(
      expectedOwner: uid_t = geteuid(),
      cloneFile: @escaping @Sendable (Int32, Int32, String, UInt32) -> Int32 =
        HardenedPayloadImporter.defaultCloneFile,
      readChunk: @escaping @Sendable (String, FileHandle, Int) throws -> Data? = {
        _, handle, limit in try handle.read(upToCount: limit)
      },
      writeChunk: @escaping @Sendable (Int32, Data) -> Int32 =
        HardenedPayloadImporter.defaultWriteChunk,
      renameExclusive: @escaping @Sendable (Int32, String, Int32, String) -> Int32 =
        HardenedPayloadImporter.defaultRenameExclusive,
      beforeHardeningHook: (@Sendable (Int32, String) -> Void)? = nil
    ) {
      self.expectedOwner = expectedOwner
      self.cloneFile = cloneFile
      self.readChunk = readChunk
      self.writeChunk = writeChunk
      self.renameExclusive = renameExclusive
      self.beforeHardeningHook = beforeHardeningHook
    }

    public func importArtifact(
      named sourceFileName: String,
      fromDirectoryFD sourceDirectoryFD: Int32,
      into destinationDirectory: URL,
      destinationDirectoryFD: Int32? = nil,
      finalFileName: String? = nil,
      role: String,
      expectedSizeBytes: UInt64,
      expectedDigest: String,
      permissions: mode_t = S_IRUSR
    ) throws -> HardenedImportedArtifact {
      guard Self.isSafeSingleComponentFileName(sourceFileName) else {
        throw HardenedPayloadImportError.invalidFileName(role)
      }
      let sourceFD = openat(
        sourceDirectoryFD,
        sourceFileName,
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK
      )
      guard sourceFD >= 0 else {
        throw HardenedPayloadImportError.unsafeSourceFile(role)
      }
      defer { Darwin.close(sourceFD) }

      return try importArtifact(
        from: sourceFD,
        into: destinationDirectory,
        destinationDirectoryFD: destinationDirectoryFD,
        fileName: finalFileName ?? sourceFileName,
        role: role,
        expectedSizeBytes: expectedSizeBytes,
        expectedDigest: expectedDigest,
        permissions: permissions
      )
    }

    public func importArtifact(
      from sourceFD: Int32,
      into destinationDirectory: URL,
      destinationDirectoryFD: Int32? = nil,
      fileName: String,
      role: String,
      expectedSizeBytes: UInt64,
      expectedDigest: String,
      permissions: mode_t = S_IRUSR
    ) throws -> HardenedImportedArtifact {
      guard Self.isSafeSingleComponentFileName(fileName) else {
        throw HardenedPayloadImportError.invalidFileName(role)
      }
      guard expectedSizeBytes > 0,
        SHA256Digest(rawValue: expectedDigest) != nil,
        permissions & 0o077 == 0,
        permissions & S_IRUSR != 0
      else {
        throw HardenedPayloadImportError.invalidExpectedIdentity(role)
      }

      let dirFD: Int32
      let ownsDirFD: Bool
      if let provided = destinationDirectoryFD {
        try validateDirectoryDescriptor(provided)
        dirFD = provided
        ownsDirFD = false
      } else {
        dirFD = try openValidatedDirectory(destinationDirectory)
        ownsDirFD = true
      }
      defer {
        if ownsDirFD {
          Darwin.close(dirFD)
        }
      }

      let sourceStat = try validateSourceDescriptor(
        sourceFD,
        role: role,
        expectedSizeBytes: expectedSizeBytes
      )

      let tempName = try generateUnpredictableTemporaryName()
      var tempLinked = false
      var finalLinked = false
      var verifiedFD: Int32 = -1
      var committed = false
      defer {
        if !committed {
          if verifiedFD >= 0 {
            _ = fchflags(verifiedFD, 0)
            Darwin.close(verifiedFD)
          }
          if tempLinked {
            Self.unlinkBestEffort(inDirectoryFD: dirFD, name: tempName)
          }
          if finalLinked {
            Self.unlinkBestEffort(inDirectoryFD: dirFD, name: fileName)
          }
        }
      }

      let cloneErrno = cloneFile(sourceFD, dirFD, tempName, Self.cloneFlags)
      let strategy: HardenedPayloadImportStrategy
      let destDev: dev_t
      let destIno: ino_t

      if cloneErrno == 0 {
        tempLinked = true
        strategy = .apfsClone
        let (fd, dev, ino) = try hardenAndVerifyClone(
          inDirectoryFD: dirFD,
          tempName: tempName,
          sourceStat: sourceStat,
          role: role,
          expectedSizeBytes: expectedSizeBytes,
          expectedDigest: expectedDigest,
          permissions: permissions
        )
        verifiedFD = fd
        destDev = dev
        destIno = ino
      } else if cloneErrno == EXDEV || cloneErrno == ENOTSUP {
        strategy = .streamingCopyFallback
        let (fd, dev, ino) = try streamCopyFallbackAndVerify(
          from: sourceFD,
          inDirectoryFD: dirFD,
          tempName: tempName,
          tempLinked: &tempLinked,
          role: role,
          expectedSizeBytes: expectedSizeBytes,
          expectedDigest: expectedDigest,
          permissions: permissions
        )
        verifiedFD = fd
        destDev = dev
        destIno = ino
      } else if cloneErrno == ENOSPC || cloneErrno == EDQUOT {
        throw HardenedPayloadImportError.insufficientDiskSpace(role)
      } else {
        throw HardenedPayloadImportError.cloneFailed(role: role, errno: cloneErrno)
      }

      let renameErrno = renameExclusive(dirFD, tempName, dirFD, fileName)
      guard renameErrno == 0 else {
        if renameErrno == ENOSPC || renameErrno == EDQUOT {
          throw HardenedPayloadImportError.insufficientDiskSpace(role)
        }
        throw HardenedPayloadImportError.publishFailed(role)
      }
      tempLinked = false
      finalLinked = true

      guard fsync(dirFD) == 0 else {
        throw HardenedPayloadImportError.publishFailed(role)
      }

      var publishedStat = stat()
      guard fstatat(dirFD, fileName, &publishedStat, AT_SYMLINK_NOFOLLOW) == 0,
        (publishedStat.st_mode & S_IFMT) == S_IFREG,
        publishedStat.st_dev == destDev,
        publishedStat.st_ino == destIno,
        publishedStat.st_uid == expectedOwner,
        publishedStat.st_nlink == 1,
        (publishedStat.st_mode & 0o7777) == permissions,
        UInt64(publishedStat.st_size) == expectedSizeBytes
      else {
        throw HardenedPayloadImportError.destinationIdentityMismatch(role)
      }

      guard Darwin.lseek(verifiedFD, 0, SEEK_SET) == 0 else {
        throw HardenedPayloadImportError.destinationIdentityMismatch(role)
      }

      let handle = FileHandle(fileDescriptor: verifiedFD, closeOnDealloc: true)
      committed = true
      return HardenedImportedArtifact(
        role: role,
        fileName: fileName,
        fileURL: destinationDirectory.appendingPathComponent(fileName, isDirectory: false),
        verifiedFileHandle: handle,
        deviceID: destDev,
        inode: destIno,
        sizeBytes: expectedSizeBytes,
        digest: expectedDigest,
        strategy: strategy
      )
    }

    // MARK: APFS clone verification path

    private func hardenAndVerifyClone(
      inDirectoryFD dirFD: Int32,
      tempName: String,
      sourceStat: stat,
      role: String,
      expectedSizeBytes: UInt64,
      expectedDigest: String,
      permissions: mode_t
    ) throws -> (fd: Int32, dev: dev_t, ino: ino_t) {
      let cloneFD = openat(
        dirFD,
        tempName,
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK
      )
      guard cloneFD >= 0 else {
        throw HardenedPayloadImportError.destinationIdentityMismatch(role)
      }
      var keepOpen = false
      defer {
        if !keepOpen {
          _ = fchflags(cloneFD, 0)
          Darwin.close(cloneFD)
        }
      }

      var cloneStat = stat()
      guard fstat(cloneFD, &cloneStat) == 0,
        (cloneStat.st_mode & S_IFMT) == S_IFREG,
        cloneStat.st_uid == expectedOwner,
        cloneStat.st_nlink == 1,
        !(cloneStat.st_dev == sourceStat.st_dev && cloneStat.st_ino == sourceStat.st_ino),
        cloneStat.st_size > 0
      else {
        throw HardenedPayloadImportError.destinationIdentityMismatch(role)
      }
      guard UInt64(cloneStat.st_size) == expectedSizeBytes else {
        throw HardenedPayloadImportError.sizeMismatch(role)
      }
      let destDev = cloneStat.st_dev
      let destIno = cloneStat.st_ino

      beforeHardeningHook?(cloneFD, role)
      try hardenDescriptor(
        cloneFD,
        expectedDev: destDev,
        expectedIno: destIno,
        expectedSizeBytes: expectedSizeBytes,
        permissions: permissions,
        role: role
      )

      guard Darwin.lseek(cloneFD, 0, SEEK_SET) == 0 else {
        throw HardenedPayloadImportError.destinationIdentityMismatch(role)
      }
      let handle = FileHandle(fileDescriptor: cloneFD, closeOnDealloc: false)
      var hasher = SHA256()
      var totalSize: UInt64 = 0
      try streamChunksAutoreleased(
        readNext: { try readChunk(role, handle, Self.cloneHashChunkBytes) },
        body: { chunk in
          let (updated, overflow) = totalSize.addingReportingOverflow(UInt64(chunk.count))
          guard !overflow, updated <= expectedSizeBytes else {
            throw HardenedPayloadImportError.sizeMismatch(role)
          }
          hasher.update(data: chunk)
          totalSize = updated
        }
      )
      guard totalSize == expectedSizeBytes else {
        throw HardenedPayloadImportError.sizeMismatch(role)
      }
      let actualDigest = SHA256Digest.prefixedHex(hasher.finalize())
      guard actualDigest == expectedDigest else {
        throw HardenedPayloadImportError.digestMismatch(role)
      }
      guard fsync(cloneFD) == 0 else {
        throw HardenedPayloadImportError.publishFailed(role)
      }

      var finalStat = stat()
      guard fstat(cloneFD, &finalStat) == 0,
        (finalStat.st_mode & S_IFMT) == S_IFREG,
        finalStat.st_dev == destDev,
        finalStat.st_ino == destIno,
        finalStat.st_uid == expectedOwner,
        finalStat.st_nlink == 1,
        (finalStat.st_mode & 0o7777) == permissions,
        UInt64(finalStat.st_size) == expectedSizeBytes
      else {
        throw HardenedPayloadImportError.destinationIdentityMismatch(role)
      }

      keepOpen = true
      return (cloneFD, destDev, destIno)
    }

    // MARK: Bounded 1 MiB streaming fallback path (EXDEV / ENOTSUP)

    private func streamCopyFallbackAndVerify(
      from sourceFD: Int32,
      inDirectoryFD dirFD: Int32,
      tempName: String,
      tempLinked: inout Bool,
      role: String,
      expectedSizeBytes: UInt64,
      expectedDigest: String,
      permissions: mode_t
    ) throws -> (fd: Int32, dev: dev_t, ino: ino_t) {
      let writeFD = openat(
        dirFD,
        tempName,
        O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
        S_IRUSR | S_IWUSR
      )
      guard writeFD >= 0 else {
        if errno == ENOSPC || errno == EDQUOT {
          throw HardenedPayloadImportError.insufficientDiskSpace(role)
        }
        throw HardenedPayloadImportError.publishFailed(role)
      }
      tempLinked = true
      var writeFDOpen = true
      defer {
        if writeFDOpen {
          _ = fchflags(writeFD, 0)
          Darwin.close(writeFD)
        }
      }

      var destStat = stat()
      guard fstat(writeFD, &destStat) == 0,
        (destStat.st_mode & S_IFMT) == S_IFREG,
        destStat.st_uid == expectedOwner,
        destStat.st_nlink == 1
      else {
        throw HardenedPayloadImportError.destinationIdentityMismatch(role)
      }
      let destDev = destStat.st_dev
      let destIno = destStat.st_ino

      guard Darwin.lseek(sourceFD, 0, SEEK_SET) == 0 else {
        throw HardenedPayloadImportError.unsafeSourceFile(role)
      }
      let sourceHandle = FileHandle(fileDescriptor: sourceFD, closeOnDealloc: false)
      var hasher = SHA256()
      var totalSize: UInt64 = 0
      try streamChunksAutoreleased(
        readNext: { try readChunk(role, sourceHandle, Self.streamingChunkBytes) },
        body: { chunk in
          let (updated, overflow) = totalSize.addingReportingOverflow(UInt64(chunk.count))
          guard !overflow, updated <= expectedSizeBytes else {
            throw HardenedPayloadImportError.sizeMismatch(role)
          }
          let writeErrno = writeChunk(writeFD, chunk)
          if writeErrno != 0 {
            if writeErrno == ENOSPC || writeErrno == EDQUOT {
              throw HardenedPayloadImportError.insufficientDiskSpace(role)
            }
            throw HardenedPayloadImportError.publishFailed(role)
          }
          hasher.update(data: chunk)
          totalSize = updated
        }
      )

      guard totalSize == expectedSizeBytes else {
        throw HardenedPayloadImportError.sizeMismatch(role)
      }
      let actualDigest = SHA256Digest.prefixedHex(hasher.finalize())
      guard actualDigest == expectedDigest else {
        throw HardenedPayloadImportError.digestMismatch(role)
      }

      beforeHardeningHook?(writeFD, role)
      try hardenDescriptor(
        writeFD,
        expectedDev: destDev,
        expectedIno: destIno,
        expectedSizeBytes: expectedSizeBytes,
        permissions: permissions,
        role: role
      )
      guard fsync(writeFD) == 0 else {
        if errno == ENOSPC || errno == EDQUOT {
          throw HardenedPayloadImportError.insufficientDiskSpace(role)
        }
        throw HardenedPayloadImportError.publishFailed(role)
      }
      writeFDOpen = false
      guard Darwin.close(writeFD) == 0 else {
        throw HardenedPayloadImportError.publishFailed(role)
      }

      // Descriptor-relative read-only reopen + identity verification so the
      // returned descriptor is strictly O_RDONLY and verified against the
      // exact inode we wrote and hardened.
      let readFD = openat(
        dirFD,
        tempName,
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK
      )
      guard readFD >= 0 else {
        throw HardenedPayloadImportError.destinationIdentityMismatch(role)
      }
      var reopenedStat = stat()
      guard fstat(readFD, &reopenedStat) == 0,
        (reopenedStat.st_mode & S_IFMT) == S_IFREG,
        reopenedStat.st_dev == destDev,
        reopenedStat.st_ino == destIno,
        reopenedStat.st_uid == expectedOwner,
        reopenedStat.st_nlink == 1,
        (reopenedStat.st_mode & 0o7777) == permissions,
        UInt64(reopenedStat.st_size) == expectedSizeBytes
      else {
        Darwin.close(readFD)
        throw HardenedPayloadImportError.destinationIdentityMismatch(role)
      }

      return (readFD, destDev, destIno)
    }

    // MARK: Descriptor hardening policies

    private func hardenDescriptor(
      _ fd: Int32,
      expectedDev: dev_t,
      expectedIno: ino_t,
      expectedSizeBytes: UInt64,
      permissions: mode_t,
      role: String
    ) throws {
      // 1. Clear BSD flags first (e.g. UF_IMMUTABLE / UF_APPEND / UF_HIDDEN)
      //    so xattr, ACL, and mode modifications cannot be blocked by uchg.
      guard fchflags(fd, 0) == 0 else {
        throw HardenedPayloadImportError.flagSanitizationFailed(role)
      }
      var postFlagStat = stat()
      guard fstat(fd, &postFlagStat) == 0,
        (postFlagStat.st_flags & ~UInt32(UF_COMPRESSED)) == 0
      else {
        throw HardenedPayloadImportError.flagSanitizationFailed(role)
      }

      // 2. Strip extended attributes (including com.apple.ResourceFork and
      //    com.apple.quarantine) and confirm none remain except kernel-protected
      //    com.apple.provenance.
      try stripAndVerifyXattrs(on: fd, role: role)

      // 3. Strip inherited extended ACLs and confirm zero ACL entries remain.
      try stripAndVerifyACLs(on: fd, role: role)

      // 4. Enforce owner-only permissions (0o400, or 0o500 for restore-image).
      guard fchmod(fd, permissions) == 0 else {
        throw HardenedPayloadImportError.permissionEnforcementFailed(role)
      }

      // 5. Re-verify identity, ownership, link count, size, and permissions.
      var verifiedStat = stat()
      guard fstat(fd, &verifiedStat) == 0,
        (verifiedStat.st_mode & S_IFMT) == S_IFREG,
        verifiedStat.st_dev == expectedDev,
        verifiedStat.st_ino == expectedIno,
        verifiedStat.st_uid == expectedOwner,
        verifiedStat.st_nlink == 1,
        (verifiedStat.st_mode & 0o7777) == permissions,
        UInt64(verifiedStat.st_size) == expectedSizeBytes,
        (verifiedStat.st_flags & ~UInt32(UF_COMPRESSED)) == 0
      else {
        throw HardenedPayloadImportError.destinationIdentityMismatch(role)
      }
    }

    private func stripAndVerifyXattrs(on fd: Int32, role: String) throws {
      let existing = try listRawXattrNames(on: fd, role: role)
      for rawName in existing {
        let decoded = String(decoding: rawName, as: UTF8.self)
        let removed = rawName.withUnsafeBytes { bytes -> Int32 in
          var nullTerminated = [CChar]()
          nullTerminated.reserveCapacity(bytes.count + 1)
          for byte in bytes {
            nullTerminated.append(CChar(bitPattern: byte))
          }
          nullTerminated.append(0)
          return fremovexattr(fd, nullTerminated, 0)
        }
        if removed != 0, errno != ENOATTR, !Self.kernelProtectedXattrs.contains(decoded) {
          throw HardenedPayloadImportError.xattrSanitizationFailed(role)
        }
      }
      let remaining = try listRawXattrNames(on: fd, role: role)
      for rawName in remaining {
        guard let decoded = String(bytes: rawName, encoding: .utf8),
          Self.kernelProtectedXattrs.contains(decoded)
        else {
          throw HardenedPayloadImportError.xattrSanitizationFailed(role)
        }
      }
    }

    private func listRawXattrNames(on fd: Int32, role: String) throws -> [Data] {
      for _ in 0..<4 {
        let size = flistxattr(fd, nil, 0, 0)
        if size == 0 {
          return []
        }
        if size < 0 {
          if errno == ENOTSUP {
            return []
          }
          throw HardenedPayloadImportError.xattrSanitizationFailed(role)
        }
        guard size <= Self.maximumXattrListBytes else {
          throw HardenedPayloadImportError.xattrSanitizationFailed(role)
        }
        var buffer = [CChar](repeating: 0, count: size)
        let received = flistxattr(fd, &buffer, size, 0)
        if received < 0 {
          if errno == ERANGE { continue }
          throw HardenedPayloadImportError.xattrSanitizationFailed(role)
        }
        let raw = Data(bytes: buffer, count: received)
        return raw.split(separator: 0).map { Data($0) }
      }
      throw HardenedPayloadImportError.xattrSanitizationFailed(role)
    }

    private func stripAndVerifyACLs(on fd: Int32, role: String) throws {
      guard let emptyACL = acl_init(0) else {
        throw HardenedPayloadImportError.aclSanitizationFailed(role)
      }
      defer { acl_free(UnsafeMutableRawPointer(emptyACL)) }

      if acl_set_fd_np(fd, emptyACL, ACL_TYPE_EXTENDED) != 0 {
        // Non-ACL filesystems report ENOTSUP; reject all other failures.
        if errno != ENOTSUP {
          throw HardenedPayloadImportError.aclSanitizationFailed(role)
        }
      }

      if let observedACL = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) {
        defer { acl_free(UnsafeMutableRawPointer(observedACL)) }
        var entry: acl_entry_t?
        if acl_get_entry(observedACL, ACL_FIRST_ENTRY.rawValue, &entry) == 0 {
          throw HardenedPayloadImportError.aclSanitizationFailed(role)
        }
      } else if errno != ENOENT && errno != ENOTSUP {
        throw HardenedPayloadImportError.aclSanitizationFailed(role)
      }
    }

    // MARK: Validation & Darwin defaults

    private func openValidatedDirectory(_ directory: URL) throws -> Int32 {
      let fd = Darwin.open(
        directory.path,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW
      )
      guard fd >= 0 else {
        throw HardenedPayloadImportError.unsafeDestinationDirectory
      }
      do {
        try validateDirectoryDescriptor(fd)
        return fd
      } catch {
        Darwin.close(fd)
        throw error
      }
    }

    private func validateDirectoryDescriptor(_ fd: Int32) throws {
      var status = stat()
      guard fstat(fd, &status) == 0,
        (status.st_mode & S_IFMT) == S_IFDIR,
        status.st_mode & 0o077 == 0,
        status.st_uid == expectedOwner
      else {
        throw HardenedPayloadImportError.unsafeDestinationDirectory
      }
    }

    private func validateSourceDescriptor(
      _ fd: Int32,
      role: String,
      expectedSizeBytes: UInt64
    ) throws -> stat {
      let accessMode = fcntl(fd, F_GETFL)
      guard accessMode >= 0, (accessMode & O_ACCMODE) == O_RDONLY else {
        throw HardenedPayloadImportError.unsafeSourceFile(role)
      }
      var status = stat()
      guard fstat(fd, &status) == 0 else {
        throw HardenedPayloadImportError.unsafeSourceFile(role)
      }
      guard (status.st_mode & S_IFMT) == S_IFREG else {
        throw HardenedPayloadImportError.nonRegularSource(role)
      }
      guard status.st_nlink == 1 else {
        throw HardenedPayloadImportError.hardlinkedSource(role)
      }
      guard status.st_mode & 0o022 == 0, status.st_size > 0 else {
        throw HardenedPayloadImportError.unsafeSourceFile(role)
      }
      guard UInt64(status.st_size) == expectedSizeBytes else {
        throw HardenedPayloadImportError.sizeMismatch(role)
      }
      return status
    }

    private func generateUnpredictableTemporaryName() throws -> String {
      var bytes = [UInt8](repeating: 0, count: 16)
      let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
      guard status == errSecSuccess else {
        throw HardenedPayloadImportError.publishFailed("temporary-name")
      }
      let hex = bytes.map { String(format: "%02x", $0) }.joined()
      return ".import-\(hex)"
    }

    private static func unlinkBestEffort(inDirectoryFD dirFD: Int32, name: String) {
      let fd = openat(dirFD, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
      if fd >= 0 {
        _ = fchflags(fd, 0)
        Darwin.close(fd)
      }
      _ = unlinkat(dirFD, name, 0)
    }

    static func isSafeSingleComponentFileName(_ value: String) -> Bool {
      !value.isEmpty
        && value != "."
        && value != ".."
        && value.utf8.count <= 255
        && !value.utf8.contains(0)
        && !value.contains("/")
        && !value.contains("\\")
        && (value as NSString).lastPathComponent == value
    }

    static func defaultCloneFile(
      srcFD: Int32,
      destDirFD: Int32,
      name: String,
      flags: UInt32
    ) -> Int32 {
      if fclonefileat(srcFD, destDirFD, name, flags) == 0 {
        return 0
      }
      return errno == 0 ? EIO : errno
    }

    static func defaultWriteChunk(destFD: Int32, chunk: Data) -> Int32 {
      chunk.withUnsafeBytes { raw -> Int32 in
        guard let base = raw.baseAddress else { return 0 }
        var written = 0
        while written < raw.count {
          let count = Darwin.write(destFD, base.advanced(by: written), raw.count - written)
          if count < 0 {
            if errno == EINTR { continue }
            return errno == 0 ? EIO : errno
          }
          if count == 0 {
            return EIO
          }
          written += count
        }
        return 0
      }
    }

    static func defaultRenameExclusive(
      fromDirFD: Int32,
      fromName: String,
      toDirFD: Int32,
      toName: String
    ) -> Int32 {
      if renameatx_np(fromDirFD, fromName, toDirFD, toName, UInt32(RENAME_EXCL)) == 0 {
        return 0
      }
      let firstErrno = errno == 0 ? EIO : errno
      if firstErrno == ENOTSUP {
        var existing = stat()
        if fstatat(toDirFD, toName, &existing, AT_SYMLINK_NOFOLLOW) == 0 {
          return EEXIST
        }
        guard errno == ENOENT else {
          return errno == 0 ? EIO : errno
        }
        if renameat(fromDirFD, fromName, toDirFD, toName) == 0 {
          return 0
        }
        return errno == 0 ? EIO : errno
      }
      return firstErrno
    }
  }
#endif
