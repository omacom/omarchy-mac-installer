#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import RecoveryAccountCore

  /// Errors raised when computing or verifying an exact Recovery app bundle
  /// inventory and target compatibility.
  public enum RecoveryBundleInventoryError: Error, Equatable, Sendable {
    case missingOrUnsafeBundle
    case unsafeEntry(String)
    case invalidManifest
    case inventoryMismatch
    case invalidBundleMetadata(String)
    case invalidExecutable
    case signatureRejected
    case incompatibleTarget(String)
  }

  /// Exact byte-level identity of one regular file inside the staged recovery app bundle.
  public struct RecoveryBundleFileIdentity: Codable, Equatable, Sendable {
    public let sha256: String
    public let bytes: Int

    public init(sha256: String, bytes: Int) {
      self.sha256 = sha256
      self.bytes = bytes
    }
  }

  /// Full security audit of a Recovery bundle: exact file inventory plus exact
  /// POSIX modes of every file and directory (used for exact-match skip so mode
  /// drift never slips past byte-only inventory checks).
  public struct RecoveryBundleAudit: Equatable, Sendable {
    public let inventory: RecoveryBundleInventory
    public let fileModes: [String: UInt16]
    public let directoryModes: [String: UInt16]
    public let supportedBootModes: Set<RecoveryBootMode>

    public init(
      inventory: RecoveryBundleInventory,
      fileModes: [String: UInt16],
      directoryModes: [String: UInt16],
      supportedBootModes: Set<RecoveryBootMode> =
        RecoveryBundleInventory.legacyDefaultSupportedBootModes
    ) {
      self.inventory = inventory
      self.fileModes = fileModes
      self.directoryModes = directoryModes
      self.supportedBootModes = supportedBootModes
    }
  }

  /// Exact approved file inventory of the staged recovery app bundle (schema 1),
  /// matching `omarchy_recovery.app_inventory` and `NativeRecoveryTemplate`.
  ///
  /// Fresh Recovery skip decisions ALWAYS compare exact file paths, byte
  /// lengths, SHA-256 digests, POSIX modes, `st_nlink == 1`, `st_dev`
  /// containment, ACL/xattr/BSD-flag cleanliness, helper-enforced signing
  /// identity, and full `InstallConfiguration` / chip-mode / compiled-ceiling
  /// compatibility — NEVER `CFBundleShortVersionString` (which
  /// `Recovery/build-app.sh` hardcodes to `0.1`).
  public struct RecoveryBundleInventory: Codable, Equatable, Sendable {
    public static let expectedSchema = 1
    public static let expectedBuildMode = "recovery"
    public static let expectedDataLayout = "external-install-data-v1"
    public static let bootModesInfoPlistKey = "OmarchyRecoveryBootModes"
    /// Boot modes assumed for pre-Wave-1C Recovery bundles that predate
    /// `OmarchyRecoveryBootModes` (never includes `"macho-standard"`).
    public static let legacyDefaultSupportedBootModes: Set<RecoveryBootMode> = [.raw, .macho]
    public static let expectedExecutableName = "OmarchyRecovery"
    public static let executableRelativePath = "Contents/MacOS/OmarchyRecovery"
    public static let infoPlistRelativePath = "Contents/Info.plist"
    public static let localizedInfoPlistRelativePath =
      "Contents/Resources/en.lproj/InfoPlist.strings"
    public static let maxEntries = 10_000
    public static let maxFileBytes = 64 << 20
    public static let maxTotalBytes = 128 << 20
    public static let appleDoubleMagic: [UInt8] = [0x00, 0x05, 0x16, 0x07]

    public let schema: Int
    public let buildMode: String
    public let files: [String: RecoveryBundleFileIdentity]

    public init(
      schema: Int = RecoveryBundleInventory.expectedSchema,
      buildMode: String = RecoveryBundleInventory.expectedBuildMode,
      files: [String: RecoveryBundleFileIdentity]
    ) {
      self.schema = schema
      self.buildMode = buildMode
      self.files = files
    }

    public struct WalkOptions: Equatable, Sendable {
      public let requiredOwner: uid_t?
      public let rejectGroupOrWorldWritable: Bool
      public let requireExecutableBit: Bool
      public let ignoreAppleDoubleSidecars: Bool
      public let requireLocalizedLaunchName: Bool
      public let rejectHardlinks: Bool
      public let rejectExtendedAttributesAndACLs: Bool
      public let allowMacOSProvenanceXattr: Bool
      public let allowMacOSQuarantineXattr: Bool
      public let rejectBSDFlags: Bool

      public init(
        requiredOwner: uid_t? = nil,
        rejectGroupOrWorldWritable: Bool = true,
        requireExecutableBit: Bool = true,
        ignoreAppleDoubleSidecars: Bool = false,
        requireLocalizedLaunchName: Bool = false,
        rejectHardlinks: Bool = true,
        rejectExtendedAttributesAndACLs: Bool = true,
        allowMacOSProvenanceXattr: Bool = true,
        allowMacOSQuarantineXattr: Bool = false,
        rejectBSDFlags: Bool = true
      ) {
        self.requiredOwner = requiredOwner
        self.rejectGroupOrWorldWritable = rejectGroupOrWorldWritable
        self.requireExecutableBit = requireExecutableBit
        self.ignoreAppleDoubleSidecars = ignoreAppleDoubleSidecars
        self.requireLocalizedLaunchName = requireLocalizedLaunchName
        self.rejectHardlinks = rejectHardlinks
        self.rejectExtendedAttributesAndACLs = rejectExtendedAttributesAndACLs
        self.allowMacOSProvenanceXattr = allowMacOSProvenanceXattr
        self.allowMacOSQuarantineXattr = allowMacOSQuarantineXattr
        self.rejectBSDFlags = rejectBSDFlags
      }
    }

    /// Computes and validates the exact file inventory of `appURL`.
    public static func compute(
      for appURL: URL,
      options: WalkOptions = WalkOptions()
    ) throws -> RecoveryBundleInventory {
      try computeAudit(for: appURL, options: options).inventory
    }

    /// Computes and validates the exact file inventory AND POSIX mode map of
    /// `appURL` using descriptor-relative `openat` + `AT_SYMLINK_NOFOLLOW` +
    /// `O_NONBLOCK` traversal enforcing single-filesystem (`st_dev`)
    /// containment, `st_nlink == 1`, `readdir` `errno` checks, and
    /// ACL/xattr/resource-fork/BSD-flag rejection.
    public static func computeAudit(
      for appURL: URL,
      options: WalkOptions = WalkOptions()
    ) throws -> RecoveryBundleAudit {
      let rootFD = Darwin.open(
        appURL.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard rootFD >= 0 else {
        throw RecoveryBundleInventoryError.missingOrUnsafeBundle
      }
      var rootStat = stat()
      guard fstat(rootFD, &rootStat) == 0,
        (rootStat.st_mode & S_IFMT) == S_IFDIR,
        isAcceptablePermissions(rootStat, options: options),
        isCleanMetadata(descriptor: rootFD, status: rootStat, options: options)
      else {
        Darwin.close(rootFD)
        throw RecoveryBundleInventoryError.missingOrUnsafeBundle
      }

      var state = WalkState(rootDevice: rootStat.st_dev)
      state.directoryModes[""] = UInt16(rootStat.st_mode & 0o7777)
      try walkDirectory(
        descriptor: rootFD,
        relativePrefix: "",
        options: options,
        state: &state
      )

      // Reject any embedded legacy install data inside the signed app bundle.
      for path in state.files.keys {
        if path == "Contents/Resources/install-config.json"
          || path.hasPrefix("Contents/Resources/AuraPayloads/")
        {
          throw RecoveryBundleInventoryError.unsafeEntry(path)
        }
      }

      guard let infoBytes = state.infoPlistData,
        let info = try? PropertyListSerialization.propertyList(
          from: infoBytes,
          format: nil
        ) as? [String: Any]
      else {
        throw RecoveryBundleInventoryError.invalidBundleMetadata("missing or invalid Info.plist")
      }
      guard info["OmarchyRecoveryBuildMode"] as? String == expectedBuildMode,
        info["OmarchyRecoveryDataLayout"] as? String == expectedDataLayout,
        info["CFBundleExecutable"] as? String == expectedExecutableName,
        info["CFBundleDisplayName"] as? String == InstallerProductIdentity.appName
      else {
        throw RecoveryBundleInventoryError.invalidBundleMetadata(
          "Recovery bundle metadata does not match an enrollment build"
        )
      }
      let supportedBootModes = try parseSupportedBootModes(from: info)

      if options.requireLocalizedLaunchName {
        guard let stringsBytes = state.localizedStringsData,
          let strings = String(data: stringsBytes, encoding: .utf8),
          strings.contains("\"CFBundleDisplayName\" = \"\(InstallerProductIdentity.appName)\";")
        else {
          throw RecoveryBundleInventoryError.invalidBundleMetadata(
            "Recovery bundle lacks localized launch display name"
          )
        }
      }

      guard state.files[executableRelativePath] != nil else {
        throw RecoveryBundleInventoryError.invalidExecutable
      }
      if options.requireExecutableBit {
        guard let mode = state.fileModes[executableRelativePath], (mode & 0o111) != 0 else {
          throw RecoveryBundleInventoryError.invalidExecutable
        }
      }

      let inventory = RecoveryBundleInventory(files: state.files)
      return RecoveryBundleAudit(
        inventory: inventory,
        fileModes: state.fileModes,
        directoryModes: state.directoryModes,
        supportedBootModes: supportedBootModes
      )
    }

    /// Reads the boot modes declared by a Recovery bundle's `Info.plist`.
    /// Bundles omitting `OmarchyRecoveryBootModes` default to `[.raw, .macho]`.
    public static func supportedBootModes(
      fromInfoPlistData data: Data
    ) throws -> Set<RecoveryBootMode> {
      guard
        let info = try? PropertyListSerialization.propertyList(
          from: data,
          format: nil
        ) as? [String: Any]
      else {
        throw RecoveryBundleInventoryError.invalidBundleMetadata("missing or invalid Info.plist")
      }
      return try parseSupportedBootModes(from: info)
    }

    private static func parseSupportedBootModes(
      from info: [String: Any]
    ) throws -> Set<RecoveryBootMode> {
      guard let rawValue = info[bootModesInfoPlistKey] else {
        return legacyDefaultSupportedBootModes
      }
      guard let rawModes = rawValue as? [String] else {
        throw RecoveryBundleInventoryError.invalidBundleMetadata(
          "invalid \(bootModesInfoPlistKey)"
        )
      }
      return Set(rawModes.compactMap(RecoveryBootMode.init(rawValue:)))
    }

    /// Parses and validates a serialized `omarchy-recovery-app.json` manifest.
    public static func decodeManifest(_ data: Data) throws -> RecoveryBundleInventory {
      guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        Set(object.keys) == ["schema", "buildMode", "files"],
        let schemaNumber = object["schema"] as? NSNumber,
        CFGetTypeID(schemaNumber as CFTypeRef) != CFBooleanGetTypeID(),
        !CFNumberIsFloatType(schemaNumber),
        schemaNumber.intValue == expectedSchema,
        object["buildMode"] as? String == expectedBuildMode,
        let rawFiles = object["files"] as? [String: [String: Any]],
        !rawFiles.isEmpty,
        rawFiles.count <= maxEntries
      else {
        throw RecoveryBundleInventoryError.invalidManifest
      }

      var parsed = [String: RecoveryBundleFileIdentity]()
      for (path, entry) in rawFiles {
        let components = path.split(separator: "/", omittingEmptySubsequences: false)
        guard !path.isEmpty,
          path.utf8.count <= 1024,
          components.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." && !$0.contains("\0") }),
          Set(entry.keys) == ["sha256", "bytes"],
          let hex = entry["sha256"] as? String,
          SHA256Digest(hexadecimal: hex) != nil,
          let sizeNumber = entry["bytes"] as? NSNumber,
          CFGetTypeID(sizeNumber as CFTypeRef) != CFBooleanGetTypeID(),
          !CFNumberIsFloatType(sizeNumber),
          sizeNumber.int64Value >= 0,
          sizeNumber.int64Value <= Int64(maxFileBytes)
        else {
          throw RecoveryBundleInventoryError.invalidManifest
        }
        parsed[path] = RecoveryBundleFileIdentity(sha256: hex, bytes: sizeNumber.intValue)
      }
      return RecoveryBundleInventory(files: parsed)
    }

    /// Canonical deterministic JSON representation matching
    /// `NativeRecoveryTemplate` and `omarchy_recovery.app_inventory`.
    public func encodedManifestData() throws -> Data {
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      return try encoder.encode(self)
    }

    /// Exact byte-for-byte parity with Python's
    /// `json.dumps(app_inventory(app_source), sort_keys=True).encode()`
    /// (`omarchy_recovery.py:432`), using `", "` / `": "` separators,
    /// code-point sorted keys, and `ensure_ascii=True` string escaping.
    public func encodedPythonSortedJSONData() throws -> Data {
      let fileObjects = files.mapValues { entry -> Any in
        ["bytes": entry.bytes, "sha256": entry.sha256]
      }
      let root: [String: Any] = [
        "buildMode": buildMode,
        "files": fileObjects,
        "schema": schema,
      ]
      return try PythonSortedJSONEncoder.encode(root)
    }

    /// Removes genuine macOS AppleDouble `._*` sidecars under `root` without
    /// following symlinks (exact port of `omarchy_recovery.remove_appledouble_sidecars`).
    public static func removeAppleDoubleSidecars(under root: URL) throws {
      let rootFD = Darwin.open(
        root.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard rootFD >= 0 else { return }
      var rootStat = stat()
      guard fstat(rootFD, &rootStat) == 0, (rootStat.st_mode & S_IFMT) == S_IFDIR else {
        Darwin.close(rootFD)
        return
      }
      try removeAppleDoubleInDirectory(descriptor: rootFD, rootDevice: rootStat.st_dev)
    }

    // MARK: - Descriptor-Relative Traversal

    private struct WalkState {
      let rootDevice: dev_t
      var files = [String: RecoveryBundleFileIdentity]()
      var fileModes = [String: UInt16]()
      var directoryModes = [String: UInt16]()
      var entryCount = 0
      var totalBytes = 0
      var infoPlistData: Data?
      var localizedStringsData: Data?
    }

    private static func walkDirectory(
      descriptor: Int32,
      relativePrefix: String,
      options: WalkOptions,
      state: inout WalkState
    ) throws {
      guard let dir = fdopendir(descriptor) else {
        Darwin.close(descriptor)
        throw RecoveryBundleInventoryError.missingOrUnsafeBundle
      }
      defer { closedir(dir) }

      var names = [String]()
      var seenNames = Set<String>()
      while true {
        errno = 0
        guard let entryPointer = readdir(dir) else {
          if errno != 0 {
            throw RecoveryBundleInventoryError.missingOrUnsafeBundle
          }
          break
        }
        guard let name = Self.strictEntryName(from: entryPointer.pointee) else {
          throw RecoveryBundleInventoryError.unsafeEntry(relativePrefix)
        }
        if name == "." || name == ".." { continue }
        guard seenNames.insert(name).inserted else {
          let collision = relativePrefix.isEmpty ? name : "\(relativePrefix)/\(name)"
          throw RecoveryBundleInventoryError.unsafeEntry(collision)
        }
        names.append(name)
      }
      names.sort { $0.utf8.lexicographicallyPrecedes($1.utf8) }

      for name in names {
        let relative = relativePrefix.isEmpty ? name : "\(relativePrefix)/\(name)"
        guard !name.isEmpty, name != ".", name != "..", !name.contains("/"), !name.contains("\0")
        else {
          throw RecoveryBundleInventoryError.unsafeEntry(relative)
        }
        state.entryCount += 1
        guard state.entryCount <= maxEntries else {
          throw RecoveryBundleInventoryError.unsafeEntry(relative)
        }

        var entryStat = stat()
        guard fstatat(descriptor, name, &entryStat, AT_SYMLINK_NOFOLLOW) == 0 else {
          throw RecoveryBundleInventoryError.unsafeEntry(relative)
        }
        guard entryStat.st_dev == state.rootDevice else {
          throw RecoveryBundleInventoryError.unsafeEntry(relative)
        }

        let fileType = entryStat.st_mode & S_IFMT
        if fileType == S_IFDIR {
          guard isAcceptablePermissions(entryStat, options: options) else {
            throw RecoveryBundleInventoryError.unsafeEntry(relative)
          }
          let childFD = openat(
            descriptor,
            name,
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
          )
          guard childFD >= 0 else {
            throw RecoveryBundleInventoryError.unsafeEntry(relative)
          }
          var childStat = stat()
          guard fstat(childFD, &childStat) == 0,
            (childStat.st_mode & S_IFMT) == S_IFDIR,
            childStat.st_dev == state.rootDevice,
            childStat.st_ino == entryStat.st_ino,
            isAcceptablePermissions(childStat, options: options),
            isCleanMetadata(descriptor: childFD, status: childStat, options: options)
          else {
            Darwin.close(childFD)
            throw RecoveryBundleInventoryError.unsafeEntry(relative)
          }
          guard state.directoryModes[relative] == nil else {
            Darwin.close(childFD)
            throw RecoveryBundleInventoryError.unsafeEntry(relative)
          }
          state.directoryModes[relative] = UInt16(childStat.st_mode & 0o7777)
          try walkDirectory(
            descriptor: childFD,
            relativePrefix: relative,
            options: options,
            state: &state
          )
          continue
        }

        guard fileType == S_IFREG else {
          throw RecoveryBundleInventoryError.unsafeEntry(relative)
        }
        if options.ignoreAppleDoubleSidecars,
          isAppleDoubleSidecar(name: name, in: descriptor, fileStat: entryStat)
        {
          continue
        }
        guard isAcceptablePermissions(entryStat, options: options) else {
          throw RecoveryBundleInventoryError.unsafeEntry(relative)
        }
        if options.rejectHardlinks, entryStat.st_nlink != 1 {
          throw RecoveryBundleInventoryError.unsafeEntry(relative)
        }
        guard entryStat.st_size >= 0, entryStat.st_size <= Int64(maxFileBytes) else {
          throw RecoveryBundleInventoryError.unsafeEntry(relative)
        }

        let fileFD = openat(descriptor, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fileFD >= 0 else {
          throw RecoveryBundleInventoryError.unsafeEntry(relative)
        }
        defer { Darwin.close(fileFD) }
        var openedStat = stat()
        guard fstat(fileFD, &openedStat) == 0,
          (openedStat.st_mode & S_IFMT) == S_IFREG,
          openedStat.st_dev == state.rootDevice,
          openedStat.st_ino == entryStat.st_ino,
          openedStat.st_size == entryStat.st_size,
          !options.rejectHardlinks || openedStat.st_nlink == 1,
          isAcceptablePermissions(openedStat, options: options),
          isCleanMetadata(descriptor: fileFD, status: openedStat, options: options)
        else {
          throw RecoveryBundleInventoryError.unsafeEntry(relative)
        }

        let expectedSize = Int(openedStat.st_size)
        let (nextTotal, overflow) = state.totalBytes.addingReportingOverflow(expectedSize)
        guard !overflow, nextTotal <= maxTotalBytes else {
          throw RecoveryBundleInventoryError.unsafeEntry(relative)
        }
        state.totalBytes = nextTotal

        let data = try readExact(descriptor: fileFD, expectedSize: expectedSize, relative: relative)
        let digestHex = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        guard state.files[relative] == nil else {
          throw RecoveryBundleInventoryError.unsafeEntry(relative)
        }
        state.files[relative] = RecoveryBundleFileIdentity(sha256: digestHex, bytes: data.count)
        state.fileModes[relative] = UInt16(openedStat.st_mode & 0o7777)

        if relative == infoPlistRelativePath {
          state.infoPlistData = data
        } else if relative == localizedInfoPlistRelativePath {
          state.localizedStringsData = data
        }
      }
    }

    private static func isAcceptablePermissions(_ status: stat, options: WalkOptions) -> Bool {
      if let owner = options.requiredOwner, status.st_uid != owner {
        return false
      }
      // Always reject setuid, setgid, and sticky bits inside Recovery app bundles.
      if (status.st_mode & 0o7000) != 0 {
        return false
      }
      if options.rejectGroupOrWorldWritable, (status.st_mode & 0o022) != 0 {
        return false
      }
      return true
    }

    private static func isCleanMetadata(
      descriptor: Int32,
      status: stat,
      options: WalkOptions
    ) -> Bool {
      if options.rejectBSDFlags, status.st_flags != 0 {
        return false
      }
      guard options.rejectExtendedAttributesAndACLs else {
        return true
      }
      // Reject any extended ACL entries on bundle files or directories.
      // Fail closed on any acl_get_fd_np error other than ENOENT/ENOTSUP.
      errno = 0
      if let acl = acl_get_fd_np(descriptor, ACL_TYPE_EXTENDED) {
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        var entry: acl_entry_t?
        if acl_get_entry(acl, ACL_FIRST_ENTRY.rawValue, &entry) == 0 {
          return false
        }
      } else if errno != ENOENT && errno != ENOTSUP {
        return false
      }
      // Reject extended attributes (including com.apple.ResourceFork and
      // com.apple.quarantine), optionally permitting only macOS's automatic
      // com.apple.provenance tag.
      let size = flistxattr(descriptor, nil, 0, 0)
      if size < 0 {
        // ENOTSUP / EPERM on filesystems without xattrs is fine; fail closed on unexpected errors.
        return errno == ENOTSUP
      }
      if size > 0 {
        var buffer = [CChar](repeating: 0, count: size)
        let readSize = flistxattr(descriptor, &buffer, size, 0)
        guard readSize >= 0 else { return false }
        var start = 0
        while start < readSize {
          var end = start
          while end < readSize && buffer[end] != 0 { end += 1 }
          guard
            let attrName = String(
              bytes: buffer[start..<end].map { UInt8(bitPattern: $0) },
              encoding: .utf8
            )
          else {
            return false
          }
          let allowedXattr =
            (options.allowMacOSProvenanceXattr && attrName == "com.apple.provenance")
            || (options.allowMacOSQuarantineXattr && attrName == "com.apple.quarantine")
          if !allowedXattr {
            return false
          }
          start = end + 1
        }
      }
      return true
    }

    internal static func strictEntryName(from entry: dirent) -> String? {
      let length = Int(entry.d_namlen)
      return withUnsafeBytes(of: entry.d_name) { raw -> String? in
        guard length >= 0, length <= raw.count else { return nil }
        return String(bytes: raw.prefix(length), encoding: .utf8)
      }
    }

    internal static func appleDoubleCompanionName(for name: String) -> String? {
      let bytes = Array(name.utf8)
      guard bytes.count > 2, bytes[0] == 0x2E, bytes[1] == 0x5F else {
        return nil
      }
      if bytes == [0x2E, 0x5F, 0x2E, 0x2E] {
        // Never treat "._.." as an AppleDouble sidecar.
        return nil
      }
      if bytes == [0x2E, 0x5F, 0x2E] {
        return "."
      }
      return String(bytes: bytes.dropFirst(2), encoding: .utf8)
    }

    private static func isAppleDoubleSidecar(
      name: String,
      in directoryFD: Int32,
      fileStat: stat
    ) -> Bool {
      guard (fileStat.st_mode & S_IFMT) == S_IFREG,
        let companion = Self.appleDoubleCompanionName(for: name)
      else {
        return false
      }
      var companionStat = stat()
      guard fstatat(directoryFD, companion, &companionStat, AT_SYMLINK_NOFOLLOW) == 0 else {
        return false
      }
      let fd = openat(directoryFD, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
      guard fd >= 0 else { return false }
      defer { Darwin.close(fd) }
      var header = [UInt8](repeating: 0, count: appleDoubleMagic.count)
      let count = Darwin.read(fd, &header, header.count)
      return count == appleDoubleMagic.count && header == appleDoubleMagic
    }

    private static func removeAppleDoubleInDirectory(
      descriptor: Int32,
      rootDevice: dev_t
    ) throws {
      guard let dir = fdopendir(descriptor) else {
        Darwin.close(descriptor)
        return
      }
      defer { closedir(dir) }

      var names = [String]()
      while true {
        errno = 0
        guard let entryPointer = readdir(dir) else {
          if errno != 0 {
            throw RecoveryBundleInventoryError.missingOrUnsafeBundle
          }
          break
        }
        guard let name = Self.strictEntryName(from: entryPointer.pointee) else {
          continue
        }
        if name == "." || name == ".." { continue }
        names.append(name)
      }
      names.sort { $0.utf8.lexicographicallyPrecedes($1.utf8) }

      for name in names {
        var entryStat = stat()
        guard fstatat(descriptor, name, &entryStat, AT_SYMLINK_NOFOLLOW) == 0,
          entryStat.st_dev == rootDevice
        else { continue }
        let fileType = entryStat.st_mode & S_IFMT
        if fileType == S_IFDIR {
          let childFD = openat(
            descriptor,
            name,
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
          )
          if childFD >= 0 {
            try removeAppleDoubleInDirectory(descriptor: childFD, rootDevice: rootDevice)
          }
        } else if fileType == S_IFREG,
          isAppleDoubleSidecar(name: name, in: descriptor, fileStat: entryStat)
        {
          _ = unlinkat(descriptor, name, 0)
        }
      }
    }

    private static func readExact(
      descriptor: Int32,
      expectedSize: Int,
      relative: String
    ) throws -> Data {
      if expectedSize == 0 {
        var probe: UInt8 = 0
        let extra = Darwin.read(descriptor, &probe, 1)
        guard extra == 0 else {
          throw RecoveryBundleInventoryError.unsafeEntry(relative)
        }
        return Data()
      }
      var result = Data(capacity: expectedSize)
      var buffer = [UInt8](repeating: 0, count: min(65_536, expectedSize + 1))
      while true {
        let count = buffer.withUnsafeMutableBytes { raw -> Int in
          guard let base = raw.baseAddress else { return 0 }
          return Darwin.read(descriptor, base, raw.count)
        }
        if count < 0 {
          if errno == EINTR { continue }
          throw RecoveryBundleInventoryError.unsafeEntry(relative)
        }
        if count == 0 { break }
        result.append(contentsOf: buffer.prefix(count))
        guard result.count <= expectedSize else {
          throw RecoveryBundleInventoryError.unsafeEntry(relative)
        }
      }
      guard result.count == expectedSize else {
        throw RecoveryBundleInventoryError.unsafeEntry(relative)
      }
      return result
    }
  }

  /// Reason why an already-staged Recovery app on the target stub cannot skip
  /// replacement during `RecoveryAccountHandoff.updateRecoveryApp`.
  public enum RecoveryStagedBundleMismatchReason: Equatable, Sendable {
    case appMissing
    case unsafeOrCorruptBundle
    case inventoryMismatch
    case modeMismatch
    case signatureRejected
    case legacyInstallDataLayout
    case targetConfigMismatch
    case bootModeMismatch
    case templateUnsupportedBootMode
    case customBootArgumentsCeilingMismatch
  }

  /// Outcome of evaluating whether an already-staged Recovery app passes exact
  /// approved inventory, POSIX mode parity, helper-enforced signing identity,
  /// and full `InstallConfiguration` / chip-mode / compiled-ceiling checks.
  public enum RecoveryStagedBundleEvaluation: Equatable, Sendable {
    case exactMatchSkipAllowed(RecoveryBundleInventory)
    case requiresUpdate(RecoveryStagedBundleMismatchReason)
  }

  /// Evaluates whether a staged recovery app bundle on `systemURL` can
  /// safely skip a redundant second copy during `RecoveryAccountHandoff`.
  public enum RecoveryStagedBundleEvaluator {
    public static func evaluate(
      stagedAppURL: URL,
      approvedSourceAudit: RecoveryBundleAudit,
      systemURL: URL,
      target: RecoveryAccountTarget,
      signingRequirement: String,
      expectedDeviceIdentifier: String?,
      expectedChipID: UInt64?,
      expectedBootMode: RecoveryBootMode? = nil,
      walkOptions: RecoveryBundleInventory.WalkOptions = .init(),
      signatureVerifier: any BundleCodeSigningVerifying = LiveCodesignBundleVerifier(),
      protectedRead: (URL, Int) throws -> Data = RecoveryAccountInstaller.protectedRead
    ) -> RecoveryStagedBundleEvaluation {
      guard HelperCodeSigningIdentity.isAcceptedRecoveryRequirement(signingRequirement) else {
        return .requiresUpdate(.signatureRejected)
      }

      // 1. External InstallData must already exist (never skip legacy embedded layout).
      guard let installDataDir = try? RecoveryInstallData.directory(system: systemURL) else {
        return .requiresUpdate(.legacyInstallDataLayout)
      }
      let configURL = installDataDir.appendingPathComponent("install-config.json")
      guard FileManager.default.fileExists(atPath: configURL.path) else {
        return .requiresUpdate(.legacyInstallDataLayout)
      }

      // 2. Validate full InstallConfiguration, RecoveryOwner bootstrap, chip boot
      //    mode, and compiled allowCustomBootArguments ceiling.
      guard let configBytes = try? protectedRead(configURL, 65_536) else {
        return .requiresUpdate(.targetConfigMismatch)
      }
      let configuredBootMode: RecoveryBootMode
      switch validateTargetConfig(
        configBytes,
        target: target,
        expectedDeviceIdentifier: expectedDeviceIdentifier,
        expectedChipID: expectedChipID,
        expectedBootMode: expectedBootMode
      ) {
      case .valid(let mode):
        configuredBootMode = mode
      case .mismatch:
        return .requiresUpdate(.targetConfigMismatch)
      case .bootModeMismatch:
        return .requiresUpdate(.bootModeMismatch)
      case .customBootArgumentsCeilingMismatch:
        return .requiresUpdate(.customBootArgumentsCeilingMismatch)
      }
      guard approvedSourceAudit.supportedBootModes.contains(configuredBootMode) else {
        return .requiresUpdate(.templateUnsupportedBootMode)
      }

      // 3. Staged bundle must exist as a non-symlink directory.
      var stagedStat = stat()
      guard lstat(stagedAppURL.path, &stagedStat) == 0 else {
        return .requiresUpdate(.appMissing)
      }
      guard (stagedStat.st_mode & S_IFMT) == S_IFDIR else {
        return .requiresUpdate(.unsafeOrCorruptBundle)
      }

      // 4. Exact inventory + POSIX mode + ACL/xattr/nlink/st_dev audit (NEVER version strings!).
      let observedAudit: RecoveryBundleAudit
      do {
        observedAudit = try RecoveryBundleInventory.computeAudit(
          for: stagedAppURL,
          options: walkOptions
        )
      } catch {
        return .requiresUpdate(.unsafeOrCorruptBundle)
      }
      guard observedAudit.inventory == approvedSourceAudit.inventory else {
        return .requiresUpdate(.inventoryMismatch)
      }
      guard observedAudit.fileModes == approvedSourceAudit.fileModes,
        observedAudit.directoryModes == approvedSourceAudit.directoryModes
      else {
        return .requiresUpdate(.modeMismatch)
      }

      // 5. Helper-enforced code-signing identity verification.
      do {
        try signatureVerifier.verifyBundle(at: stagedAppURL, requirement: signingRequirement)
      } catch {
        return .requiresUpdate(.signatureRejected)
      }

      return .exactMatchSkipAllowed(observedAudit.inventory)
    }

    private enum TargetConfigCheckResult {
      case valid(RecoveryBootMode)
      case mismatch
      case bootModeMismatch
      case customBootArgumentsCeilingMismatch
    }

    /// Strict parity with `Recovery/Sources/InstallConfiguration.swift:25-57`
    /// and `Recovery/Sources/RecoveryOwner.swift:14-24`, plus chip boot-mode
    /// and `CompiledHardwareCapabilityCeiling` verification.
    private static func validateTargetConfig(
      _ data: Data,
      target: RecoveryAccountTarget,
      expectedDeviceIdentifier: String?,
      expectedChipID: UInt64?,
      expectedBootMode: RecoveryBootMode?
    ) -> TargetConfigCheckResult {
      let requiredKeys: Set<String> = [
        "schema", "volumeName", "systemUUID", "groupUUID", "prebootUUID", "espUUID",
        "bootMode", "stage2Path", "bootstrap",
      ]
      guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        Set(object.keys).subtracting(["allowCustomBootArguments"]) == requiredKeys,
        let schemaNumber = object["schema"] as? NSNumber,
        CFGetTypeID(schemaNumber as CFTypeRef) != CFBooleanGetTypeID(),
        !CFNumberIsFloatType(schemaNumber),
        schemaNumber.intValue == 2,
        let volumeName = object["volumeName"] as? String,
        !volumeName.isEmpty, volumeName.count <= 80, !volumeName.contains("/"),
        volumeName.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }),
        volumeName == target.volumeName,
        let systemUUID = object["systemUUID"] as? String,
        NativeRawPartitionWriter.canonicalUUID(systemUUID, uppercase: true) == systemUUID,
        systemUUID == target.systemUUID,
        let groupUUID = object["groupUUID"] as? String,
        NativeRawPartitionWriter.canonicalUUID(groupUUID, uppercase: true) == groupUUID,
        groupUUID == target.groupUUID,
        let prebootUUID = object["prebootUUID"] as? String,
        NativeRawPartitionWriter.canonicalUUID(prebootUUID, uppercase: true) == prebootUUID,
        prebootUUID == target.prebootUUID,
        let espUUID = object["espUUID"] as? String,
        NativeRawPartitionWriter.canonicalUUID(espUUID, uppercase: true) == espUUID,
        let bootModeRaw = object["bootMode"] as? String,
        let bootMode = RecoveryBootMode(rawValue: bootModeRaw),
        let stage2Path = object["stage2Path"] as? String,
        stage2Path == bootMode.stage2ESPPath
      else {
        return .mismatch
      }

      // Validate full RecoveryOwner bootstrap record if non-null.
      if !(object["bootstrap"] is NSNull) {
        guard let bootstrap = object["bootstrap"] as? [String: Any],
          Set(bootstrap.keys) == ["mode", "sourceSystemUUID", "sourceGroupUUID", "ownerUUIDs"],
          bootstrap["mode"] as? String == "source-volume-owner",
          let sourceSystem = bootstrap["sourceSystemUUID"] as? String,
          NativeRawPartitionWriter.canonicalUUID(sourceSystem, uppercase: true) == sourceSystem,
          sourceSystem != systemUUID,
          let sourceGroup = bootstrap["sourceGroupUUID"] as? String,
          NativeRawPartitionWriter.canonicalUUID(sourceGroup, uppercase: true) == sourceGroup,
          sourceGroup != groupUUID,
          let owners = bootstrap["ownerUUIDs"] as? [String],
          !owners.isEmpty, owners.count <= 32,
          Set(owners).count == owners.count,
          owners.allSatisfy({ NativeRawPartitionWriter.canonicalUUID($0, uppercase: true) == $0 })
        else {
          return .mismatch
        }
      }

      // Validate expected chip / boot mode compatibility.
      if let expectedBootMode {
        guard bootMode == expectedBootMode else {
          return .bootModeMismatch
        }
      } else if let chipID = expectedChipID {
        guard
          bootMode.isCompatible(
            withChipID: chipID,
            deviceIdentifier: expectedDeviceIdentifier
          )
        else { return .bootModeMismatch }
      } else {
        // Without a verified chip ID or explicit boot mode, fail closed on skip.
        return .bootModeMismatch
      }

      let observedCustomBootArgs: Bool
      if let rawCustom = object["allowCustomBootArguments"] {
        guard let flag = rawCustom as? NSNumber,
          CFGetTypeID(flag as CFTypeRef) == CFBooleanGetTypeID()
        else {
          return .customBootArgumentsCeilingMismatch
        }
        observedCustomBootArgs = flag.boolValue
      } else {
        observedCustomBootArgs = false
      }

      if let deviceIdentifier = expectedDeviceIdentifier {
        let allowed = CompiledHardwareCapabilityCeiling.allowsCustomBootArguments(
          for: deviceIdentifier
        )
        guard observedCustomBootArgs == allowed else {
          return .customBootArgumentsCeilingMismatch
        }
      } else if observedCustomBootArgs {
        return .customBootArgumentsCeilingMismatch
      }

      return .valid(bootMode)
    }
  }

  /// Deterministic JSON encoder matching Python's `json.dumps(value, sort_keys=True)`
  /// (`separators=(", ", ": ")`, `ensure_ascii=True`, Unicode scalar key sorting)
  /// so cross-implementation SHA-256 identity hashes match `omarchy_recovery.py`
  /// byte for byte.
  enum PythonSortedJSONEncoder {
    static func encode(_ value: Any) throws -> Data {
      var output = ""
      try appendJSON(value, to: &output)
      return Data(output.utf8)
    }

    /// Strict decoded JSON value equality (distinguishing JSON booleans from
    /// integers, unlike Foundation's `NSNumber` bridging).
    static func jsonValuesEqual(_ lhs: Data, _ rhs: Data) -> Bool {
      guard let left = try? JSONSerialization.jsonObject(with: lhs, options: [.fragmentsAllowed]),
        let right = try? JSONSerialization.jsonObject(with: rhs, options: [.fragmentsAllowed]),
        let leftCanonical = try? encode(left),
        let rightCanonical = try? encode(right)
      else {
        return false
      }
      return leftCanonical == rightCanonical
    }

    private static func appendJSON(_ value: Any, to output: inout String) throws {
      if value is NSNull {
        output.append("null")
      } else if let str = value as? String {
        appendEscapedASCIIString(str, to: &output)
      } else if let number = value as? NSNumber {
        if CFGetTypeID(number as CFTypeRef) == CFBooleanGetTypeID() {
          output.append(number.boolValue ? "true" : "false")
        } else if !CFNumberIsFloatType(number) {
          output.append(String(number.int64Value))
        } else {
          let doubleVal = number.doubleValue
          guard doubleVal.isFinite else {
            throw RecoveryBundleInventoryError.invalidManifest
          }
          output.append(String(doubleVal))
        }
      } else if let array = value as? [Any] {
        output.append("[")
        for (index, element) in array.enumerated() {
          if index > 0 { output.append(", ") }
          try appendJSON(element, to: &output)
        }
        output.append("]")
      } else if let dict = value as? [String: Any] {
        output.append("{")
        let sortedKeys = dict.keys.sorted {
          $0.unicodeScalars.lexicographicallyPrecedes($1.unicodeScalars)
        }
        for (index, key) in sortedKeys.enumerated() {
          if index > 0 { output.append(", ") }
          appendEscapedASCIIString(key, to: &output)
          output.append(": ")
          try appendJSON(dict[key]!, to: &output)
        }
        output.append("}")
      } else {
        throw RecoveryBundleInventoryError.invalidManifest
      }
    }

    private static func appendEscapedASCIIString(_ string: String, to output: inout String) {
      output.append("\"")
      for scalar in string.unicodeScalars {
        switch scalar.value {
        case 0x22: output.append("\\\"")
        case 0x5C: output.append("\\\\")
        case 0x08: output.append("\\b")
        case 0x0C: output.append("\\f")
        case 0x0A: output.append("\\n")
        case 0x0D: output.append("\\r")
        case 0x09: output.append("\\t")
        case 0x00..<0x20:
          output.append(String(format: "\\u%04x", scalar.value))
        case 0x20..<0x7F:
          output.unicodeScalars.append(scalar)
        case 0x7F...0xFFFF:
          output.append(String(format: "\\u%04x", scalar.value))
        default:
          let adjusted = scalar.value - 0x1_0000
          let high = 0xD800 + (adjusted >> 10)
          let low = 0xDC00 + (adjusted & 0x3FF)
          output.append(String(format: "\\u%04x\\u%04x", high, low))
        }
      }
      output.append("\"")
    }
  }
#endif
