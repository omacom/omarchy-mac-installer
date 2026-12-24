import Darwin
import Foundation

/// Installation-specific inputs live beside the immutable signed Recovery app.
public enum RecoveryInstallData {
  public static let relativePath = "Aurora/Recovery/InstallData"

  public static func directory(system: URL) throws -> URL {
    var path = system
    for name in relativePath.split(separator: "/") {
      path.appendPathComponent(String(name), isDirectory: true)
      var info = stat()
      if lstat(path.path, &info) == 0 {
        guard info.st_mode & S_IFMT == S_IFDIR else {
          throw AccountSetupFailure("The Recovery installation data path is unsuitable.")
        }
      } else if errno != ENOENT {
        throw AccountSetupFailure("The Recovery installation data path could not be read.")
      }
    }
    return path
  }

  public static func configuration(system: URL, appName: String) throws -> URL {
    let external = try directory(system: system)
    if FileManager.default.fileExists(atPath: external.path) {
      return external.appendingPathComponent("install-config.json")
    }
    // Read old embedded data only to discover/migrate a prior installation.
    return system.appendingPathComponent(appName + "/Contents/Resources/install-config.json")
  }

  @discardableResult public static func migrateLegacy(
    system: URL, appName: String, target: RecoveryAccountTarget,
    read: (URL, Int) throws -> Data = RecoveryAccountInstaller.protectedRead
  ) throws -> URL {
    let fm = FileManager.default
    let destination = try directory(system: system)
    if fm.fileExists(atPath: destination.path) {
      _ = try verifiedBaseline(resources: destination, target: target, read: read)
      return destination
    }
    let resources = system.appendingPathComponent(appName + "/Contents/Resources")
    var legacy = system
    for name in [appName, "Contents", "Resources"] {
      legacy.appendPathComponent(name)
      try requireDirectory(legacy)
    }
    let (config, manifest, verified) = try verifiedBaseline(
      resources: resources, target: target, read: read)
    let parent = destination.deletingLastPathComponent()
    try fm.createDirectory(
      at: parent, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    _ = try directory(system: system)
    let temporary = parent.appendingPathComponent(".install-data-" + UUID().uuidString)
    try fm.createDirectory(
      at: temporary, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: temporary) }
    try RecoveryFileTransaction.write(
      config, to: temporary.appendingPathComponent("install-config.json"))
    for (name, bytes) in verified {
      let output = temporary.appendingPathComponent("AuraPayloads/" + name)
      try fm.createDirectory(
        at: output.deletingLastPathComponent(), withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700])
      try RecoveryFileTransaction.write(bytes, to: output)
    }
    try RecoveryFileTransaction.write(
      manifest, to: temporary.appendingPathComponent("AuraPayloads/manifest.json"))
    try RecoveryFileTransaction.flushTree(temporary)
    try fm.moveItem(at: temporary, to: destination)
    try RecoveryFileTransaction.flushDirectory(parent)
    return destination
  }

  public static func payloadDirectory(system: URL) throws -> URL {
    let path = try directory(system: system).appendingPathComponent("AuraPayloads")
    try requireDirectory(path)
    return path
  }

  private static func requireDirectory(_ path: URL) throws {
    var info = stat()
    guard lstat(path.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR else {
      throw AccountSetupFailure("The Recovery payload directory is unsuitable.")
    }
  }

  private static func verifiedBaseline(
    resources: URL, target: RecoveryAccountTarget, read: (URL, Int) throws -> Data
  ) throws -> (Data, Data, [String: Data]) {
    let config = try read(resources.appendingPathComponent("install-config.json"), 65536)
    try validateTarget(config, target)
    let stage1 = try stage1Payload(config)
    let payloads = resources.appendingPathComponent("AuraPayloads")
    try requireDirectory(payloads)
    let manifest = try read(payloads.appendingPathComponent("manifest.json"), 1 << 20)
    guard let value = try JSONSerialization.jsonObject(with: manifest) as? [String: Any],
      value["schema"] as? Int == 2,
      let files = value["files"] as? [String: [String: Any]]
    else { throw AccountSetupFailure("The old Recovery payload manifest is invalid.") }
    let required: Set<String> = [
      stage1, "raw/boot.bin", "vendorfw/firmware.tar",
      "vendorfw/firmware.cpio", "vendorfw/manifest.txt",
    ]
    let allowed = required.union(["vendorfw/u-boot/asmedia/asm2214a-apple.bin"])
    guard required.isSubset(of: files.keys), Set(files.keys).isSubset(of: allowed) else {
      throw AccountSetupFailure("The old Recovery payload inventory is invalid.")
    }
    var verified: [String: Data] = [:]
    for (name, entry) in files {
      var path = payloads
      for component in name.split(separator: "/") {
        path.appendPathComponent(String(component))
        var info = stat()
        guard lstat(path.path, &info) == 0, info.st_mode & S_IFMT != S_IFLNK else {
          throw AccountSetupFailure("The old Recovery payload path is unsuitable.")
        }
      }
      let bytes = try read(path, name.hasSuffix(".txt") ? 1 << 20 : 256 << 20)
      let hash = RecoveryDigest.sha256(bytes)
      guard entry["bytes"] as? Int == bytes.count, entry["sha256"] as? String == hash else {
        throw AccountSetupFailure("The old Recovery payload changed before migration.")
      }
      verified[name] = bytes
    }
    return (config, manifest, verified)
  }

  /// The Stage 1 payload an installation of this boot mode keeps
  /// (AuraBootMode.stage1Path; omarchy_recovery.py BOOT_MODES): the raw image
  /// on M1 to M3 and a Neo installed raw, aura's Mach-O boot object on an
  /// execute-window chip (M4, A18 Pro and later). An installation recorded
  /// before boot modes is raw.
  static func stage1Payload(_ config: Data) throws -> String {
    guard let object = try JSONSerialization.jsonObject(with: config) as? [String: Any] else {
      throw AccountSetupFailure("The Recovery data belongs to another installation.")
    }
    guard let value = object["bootMode"] else { return "raw/aura-raw.bin" }
    switch value as? String {
    case "raw"?: return "raw/aura-raw.bin"
    case "macho"?, "macho-standard"?: return "macho/aura-boot.macho"
    default: throw AccountSetupFailure("The old Recovery payload manifest is invalid.")
    }
  }

  private static func validateTarget(_ config: Data, _ target: RecoveryAccountTarget) throws {
    guard let object = try JSONSerialization.jsonObject(with: config) as? [String: Any],
      object["schema"] as? Int == 2,
      object["systemUUID"] as? String == target.systemUUID,
      object["groupUUID"] as? String == target.groupUUID,
      object["prebootUUID"] as? String == target.prebootUUID
    else { throw AccountSetupFailure("The Recovery data belongs to another installation.") }
  }

  public static func appInventory(at appURL: URL) throws -> RecoveryAppInventory {
    let (rootFD, _) = try openPinnedDirectory(
      at: appURL, missingMessage: "native Recovery app template is missing")
    defer { close(rootFD) }
    return try appInventory(dirFD: rootFD)
  }

  private static func openPinnedDirectory(
    at directoryURL: URL,
    missingMessage: String
  ) throws -> (fd: Int32, info: stat) {
    let rootPath = stripTrailingSlashes(directoryURL.path)
    var rootLstat = stat()
    guard lstat(rootPath, &rootLstat) == 0, (rootLstat.st_mode & S_IFMT) == S_IFDIR else {
      throw AccountSetupFailure(missingMessage)
    }
    let rootFD = open(rootPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    guard rootFD >= 0 else {
      throw AccountSetupFailure(missingMessage)
    }
    var rootFstat = stat()
    guard fstat(rootFD, &rootFstat) == 0,
      (rootFstat.st_mode & S_IFMT) == S_IFDIR,
      rootFstat.st_dev == rootLstat.st_dev,
      rootFstat.st_ino == rootLstat.st_ino
    else {
      close(rootFD)
      throw AccountSetupFailure("native Recovery app template changed while inspecting")
    }
    return (rootFD, rootFstat)
  }

  private static func appInventory(dirFD: Int32) throws -> RecoveryAppInventory {
    var records: [RecoveryAppInventoryRecord] = []
    try walkAppInventory(dirFD: dirFD, relativePrefix: "", records: &records)
    records.sort { $0.path.unicodeScalars.lexicographicallyPrecedes($1.path.unicodeScalars) }
    return RecoveryAppInventory(schema: 1, buildMode: "recovery", orderedFiles: records)
  }

  public static func encodeAppInventoryJSON(_ inventory: RecoveryAppInventory) -> Data {
    var lines: [String] = []
    lines.append("{")
    lines.append("  \"buildMode\": \(jsonEscapeASCII(inventory.buildMode)),")
    let sortedRecords = inventory.orderedFiles.sorted {
      $0.path.unicodeScalars.lexicographicallyPrecedes($1.path.unicodeScalars)
    }
    if sortedRecords.isEmpty {
      lines.append("  \"files\": {},")
    } else {
      lines.append("  \"files\": {")
      for (index, record) in sortedRecords.enumerated() {
        let suffix = index + 1 == sortedRecords.count ? "" : ","
        lines.append("    \(jsonEscapeASCII(record.path)): {")
        lines.append("      \"bytes\": \(record.bytes),")
        lines.append("      \"sha256\": \(jsonEscapeASCII(record.sha256))")
        lines.append("    }\(suffix)")
      }
      lines.append("  },")
    }
    lines.append("  \"schema\": \(inventory.schema)")
    lines.append("}")
    return Data((lines.joined(separator: "\n") + "\n").utf8)
  }

  public static func appInventoryJSON(at appURL: URL) throws -> Data {
    encodeAppInventoryJSON(try appInventory(at: appURL))
  }

  public static func writeAppInventory(appURL: URL, outputURL: URL) throws {
    guard !outputURL.hasDirectoryPath else {
      throw AccountSetupFailure("Recovery inventory output path must name a regular file")
    }
    let rawOutputPath = outputURL.path
    guard !rawOutputPath.isEmpty, !rawOutputPath.hasSuffix("/") else {
      throw AccountSetupFailure("Recovery inventory output path must name a regular file")
    }
    guard let slashIndex = rawOutputPath.lastIndex(of: "/") else {
      throw AccountSetupFailure("Recovery inventory output path must be absolute")
    }
    let parentPath =
      slashIndex == rawOutputPath.startIndex ? "/" : String(rawOutputPath[..<slashIndex])
    let leafName = String(rawOutputPath[rawOutputPath.index(after: slashIndex)...])
    guard !leafName.isEmpty,
      leafName != ".",
      leafName != "..",
      !leafName.contains("/"),
      !leafName.utf8.contains(0)
    else {
      throw AccountSetupFailure("Recovery inventory output filename is invalid")
    }
    let leafBytes = Array(leafName.utf8)

    let (appFD, appStat) = try openPinnedDirectory(
      at: appURL, missingMessage: "native Recovery app template is missing")
    defer { close(appFD) }

    let (parentFD, parentStat) = try openPinnedDirectory(
      at: URL(fileURLWithPath: parentPath),
      missingMessage: "Recovery inventory output directory is missing or unsuitable")
    defer { close(parentFD) }

    try rejectOutputInsideApp(
      parentFD: parentFD, parentStat: parentStat, leafBytes: leafBytes, appStat: appStat)

    let encoded = encodeAppInventoryJSON(try appInventory(dirFD: appFD))
    try writeRegularFileAtomically(
      encoded, inDirectoryFD: parentFD, leafBytes: leafBytes, appStat: appStat)
  }

  private static func rejectOutputInsideApp(
    parentFD: Int32,
    parentStat: stat,
    leafBytes: [UInt8],
    appStat: stat
  ) throws {
    var curFD = dup(parentFD)
    guard curFD >= 0 else {
      throw AccountSetupFailure("Recovery inventory output directory cannot be verified")
    }
    defer {
      if curFD >= 0 { close(curFD) }
    }
    var curStat = parentStat
    var reachedRoot = false
    for _ in 0..<512 {
      if curStat.st_dev == appStat.st_dev && curStat.st_ino == appStat.st_ino {
        throw AccountSetupFailure(
          "Recovery inventory output path must not be inside the app bundle")
      }
      let upFD = openAt(
        dirFD: curFD,
        nameBytes: [0x2E, 0x2E],
        flags: O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
      guard upFD >= 0 else {
        throw AccountSetupFailure("Recovery inventory output directory ancestry cannot be verified")
      }
      var upStat = stat()
      guard fstat(upFD, &upStat) == 0, (upStat.st_mode & S_IFMT) == S_IFDIR else {
        close(upFD)
        throw AccountSetupFailure("Recovery inventory output directory ancestry cannot be verified")
      }
      if upStat.st_dev == curStat.st_dev && upStat.st_ino == curStat.st_ino {
        close(upFD)
        reachedRoot = true
        break
      }
      close(curFD)
      curFD = upFD
      curStat = upStat
    }
    guard reachedRoot else {
      throw AccountSetupFailure("Recovery inventory output directory ancestry exceeded depth limit")
    }

    var existingInfo = stat()
    if fstatAt(dirFD: parentFD, nameBytes: leafBytes, info: &existingInfo) == 0 {
      if existingInfo.st_dev == appStat.st_dev && existingInfo.st_ino == appStat.st_ino {
        throw AccountSetupFailure("Recovery inventory output path must not equal the app bundle")
      }
      guard (existingInfo.st_mode & S_IFMT) == S_IFREG else {
        throw AccountSetupFailure("refusing to write Recovery inventory to a non-regular entry")
      }
    } else if errno != ENOENT {
      throw AccountSetupFailure("Recovery inventory output path cannot be inspected")
    }
  }

  private static func writeRegularFileAtomically(
    _ data: Data,
    inDirectoryFD parentFD: Int32,
    leafBytes: [UInt8],
    appStat: stat
  ) throws {
    let tempName = ".omarchy-inventory-\(UUID().uuidString).tmp"
    let tempBytes = Array(tempName.utf8)
    var tmpFD = openAtCreate(
      dirFD: parentFD,
      nameBytes: tempBytes,
      flags: O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
      mode: 0o644)
    guard tmpFD >= 0 else {
      throw AccountSetupFailure("cannot create temporary Recovery inventory file")
    }
    var published = false
    defer {
      if tmpFD >= 0 {
        close(tmpFD)
      }
      if !published {
        _ = unlinkAt(dirFD: parentFD, nameBytes: tempBytes)
      }
    }

    try writeAll(data, toFD: tmpFD)
    guard fchmod(tmpFD, 0o644) == 0 else {
      throw AccountSetupFailure("cannot set permissions on Recovery inventory file")
    }
    guard fsync(tmpFD) == 0 else {
      throw AccountSetupFailure("cannot flush temporary Recovery inventory file")
    }
    guard close(tmpFD) == 0 else {
      tmpFD = -1
      throw AccountSetupFailure("cannot close temporary Recovery inventory file")
    }
    tmpFD = -1

    var targetInfo = stat()
    if fstatAt(dirFD: parentFD, nameBytes: leafBytes, info: &targetInfo) == 0 {
      if targetInfo.st_dev == appStat.st_dev && targetInfo.st_ino == appStat.st_ino {
        throw AccountSetupFailure("Recovery inventory output path must not equal the app bundle")
      }
      guard (targetInfo.st_mode & S_IFMT) == S_IFREG else {
        throw AccountSetupFailure("refusing to overwrite a non-regular Recovery inventory entry")
      }
    } else if errno != ENOENT {
      throw AccountSetupFailure("Recovery inventory output path cannot be inspected before publish")
    }

    guard
      renameAt(fromDirFD: parentFD, fromBytes: tempBytes, toDirFD: parentFD, toBytes: leafBytes)
        == 0
    else {
      throw AccountSetupFailure("cannot publish Recovery inventory file atomically")
    }
    published = true
    guard fsync(parentFD) == 0 else {
      throw AccountSetupFailure("cannot flush Recovery inventory output directory")
    }

    var finalInfo = stat()
    guard fstatAt(dirFD: parentFD, nameBytes: leafBytes, info: &finalInfo) == 0,
      (finalInfo.st_mode & S_IFMT) == S_IFREG
    else {
      throw AccountSetupFailure("published Recovery inventory file is not a regular file")
    }
    let verified = try readRegularFile(
      dirFD: parentFD, nameBytes: leafBytes, expectedStat: finalInfo)
    guard verified == data else {
      throw AccountSetupFailure("published Recovery inventory file did not verify")
    }
  }

  private static func writeAll(_ data: Data, toFD fd: Int32) throws {
    if data.isEmpty { return }
    try data.withUnsafeBytes { rawBuffer in
      guard let base = rawBuffer.baseAddress else { return }
      var written = 0
      while written < rawBuffer.count {
        let n = write(fd, base.advanced(by: written), rawBuffer.count - written)
        if n < 0 {
          if errno == EINTR { continue }
          throw AccountSetupFailure("failed writing Recovery inventory data")
        }
        if n == 0 {
          throw AccountSetupFailure("short write while writing Recovery inventory data")
        }
        written += n
      }
    }
  }

  private static let appleDoubleMagic: [UInt8] = [0x00, 0x05, 0x16, 0x07]

  private static func stripTrailingSlashes(_ path: String) -> String {
    var trimmed = path
    while trimmed.count > 1 && trimmed.hasSuffix("/") {
      trimmed.removeLast()
    }
    return trimmed
  }

  static func decodeStrictUTF8(_ bytes: [UInt8]) throws -> String {
    var decoder = UTF8()
    var iterator = bytes.makeIterator()
    var scalars = String.UnicodeScalarView()
    scalars.reserveCapacity(bytes.count)
    while true {
      switch decoder.decode(&iterator) {
      case .scalarValue(let scalar):
        scalars.append(scalar)
      case .emptyInput:
        return String(scalars)
      case .error:
        throw AccountSetupFailure("native Recovery app contains a non-UTF-8 entry")
      }
    }
  }

  private static func walkAppInventory(
    dirFD: Int32,
    relativePrefix: String,
    records: inout [RecoveryAppInventoryRecord]
  ) throws {
    let scanFD = dup(dirFD)
    guard scanFD >= 0 else {
      throw AccountSetupFailure("native Recovery app template is incomplete")
    }
    guard let directory = fdopendir(scanFD) else {
      close(scanFD)
      throw AccountSetupFailure("native Recovery app template is incomplete")
    }
    defer { closedir(directory) }

    var entries: [(rawBytes: [UInt8], name: String)] = []
    while true {
      errno = 0
      guard let entry = readdir(directory) else {
        if errno != 0 {
          throw AccountSetupFailure("native Recovery app template is incomplete")
        }
        break
      }
      let maxNameBytes = MemoryLayout.size(ofValue: entry.pointee.d_name)
      let declaredLength = Int(entry.pointee.d_namlen)
      guard declaredLength > 0, declaredLength <= maxNameBytes else {
        throw AccountSetupFailure("native Recovery app contains an invalid directory entry name")
      }
      let rawBytes: [UInt8] = withUnsafePointer(to: entry.pointee.d_name) { pointer in
        pointer.withMemoryRebound(to: UInt8.self, capacity: maxNameBytes) { bytes in
          Array(UnsafeBufferPointer(start: bytes, count: declaredLength))
        }
      }
      guard !rawBytes.contains(0) else {
        throw AccountSetupFailure("native Recovery app contains a NUL byte in entry name")
      }
      if rawBytes == [0x2E] || rawBytes == [0x2E, 0x2E] {
        continue
      }
      let name = try decodeStrictUTF8(rawBytes)
      entries.append((rawBytes: rawBytes, name: name))
    }

    entries.sort { $0.name.unicodeScalars.lexicographicallyPrecedes($1.name.unicodeScalars) }

    for item in entries {
      let relativePath = relativePrefix.isEmpty ? item.name : relativePrefix + "/" + item.name
      var info = stat()
      guard fstatAt(dirFD: dirFD, nameBytes: item.rawBytes, info: &info) == 0 else {
        throw AccountSetupFailure("native Recovery app template is incomplete")
      }
      switch info.st_mode & S_IFMT {
      case S_IFDIR:
        let childFD = openAt(
          dirFD: dirFD,
          nameBytes: item.rawBytes,
          flags: O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard childFD >= 0 else {
          throw AccountSetupFailure("native Recovery app template is incomplete")
        }
        defer { close(childFD) }
        var openedInfo = stat()
        guard fstat(childFD, &openedInfo) == 0,
          (openedInfo.st_mode & S_IFMT) == S_IFDIR,
          openedInfo.st_dev == info.st_dev,
          openedInfo.st_ino == info.st_ino
        else {
          throw AccountSetupFailure("native Recovery app contains a non-regular entry")
        }
        try walkAppInventory(dirFD: childFD, relativePrefix: relativePath, records: &records)
      case S_IFREG:
        if isAppleDoubleSidecar(dirFD: dirFD, nameBytes: item.rawBytes, expectedStat: info) {
          continue
        }
        let bytes = try readRegularFile(dirFD: dirFD, nameBytes: item.rawBytes, expectedStat: info)
        records.append(
          RecoveryAppInventoryRecord(
            path: relativePath, bytes: bytes.count, sha256: RecoveryDigest.sha256(bytes)))
      default:
        throw AccountSetupFailure("native Recovery app contains a non-regular entry")
      }
    }
  }

  private static func openAt(dirFD: Int32, nameBytes: [UInt8], flags: Int32) -> Int32 {
    var cName = nameBytes
    cName.append(0)
    return cName.withUnsafeBufferPointer { ptr in
      ptr.baseAddress!.withMemoryRebound(to: CChar.self, capacity: cName.count) { cStr in
        openat(dirFD, cStr, flags)
      }
    }
  }

  private static func openAtCreate(
    dirFD: Int32,
    nameBytes: [UInt8],
    flags: Int32,
    mode: mode_t
  ) -> Int32 {
    var cName = nameBytes
    cName.append(0)
    return cName.withUnsafeBufferPointer { ptr in
      ptr.baseAddress!.withMemoryRebound(to: CChar.self, capacity: cName.count) { cStr in
        openat(dirFD, cStr, flags, mode)
      }
    }
  }

  private static func unlinkAt(dirFD: Int32, nameBytes: [UInt8]) -> Int32 {
    var cName = nameBytes
    cName.append(0)
    return cName.withUnsafeBufferPointer { ptr in
      ptr.baseAddress!.withMemoryRebound(to: CChar.self, capacity: cName.count) { cStr in
        unlinkat(dirFD, cStr, 0)
      }
    }
  }

  private static func renameAt(
    fromDirFD: Int32,
    fromBytes: [UInt8],
    toDirFD: Int32,
    toBytes: [UInt8]
  ) -> Int32 {
    var fromName = fromBytes
    fromName.append(0)
    var toName = toBytes
    toName.append(0)
    return fromName.withUnsafeBufferPointer { fromPtr in
      fromPtr.baseAddress!.withMemoryRebound(to: CChar.self, capacity: fromName.count) { fromCStr in
        toName.withUnsafeBufferPointer { toPtr in
          toPtr.baseAddress!.withMemoryRebound(to: CChar.self, capacity: toName.count) { toCStr in
            renameat(fromDirFD, fromCStr, toDirFD, toCStr)
          }
        }
      }
    }
  }

  private static func fstatAt(dirFD: Int32, nameBytes: [UInt8], info: inout stat) -> Int32 {
    var cName = nameBytes
    cName.append(0)
    return cName.withUnsafeBufferPointer { ptr in
      ptr.baseAddress!.withMemoryRebound(to: CChar.self, capacity: cName.count) { cStr in
        fstatat(dirFD, cStr, &info, AT_SYMLINK_NOFOLLOW)
      }
    }
  }

  private static func isAppleDoubleSidecar(
    dirFD: Int32,
    nameBytes: [UInt8],
    expectedStat: stat
  ) -> Bool {
    guard nameBytes.count > 2, nameBytes[0] == 0x2E, nameBytes[1] == 0x5F else { return false }
    let companionBytes: [UInt8]
    if nameBytes == [0x2E, 0x5F, 0x2E] {
      // "._." holds attributes of its containing directory.
      companionBytes = [0x2E]
    } else if nameBytes == [0x2E, 0x5F, 0x2E, 0x2E] {
      return false
    } else {
      companionBytes = Array(nameBytes.dropFirst(2))
    }
    var companionInfo = stat()
    guard fstatAt(dirFD: dirFD, nameBytes: companionBytes, info: &companionInfo) == 0 else {
      return false
    }
    let fd = openAt(
      dirFD: dirFD,
      nameBytes: nameBytes,
      flags: O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    guard fd >= 0 else { return false }
    defer { close(fd) }
    var fileInfo = stat()
    guard fstat(fd, &fileInfo) == 0,
      (fileInfo.st_mode & S_IFMT) == S_IFREG,
      fileInfo.st_dev == expectedStat.st_dev,
      fileInfo.st_ino == expectedStat.st_ino
    else { return false }
    var header = [UInt8](repeating: 0, count: appleDoubleMagic.count)
    let expectedCount = header.count
    var totalRead = 0
    while totalRead < expectedCount {
      let n = header.withUnsafeMutableBytes { buffer in
        read(fd, buffer.baseAddress!.advanced(by: totalRead), buffer.count - totalRead)
      }
      if n < 0 {
        if errno == EINTR { continue }
        return false
      }
      if n == 0 { return false }
      totalRead += n
    }
    return header == appleDoubleMagic
  }

  private static func readRegularFile(
    dirFD: Int32,
    nameBytes: [UInt8],
    expectedStat: stat
  ) throws -> Data {
    let fd = openAt(
      dirFD: dirFD,
      nameBytes: nameBytes,
      flags: O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    guard fd >= 0 else {
      throw AccountSetupFailure("native Recovery app template is incomplete")
    }
    defer { close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0,
      (info.st_mode & S_IFMT) == S_IFREG,
      info.st_dev == expectedStat.st_dev,
      info.st_ino == expectedStat.st_ino
    else {
      throw AccountSetupFailure("native Recovery app contains a non-regular entry")
    }
    var data = Data()
    if info.st_size > 0 && info.st_size <= 256 << 20 {
      data.reserveCapacity(Int(info.st_size))
    }
    var buffer = [UInt8](repeating: 0, count: 65536)
    while true {
      let count = buffer.withUnsafeMutableBytes { raw in
        read(fd, raw.baseAddress!, raw.count)
      }
      if count < 0 {
        if errno == EINTR { continue }
        throw AccountSetupFailure("native Recovery app template is incomplete")
      }
      if count == 0 { break }
      data.append(contentsOf: buffer[0..<count])
    }
    return data
  }

  private static func hex4(_ value: UInt32) -> String {
    let digits: [Character] = [
      "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f",
    ]
    return String([
      digits[Int((value >> 12) & 0xF)],
      digits[Int((value >> 8) & 0xF)],
      digits[Int((value >> 4) & 0xF)],
      digits[Int(value & 0xF)],
    ])
  }

  private static func jsonEscapeASCII(_ value: String) -> String {
    var result = "\""
    for scalar in value.unicodeScalars {
      let v = scalar.value
      switch v {
      case 0x22:
        result += "\\\""
      case 0x5C:
        result += "\\\\"
      case 0x08:
        result += "\\b"
      case 0x0C:
        result += "\\f"
      case 0x0A:
        result += "\\n"
      case 0x0D:
        result += "\\r"
      case 0x09:
        result += "\\t"
      case 0x20...0x7E:
        result.unicodeScalars.append(scalar)
      case 0x00...0x1F, 0x7F...0xFFFF:
        result += "\\u" + hex4(v)
      default:
        let adjusted = v - 0x10000
        let high = 0xD800 + (adjusted >> 10)
        let low = 0xDC00 + (adjusted & 0x3FF)
        result += "\\u" + hex4(high) + "\\u" + hex4(low)
      }
    }
    result += "\""
    return result
  }
}

public struct RecoveryAppInventoryEntry: Equatable, Sendable {
  public let bytes: Int
  public let sha256: String

  public init(bytes: Int, sha256: String) {
    self.bytes = bytes
    self.sha256 = sha256
  }
}

public struct RecoveryAppInventoryRecord: Equatable, Sendable {
  public let path: String
  public let bytes: Int
  public let sha256: String

  public init(path: String, bytes: Int, sha256: String) {
    self.path = path
    self.bytes = bytes
    self.sha256 = sha256
  }

  public static func == (lhs: Self, rhs: Self) -> Bool {
    Array(lhs.path.utf8) == Array(rhs.path.utf8)
      && lhs.bytes == rhs.bytes
      && lhs.sha256 == rhs.sha256
  }
}

public struct RecoveryAppInventory: Equatable, Sendable {
  public let schema: Int
  public let buildMode: String
  public let orderedFiles: [RecoveryAppInventoryRecord]
  public let files: [String: RecoveryAppInventoryEntry]

  public init(
    schema: Int = 1,
    buildMode: String = "recovery",
    orderedFiles: [RecoveryAppInventoryRecord]
  ) {
    self.schema = schema
    self.buildMode = buildMode
    self.orderedFiles = orderedFiles
    var mapped: [String: RecoveryAppInventoryEntry] = [:]
    mapped.reserveCapacity(orderedFiles.count)
    for record in orderedFiles {
      mapped[record.path] = RecoveryAppInventoryEntry(bytes: record.bytes, sha256: record.sha256)
    }
    self.files = mapped
  }

  public init(
    schema: Int = 1,
    buildMode: String = "recovery",
    files: [String: RecoveryAppInventoryEntry]
  ) {
    let ordered = files.keys
      .sorted { $0.unicodeScalars.lexicographicallyPrecedes($1.unicodeScalars) }
      .map { key in
        let entry = files[key]!
        return RecoveryAppInventoryRecord(path: key, bytes: entry.bytes, sha256: entry.sha256)
      }
    self.init(schema: schema, buildMode: buildMode, orderedFiles: ordered)
  }

  public static func == (lhs: Self, rhs: Self) -> Bool {
    lhs.schema == rhs.schema
      && lhs.buildMode == rhs.buildMode
      && lhs.orderedFiles == rhs.orderedFiles
  }
}
