import Foundation

public enum MacOSVMTransfer {
  public static let volumeName = "VMXFER"
  public static let checksumFileName = "vmxfer.sha256"
  public static let hostVersionFileName = "host-sw_vers.txt"
  public static let hostModelFileName = "host-model.txt"
  public static let hardwareModelFileName = "macos-vm-hardware-model.txt"
  public static var archiveFileName: String { MacOSVMPin.bundleName + ".tar.gz" }
  public static var archiveDoneFileName: String { archiveFileName + ".done" }

  public static func checksummedFileNames(bootROMFileName: String) -> [String] {
    [archiveFileName, bootROMFileName, hardwareModelFileName]
  }

  public static func isStaged(
    at directory: URL, hardwareModel: MacOSVMHardwareModel = .default,
    fileManager: FileManager = .default
  ) -> Bool {
    guard hasStagedFiles(at: directory, fileManager: fileManager),
      let model = try? String(
        contentsOf: directory.appendingPathComponent(hardwareModelFileName), encoding: .utf8),
      let completed = try? String(
        contentsOf: directory.appendingPathComponent(archiveDoneFileName), encoding: .utf8)
    else { return false }
    return model == hardwareModel.rawValue + "\n" && completed == model
  }

  public static func hasStagedFiles(at directory: URL, fileManager: FileManager = .default) -> Bool
  {
    hasStagedFiles(names: (try? fileManager.contentsOfDirectory(atPath: directory.path)) ?? [])
  }

  static func hasStagedFiles(names: [String]) -> Bool {
    names.contains(checksumFileName)
      && names.contains(archiveFileName)
      && names.contains(archiveDoneFileName)
      && names.contains(where: isBootROMFileName)
  }

  public static func hasIncompatibleStagedFiles(
    at directory: URL, hardwareModel: MacOSVMHardwareModel = .default,
    fileManager: FileManager = .default
  ) throws -> Bool {
    let expected = hardwareModel.rawValue + "\n"
    let names = try self.names(at: directory, fileManager: fileManager)
    let completed = try record(
      directory.appendingPathComponent(archiveDoneFileName), fileManager: fileManager)
    if hasStagedFiles(names: names) {
      let model = try record(
        directory.appendingPathComponent(hardwareModelFileName), fileManager: fileManager)
      return model != expected || completed != expected
    }
    if let completed, completed != expected {
      return true
    }
    return false
  }

  static func record(_ url: URL, fileManager: FileManager) throws -> String? {
    guard try exists(url, fileManager: fileManager) else { return nil }
    let data: Data
    do {
      data = try Data(contentsOf: url)
    } catch {
      throw RecordReadError(name: url.lastPathComponent, underlying: error.localizedDescription)
    }
    return String(decoding: data, as: UTF8.self)
  }

  static func exists(_ url: URL, fileManager: FileManager) throws -> Bool {
    do {
      _ = try fileManager.attributesOfItem(atPath: url.path)
      return true
    } catch let error as CocoaError
      where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile
    {
      return false
    } catch {
      throw RecordReadError(name: url.lastPathComponent, underlying: error.localizedDescription)
    }
  }

  public struct RecordReadError: Error, LocalizedError, Equatable {
    public let name: String
    public let underlying: String
    public var errorDescription: String? {
      "couldn’t read \(name) on VMXFER (\(underlying)); the transfer there is left as it is"
    }
  }

  static func names(at directory: URL, fileManager: FileManager) throws -> [String] {
    do {
      return try fileManager.contentsOfDirectory(atPath: directory.path)
    } catch let error as CocoaError
      where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile
    {
      return []
    } catch {
      let error = error as NSError
      let cause =
        (error.userInfo[NSUnderlyingErrorKey] as? NSError)?.localizedDescription
        ?? error.localizedDescription
      throw ListingError(
        underlying: cause.replacingOccurrences(
          of: directory.path, with: directory.lastPathComponent))
    }
  }

  public struct ListingError: Error, LocalizedError, Equatable {
    public let underlying: String
    public var errorDescription: String? {
      "couldn’t list the files on \(volumeName) (\(underlying)); the transfer there is left as it is"
    }
  }

  public static func stagedArtifactURLs(
    at directory: URL, fileManager: FileManager = .default
  ) -> [URL] {
    stagedArtifactURLs(
      in: directory, names: (try? fileManager.contentsOfDirectory(atPath: directory.path)) ?? [])
  }

  static func stagedArtifactURLs(in directory: URL, names: [String]) -> [URL] {
    let fixed: Set<String> = [
      checksumFileName,
      archiveFileName,
      archiveDoneFileName,
      hostVersionFileName,
      hostModelFileName,
      hardwareModelFileName,
    ]
    func known(_ name: String) -> Bool { fixed.contains(name) || isBootROMFileName(name) }
    func leftover(_ name: String) -> Bool {
      name.hasPrefix(".") && name.hasSuffix(".partial")
        && known(String(name.dropFirst().dropLast(8)))
    }
    return names.filter { known($0) || leftover($0) }
      .sorted { left, right in
        let leftFirst = left == checksumFileName
        let rightFirst = right == checksumFileName
        return leftFirst != rightFirst ? leftFirst : left < right
      }
      .map { directory.appendingPathComponent($0) }
  }

  public static func stagedFilesSize(
    at directory: URL, fileManager: FileManager = .default
  ) -> UInt64 {
    stagedArtifactURLs(at: directory, fileManager: fileManager).reduce(UInt64(0)) { total, url in
      let size =
        ((try? fileManager.attributesOfItem(atPath: url.path)[.size]) as? NSNumber)?.uint64Value
        ?? 0
      return total + size
    }
  }

  public static func hasResumablePackedArchive(
    at directory: URL, hardwareModel: MacOSVMHardwareModel = .default,
    fileManager: FileManager = .default
  ) throws -> Bool {
    guard !isStaged(at: directory, hardwareModel: hardwareModel, fileManager: fileManager),
      try !hasIncompatibleStagedFiles(
        at: directory, hardwareModel: hardwareModel, fileManager: fileManager)
    else { return false }
    let completed = try record(
      directory.appendingPathComponent(archiveDoneFileName), fileManager: fileManager)
    return try completed == hardwareModel.rawValue + "\n"
      && exists(directory.appendingPathComponent(archiveFileName), fileManager: fileManager)
  }

  public static func reclaimableBytes(
    at directory: URL, hardwareModel: MacOSVMHardwareModel = .default,
    fileManager: FileManager = .default
  ) throws -> UInt64 {
    if try hasIncompatibleStagedFiles(
      at: directory, hardwareModel: hardwareModel, fileManager: fileManager)
    {
      return stagedFilesSize(at: directory, fileManager: fileManager)
    }
    guard
      try !exists(directory.appendingPathComponent(archiveDoneFileName), fileManager: fileManager)
    else { return 0 }
    return [archiveFileName, checksumFileName].reduce(UInt64(0)) { total, name in
      let path = directory.appendingPathComponent(name).path
      let size =
        ((try? fileManager.attributesOfItem(atPath: path)[.size]) as? NSNumber)?.uint64Value ?? 0
      return total + size
    }
  }

  public static func removeStagedFiles(
    at directory: URL, fileManager: FileManager = .default
  ) throws {
    try removeStagedFiles(at: directory, fileManager: fileManager, remove: removeFile(at:))
  }

  static func removeStagedFiles(
    at directory: URL, fileManager: FileManager, remove: (URL) throws -> Void
  ) throws {
    let names = try self.names(at: directory, fileManager: fileManager)
    for url in stagedArtifactURLs(in: directory, names: names) {
      try remove(url)
    }
  }

  public static func removeFile(at url: URL) throws {
    guard unlink(url.path) != 0 else { return }
    let code = errno
    if code == ENOENT { return }
    var status = stat()
    let isFolder =
      (code == EPERM || code == EISDIR) && lstat(url.path, &status) == 0
      && (status.st_mode & S_IFMT) == S_IFDIR
    throw RemovalError(
      path: url.path,
      underlying: isFolder ? "it is a folder, not a file" : String(cString: strerror(code)))
  }

  public struct RemovalError: Error, LocalizedError, Equatable {
    public let path: String
    public let underlying: String
    public var errorDescription: String? {
      "couldn’t remove \(path) (\(underlying)); it is left as it is"
    }
  }

  public static func isBootROMFileName(_ name: String) -> Bool {
    let prefix = "AVPBooter.vmapple2."
    let suffix = ".bin"
    guard name.hasPrefix(prefix) else { return false }
    let rest = name.dropFirst(prefix.count)
    return rest.hasSuffix(suffix) && rest.count > suffix.count
  }
}
