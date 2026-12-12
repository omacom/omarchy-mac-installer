import Foundation

public struct MacOSVMBundleLayout: Equatable, Sendable {
  public let root: URL

  public init(workDirectory: URL) {
    root = workDirectory.appendingPathComponent(MacOSVMPin.bundleName, isDirectory: true)
  }

  public var guest: URL { root.appendingPathComponent("guest", isDirectory: true) }
  public var extras: URL { root.appendingPathComponent("extras", isDirectory: true) }
  public var disk: URL { guest.appendingPathComponent("disk.img") }
  public var auxiliary: URL { guest.appendingPathComponent("aux.img") }
  public var trimmedAuxiliary: URL { guest.appendingPathComponent("aux.img.trimmed") }
  public var configuration: URL { guest.appendingPathComponent("vm.json") }
  public var serial: URL { guest.appendingPathComponent("serial") }
  public var hardwareModelRecord: URL { extras.appendingPathComponent("hardware-model.txt") }
  public var manifest: URL { root.appendingPathComponent("MANIFEST.sha256") }
  public var readme: URL { root.appendingPathComponent("README.txt") }
  public var isComplete: Bool { FileManager.default.fileExists(atPath: manifest.path) }

  public func isComplete(for hardwareModel: MacOSVMHardwareModel) -> Bool {
    isComplete && isRestored(for: hardwareModel)
  }

  public func isRestored(for hardwareModel: MacOSVMHardwareModel) -> Bool {
    guard let record = try? String(contentsOf: hardwareModelRecord, encoding: .utf8),
      record == hardwareModel.rawValue + "\n",
      let data = try? Data(contentsOf: configuration),
      let document = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
      let encoded = document["hardwareModel"] as? String,
      let descriptor = Data(base64Encoded: encoded), hardwareModel.acceptsDescriptor(descriptor)
    else { return false }
    return hardwareModel != .factory || FileManager.default.fileExists(atPath: serial.path)
  }

  public static let auxiliaryHeaderBytes = 0x4000
  public static let auxiliaryFlashBytes = 0x200_0000
  static let auxiliaryMagic: UInt64 = 0x271D_AD97_FEB3_D5A5

  public static func auxiliaryFlash(_ aux: Data) throws -> Data {
    func word(_ at: Int) -> UInt64 {
      aux.subdata(in: (aux.startIndex + at)..<(aux.startIndex + at + 8)).withUnsafeBytes {
        UInt64(littleEndian: $0.loadUnaligned(as: UInt64.self))
      }
    }
    let minimum = auxiliaryHeaderBytes + auxiliaryFlashBytes
    guard aux.count >= 24, word(0) == auxiliaryMagic, [1, 2].contains(word(8)), word(16) == 1
    else { throw MacOSVMBundleError("unsupported native auxiliary storage header") }
    guard aux.count >= minimum, word(8) == 2 || aux.count == minimum else {
      throw MacOSVMBundleError("the native auxiliary storage is \(aux.count) bytes")
    }
    let start = aux.startIndex + auxiliaryHeaderBytes
    return aux.subdata(in: start..<(start + auxiliaryFlashBytes))
  }

  public static func bootROMFileName(version: String) -> String {
    "AVPBooter.vmapple2.\(version).bin"
  }
}

public struct MacOSVMWorkLayout: Equatable, Sendable {
  public let workDirectory: URL

  public init(workDirectory: URL) {
    self.workDirectory = workDirectory
  }

  public var ipswDirectory: URL { workDirectory.appendingPathComponent("ipsw", isDirectory: true) }
  public var ipsw: URL { ipswDirectory.appendingPathComponent(MacOSVMPin.ipswFileName) }
  public var ipswPartial: URL {
    ipswDirectory.appendingPathComponent(MacOSVMPin.ipswFileName + ".partial")
  }
  public var ipswVerified: URL {
    ipswDirectory.appendingPathComponent(MacOSVMPin.ipswFileName + ".sha1-ok")
  }

  public func downloadedBytes(fileManager: FileManager = .default) -> UInt64 {
    func size(_ url: URL) -> UInt64 {
      ((try? fileManager.attributesOfItem(atPath: url.path)[.size]) as? NSNumber)?.uint64Value ?? 0
    }
    return max(size(ipsw), size(ipswPartial))
  }

  public func restoredBytes(fileManager: FileManager = .default) -> UInt64 {
    let root = MacOSVMBundleLayout(workDirectory: workDirectory).root
    let keys: [URLResourceKey] = [
      .isRegularFileKey, .totalFileAllocatedSizeKey, .fileAllocatedSizeKey,
    ]
    guard
      let files = fileManager.enumerator(
        at: root, includingPropertiesForKeys: keys, options: [], errorHandler: { _, _ in true })
    else { return 0 }
    var total: UInt64 = 0
    for case let url as URL in files {
      guard let values = try? url.resourceValues(forKeys: Set(keys)), values.isRegularFile == true
      else { continue }
      total += UInt64(max(0, values.totalFileAllocatedSize ?? values.fileAllocatedSize ?? 0))
    }
    return total
  }
}

public enum MacOSVMBundleDocuments {
  public static func configuration(
    hardwareModel: Data,
    machineIdentifier: Data,
    cpuCount: Int,
    memoryBytes: UInt64,
    disk: URL,
    auxiliary: URL
  ) throws -> Data {
    let display = MacOSVMPin.display
    let root: [String: Any] = [
      "version": 1,
      "os": "macos",
      "cpus": cpuCount,
      "ram": memoryBytes,
      "storage": [
        ["type": "disk", "file": disk.path, "readOnly": false],
        ["type": "aux", "file": auxiliary.path, "readOnly": false],
      ],
      "audio": false,
      "serial": false,
      "hardwareModel": hardwareModel.base64EncodedString(),
      "machineId": machineIdentifier.base64EncodedString(),
      "displays": [
        ["width": display.width, "height": display.height, "dpi": display.pixelsPerInch]
      ],
      "networks": [["type": "nat", "mac": MacOSVMPin.guestMACAddress]],
    ]
    return try JSONSerialization.data(
      withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
  }

  public static func checksumLine(sha256 hexadecimal: String, path: String) -> String {
    "\(hexadecimal)  \(path)\n"
  }

  public static func bootROMVersion(_ rom: Data) -> String {
    guard let found = rom.range(of: Data("mBoot-".utf8)) else { return "unknown" }
    var end = found.upperBound
    while end < rom.endIndex, rom[end] == UInt8(ascii: ".") || (48...57).contains(rom[end]) {
      end = rom.index(after: end)
    }
    return String(decoding: rom[found.lowerBound..<end], as: UTF8.self)
  }

  public static func readme(date: Date, hardwareModel: MacOSVMHardwareModel = .default) -> String {
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withFullDate]
    let day = formatter.string(from: date)
    let disk = MacOSVMPin.diskBytes / (1024 * 1024 * 1024)
    return
      "\(day) restored \(MacOSVMPin.ipswFileName) (SHA-1 \(MacOSVMPin.ipswSHA1)) with "
      + "\(MacOSVMPin.restorerName) \(MacOSVMPin.restorerVersion)"
      + ", \(hardwareModel.provenance), disk \(disk)g\n"
  }
}

public struct MacOSVMBundleError: Error, CustomStringConvertible {
  public let description: String
  public init(_ description: String) { self.description = description }
}
