import Foundation

public struct MacOSVMPartitionMap: Equatable, Sendable {
  public struct Entry: Equatable, Sendable {
    public let deviceIdentifier: String
    public let offsetBytes: UInt64
    public let sizeBytes: UInt64
    public let volumeName: String?
    public let fileSystemType: String?

    public init(
      deviceIdentifier: String, offsetBytes: UInt64, sizeBytes: UInt64, volumeName: String?,
      fileSystemType: String? = nil
    ) {
      self.deviceIdentifier = deviceIdentifier
      self.offsetBytes = offsetBytes
      self.sizeBytes = sizeBytes
      self.volumeName = volumeName
      self.fileSystemType = fileSystemType
    }

    public var endBytes: UInt64 {
      let (sum, overflow) = offsetBytes.addingReportingOverflow(sizeBytes)
      return overflow ? UInt64.max : sum
    }
  }

  public struct Gap: Equatable, Sendable {
    public let preceding: String
    public let offsetBytes: UInt64
    public let lengthBytes: UInt64
  }

  public let wholeDisk: String
  public let diskBytes: UInt64
  public let entries: [Entry]

  public static let trailingReserveBytes: UInt64 = 1024 * 1024

  public init(wholeDisk: String, diskBytes: UInt64, entries: [Entry]) {
    self.wholeDisk = wholeDisk
    self.diskBytes = diskBytes
    self.entries = entries.sorted { $0.offsetBytes < $1.offsetBytes }
  }

  public static func wholeDisk(of identifier: String) -> String? {
    guard identifier.hasPrefix("disk") else { return nil }
    let body = identifier.dropFirst(4)
    let number = body.prefix(while: Self.isASCIIDigit)
    guard !number.isEmpty else { return nil }
    let rest = body.dropFirst(number.count)
    guard
      rest.isEmpty
        || (rest.first == "s" && rest.dropFirst().allSatisfy(Self.isASCIIDigit) && rest.count > 1)
    else { return nil }
    return "disk\(number)"
  }

  private static func isASCIIDigit(_ character: Character) -> Bool {
    character.isASCII && character.isNumber
  }

  public var transferEntries: [Entry] {
    entries.filter { $0.volumeName == MacOSVMTransfer.volumeName }
  }

  public var transferPartition: MacOSVMPartition? {
    try? existingTransferPartition()
  }

  public func existingTransferPartition() throws -> MacOSVMPartition? {
    let named = transferEntries
    guard named.count <= 1 else {
      throw MacOSVMPartitionMapError.duplicateTransferPartitions(
        named.map(\.deviceIdentifier))
    }
    guard let entry = named.first else { return nil }
    if let type = entry.fileSystemType, type.lowercased() != "exfat" {
      throw MacOSVMPartitionMapError.transferPartitionNotExFAT(entry.deviceIdentifier, type)
    }
    return MacOSVMPartition(deviceIdentifier: entry.deviceIdentifier, sizeBytes: entry.sizeBytes)
  }

  public var gaps: [Gap] {
    var result = [Gap]()
    var previousEnd: UInt64 = 0
    for (index, entry) in entries.enumerated() {
      guard entry.offsetBytes >= previousEnd, entry.endBytes <= diskBytes else { return [] }
      previousEnd = entry.endBytes
      let limit =
        index + 1 < entries.count
        ? entries[index + 1].offsetBytes
        : diskBytes - min(diskBytes, Self.trailingReserveBytes)
      if limit > entry.endBytes {
        result.append(
          Gap(
            preceding: entry.deviceIdentifier, offsetBytes: entry.endBytes,
            lengthBytes: limit - entry.endBytes))
      }
    }
    return result
  }

  public func gap(forAtLeast bytes: UInt64, notAfter macOSStore: String? = nil) -> Gap? {
    gaps.filter { $0.lengthBytes >= bytes && $0.preceding != macOSStore }.max { left, right in
      left.lengthBytes == right.lengthBytes
        ? left.offsetBytes < right.offsetBytes : left.lengthBytes < right.lengthBytes
    }
  }

  public static func parse(list: Data, info: [String: Data]) throws -> MacOSVMPartitionMap {
    let disk = try listedDisk(list)
    var entries = [Entry]()
    for partition in disk.partitions {
      guard let identifier = partition["DeviceIdentifier"] as? String,
        let size = byteCount(partition["Size"]),
        let infoData = info[identifier],
        let details = try? PropertyListSerialization.propertyList(from: infoData, format: nil)
          as? [String: Any],
        let offset = byteCount(details["PartitionMapPartitionOffset"])
      else {
        throw MacOSVMPartitionMapError.unreadablePartition(
          partition["DeviceIdentifier"] as? String ?? "?")
      }
      let name = (partition["VolumeName"] as? String) ?? (details["VolumeName"] as? String)
      let type = details["FilesystemType"] as? String
      entries.append(
        Entry(
          deviceIdentifier: identifier, offsetBytes: offset, sizeBytes: size,
          volumeName: name?.isEmpty == true ? nil : name,
          fileSystemType: type?.isEmpty == true ? nil : type))
    }
    return MacOSVMPartitionMap(
      wholeDisk: disk.identifier, diskBytes: disk.bytes, entries: entries)
  }

  public static func partitionIdentifiers(list: Data) throws -> [String] {
    try listedDisk(list).partitions.map { partition in
      guard let identifier = partition["DeviceIdentifier"] as? String else {
        throw MacOSVMPartitionMapError.unreadablePartition("?")
      }
      return identifier
    }
  }

  private static func listedDisk(_ list: Data) throws -> (
    identifier: String, bytes: UInt64, partitions: [[String: Any]]
  ) {
    guard
      let root = try? PropertyListSerialization.propertyList(from: list, format: nil)
        as? [String: Any],
      let disks = root["AllDisksAndPartitions"] as? [[String: Any]],
      disks.count == 1, let disk = disks.first,
      let identifier = disk["DeviceIdentifier"] as? String,
      let bytes = byteCount(disk["Size"]),
      let partitions = disk["Partitions"] as? [[String: Any]]
    else {
      throw MacOSVMPartitionMapError.unreadableList
    }
    return (identifier, bytes, partitions)
  }

  private static func byteCount(_ value: Any?) -> UInt64? {
    guard let number = value as? NSNumber,
      CFGetTypeID(number) != CFBooleanGetTypeID(),
      !CFNumberIsFloatType(number)
    else { return nil }
    return UInt64(exactly: number)
  }
}

public enum MacOSVMPartitionMapError: Error, Equatable, LocalizedError {
  case unreadableList
  case unreadablePartition(String)
  case duplicateTransferPartitions([String])
  case transferPartitionNotExFAT(String, String)

  public var errorDescription: String? {
    switch self {
    case .unreadableList:
      "The disk's partition list couldn’t be read."
    case .unreadablePartition(let identifier):
      "Partition \(identifier) couldn’t be read."
    case .duplicateTransferPartitions(let identifiers):
      "More than one partition is named VMXFER (\(identifiers.joined(separator: ", "))). Rename or remove the extra ones in Disk Utility, then try again."
    case .transferPartitionNotExFAT(let identifier, let type):
      "The VMXFER partition (\(identifier)) is \(type), not ExFAT. Erase it as ExFAT in Disk Utility, then try again."
    }
  }
}
