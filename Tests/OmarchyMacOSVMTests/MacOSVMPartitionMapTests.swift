import Foundation
import Testing

@testable import OmarchyMacOSVM

struct MacOSVMPartitionMapHardeningTests {
  func listXML(diskSize: String = "<integer>1000000000000</integer>", partitionSize: String)
    -> Data
  {
    Data(
      """
      <?xml version="1.0" encoding="UTF-8"?>
      <plist version="1.0"><dict>
      <key>AllDisksAndPartitions</key><array><dict>
      <key>DeviceIdentifier</key><string>disk0</string>
      <key>Size</key>\(diskSize)
      <key>Partitions</key><array><dict>
      <key>DeviceIdentifier</key><string>disk0s1</string>
      <key>Size</key>\(partitionSize)
      </dict></array>
      </dict></array>
      </dict></plist>
      """.utf8)
  }

  func infoXML(offset: String) -> Data {
    Data(
      """
      <?xml version="1.0" encoding="UTF-8"?>
      <plist version="1.0"><dict>
      <key>PartitionMapPartitionOffset</key>\(offset)
      </dict></plist>
      """.utf8)
  }

  static let malformedIntegers = [
    "<true/>", "<false/>", "<real>1.5</real>", "<real>2.0</real>", "<integer>-1</integer>",
    "<string>1</string>",
  ]

  @Test(arguments: malformedIntegers) func refusesANonIntegerDiskSize(_ value: String) {
    #expect(throws: MacOSVMPartitionMapError.unreadableList) {
      try MacOSVMPartitionMap.parse(
        list: listXML(diskSize: value, partitionSize: "<integer>4096</integer>"),
        info: ["disk0s1": infoXML(offset: "<integer>24576</integer>")])
    }
  }

  @Test(arguments: malformedIntegers) func refusesANonIntegerPartitionSize(_ value: String) {
    #expect(throws: MacOSVMPartitionMapError.unreadablePartition("disk0s1")) {
      try MacOSVMPartitionMap.parse(
        list: listXML(partitionSize: value),
        info: ["disk0s1": infoXML(offset: "<integer>24576</integer>")])
    }
  }

  @Test(arguments: malformedIntegers) func refusesANonIntegerOffset(_ value: String) {
    #expect(throws: MacOSVMPartitionMapError.unreadablePartition("disk0s1")) {
      try MacOSVMPartitionMap.parse(
        list: listXML(partitionSize: "<integer>4096</integer>"),
        info: ["disk0s1": infoXML(offset: value)])
    }
  }

  @Test(arguments: [PropertyListSerialization.PropertyListFormat.xml, .binary])
  func readsLargeIntegers(_ format: PropertyListSerialization.PropertyListFormat) throws {
    func plist(_ value: Any) throws -> Data {
      try PropertyListSerialization.data(fromPropertyList: value, format: format, options: 0)
    }
    let list = try plist([
      "AllDisksAndPartitions": [
        [
          "DeviceIdentifier": "disk0", "Size": UInt64.max,
          "Partitions": [
            ["DeviceIdentifier": "disk0s1", "Size": UInt64(994_662_584_320)],
            ["DeviceIdentifier": "disk0s2", "Size": UInt64(Int64.max)],
          ],
        ]
      ]
    ])
    let map = try MacOSVMPartitionMap.parse(
      list: list,
      info: [
        "disk0s1": plist(["PartitionMapPartitionOffset": 24_576]),
        "disk0s2": plist(["PartitionMapPartitionOffset": UInt64(Int64.max) + 1]),
      ])
    #expect(map.diskBytes == UInt64.max)
    #expect(map.entries.map(\.sizeBytes) == [994_662_584_320, UInt64(Int64.max)])
    #expect(map.entries.map(\.offsetBytes) == [24_576, UInt64(Int64.max) + 1])
  }

  @Test func refusesGarbageWithTypedErrors() throws {
    let garbage = Data([0xDE, 0xAD, 0xBE, 0xEF])
    #expect(throws: MacOSVMPartitionMapError.unreadableList) {
      try MacOSVMPartitionMap.parse(list: garbage, info: [:])
    }
    #expect(throws: MacOSVMPartitionMapError.unreadableList) {
      try MacOSVMPartitionMap.partitionIdentifiers(list: garbage)
    }
    #expect(throws: MacOSVMPartitionMapError.unreadablePartition("disk0s1")) {
      try MacOSVMPartitionMap.parse(
        list: listXML(partitionSize: "<integer>4096</integer>"), info: ["disk0s1": garbage])
    }
  }

  @Test func partitionIdentifiersRefusesWhatParseRefuses() throws {
    func plist(_ value: Any) throws -> Data {
      try PropertyListSerialization.data(fromPropertyList: value, format: .xml, options: 0)
    }
    let disk: [String: Any] = [
      "DeviceIdentifier": "disk0", "Size": 1_000_000,
      "Partitions": [["DeviceIdentifier": "disk0s1", "Size": 4096]],
    ]
    var other = disk
    other["DeviceIdentifier"] = "disk1"
    #expect(throws: MacOSVMPartitionMapError.unreadableList) {
      try MacOSVMPartitionMap.partitionIdentifiers(
        list: plist(["AllDisksAndPartitions": [disk, other]]))
    }
    var unnamed = disk
    unnamed["Partitions"] = [
      ["DeviceIdentifier": "disk0s1", "Size": 4096], ["Size": 4096],
    ]
    #expect(throws: MacOSVMPartitionMapError.unreadablePartition("?")) {
      try MacOSVMPartitionMap.partitionIdentifiers(
        list: plist(["AllDisksAndPartitions": [unnamed]]))
    }
    #expect(
      try MacOSVMPartitionMap.partitionIdentifiers(list: plist(["AllDisksAndPartitions": [disk]]))
        == ["disk0s1"])
  }

  @Test func overlappingPartitionsLeaveNoFreeSpace() {
    let gb: UInt64 = 1_000_000_000
    let map = MacOSVMPartitionMap(
      wholeDisk: "disk0", diskBytes: 1_000 * gb,
      entries: [
        .init(deviceIdentifier: "disk0s1", offsetBytes: 0, sizeBytes: 900 * gb, volumeName: nil),
        .init(deviceIdentifier: "disk0s2", offsetBytes: 10 * gb, sizeBytes: gb, volumeName: nil),
        .init(
          deviceIdentifier: "disk0s3", offsetBytes: 800 * gb, sizeBytes: 10 * gb, volumeName: nil),
      ])
    #expect(map.gaps.isEmpty)
    #expect(map.gap(forAtLeast: 50 * gb) == nil)
  }

  @Test func aPartitionPastTheDiskEndLeavesNoFreeSpace() {
    let gb: UInt64 = 1_000_000_000
    let map = MacOSVMPartitionMap(
      wholeDisk: "disk0", diskBytes: 500 * gb,
      entries: [
        .init(deviceIdentifier: "disk0s1", offsetBytes: 0, sizeBytes: gb, volumeName: nil),
        .init(
          deviceIdentifier: "disk0s2", offsetBytes: 400 * gb, sizeBytes: 200 * gb, volumeName: nil),
      ])
    #expect(map.gaps.isEmpty)
  }

  @Test func adjacentPartitionsStillLeaveTheirGaps() {
    let gb: UInt64 = 1_000_000_000
    let map = MacOSVMPartitionMap(
      wholeDisk: "disk0", diskBytes: 500 * gb + MacOSVMPartitionMap.trailingReserveBytes,
      entries: [
        .init(deviceIdentifier: "disk0s1", offsetBytes: 0, sizeBytes: gb, volumeName: nil),
        .init(deviceIdentifier: "disk0s2", offsetBytes: gb, sizeBytes: 99 * gb, volumeName: nil),
        .init(
          deviceIdentifier: "disk0s3", offsetBytes: 200 * gb, sizeBytes: 100 * gb, volumeName: nil),
      ])
    #expect(
      map.gaps == [
        .init(preceding: "disk0s2", offsetBytes: 100 * gb, lengthBytes: 100 * gb),
        .init(preceding: "disk0s3", offsetBytes: 300 * gb, lengthBytes: 200 * gb),
      ])
  }
}
