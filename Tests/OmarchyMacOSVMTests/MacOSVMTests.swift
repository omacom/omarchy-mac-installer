import CryptoKit
import Foundation
import Testing

@testable import OmarchyMacOSVM

struct MacOSVMHardwareModelDefaultTests {
  @Test func factoryV2IsTheDefaultRestoreHardwareModel() {
    #expect(MacOSVMHardwareModel.default == .factory)
    #expect(MacOSVMHardwareModel.default.rawValue == "factory")
    #expect(MacOSVMHardwareModel(cliValue: "factory") == .factory)
    #expect(MacOSVMHardwareModel(cliValue: "factory-v2") == .factory)
    #expect(MacOSVMHardwareModel(cliValue: "legacy") == .legacy)
    #expect(MacOSVMHardwareModel(cliValue: "unknown") == nil)
  }

  @Test func bundleReadmeDefaultsToFactoryV2Provenance() {
    let readme = MacOSVMBundleDocuments.readme(date: Date(timeIntervalSince1970: 0))
    #expect(readme.contains(MacOSVMHardwareModel.factory.provenance))
    #expect(!readme.contains(MacOSVMHardwareModel.legacy.provenance))
  }

  @Test func factoryDefaultRejectsLegacyOrUnknownDescriptors() throws {
    let legacy = try #require(Data(base64Encoded: MacOSVMPin.hardwareModelBase64))
    #expect(!MacOSVMHardwareModel.default.acceptsDescriptor(legacy))
    #expect(MacOSVMHardwareModel.legacy.acceptsDescriptor(legacy))
    for version in [2, 3] {
      let descriptor = try PropertyListSerialization.data(
        fromPropertyList: ["DataRepresentationVersion": version], format: .binary, options: 0)
      #expect(MacOSVMHardwareModel.default.acceptsDescriptor(descriptor) == (version == 2))
    }
    #expect(!MacOSVMHardwareModel.default.acceptsDescriptor(Data()))
  }
}

struct MacOSVMSpaceTests {
  let gb: UInt64 = 1_000_000_000

  func host(
    partition: UInt64? = nil, staged: Bool = false, free: UInt64 = 200_000_000_000,
    incompatible: Bool = false, transferAvailable: UInt64? = 200_000_000_000
  )
    -> MacOSVMHostFacts
  {
    MacOSVMHostFacts(
      transferPartition: partition.map {
        MacOSVMPartition(deviceIdentifier: "disk0s3", sizeBytes: $0)
      },
      transferAlreadyStaged: staged, macOSFreeBytes: free,
      transferHasIncompatibleRestore: incompatible, transferAvailableBytes: transferAvailable)
  }

  @Test func createsVMXFERInFreeSpaceLeftAfterOmarchy() {
    let result = MacOSVMSpace.evaluate(
      host: host(), omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 90 * gb,
      macOSFreeAfterInstallBytes: 200 * gb)
    #expect(
      result
        == .available(
          .create(bytes: MacOSVMBudget.newTransferPartitionBytes),
          note:
            "Downloads macOS from Apple while Omarchy installs, then restores the VM: about 110 GB "
            + "(a 50 GB VMXFER partition after Omarchy, and 60 GB free in macOS while it works, given back), 30–60 minutes."
        ))
  }

  @Test func reusesAnExistingVMXFER() {
    let result = MacOSVMSpace.evaluate(
      host: host(partition: 219 * gb), omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 0,
      macOSFreeAfterInstallBytes: 100 * gb)
    guard case .available(.reuse(let partition), _) = result else {
      Issue.record("expected reuse, got \(result)")
      return
    }
    #expect(partition.deviceIdentifier == "disk0s3")
    #expect(result.text.contains("60 GB free in macOS"))
  }

  @Test func aStagedVMXFERNeedsNoWorkSpace() {
    let result = MacOSVMSpace.evaluate(
      host: host(partition: 219 * gb, staged: true), omarchyBytes: 200 * gb,
      freeAfterOmarchyBytes: 0, macOSFreeAfterInstallBytes: 1 * gb)
    #expect(result.isAvailable)
    #expect(result.text.contains("already on VMXFER"))
  }

  @Test func neverShrinksMacOSForVMXFER() {
    let result = MacOSVMSpace.evaluate(
      host: host(), omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 0,
      macOSFreeAfterInstallBytes: 200 * gb)
    #expect(!result.isAvailable)
    #expect(result.text.contains("never shrinks macOS"))
  }

  @Test func saysHowMuchSmallerOmarchyMustBe() {
    let result = MacOSVMSpace.evaluate(
      host: host(), omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 30 * gb,
      macOSFreeAfterInstallBytes: 200 * gb)
    #expect(
      result
        == .unavailable(
          reason:
            "Needs 50 GB of free disk space after Omarchy for a VMXFER partition: make Omarchy 20 GB smaller."
        ))
  }

  @Test func neverSuggestsShrinkingOmarchyBelowItsMinimum() {
    let result = MacOSVMSpace.evaluate(
      host: host(), omarchyBytes: 130 * gb, freeAfterOmarchyBytes: 30 * gb,
      macOSFreeAfterInstallBytes: 200 * gb)
    #expect(
      result
        == .unavailable(
          reason:
            "Needs 50 GB of free disk space after Omarchy for a VMXFER partition; there is 30 GB, and Omarchy can’t be smaller than 120 GB with the macOS VM."
        ))
    let edge = MacOSVMSpace.evaluate(
      host: host(), omarchyBytes: 140 * gb, freeAfterOmarchyBytes: 30 * gb,
      macOSFreeAfterInstallBytes: 200 * gb)
    #expect(edge.text.hasSuffix("make Omarchy 20 GB smaller."))
  }

  @Test func roundsWhatIsMissingUpAndWhatIsThereDown() {
    let short = MacOSVMSpace.evaluate(
      host: host(), omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 50 * gb - 400_000_000,
      macOSFreeAfterInstallBytes: 200 * gb)
    #expect(short.text.hasSuffix("make Omarchy 1 GB smaller."))
    let work = MacOSVMSpace.evaluate(
      host: host(partition: 219 * gb), omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 0,
      macOSFreeAfterInstallBytes: 59_600_000_000)
    #expect(
      work
        == .unavailable(
          reason: "Needs 60 GB free in macOS while it works; macOS will have about 59 GB."))
  }

  @Test func thresholdsAreInclusive() {
    func evaluate(
      omarchy: UInt64 = 200_000_000_000, after: UInt64 = 0, macOS: UInt64 = 200_000_000_000,
      partition: UInt64? = 219_000_000_000, transferAvailable: UInt64? = 200_000_000_000
    ) -> Bool {
      MacOSVMSpace.evaluate(
        host: host(partition: partition, transferAvailable: transferAvailable),
        omarchyBytes: omarchy, freeAfterOmarchyBytes: after, macOSFreeAfterInstallBytes: macOS
      ).isAvailable
    }
    #expect(evaluate(omarchy: 120 * gb))
    #expect(!evaluate(omarchy: 120 * gb - 1))
    #expect(evaluate(macOS: 60 * gb))
    #expect(!evaluate(macOS: 60 * gb - 1))
    #expect(evaluate(transferAvailable: 35 * gb))
    #expect(!evaluate(transferAvailable: 35 * gb - 1))
    #expect(evaluate(after: 50 * gb, partition: nil))
    #expect(!evaluate(after: 50 * gb - 1, partition: nil))
    #expect(evaluate(partition: 40 * gb))
    #expect(!evaluate(partition: 40 * gb - 1))
  }

  @Test func aDownloadLargerThanItsShareStillNeedsRestoreSpace() {
    let facts = MacOSVMHostFacts(
      transferPartition: MacOSVMPartition(deviceIdentifier: "disk0s3", sizeBytes: 219 * gb),
      transferAlreadyStaged: false, macOSFreeBytes: 0, downloadedBytes: 70 * gb,
      transferAvailableBytes: 200 * gb)
    let refused = MacOSVMSpace.evaluate(
      host: facts, omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 0, macOSFreeAfterInstallBytes: 0)
    #expect(
      refused
        == .unavailable(
          reason: "Needs 40 GB free in macOS while it works; macOS will have about 0 GB."))
    let result = MacOSVMSpace.evaluate(
      host: facts, omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 0,
      macOSFreeAfterInstallBytes: 40 * gb)
    #expect(result.isAvailable)
    #expect(result.text.contains("about 40 GB free in macOS"))
    #expect(!result.text.contains("about 0 GB"))
  }

  @Test func aRerunCountsARestoredBundleAlreadyInTheWorkDirectory() {
    func facts(restored: UInt64) -> MacOSVMHostFacts {
      MacOSVMHostFacts(
        transferPartition: MacOSVMPartition(deviceIdentifier: "disk0s3", sizeBytes: 219 * gb),
        transferAlreadyStaged: false, macOSFreeBytes: 19 * gb, downloadedBytes: 18 * gb,
        restoredBytes: restored, transferAvailableBytes: 200 * gb)
    }
    let rerun = MacOSVMSpace.evaluate(
      host: facts(restored: 28 * gb), omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 0,
      macOSFreeAfterInstallBytes: 19 * gb)
    #expect(rerun.isAvailable)
    #expect(rerun.text.contains("about 14 GB free in macOS"))
    let withoutBundle = MacOSVMSpace.evaluate(
      host: facts(restored: 0), omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 0,
      macOSFreeAfterInstallBytes: 19 * gb)
    #expect(withoutBundle.text.hasPrefix("Needs 42 GB free in macOS"))
    let large = MacOSVMSpace.evaluate(
      host: facts(restored: 100 * gb), omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 0,
      macOSFreeAfterInstallBytes: 6 * gb)
    #expect(
      large
        == .unavailable(
          reason: "Needs 7 GB free in macOS while it works; macOS will have about 6 GB."))
    let floor = MacOSVMHostFacts(
      transferPartition: nil, transferAlreadyStaged: false, macOSFreeBytes: 0,
      downloadedBytes: 100 * gb, restoredBytes: 100 * gb)
    #expect(MacOSVMSpace.workBytes(floor) == MacOSVMBudget.workSlackBytes)
  }

  @Test func refusesWhenVMXFERFreeSpaceIsUnknown() {
    let result = MacOSVMSpace.evaluate(
      host: host(partition: 219 * gb, transferAvailable: nil), omarchyBytes: 200 * gb,
      freeAfterOmarchyBytes: 0, macOSFreeAfterInstallBytes: 200 * gb)
    #expect(!result.isAvailable)
    #expect(result.text.hasPrefix("Couldn’t read the free space on the VMXFER partition (disk0s3)"))
    let staged = MacOSVMSpace.evaluate(
      host: host(partition: 219 * gb, staged: true, transferAvailable: nil),
      omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 0, macOSFreeAfterInstallBytes: 200 * gb)
    #expect(staged.isAvailable)
  }

  @Test func refusesWithoutWorkSpaceInMacOS() {
    let result = MacOSVMSpace.evaluate(
      host: host(partition: 219 * gb), omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 0,
      macOSFreeAfterInstallBytes: 59 * gb)
    #expect(!result.isAvailable)
    #expect(result.text.contains("macOS will have about 59 GB"))
  }

  @Test func countsADownloadAlreadyOnDisk() {
    var facts = host(partition: 219 * gb)
    facts = MacOSVMHostFacts(
      transferPartition: facts.transferPartition, transferAlreadyStaged: false,
      macOSFreeBytes: 200 * gb, downloadedBytes: 18 * gb, transferAvailableBytes: 200 * gb)
    let result = MacOSVMSpace.evaluate(
      host: facts, omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 0,
      macOSFreeAfterInstallBytes: 45 * gb)
    #expect(result.isAvailable)
    #expect(result.text.contains("42 GB free in macOS"))
    #expect(result.text.contains("while Omarchy installs"))
  }

  @Test func refusesASmallOmarchyOrVMXFERAndUnknownDisk() {
    #expect(
      !MacOSVMSpace.evaluate(
        host: host(), omarchyBytes: 100 * gb, freeAfterOmarchyBytes: 900 * gb,
        macOSFreeAfterInstallBytes: 900 * gb
      ).isAvailable)
    #expect(
      !MacOSVMSpace.evaluate(
        host: host(partition: 39 * gb), omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 900 * gb,
        macOSFreeAfterInstallBytes: 900 * gb
      ).isAvailable)
    #expect(
      !MacOSVMSpace.evaluate(
        host: nil, omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 900 * gb,
        macOSFreeAfterInstallBytes: 900 * gb
      ).isAvailable)
  }

  @Test func replacesAnIncompatibleTransferOnVMXFER() {
    let result = MacOSVMSpace.evaluate(
      host: host(partition: 48 * gb, incompatible: true, transferAvailable: 47 * gb),
      omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 0, macOSFreeAfterInstallBytes: 100 * gb)
    guard case .available(.reuse(let partition), _) = result else {
      Issue.record("expected reuse, got \(result)")
      return
    }
    #expect(partition.deviceIdentifier == "disk0s3")
    #expect(result.text.contains("replacing the older macOS VM transfer"))
  }

  @Test func refusesVMXFERWithTooLittleAvailableSpace() {
    let low = MacOSVMSpace.evaluate(
      host: host(partition: 48 * gb, transferAvailable: 20 * gb), omarchyBytes: 200 * gb,
      freeAfterOmarchyBytes: 0, macOSFreeAfterInstallBytes: 100 * gb)
    #expect(
      low
        == .unavailable(
          reason: "The VMXFER partition has 20 GB free; the macOS VM needs at least 35 GB."))

    let empty40GB = MacOSVMSpace.evaluate(
      host: host(partition: 40 * gb, transferAvailable: 39 * gb), omarchyBytes: 200 * gb,
      freeAfterOmarchyBytes: 0, macOSFreeAfterInstallBytes: 100 * gb)
    #expect(empty40GB.isAvailable)

    let alreadyStaged = MacOSVMSpace.evaluate(
      host: host(partition: 48 * gb, staged: true, transferAvailable: 10 * gb),
      omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 0, macOSFreeAfterInstallBytes: 1 * gb)
    #expect(alreadyStaged.isAvailable)
  }

  @Test func aPackedArchiveNeedsOnlyTheRemainderOnVMXFER() {
    func evaluate(available: UInt64, packed: Bool) -> MacOSVMAvailability {
      MacOSVMSpace.evaluate(
        host: MacOSVMHostFacts(
          transferPartition: MacOSVMPartition(deviceIdentifier: "disk0s3", sizeBytes: 50 * gb),
          transferAlreadyStaged: false, macOSFreeBytes: 200 * gb,
          transferAvailableBytes: available, transferHasPackedArchive: packed),
        omarchyBytes: 200 * gb, freeAfterOmarchyBytes: 0, macOSFreeAfterInstallBytes: 100 * gb)
    }
    let resumed = evaluate(available: 25 * gb, packed: true)
    guard case .available(.reuse(let partition), _) = resumed else {
      Issue.record("expected reuse, got \(resumed)")
      return
    }
    #expect(partition.deviceIdentifier == "disk0s3")
    #expect(resumed.text.contains("keeping the copy already packed there"))
    #expect(
      evaluate(available: MacOSVMBudget.packedTransferRemainderBytes, packed: true).isAvailable)
    #expect(
      evaluate(available: 500_000_000, packed: true)
        == .unavailable(
          reason: "The VMXFER partition has 0 GB free; the macOS VM needs at least 1 GB."))
    #expect(!evaluate(available: 25 * gb, packed: false).isAvailable)
  }

  @Test func neverSuggestsAWholeGigabyteThatTakesOmarchyBelowItsMinimum() {
    let result = MacOSVMSpace.evaluate(
      host: host(), omarchyBytes: 120_500_000_000, freeAfterOmarchyBytes: 49_600_000_000,
      macOSFreeAfterInstallBytes: 200 * gb)
    #expect(
      result
        == .unavailable(
          reason:
            "Needs 50 GB of free disk space after Omarchy for a VMXFER partition; there is 49 GB, and Omarchy can’t be smaller than 120 GB with the macOS VM."
        ))
    let fits = MacOSVMSpace.evaluate(
      host: host(), omarchyBytes: 121 * gb, freeAfterOmarchyBytes: 49_600_000_000,
      macOSFreeAfterInstallBytes: 200 * gb)
    #expect(fits.text.hasSuffix("make Omarchy 1 GB smaller."))
  }
}

struct MacOSVMPartitionMapTests {
  func plist(_ value: Any) throws -> Data {
    try PropertyListSerialization.data(fromPropertyList: value, format: .xml, options: 0)
  }

  func laptop() throws -> MacOSVMPartitionMap {
    let partitions: [(String, UInt64, UInt64, String?)] = [
      ("disk0s1", 24_576, 524_288_000, nil),
      ("disk0s2", 524_312_576, 521_500_000_000, "Macintosh HD"),
      ("disk0s3", 522_024_312_576, 219_100_000_000, "VMXFER"),
      ("disk0s4", 741_124_312_576, 900_000_000_000, nil),
      ("disk0s5", 1_936_000_000_000, 5_000_000_000, nil),
    ]
    let list: [String: Any] = [
      "AllDisksAndPartitions": [
        [
          "DeviceIdentifier": "disk0", "Size": 2_001_111_162_880,
          "Partitions": partitions.map { entry -> [String: Any] in
            var row: [String: Any] = ["DeviceIdentifier": entry.0, "Size": entry.2]
            if let name = entry.3 { row["VolumeName"] = name }
            return row
          },
        ]
      ]
    ]
    var info = [String: Data]()
    for entry in partitions {
      info[entry.0] = try plist(["PartitionMapPartitionOffset": entry.1, "Size": entry.2])
    }
    let data = try plist(list)
    #expect(try MacOSVMPartitionMap.partitionIdentifiers(list: data).count == 5)
    return try MacOSVMPartitionMap.parse(list: data, info: info)
  }

  @Test func findsTheExistingVMXFER() throws {
    let map = try laptop()
    #expect(
      map.transferPartition
        == MacOSVMPartition(deviceIdentifier: "disk0s3", sizeBytes: 219_100_000_000)
    )
  }

  @Test func findsTheFreeSpaceAfterOmarchyAndTheTail() throws {
    let map = try laptop()
    let gaps = map.gaps
    #expect(gaps.map(\.preceding) == ["disk0s4", "disk0s5"])
    #expect(gaps[0].offsetBytes == 1_641_124_312_576)
    #expect(gaps[0].lengthBytes == 1_936_000_000_000 - 1_641_124_312_576)
    #expect(map.gap(forAtLeast: 50_000_000_000)?.preceding == "disk0s4")
    #expect(map.gap(forAtLeast: 400_000_000_000) == nil)
  }

  @Test func namesTheWholeDisk() {
    #expect(MacOSVMPartitionMap.wholeDisk(of: "disk0s2") == "disk0")
    #expect(MacOSVMPartitionMap.wholeDisk(of: "disk12") == "disk12")
    #expect(MacOSVMPartitionMap.wholeDisk(of: "disk3s") == nil)
    #expect(MacOSVMPartitionMap.wholeDisk(of: "/dev/disk0") == nil)
  }

  @Test func refusesAnUnreadableList() {
    #expect(throws: MacOSVMPartitionMapError.unreadableList) {
      try MacOSVMPartitionMap.parse(list: Data("{}".utf8), info: [:])
    }
  }
}

struct MacOSVMBundleTests {
  @Test func layoutMatchesWhatOmvmIngestReads() {
    let layout = MacOSVMBundleLayout(workDirectory: URL(fileURLWithPath: "/w"))
    #expect(layout.root.path == "/w/tahoe-26.4-25E246-restore")
    #expect(layout.disk.path == "/w/tahoe-26.4-25E246-restore/guest/disk.img")
    #expect(layout.trimmedAuxiliary.lastPathComponent == "aux.img.trimmed")
    #expect(layout.configuration.lastPathComponent == "vm.json")
    #expect(layout.serial.lastPathComponent == "serial")
    #expect(layout.hardwareModelRecord.lastPathComponent == "hardware-model.txt")
    #expect(layout.manifest.lastPathComponent == "MANIFEST.sha256")
    #expect(MacOSVMTransfer.archiveFileName == "tahoe-26.4-25E246-restore.tar.gz")
    #expect(MacOSVMTransfer.archiveDoneFileName == "tahoe-26.4-25E246-restore.tar.gz.done")
    #expect(MacOSVMPin.diskBytes == 171_798_691_840)
  }

  @Test func configurationCarriesTheMachineIdentifierExtractEcidReads() throws {
    let ecid = try PropertyListSerialization.data(
      fromPropertyList: ["ECID": 1_234_567_890_123], format: .binary, options: 0)
    let data = try MacOSVMBundleDocuments.configuration(
      hardwareModel: Data(base64Encoded: MacOSVMPin.hardwareModelBase64)!,
      machineIdentifier: ecid, cpuCount: 8, memoryBytes: MacOSVMPin.preferredMemoryBytes,
      disk: URL(fileURLWithPath: "/w/disk.img"), auxiliary: URL(fileURLWithPath: "/w/aux.img"))
    let root = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
    let machineID = try #require(root["machineId"] as? String)
    let machine = try #require(Data(base64Encoded: machineID))
    let decoded =
      try PropertyListSerialization.propertyList(from: machine, format: nil) as? [String: Any]
    #expect((decoded?["ECID"] as? NSNumber)?.int64Value == 1_234_567_890_123)
    #expect(root["os"] as? String == "macos")
    #expect(root["hardwareModel"] as? String == MacOSVMPin.hardwareModelBase64)
    #expect(
      (root["networks"] as? [[String: Any]])?.first?["mac"] as? String == "a2:c4:07:46:92:d5")
  }

  @Test func guestMACIsOmvmsLocallyAdministeredDerivationForItsDefaultVM() throws {
    let namespaceURL: [UInt8] = [
      0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30,
      0xc8,
    ]
    let name = Array("omvm:\(MacOSVMPin.guestMACDerivationName)".utf8)
    let digest = Array(Insecure.SHA1.hash(data: namespaceURL + name))
    let derived = (["a2"] + digest.prefix(5).map { String(format: "%02x", $0) })
      .joined(separator: ":")
    #expect(MacOSVMPin.guestMACAddress == derived)
    let first = try #require(UInt8(MacOSVMPin.guestMACAddress.prefix(2), radix: 16))
    #expect(first & 0x02 == 0x02)
    #expect(first & 0x01 == 0)
    #expect(!MacOSVMPin.guestMACAddress.hasPrefix("52:54:00"))
  }

  @Test func restoreResourcesFitTheMacRunningTheRestore() {
    let gib: UInt64 = 1024 * 1024 * 1024
    func resources(cpus: Int, memory: UInt64, minimumCPUs: Int = 2, minimumMemory: UInt64 = 4 * gib)
      -> (cpuCount: Int, memoryBytes: UInt64)
    {
      MacOSVMPin.restoreResources(
        hostCPUCount: cpus, hostMemoryBytes: memory, minimumCPUCount: minimumCPUs,
        minimumMemoryBytes: minimumMemory, maximumCPUCount: cpus, maximumMemoryBytes: 64 * gib)
    }
    let large = resources(cpus: 10, memory: 64 * gib)
    #expect(large.cpuCount == MacOSVMPin.preferredCPUCount)
    #expect(large.memoryBytes == MacOSVMPin.preferredMemoryBytes)
    let small = resources(cpus: 8, memory: 8 * gib)
    #expect(small.cpuCount == 8)
    #expect(small.memoryBytes == 4 * gib)
    let tiny = resources(cpus: 4, memory: 6 * gib)
    #expect(tiny.cpuCount == 4)
    #expect(tiny.memoryBytes == 4 * gib)
    let odd = resources(cpus: 8, memory: 24 * gib + 12345)
    #expect(odd.memoryBytes == 12 * gib)
    #expect(odd.memoryBytes % (1024 * 1024) == 0)
  }

  @Test func pinnedHardwareModelIsTheVersionOneDescriptor() throws {
    let data = try #require(Data(base64Encoded: MacOSVMPin.hardwareModelBase64))
    let model = try #require(
      try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
    #expect((model["DataRepresentationVersion"] as? NSNumber)?.intValue == 1)
    #expect((model["PlatformVersion"] as? NSNumber)?.intValue == 2)
  }

  @Test func readsTheBootROMVersionLikeStringsGrep() {
    var rom = Data([0, 1, 2])
    rom.append(Data("xx mBoot-13822.81.10 tail".utf8))
    #expect(MacOSVMBundleDocuments.bootROMVersion(rom) == "mBoot-13822.81.10")
    #expect(MacOSVMBundleDocuments.bootROMVersion(Data("nothing".utf8)) == "unknown")
    #expect(
      MacOSVMBundleLayout.bootROMFileName(version: "mBoot-1.2")
        == "AVPBooter.vmapple2.mBoot-1.2.bin")
  }

  @Test func checksumLinesAreShasumFormat() {
    #expect(
      MacOSVMBundleDocuments.checksumLine(sha256: "ab", path: "guest/vm.json")
        == "ab  guest/vm.json\n")
  }

  @Test func stagedNeedsEveryFile() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    for name in [
      MacOSVMTransfer.archiveFileName, "AVPBooter.vmapple2.mBoot-1.bin", "vmxfer.sha256",
    ] {
      try Data().write(to: directory.appendingPathComponent(name))
    }
    #expect(!MacOSVMTransfer.isStaged(at: directory))
    try Data().write(to: directory.appendingPathComponent(MacOSVMTransfer.archiveDoneFileName))
    #expect(!MacOSVMTransfer.isStaged(at: directory))
    try Data("legacy\n".utf8).write(
      to: directory.appendingPathComponent(MacOSVMTransfer.hardwareModelFileName))
    #expect(!MacOSVMTransfer.isStaged(at: directory))
    try Data("factory\n".utf8).write(
      to: directory.appendingPathComponent(MacOSVMTransfer.hardwareModelFileName))
    #expect(!MacOSVMTransfer.isStaged(at: directory))
    try Data("factory\n".utf8).write(
      to: directory.appendingPathComponent(MacOSVMTransfer.archiveDoneFileName))
    #expect(MacOSVMTransfer.isStaged(at: directory))
    #expect(!MacOSVMTransfer.isStaged(at: directory, hardwareModel: .legacy))
  }

  @Test func detectsIncompatibleStagedTransfers() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }

    #expect(try !MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory))

    for name in [
      MacOSVMTransfer.archiveFileName, MacOSVMTransfer.archiveDoneFileName,
      "AVPBooter.vmapple2.mBoot-1.bin", MacOSVMTransfer.checksumFileName,
    ] {
      try Data().write(to: directory.appendingPathComponent(name))
    }
    #expect(try MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory))

    try Data("factory\n".utf8).write(
      to: directory.appendingPathComponent(MacOSVMTransfer.hardwareModelFileName))
    try Data("factory\n".utf8).write(
      to: directory.appendingPathComponent(MacOSVMTransfer.archiveDoneFileName))
    #expect(try !MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory, hardwareModel: .factory))
    #expect(try MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory, hardwareModel: .legacy))
  }

  @Test func aLoneDoneMarkerDecidesCompatibilityByItsModel() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    let done = directory.appendingPathComponent(MacOSVMTransfer.archiveDoneFileName)
    try Data("legacy\n".utf8).write(to: done)
    #expect(!MacOSVMTransfer.hasStagedFiles(at: directory))
    #expect(try MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory, hardwareModel: .factory))
    #expect(try !MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory, hardwareModel: .legacy))
    try Data().write(to: done)
    #expect(try MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory, hardwareModel: .factory))
    #expect(try MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory, hardwareModel: .legacy))
  }

  @Test func anUnreadableDoneMarkerIsAReadErrorNotAnIncompatibleTransfer() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    for name in [
      MacOSVMTransfer.archiveFileName, "AVPBooter.vmapple2.mBoot-1.bin",
      MacOSVMTransfer.checksumFileName,
    ] {
      try Data().write(to: directory.appendingPathComponent(name))
    }
    try Data("factory\n".utf8).write(
      to: directory.appendingPathComponent(MacOSVMTransfer.hardwareModelFileName))
    let done = directory.appendingPathComponent(MacOSVMTransfer.archiveDoneFileName)
    try FileManager.default.createDirectory(at: done, withIntermediateDirectories: false)
    #expect(MacOSVMTransfer.hasStagedFiles(at: directory))
    #expect(!MacOSVMTransfer.isStaged(at: directory))
    #expect(throws: MacOSVMTransfer.RecordReadError.self) {
      try MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory)
    }
    #expect(throws: MacOSVMTransfer.RecordReadError.self) {
      try MacOSVMTransfer.reclaimableBytes(at: directory)
    }
    for name in [MacOSVMTransfer.archiveFileName, MacOSVMTransfer.checksumFileName] {
      try FileManager.default.removeItem(at: directory.appendingPathComponent(name))
    }
    #expect(!MacOSVMTransfer.hasStagedFiles(at: directory))
    #expect(throws: MacOSVMTransfer.RecordReadError.self) {
      try MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory)
    }
    try FileManager.default.removeItem(at: done)
    try Data([0xFF, 0xFE]).write(to: done)
    #expect(try MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory))
  }

  @Test func aBootROMNeedsAVersionPart() throws {
    #expect(MacOSVMTransfer.isBootROMFileName("AVPBooter.vmapple2.mBoot-1.bin"))
    #expect(MacOSVMTransfer.isBootROMFileName("AVPBooter.vmapple2.x.bin"))
    #expect(!MacOSVMTransfer.isBootROMFileName("AVPBooter.vmapple2.bin"))
    #expect(!MacOSVMTransfer.isBootROMFileName("AVPBooter.vmapple2..bin"))
    #expect(!MacOSVMTransfer.isBootROMFileName("AVPBooter.vmapple2.mBoot-1.bin.txt"))

    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    for name in [
      MacOSVMTransfer.archiveFileName, MacOSVMTransfer.archiveDoneFileName,
      MacOSVMTransfer.checksumFileName, "AVPBooter.vmapple2.bin",
    ] {
      try Data().write(to: directory.appendingPathComponent(name))
    }
    #expect(!MacOSVMTransfer.hasStagedFiles(at: directory))
    try MacOSVMTransfer.removeStagedFiles(at: directory)
    #expect(
      try FileManager.default.contentsOfDirectory(atPath: directory.path) == [
        "AVPBooter.vmapple2.bin"
      ])
  }

  @Test func countsACutShortArchiveAsReclaimable() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    #expect(try MacOSVMTransfer.reclaimableBytes(at: directory) == 0)
    try Data(count: 1000).write(
      to: directory.appendingPathComponent(MacOSVMTransfer.archiveFileName))
    try Data(count: 64).write(
      to: directory.appendingPathComponent(MacOSVMTransfer.checksumFileName))
    try Data(count: 7).write(to: directory.appendingPathComponent("notes.txt"))
    #expect(try MacOSVMTransfer.reclaimableBytes(at: directory) == 1064)
    for name in [MacOSVMTransfer.archiveDoneFileName, MacOSVMTransfer.hardwareModelFileName] {
      try Data("factory\n".utf8).write(to: directory.appendingPathComponent(name))
    }
    try Data(count: 8).write(to: directory.appendingPathComponent("AVPBooter.vmapple2.mBoot-1.bin"))
    #expect(MacOSVMTransfer.isStaged(at: directory))
    #expect(try MacOSVMTransfer.reclaimableBytes(at: directory) == 0)
    #expect(try MacOSVMTransfer.reclaimableBytes(at: directory, hardwareModel: .legacy) == 1088)
  }

  @Test func aPackedArchiveWithoutItsChecksumListIsResumable() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    let archive = directory.appendingPathComponent(MacOSVMTransfer.archiveFileName)
    let done = directory.appendingPathComponent(MacOSVMTransfer.archiveDoneFileName)
    #expect(try !MacOSVMTransfer.hasResumablePackedArchive(at: directory))
    try Data(count: 1000).write(to: archive)
    #expect(try !MacOSVMTransfer.hasResumablePackedArchive(at: directory))
    try Data("factory\n".utf8).write(to: done)
    #expect(!MacOSVMTransfer.isStaged(at: directory))
    #expect(try !MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory))
    #expect(try MacOSVMTransfer.hasResumablePackedArchive(at: directory))
    #expect(try MacOSVMTransfer.reclaimableBytes(at: directory) == 0)
    try Data(count: 8).write(to: directory.appendingPathComponent("AVPBooter.vmapple2.mBoot-1.bin"))
    try Data("factory\n".utf8).write(
      to: directory.appendingPathComponent(MacOSVMTransfer.hardwareModelFileName))
    #expect(try MacOSVMTransfer.hasResumablePackedArchive(at: directory))
    #expect(try !MacOSVMTransfer.hasResumablePackedArchive(at: directory, hardwareModel: .legacy))
    try Data(count: 64).write(
      to: directory.appendingPathComponent(MacOSVMTransfer.checksumFileName))
    #expect(MacOSVMTransfer.isStaged(at: directory))
    #expect(try !MacOSVMTransfer.hasResumablePackedArchive(at: directory))
    try FileManager.default.removeItem(
      at: directory.appendingPathComponent(MacOSVMTransfer.checksumFileName))
    try FileManager.default.removeItem(at: archive)
    #expect(try !MacOSVMTransfer.hasResumablePackedArchive(at: directory))
  }

  @Test func aRecordWhoseStatFailsIsAReadErrorNotAMissingFile() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    for name in [
      MacOSVMTransfer.archiveFileName, "AVPBooter.vmapple2.mBoot-1.bin",
      MacOSVMTransfer.checksumFileName,
    ] {
      try Data().write(to: directory.appendingPathComponent(name))
    }
    for name in [MacOSVMTransfer.archiveDoneFileName, MacOSVMTransfer.hardwareModelFileName] {
      try Data("factory\n".utf8).write(to: directory.appendingPathComponent(name))
    }
    #expect(MacOSVMTransfer.isStaged(at: directory))
    let failing = StatFailingFileManager(failing: MacOSVMTransfer.hardwareModelFileName)
    #expect(MacOSVMTransfer.hasStagedFiles(at: directory, fileManager: failing))
    #expect(throws: MacOSVMTransfer.RecordReadError.self) {
      try MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory, fileManager: failing)
    }
    #expect(throws: MacOSVMTransfer.RecordReadError.self) {
      try MacOSVMTransfer.reclaimableBytes(at: directory, fileManager: failing)
    }
    try FileManager.default.removeItem(
      at: directory.appendingPathComponent(MacOSVMTransfer.checksumFileName))
    let failingDone = StatFailingFileManager(failing: MacOSVMTransfer.archiveDoneFileName)
    #expect(throws: MacOSVMTransfer.RecordReadError.self) {
      try MacOSVMTransfer.hasResumablePackedArchive(at: directory, fileManager: failingDone)
    }
  }

  @Test func removesTheChecksumListFirstAndLeftoverTemporaries() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    for name in [
      MacOSVMTransfer.archiveFileName, "AVPBooter.vmapple2.mBoot-1.bin",
      MacOSVMTransfer.checksumFileName, ".host-model.txt.partial", ".notes.txt.partial",
    ] {
      try Data().write(to: directory.appendingPathComponent(name))
    }
    let names = MacOSVMTransfer.stagedArtifactURLs(at: directory).map(\.lastPathComponent)
    #expect(
      names == [
        MacOSVMTransfer.checksumFileName, ".host-model.txt.partial",
        "AVPBooter.vmapple2.mBoot-1.bin", MacOSVMTransfer.archiveFileName,
      ])
    try MacOSVMTransfer.removeStagedFiles(at: directory)
    #expect(
      try FileManager.default.contentsOfDirectory(atPath: directory.path) == [".notes.txt.partial"])
  }

  @Test func checksumsCoverTheArchiveROMAndModel() {
    #expect(
      MacOSVMTransfer.checksummedFileNames(bootROMFileName: "AVPBooter.vmapple2.x.bin") == [
        MacOSVMTransfer.archiveFileName, "AVPBooter.vmapple2.x.bin",
        MacOSVMTransfer.hardwareModelFileName,
      ])
  }

  @Test func sizesAndRemovesOnlyKnownTransferArtifacts() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }

    let artifacts: [(String, Int)] = [
      (MacOSVMTransfer.checksumFileName, 64),
      (MacOSVMTransfer.archiveFileName, 1024),
      (MacOSVMTransfer.archiveDoneFileName, 8),
      (MacOSVMTransfer.hostVersionFileName, 32),
      (MacOSVMTransfer.hostModelFileName, 16),
      (MacOSVMTransfer.hardwareModelFileName, 8),
      ("AVPBooter.vmapple2.mBoot-13822.81.10.bin", 512),
    ]
    for (name, count) in artifacts {
      try Data(repeating: 0x5A, count: count).write(to: directory.appendingPathComponent(name))
    }
    let notesURL = directory.appendingPathComponent("notes.txt")
    let keepURL = directory.appendingPathComponent("keep.bin")
    try Data("user notes\n".utf8).write(to: notesURL)
    try Data(repeating: 0xAA, count: 2048).write(to: keepURL)

    let expectedSize = artifacts.reduce(UInt64(0)) { $0 + UInt64($1.1) }
    #expect(MacOSVMTransfer.stagedArtifactURLs(at: directory).count == artifacts.count)
    #expect(MacOSVMTransfer.stagedFilesSize(at: directory) == expectedSize)

    try MacOSVMTransfer.removeStagedFiles(at: directory)

    #expect(MacOSVMTransfer.stagedArtifactURLs(at: directory).isEmpty)
    #expect(MacOSVMTransfer.stagedFilesSize(at: directory) == 0)
    #expect(!MacOSVMTransfer.hasStagedFiles(at: directory))
    #expect(try !MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory))
    #expect(try Data(contentsOf: notesURL) == Data("user notes\n".utf8))
    #expect(try Data(contentsOf: keepURL) == Data(repeating: 0xAA, count: 2048))
  }

  @Test func aFolderNamedLikeAnArtifactIsRefusedAndKept() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    let checksum = directory.appendingPathComponent(MacOSVMTransfer.checksumFileName)
    try Data().write(to: checksum)
    var kept = [URL]()
    for name in [MacOSVMTransfer.archiveFileName, ".\(MacOSVMTransfer.archiveFileName).partial"] {
      let folder = directory.appendingPathComponent(name)
      try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
      let notes = folder.appendingPathComponent("notes.txt")
      try Data("mine\n".utf8).write(to: notes)
      kept.append(notes)
    }

    let error = #expect(throws: MacOSVMTransfer.RemovalError.self) {
      try MacOSVMTransfer.removeStagedFiles(at: directory)
    }
    #expect(error?.localizedDescription.contains("folder") == true)
    #expect(!FileManager.default.fileExists(atPath: checksum.path))
    for notes in kept {
      #expect(try Data(contentsOf: notes) == Data("mine\n".utf8))
    }
    for notes in kept {
      #expect(throws: MacOSVMTransfer.RemovalError.self) {
        try MacOSVMTransfer.removeFile(at: notes.deletingLastPathComponent())
      }
      #expect(try Data(contentsOf: notes) == Data("mine\n".utf8))
    }
  }

  @Test func aSymlinkNamedLikeAnArtifactIsRemovedWithoutItsTarget() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let outside = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    for url in [directory, outside] {
      try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    }
    defer {
      try? FileManager.default.removeItem(at: directory)
      try? FileManager.default.removeItem(at: outside)
    }
    let target = outside.appendingPathComponent("notes.txt")
    try Data("mine\n".utf8).write(to: target)
    let folder = outside.appendingPathComponent("folder")
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
    try Data("mine\n".utf8).write(to: folder.appendingPathComponent("notes.txt"))
    try FileManager.default.createSymbolicLink(
      at: directory.appendingPathComponent(MacOSVMTransfer.archiveFileName),
      withDestinationURL: target)
    try FileManager.default.createSymbolicLink(
      at: directory.appendingPathComponent("AVPBooter.vmapple2.mBoot-1.bin"),
      withDestinationURL: folder)

    try MacOSVMTransfer.removeStagedFiles(at: directory)
    #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path).isEmpty)
    #expect(try Data(contentsOf: target) == Data("mine\n".utf8))
    #expect(
      try Data(contentsOf: folder.appendingPathComponent("notes.txt")) == Data("mine\n".utf8))
  }

  @Test func anEmptyTransferDirectoryHasNothingToRemove() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    #expect(try !MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory))
    try MacOSVMTransfer.removeStagedFiles(at: directory)
    try MacOSVMTransfer.removeStagedFiles(at: directory)
    #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path).isEmpty)
    let missing = directory.appendingPathComponent("missing")
    #expect(try !MacOSVMTransfer.hasIncompatibleStagedFiles(at: missing))
    try MacOSVMTransfer.removeStagedFiles(at: missing)
  }

  @Test func aTransferPathThatIsAFileIsAListingErrorNotAnEmptyTransfer() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    let file = directory.appendingPathComponent(MacOSVMTransfer.volumeName)
    try Data("not a directory\n".utf8).write(to: file)
    #expect(throws: MacOSVMTransfer.ListingError.self) {
      try MacOSVMTransfer.hasIncompatibleStagedFiles(at: file)
    }
    #expect(throws: MacOSVMTransfer.ListingError.self) {
      try MacOSVMTransfer.reclaimableBytes(at: file)
    }
    #expect(throws: MacOSVMTransfer.ListingError.self) {
      try MacOSVMTransfer.hasResumablePackedArchive(at: file)
    }
    let error = #expect(throws: MacOSVMTransfer.ListingError.self) {
      try MacOSVMTransfer.removeStagedFiles(at: file)
    }
    let description = error?.localizedDescription ?? ""
    #expect(description.contains("Not a directory"))
    #expect(!description.contains(directory.path))
    #expect(try Data(contentsOf: file) == Data("not a directory\n".utf8))
  }

  @Test func aFailedListingRemovesNothingAndARerunRemovesOnlyArtifacts() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    let artifacts = [
      MacOSVMTransfer.checksumFileName, MacOSVMTransfer.archiveFileName,
      MacOSVMTransfer.archiveDoneFileName, "AVPBooter.vmapple2.mBoot-1.bin",
    ]
    for name in artifacts {
      try Data(name.utf8).write(to: directory.appendingPathComponent(name))
    }
    let notes = directory.appendingPathComponent("notes.txt")
    try Data("user notes\n".utf8).write(to: notes)

    let failing = ListingFailingFileManager()
    #expect(throws: MacOSVMTransfer.ListingError.self) {
      try MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory, fileManager: failing)
    }
    #expect(throws: MacOSVMTransfer.ListingError.self) {
      try MacOSVMTransfer.reclaimableBytes(at: directory, fileManager: failing)
    }
    let error = #expect(throws: MacOSVMTransfer.ListingError.self) {
      try MacOSVMTransfer.removeStagedFiles(at: directory, fileManager: failing)
    }
    let description = error?.localizedDescription ?? ""
    #expect(description.contains("VMXFER"))
    #expect(description.contains("left as it is"))
    #expect(!description.contains(directory.path))
    #expect(failing.removed.isEmpty)
    for name in artifacts {
      #expect(try Data(contentsOf: directory.appendingPathComponent(name)) == Data(name.utf8))
    }
    #expect(try Data(contentsOf: notes) == Data("user notes\n".utf8))

    let recording = ListingFailingFileManager(failsListing: false)
    #expect(try MacOSVMTransfer.hasIncompatibleStagedFiles(at: directory, fileManager: recording))
    var removed = [String]()
    try MacOSVMTransfer.removeStagedFiles(at: directory, fileManager: recording) { url in
      removed.append(url.lastPathComponent)
      try MacOSVMTransfer.removeFile(at: url)
    }
    #expect(removed.first == MacOSVMTransfer.checksumFileName)
    #expect(Set(removed) == Set(artifacts))
    #expect(recording.removed.isEmpty)
    #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path) == ["notes.txt"])
    #expect(try Data(contentsOf: notes) == Data("user notes\n".utf8))
  }

  @Test func cachedBundleMustMatchFactoryDescriptorAndNativeSerial() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let layout = MacOSVMBundleLayout(workDirectory: directory)
    try FileManager.default.createDirectory(at: layout.guest, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: layout.extras, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    try Data().write(to: layout.manifest)
    #expect(!layout.isComplete(for: .factory))
    try Data("factory\n".utf8).write(to: layout.hardwareModelRecord)
    func describe(version: Int) throws {
      let descriptor = try PropertyListSerialization.data(
        fromPropertyList: ["DataRepresentationVersion": version], format: .binary, options: 0)
      try JSONSerialization.data(withJSONObject: ["hardwareModel": descriptor.base64EncodedString()]
      )
      .write(to: layout.configuration)
    }
    try describe(version: 2)
    #expect(!layout.isComplete(for: .factory))
    try Data("Z012345678\n".utf8).write(to: layout.serial)
    try describe(version: 1)
    #expect(!layout.isComplete(for: .factory))
    #expect(!layout.isRestored(for: .factory))
    try describe(version: 2)
    #expect(layout.isComplete(for: .factory))
    #expect(!layout.isComplete(for: .legacy))
  }

  @Test func aLegacyBundleNeedsNoSerialAndRestoredMeansBeforeTheManifest() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let layout = MacOSVMBundleLayout(workDirectory: directory)
    try FileManager.default.createDirectory(at: layout.guest, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: layout.extras, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    let legacy = try #require(Data(base64Encoded: MacOSVMPin.hardwareModelBase64))
    try JSONSerialization.data(withJSONObject: ["hardwareModel": legacy.base64EncodedString()])
      .write(to: layout.configuration)
    try Data("legacy\n".utf8).write(to: layout.hardwareModelRecord)
    #expect(layout.isRestored(for: .legacy))
    #expect(!layout.isComplete(for: .legacy))
    try Data().write(to: layout.manifest)
    #expect(layout.isComplete(for: .legacy))
    #expect(!layout.isComplete(for: .factory))
  }
}

struct MacOSVMProgressTests {
  @Test func roundTripsOneLine() throws {
    let progress = MacOSVMProgress(stage: .downloading, fraction: 0.5, detail: "9 of 18 GB")
    let line = String(decoding: progress.encodedLine(), as: UTF8.self)
    #expect(line.hasSuffix("\n"))
    #expect(MacOSVMProgress.decode(line: line.dropLast()) == progress)
    #expect(MacOSVMProgress.decode(line: "not json") == nil)
  }

  @Test func overallFractionGrowsAcrossStages() {
    let order = MacOSVMProgress.Stage.allCases.map { MacOSVMProgress(stage: $0, fraction: 0.5) }
    let values = order.map(\.overallFraction)
    #expect(values == values.sorted())
    #expect(MacOSVMProgress(stage: .done).overallFraction == 1)
    #expect(MacOSVMProgress(stage: .downloading, fraction: 7).fraction == 1)
  }

  @Test func decodingClampsTheFraction() throws {
    let high = try #require(MacOSVMProgress.decode(line: #"{"stage":"restoring","fraction":3}"#))
    #expect(high.fraction == 1)
    let low = try #require(MacOSVMProgress.decode(line: #"{"stage":"packing","fraction":-2}"#))
    #expect(low.fraction == 0)
    #expect(low.stepFractions == [1, 1, 1, 0])
    #expect(low.stepFractions.allSatisfy { (0...1).contains($0) })
    let none = try #require(MacOSVMProgress.decode(line: #"{"stage":"done"}"#))
    #expect(none.fraction == nil && none.detail == nil)
    #expect(MacOSVMProgress.decode(line: #"{"stage":"unknown"}"#) == nil)
  }

  @Test func stageWeightsCoverEveryStageAndSumToOne() {
    #expect(Set(MacOSVMProgress.weights.keys) == Set(MacOSVMProgress.Stage.allCases))
    let total = MacOSVMProgress.weights.values.reduce(0, +)
    #expect(abs(total - 1) < 1e-9)
    let stages = MacOSVMProgress.Stage.allCases.filter { $0 != .done }
    let last = MacOSVMProgress(stage: stages[stages.count - 1], fraction: 1)
    #expect(abs(last.overallFraction - 1) < 1e-9)
  }
}

struct MacOSVMPhaseTests {
  @Test func everyStageBelongsToOnePhaseStepInOrder() {
    let steps = MacOSVMProgress.Stage.allCases.compactMap { MacOSVMProgress(stage: $0).phaseStep }
    #expect(steps == steps.sorted())
    #expect(Set(steps) == Set(MacOSVMPhaseStep.allCases))
    #expect(MacOSVMProgress(stage: .done).phaseStep == nil)
  }

  @Test func stepFractionsFillTheStepsBeforeTheCurrentOne() {
    let downloading = MacOSVMProgress(stage: .downloading, fraction: 0.5).stepFractions
    #expect(downloading == [1, 0.45, 0, 0])
    let packing = MacOSVMProgress(stage: .checksumming, fraction: 1).stepFractions
    #expect(packing[0...2] == [1, 1, 1])
    #expect(packing[3] > 0.9 && packing[3] < 1)
    #expect(MacOSVMProgress(stage: .done).stepFractions == [1, 1, 1, 1])
  }

  @Test func workLayoutCountsAPartialOrFinishedDownload() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: directory) }
    let layout = MacOSVMWorkLayout(workDirectory: directory)
    #expect(layout.downloadedBytes() == 0)
    try FileManager.default.createDirectory(
      at: layout.ipswDirectory, withIntermediateDirectories: true)
    try Data(count: 3).write(to: layout.ipswPartial)
    #expect(layout.downloadedBytes() == 3)
    try FileManager.default.moveItem(at: layout.ipswPartial, to: layout.ipsw)
    #expect(layout.downloadedBytes() == 3)
    #expect(layout.ipsw.lastPathComponent == MacOSVMPin.ipswFileName)
  }

  @Test func workLayoutCountsTheRestoredBundleByItsAllocatedBlocks() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: directory) }
    let work = MacOSVMWorkLayout(workDirectory: directory)
    let bundle = MacOSVMBundleLayout(workDirectory: directory)
    #expect(work.restoredBytes() == 0)
    try FileManager.default.createDirectory(at: bundle.guest, withIntermediateDirectories: true)
    try Data(repeating: 0x11, count: 65_536).write(to: bundle.auxiliary)
    let disk = try FileHandle(
      forWritingTo: {
        FileManager.default.createFile(atPath: bundle.disk.path, contents: nil)
        return bundle.disk
      }())
    try disk.truncate(atOffset: 1_000_000_000)
    try disk.seek(toOffset: 0)
    try disk.write(contentsOf: Data(repeating: 0x22, count: 4096))
    try disk.close()
    let restored = work.restoredBytes()
    #expect(restored >= 65_536 + 4096)
    #expect(restored < 100_000_000)
    try FileManager.default.createDirectory(
      at: work.ipswDirectory, withIntermediateDirectories: true)
    try Data(count: 3).write(to: work.ipsw)
    #expect(work.restoredBytes() == restored)
  }
}

struct MacOSVMSerialTests {
  @Test func derivesVirtualizationFrameworksDefaultSerial() {
    #expect(MacOSVMSerial.derive(ecid: 0) == "ZTD73MF6NC")
    #expect(MacOSVMSerial.derive(ecid: 1) == "ZWM714GVWQ")
    #expect(MacOSVMSerial.derive(ecid: 0x0123_4567_89AB_CDEF) == "ZGL7JXF4FW")
    #expect(MacOSVMSerial.derive(ecid: 0xFEDC_BA98_7654_3210) == "ZD1RLY12NM")
  }

  @Test func matchesLibcxxMersenneTwister() {
    var generator = MersenneTwister64(seed: 5489)
    #expect(generator.next() == 14_514_284_786_278_117_030)
  }

  @Test func readsTheECIDFromAMachineIdentifier() throws {
    let data = try PropertyListSerialization.data(
      fromPropertyList: ["ECID": NSNumber(value: UInt64(0xFEDC_BA98_7654_3210))], format: .binary,
      options: 0)
    #expect(MacOSVMSerial.ecid(machineIdentifier: data) == 0xFEDC_BA98_7654_3210)
    #expect(MacOSVMSerial.ecid(machineIdentifier: Data("x".utf8)) == nil)
    let largest = try PropertyListSerialization.data(
      fromPropertyList: ["ECID": NSNumber(value: UInt64.max)], format: .binary, options: 0)
    #expect(MacOSVMSerial.ecid(machineIdentifier: largest) == UInt64.max)
    for value: Any in [true, false, -1, Int64.min, 1.5, 2.0, "5"] {
      let data = try PropertyListSerialization.data(
        fromPropertyList: ["ECID": value], format: .binary, options: 0)
      #expect(MacOSVMSerial.ecid(machineIdentifier: data) == nil, "\(value)")
    }
  }
}

struct MacOSVMAuxiliaryTests {
  func aux(version: UInt64, extra: Int = 0) -> Data {
    var data = Data(
      count: MacOSVMBundleLayout.auxiliaryHeaderBytes + MacOSVMBundleLayout.auxiliaryFlashBytes
        + extra)
    for (index, word) in [0x271D_AD97_FEB3_D5A5, version, 1].enumerated() {
      withUnsafeBytes(of: UInt64(word).littleEndian) {
        data.replaceSubrange((index * 8)..<(index * 8 + 8), with: $0)
      }
    }
    data[MacOSVMBundleLayout.auxiliaryHeaderBytes] = 0xAA
    data[
      MacOSVMBundleLayout.auxiliaryHeaderBytes + MacOSVMBundleLayout.auxiliaryFlashBytes - 1] = 0xBB
    if extra > 0 { data[data.count - 1] = 0xCC }
    return data
  }

  @Test func keepsOnlyTheFlashOfAVersion2File() throws {
    let flash = try MacOSVMBundleLayout.auxiliaryFlash(aux(version: 2, extra: 8348))
    #expect(flash.count == MacOSVMBundleLayout.auxiliaryFlashBytes)
    #expect(flash.first == 0xAA && flash.last == 0xBB)
  }

  @Test func aVersion1FileIsHeaderAndFlashOnly() throws {
    #expect(
      try MacOSVMBundleLayout.auxiliaryFlash(aux(version: 1)).count
        == MacOSVMBundleLayout.auxiliaryFlashBytes)
    #expect(throws: MacOSVMBundleError.self) {
      try MacOSVMBundleLayout.auxiliaryFlash(aux(version: 1, extra: 1))
    }
    #expect(throws: MacOSVMBundleError.self) {
      try MacOSVMBundleLayout.auxiliaryFlash(aux(version: 3))
    }
  }

  @Test func refusesABadMagicKindOrShortFile() {
    var badMagic = aux(version: 2)
    badMagic[0] ^= 0xFF
    var badKind = aux(version: 2)
    badKind[16] = 2
    let short = aux(version: 2).prefix(
      MacOSVMBundleLayout.auxiliaryHeaderBytes + MacOSVMBundleLayout.auxiliaryFlashBytes - 1)
    for data in [badMagic, badKind, Data(short), aux(version: 2).prefix(23), Data()] {
      #expect(throws: MacOSVMBundleError.self) {
        try MacOSVMBundleLayout.auxiliaryFlash(Data(data))
      }
    }
  }
}

private final class ListingFailingFileManager: FileManager, @unchecked Sendable {
  let failsListing: Bool
  private(set) var removed: [String] = []

  init(failsListing: Bool = true) {
    self.failsListing = failsListing
    super.init()
  }

  override func contentsOfDirectory(atPath path: String) throws -> [String] {
    if failsListing {
      throw CocoaError(
        .fileReadUnknown,
        userInfo: [NSUnderlyingErrorKey: POSIXError(.EIO), NSFilePathErrorKey: path])
    }
    return try super.contentsOfDirectory(atPath: path)
  }

  override func removeItem(at url: URL) throws {
    removed.append(url.lastPathComponent)
    try super.removeItem(at: url)
  }
}

private final class StatFailingFileManager: FileManager, @unchecked Sendable {
  let failing: String

  init(failing: String) {
    self.failing = failing
    super.init()
  }

  override func fileExists(atPath path: String) -> Bool {
    (path as NSString).lastPathComponent == failing ? false : super.fileExists(atPath: path)
  }

  override func attributesOfItem(atPath path: String) throws -> [FileAttributeKey: Any] {
    if (path as NSString).lastPathComponent == failing {
      throw CocoaError(.fileReadUnknown, userInfo: [NSFilePathErrorKey: path])
    }
    return try super.attributesOfItem(atPath: path)
  }
}
