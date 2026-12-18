import Foundation

public enum MacOSVMPin {
  public static let ipswFileName = "UniversalMac_26.4_25E246_Restore.ipsw"
  public static let ipswURL = URL(
    string:
      "https://updates.cdn-apple.com/2026WinterFCS/fullrestores/122-00766/062A6121-2ABE-45D7-BCB1-72B666B6D2C2/UniversalMac_26.4_25E246_Restore.ipsw"
  )!
  public static let ipswSHA1 = "177baf85518c6e9cebf83990e11e59259b5c97dd"

  public static let bundleName = "tahoe-26.4-25E246-restore"

  public static let diskBytes: UInt64 = 160 * 1024 * 1024 * 1024
  public static let preferredCPUCount = 8
  public static let preferredMemoryBytes: UInt64 = 16 * 1024 * 1024 * 1024

  public static let guestMACAddress = "a2:c4:07:46:92:d5"
  public static let guestMACDerivationName = "macos"
  public static let display = (width: 2560, height: 1600, pixelsPerInch: 200)

  public static let hardwareModelBase64 =
    "YnBsaXN0MDDTAQIDBAUGXxAZRGF0YVJlcHJlc2VudGF0aW9uVmVyc2lvbl8QD1BsYXRmb3JtVmVyc2lvbl8QEk1pbmltdW1TdXBwb3J0ZWRPUxABEAKjBwgIEA0QAAgPKz1SVFZaXAAAAAAAAAEBAAAAAAAAAAkAAAAAAAAAAAAAAAAAAABe"

  public static let bootROMPath =
    "/System/Library/Frameworks/Virtualization.framework/Resources/AVPBooter.vmapple2.bin"

  public static func restoreResources(
    hostCPUCount: Int, hostMemoryBytes: UInt64,
    minimumCPUCount: Int, minimumMemoryBytes: UInt64,
    maximumCPUCount: Int, maximumMemoryBytes: UInt64
  ) -> (cpuCount: Int, memoryBytes: UInt64) {
    let mebibyte: UInt64 = 1024 * 1024
    let cpus = max(
      min(preferredCPUCount, max(hostCPUCount, 1), maximumCPUCount), minimumCPUCount)
    let halfHost = hostMemoryBytes / 2 / mebibyte * mebibyte
    let memory = max(
      min(preferredMemoryBytes, halfHost, maximumMemoryBytes), minimumMemoryBytes)
    return (cpus, memory)
  }

  public static let restorerName = "omarchy-macos-vm-restore"
  public static let restorerVersion = "2"
}

public enum MacOSVMHardwareModel: String, CaseIterable, Sendable {
  case factory
  case legacy

  public static let `default`: Self = .factory

  public init?(cliValue: String) {
    switch cliValue {
    case "factory", "factory-v2":
      self = .factory
    case "legacy":
      self = .legacy
    default:
      return nil
    }
  }

  public func acceptsDescriptor(_ data: Data) -> Bool {
    guard
      let document = try? PropertyListSerialization.propertyList(from: data, format: nil)
        as? [String: Any], let version = document["DataRepresentationVersion"] as? NSNumber
    else { return false }
    return version.intValue == (self == .factory ? 2 : 1)
  }

  public var provenance: String {
    switch self {
    case .legacy: "hardware model v1 forced"
    case .factory: "restore image's factory hardware model, native serial"
    }
  }
}

public enum MacOSVMBudget {
  public static let workBytes: UInt64 = 60_000_000_000
  public static let guestWorkBytes: UInt64 = 35_000_000_000
  public static let workSlackBytes: UInt64 = 5_000_000_000
  public static let newTransferPartitionBytes: UInt64 = 50_000_000_000
  public static let minimumTransferPartitionBytes: UInt64 = 40_000_000_000
  public static let minimumTransferAvailableBytes: UInt64 = 35_000_000_000
  public static let packedTransferRemainderBytes: UInt64 = 1_000_000_000
  public static let minimumOmarchyBytes: UInt64 = 120_000_000_000
  public static let minutesLow = 30
  public static let minutesHigh = 60
}
