import Foundation

public struct MacOSVMHostFacts: Equatable, Sendable {
  public let transferPartition: MacOSVMPartition?
  public let transferAlreadyStaged: Bool
  public let transferHasIncompatibleRestore: Bool
  public let transferAvailableBytes: UInt64?
  public let macOSFreeBytes: UInt64
  public let downloadedBytes: UInt64
  public let restoredBytes: UInt64
  public let transferHasPackedArchive: Bool

  public init(
    transferPartition: MacOSVMPartition?, transferAlreadyStaged: Bool, macOSFreeBytes: UInt64,
    downloadedBytes: UInt64 = 0, restoredBytes: UInt64 = 0,
    transferHasIncompatibleRestore: Bool = false, transferAvailableBytes: UInt64? = nil,
    transferHasPackedArchive: Bool = false
  ) {
    self.transferHasPackedArchive = transferHasPackedArchive
    self.transferPartition = transferPartition
    self.transferAlreadyStaged = transferAlreadyStaged
    self.macOSFreeBytes = macOSFreeBytes
    self.downloadedBytes = downloadedBytes
    self.restoredBytes = restoredBytes
    self.transferHasIncompatibleRestore = transferHasIncompatibleRestore
    self.transferAvailableBytes = transferAvailableBytes
  }
}

public struct MacOSVMPartition: Equatable, Sendable {
  public let deviceIdentifier: String
  public let sizeBytes: UInt64

  public init(deviceIdentifier: String, sizeBytes: UInt64) {
    self.deviceIdentifier = deviceIdentifier
    self.sizeBytes = sizeBytes
  }
}

public enum MacOSVMTransferPlan: Equatable, Sendable {
  case reuse(MacOSVMPartition)
  case create(bytes: UInt64)
}

public enum MacOSVMAvailability: Equatable, Sendable {
  case available(MacOSVMTransferPlan, note: String)
  case unavailable(reason: String)

  public var isAvailable: Bool {
    if case .available = self { return true }
    return false
  }

  public var text: String {
    switch self {
    case .available(_, let note): note
    case .unavailable(let reason): reason
    }
  }
}

public enum MacOSVMSpace {
  public static func evaluate(
    host: MacOSVMHostFacts?,
    omarchyBytes: UInt64,
    freeAfterOmarchyBytes: UInt64,
    macOSFreeAfterInstallBytes: UInt64
  ) -> MacOSVMAvailability {
    guard let host else {
      return .unavailable(reason: "Couldn’t check this Mac’s disk for the macOS VM.")
    }
    let time = "\(MacOSVMBudget.minutesLow)–\(MacOSVMBudget.minutesHigh) minutes"
    if omarchyBytes < MacOSVMBudget.minimumOmarchyBytes {
      return .unavailable(
        reason:
          "Give Omarchy at least \(gigabytes(MacOSVMBudget.minimumOmarchyBytes, rounding: .up)) to fit the macOS VM."
      )
    }
    if host.transferAlreadyStaged, let partition = host.transferPartition {
      return .available(
        .reuse(partition),
        note:
          "The restored macOS VM is already on VMXFER. Omarchy imports it after its first start; no download."
      )
    }
    let work = workBytes(host)
    if macOSFreeAfterInstallBytes < work {
      return .unavailable(
        reason:
          "Needs \(gigabytes(work, rounding: .up)) free in macOS while it works; macOS will have about \(gigabytes(macOSFreeAfterInstallBytes, rounding: .down))."
      )
    }
    if let partition = host.transferPartition {
      guard partition.sizeBytes >= MacOSVMBudget.minimumTransferPartitionBytes else {
        return .unavailable(
          reason:
            "The VMXFER partition is \(gigabytes(partition.sizeBytes, rounding: .down)); the macOS VM needs at least \(gigabytes(MacOSVMBudget.minimumTransferPartitionBytes, rounding: .up))."
        )
      }
      guard let available = host.transferAvailableBytes else {
        return .unavailable(
          reason:
            "Couldn’t read the free space on the VMXFER partition (\(partition.deviceIdentifier)); mount it in Disk Utility, then check this Mac again."
        )
      }
      let required =
        host.transferHasPackedArchive
        ? MacOSVMBudget.packedTransferRemainderBytes : MacOSVMBudget.minimumTransferAvailableBytes
      if available < required {
        return .unavailable(
          reason:
            "The VMXFER partition has \(gigabytes(available, rounding: .down)) free; the macOS VM needs at least \(gigabytes(required, rounding: .up))."
        )
      }
      let destination =
        host.transferHasIncompatibleRestore
        ? "onto your VMXFER partition (replacing the older macOS VM transfer there)"
        : host.transferHasPackedArchive
          ? "onto your VMXFER partition (keeping the copy already packed there)"
          : "onto your VMXFER partition"
      return .available(
        .reuse(partition),
        note:
          "Downloads macOS from Apple while Omarchy installs, then restores the VM \(destination): "
          + "about \(gigabytes(work, rounding: .up)) free in macOS while it works (given back), \(time)."
      )
    }
    let needed = MacOSVMBudget.newTransferPartitionBytes
    guard freeAfterOmarchyBytes >= needed else {
      let short = needed - freeAfterOmarchyBytes
      let need =
        "Needs \(gigabytes(needed, rounding: .up)) of free disk space after Omarchy for a VMXFER partition"
      if freeAfterOmarchyBytes == 0 {
        return .unavailable(reason: need + "; the installer never shrinks macOS for it.")
      }
      let gigabyte: UInt64 = 1_000_000_000
      let shortRounded = (short + gigabyte - 1) / gigabyte * gigabyte
      guard omarchyBytes - MacOSVMBudget.minimumOmarchyBytes >= shortRounded else {
        return .unavailable(
          reason: need
            + "; there is \(gigabytes(freeAfterOmarchyBytes, rounding: .down)), and Omarchy can’t be smaller than \(gigabytes(MacOSVMBudget.minimumOmarchyBytes, rounding: .up)) with the macOS VM."
        )
      }
      return .unavailable(
        reason: need + ": make Omarchy \(gigabytes(shortRounded, rounding: .up)) smaller.")
    }
    let total = needed + work
    return .available(
      .create(bytes: needed),
      note:
        "Downloads macOS from Apple while Omarchy installs, then restores the VM: about \(gigabytes(total, rounding: .up)) "
        + "(a \(gigabytes(needed, rounding: .up)) VMXFER partition after Omarchy, and \(gigabytes(work, rounding: .up)) free in macOS while it works, given back), \(time)."
    )
  }

  static func workBytes(_ host: MacOSVMHostFacts) -> UInt64 {
    let imageShare =
      MacOSVMBudget.workBytes - MacOSVMBudget.guestWorkBytes - MacOSVMBudget.workSlackBytes
    let credit =
      min(host.downloadedBytes, imageShare) + min(host.restoredBytes, MacOSVMBudget.guestWorkBytes)
    return MacOSVMBudget.workBytes - credit
  }

  static func gigabytes(_ bytes: UInt64, rounding: FloatingPointRoundingRule) -> String {
    "\(Int((Double(bytes) / 1_000_000_000).rounded(rounding))) GB"
  }
}
