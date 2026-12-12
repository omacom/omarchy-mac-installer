import Foundation

public struct MacOSVMProgress: Codable, Equatable, Sendable {
  public enum Stage: String, Codable, Sendable, CaseIterable {
    case preparingDisk
    case downloading
    case verifying
    case restoring
    case finishing
    case packing
    case checksumming
    case cleaningUp
    case done
  }

  public let stage: Stage
  public let fraction: Double?
  public let detail: String?

  public init(stage: Stage, fraction: Double? = nil, detail: String? = nil) {
    self.stage = stage
    self.fraction = fraction.map { min(1, max(0, $0)) }
    self.detail = detail
  }

  private enum CodingKeys: String, CodingKey { case stage, fraction, detail }

  public init(from decoder: Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    self.init(
      stage: try container.decode(Stage.self, forKey: .stage),
      fraction: try container.decodeIfPresent(Double.self, forKey: .fraction),
      detail: try container.decodeIfPresent(String.self, forKey: .detail))
  }

  public var title: String {
    switch stage {
    case .preparingDisk: "Preparing the VMXFER partition"
    case .downloading: "Downloading macOS from Apple"
    case .verifying: "Checking the download"
    case .restoring: "Restoring the macOS VM"
    case .finishing: "Finishing the VM bundle"
    case .packing: "Copying the VM to VMXFER"
    case .checksumming: "Checking the copy"
    case .cleaningUp: "Giving the space back to macOS"
    case .done: "The macOS VM is ready for Omarchy"
    }
  }

  static let weights: [Stage: Double] = [
    .preparingDisk: 0.01, .downloading: 0.35, .verifying: 0.04, .restoring: 0.35,
    .finishing: 0.05, .packing: 0.15, .checksumming: 0.04, .cleaningUp: 0.01, .done: 0,
  ]

  public var overallFraction: Double {
    var before = 0.0
    for stage in Stage.allCases {
      if stage == self.stage { break }
      before += Self.weights[stage] ?? 0
    }
    if stage == .done { return 1 }
    return min(1, before + (Self.weights[stage] ?? 0) * (fraction ?? 0))
  }

  public var phaseStep: MacOSVMPhaseStep? {
    switch stage {
    case .preparingDisk: .partition
    case .downloading, .verifying: .download
    case .restoring, .finishing: .restore
    case .packing, .checksumming, .cleaningUp: .pack
    case .done: nil
    }
  }

  public var stepFractions: [Double] {
    guard let current = phaseStep else {
      return MacOSVMPhaseStep.allCases.map { _ in 1 }
    }
    let within = fraction ?? 0
    let progress: Double =
      switch stage {
      case .preparingDisk: within
      case .downloading: within * 0.9
      case .verifying: 0.9 + within * 0.1
      case .restoring: within * 0.9
      case .finishing: 0.9 + within * 0.1
      case .packing: within * 0.8
      case .checksumming: 0.8 + within * 0.15
      case .cleaningUp: 0.95 + within * 0.05
      case .done: 1
      }
    return MacOSVMPhaseStep.allCases.map { step in
      step < current ? 1 : step == current ? min(1, max(0, progress)) : 0
    }
  }

  public func encodedLine() -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    var data = (try? encoder.encode(self)) ?? Data()
    data.append(UInt8(ascii: "\n"))
    return data
  }

  public static func decode(line: some StringProtocol) -> MacOSVMProgress? {
    try? JSONDecoder().decode(MacOSVMProgress.self, from: Data(line.utf8))
  }
}

public enum MacOSVMPhaseStep: Int, CaseIterable, Comparable, Sendable {
  case partition
  case download
  case restore
  case pack

  public static func < (left: Self, right: Self) -> Bool { left.rawValue < right.rawValue }

  public var title: String {
    switch self {
    case .partition: "VMXFER partition"
    case .download: "Downloading macOS"
    case .restore: "Restoring the VM"
    case .pack: "Packing onto VMXFER"
    }
  }
}
