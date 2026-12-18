import Foundation

public enum MacOSVMModelSupport: String, Equatable, Sendable, Decodable, CaseIterable {
  case qualified
  case unverified
  case unsupported

  public init(catalogValue: String?) {
    self = catalogValue.flatMap(MacOSVMModelSupport.init(rawValue:)) ?? .unsupported
  }
}

public enum MacOSVMHardwareEligibility {
  public static func offeredSupport(
    _ support: MacOSVMModelSupport, developerBuild: Bool
  ) -> MacOSVMModelSupport {
    support == .unverified && !developerBuild ? .unsupported : support
  }

  public static func effectiveSupport(
    for deviceIdentifier: String,
    in catalog: ValidatedSupportCatalog
  ) -> MacOSVMModelSupport {
    guard case .admitted(let record) = catalog.admission(for: deviceIdentifier) else {
      return .unsupported
    }
    return record.macOSVMSupport
  }
}
