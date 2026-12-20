#if os(macOS)
  import Darwin
  import Foundation
  import RecoveryAccountCore

  /// Shared code-signing requirement derivation and verification helpers used
  /// by the privileged helper for both the native Recovery template and the
  /// restore-image decoder (decoupled from `RestoreImageHelper.swift` so
  /// `RestoreImageHelper` can be retired in Phase 5 without breaking Recovery
  /// handoff identity enforcement).
  public enum HelperCodeSigningIdentity {
    private static let teamIDPattern = #"\A[A-Z0-9]{10}\z"#
    private static let recoveryPinnedCDHashPattern = #"\Acdhash H"[0-9a-f]{40,64}"\z"#

    /// Extracts the 10-character Apple Developer Team ID from the helper's
    /// Developer ID client requirement string, or returns `nil` for ad hoc or
    /// foreign client requirements.
    public static func teamIdentifier(
      inClientRequirement client: String,
      appIdentifier: String = InstallerProductIdentity.appIdentifier
    ) -> String? {
      let prefix =
        "anchor apple generic and identifier \"\(appIdentifier)\""
        + " and certificate leaf[subject.OU] = \""
      guard client.hasPrefix(prefix), client.hasSuffix("\"") else {
        return nil
      }
      let team = String(client.dropFirst(prefix.count).dropLast())
      guard isValidTeamIdentifier(team) else {
        return nil
      }
      return team
    }

    public static func isValidTeamIdentifier(_ team: String) -> Bool {
      team.range(of: teamIDPattern, options: .regularExpression) != nil
    }

    /// TN3127 Developer ID Application designated requirement for a bundled
    /// component signed under `identifier` by `team`.
    public static func developerIDRequirement(identifier: String, team: String) -> String {
      "anchor apple generic and identifier \"\(identifier)\""
        + " and certificate 1[field.1.2.840.113635.100.6.2.6]"
        + " and certificate leaf[field.1.2.840.113635.100.6.1.13]"
        + " and certificate leaf[subject.OU] = \"\(team)\""
    }

    public static func isValidRecoveryPinnedCDHashRequirement(_ requirement: String) -> Bool {
      requirement.range(of: recoveryPinnedCDHashPattern, options: .regularExpression) != nil
    }

    /// Validates that `requirement` is one of the two helper-enforced native
    /// Recovery template identities: either an exact pinned CDHash
    /// (`cdhash H"..."`) or a TN3127 Developer ID Application requirement for
    /// `RecoveryTemplateIdentity.identifier` and a 10-character team ID.
    public static func isAcceptedRecoveryRequirement(_ requirement: String) -> Bool {
      if isValidRecoveryPinnedCDHashRequirement(requirement) {
        return true
      }
      let escapedID = NSRegularExpression.escapedPattern(
        for: RecoveryTemplateIdentity.identifier
      )
      let developerIDPattern =
        #"\Aanchor apple generic and identifier ""# + escapedID + #"""#
        + #" and certificate 1\[field\.1\.2\.840\.113635\.100\.6\.2\.6\]"#
        + #" and certificate leaf\[field\.1\.2\.840\.113635\.100\.6\.1\.13\]"#
        + #" and certificate leaf\[subject\.OU\] = "[A-Z0-9]{10}"\z"#
      return requirement.range(of: developerIDPattern, options: .regularExpression) != nil
    }
  }

  /// Injectable code-signing verifier so Recovery bundle and template checks
  /// can be verified with real `codesign` or deterministic mocks in tests.
  public protocol BundleCodeSigningVerifying: Sendable {
    func verifyBundle(at url: URL, requirement: String) throws
  }

  /// Live `/usr/bin/codesign --verify --deep --strict -R=<requirement>` verifier
  /// enforcing that `requirement` is a valid helper-derived Recovery identity.
  public struct LiveCodesignBundleVerifier: BundleCodeSigningVerifying {
    public init() {}

    public func verifyBundle(at url: URL, requirement: String) throws {
      guard HelperCodeSigningIdentity.isAcceptedRecoveryRequirement(requirement) else {
        throw RecoveryBundleInventoryError.signatureRejected
      }
      let result = try AccountNativeCommand.run(
        "/usr/bin/codesign",
        ["--verify", "--deep", "--strict", "-R=" + requirement, url.path]
      )
      guard result.status == 0 else {
        throw RecoveryBundleInventoryError.signatureRejected
      }
    }
  }
#endif
