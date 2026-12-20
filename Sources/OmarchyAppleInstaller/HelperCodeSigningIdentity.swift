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

    /// Validates an already catalog-authenticated payload Recovery app bundle
    /// (`esp/aurora/recovery/`) with `/usr/bin/codesign --verify --deep --strict`
    /// and derives a payload-bound pinned CDHash requirement (`cdhash H"..."`)
    /// tied to `RecoveryTemplateIdentity.identifier`.
    ///
    /// Channel OS images ship an ad-hoc-signed arm64 Recovery app authenticated
    /// by the signed catalog's payload SHA-256 and `omarchy-recovery-app.json`,
    /// whereas the installer app's own bundled template is re-signed under the
    /// installer's Developer ID team or build-specific CDHash. Pinning the
    /// payload app's own verified CDHash enforces signature integrity both at
    /// preflight and after staging onto the stub APFS volume without rejecting
    /// valid ad-hoc-signed channel images.
    public static func resolvePayloadRecoveryRequirement(at url: URL) throws -> String {
      let verifyResult = try AccountNativeCommand.run(
        "/usr/bin/codesign",
        ["--verify", "--deep", "--strict", url.path]
      )
      guard verifyResult.status == 0 else {
        throw RecoveryBundleInventoryError.signatureRejected
      }

      let displayResult = try AccountNativeCommand.run(
        "/usr/bin/codesign",
        ["--display", "--verbose=4", url.path]
      )
      guard displayResult.status == 0,
        let details = String(data: displayResult.output, encoding: .utf8)
      else {
        throw RecoveryBundleInventoryError.signatureRejected
      }

      var identifiers = Set<String>()
      var cdhashes = Set<String>()
      for rawLine in details.split(whereSeparator: \.isNewline) {
        let line = rawLine.trimmingCharacters(in: .whitespaces)
        if line.hasPrefix("Identifier=") {
          identifiers.insert(String(line.dropFirst("Identifier=".count)))
        } else if line.hasPrefix("CDHash=") {
          cdhashes.insert(String(line.dropFirst("CDHash=".count)))
        }
      }

      guard identifiers == [RecoveryTemplateIdentity.identifier],
        cdhashes.count == 1,
        let cdhash = cdhashes.first
      else {
        throw RecoveryBundleInventoryError.signatureRejected
      }

      let requirement = "cdhash H\"\(cdhash)\""
      guard HelperCodeSigningIdentity.isValidRecoveryPinnedCDHashRequirement(requirement) else {
        throw RecoveryBundleInventoryError.signatureRejected
      }
      return requirement
    }
  }
#endif
