#if os(macOS)
  import CryptoKit
  import Foundation
  import Testing

  @testable import OmarchyAppleInstallerTrustCore

  struct MacOSVMCatalogGatingTests {
    private func signedCatalog(models: [(deviceIdentifier: String, macOSVMSupport: String?)]) throws
      -> ValidatedSupportCatalog
    {
      let key = Curve25519.Signing.PrivateKey()
      let publicKey = key.publicKey.rawRepresentation
      let trustRoot = try AppOwnedTrustRoot(
        rawRepresentation: publicKey,
        expectedFingerprint: SHA256Digest(hashing: publicKey).rawValue)
      let modelJSON = models.map { entry -> String in
        let supportField =
          entry.macOSVMSupport.map { ",\"macOSVMSupport\":\"\($0)\"" } ?? ""
        return """
          {"deviceIdentifier":"\(entry.deviceIdentifier)","status":"enabled","asahiInstallerTag":"v0.9.2","asahiInstallerRevision":"\(String(repeating: "a", count: 40))","asahiInstallerDataRevision":"\(String(repeating: "b", count: 40))","downstreamRevision":"\(String(repeating: "c", count: 40))","engineVersion":"v0.9.2-omarchy.1","engineDigest":"sha256:\(String(repeating: "1", count: 64))","metadataDigest":"sha256:\(String(repeating: "2", count: 64))","payloadDigest":"sha256:\(String(repeating: "3", count: 64))","evidenceRevision":"omarchy-mac-edge-2026.11.22-0123456789ab","engineArtifact":{"sourceURL":"https://downloads.example.com/engine.tar.gz","fileName":"engine.tar.gz","sizeBytes":1},"metadataArtifact":{"sourceURL":"https://downloads.example.com/metadata.json","fileName":"metadata.json","sizeBytes":1},"payloadArtifact":{"sourceURL":"https://downloads.example.com/payload.zip","fileName":"payload.zip","sizeBytes":1}\(supportField)}
          """
      }.joined(separator: ",")
      let payload = Data(
        """
        {"schemaVersion":4,"sequence":100,"issuedAt":"2026-11-22T00:00:00Z","models":[\(modelJSON)]}
        """.utf8)
      let signature = try key.signature(for: payload)
      return try AppleInstallerTrustCore().validateSupportCatalog(
        payload: payload, signature: signature, trustRoot: trustRoot, now: Date(),
        expectedChannel: nil)
    }

    @Test func unknownOrMissingCatalogTierReadsAsUnsupported() {
      #expect(MacOSVMModelSupport(catalogValue: nil) == .unsupported)
      #expect(MacOSVMModelSupport(catalogValue: "experimental") == .unsupported)
      #expect(MacOSVMModelSupport(catalogValue: "Qualified") == .unsupported)
      #expect(MacOSVMModelSupport(catalogValue: "qualified") == .qualified)
      #expect(MacOSVMModelSupport(catalogValue: "unverified") == .unverified)
      #expect(MacOSVMModelSupport(catalogValue: "unsupported") == .unsupported)
    }

    @Test func signedCatalogDecodesQualifiedUnverifiedUnsupportedAndOmitted() throws {
      let catalog = try signedCatalog(models: [
        ("apple,j314c", "qualified"),
        ("apple,j314s", "unverified"),
        ("apple,j274", "unsupported"),
        ("apple,j413", nil),
      ])

      #expect(
        MacOSVMHardwareEligibility.effectiveSupport(for: "apple,j314c", in: catalog) == .qualified)
      #expect(
        MacOSVMHardwareEligibility.effectiveSupport(for: "apple,j314s", in: catalog) == .unverified)
      #expect(
        MacOSVMHardwareEligibility.effectiveSupport(for: "apple,j274", in: catalog) == .unsupported)
      #expect(
        MacOSVMHardwareEligibility.effectiveSupport(for: "apple,j413", in: catalog) == .unsupported)
      #expect(
        MacOSVMHardwareEligibility.effectiveSupport(for: "apple,j293", in: catalog) == .unsupported)
    }

    @Test func theSignedCatalogDecidesNotABoardTableInCode() throws {
      let catalog = try signedCatalog(models: [("apple,k999z", "unverified")])
      #expect(
        MacOSVMHardwareEligibility.effectiveSupport(for: "apple,k999z", in: catalog) == .unverified)
      #expect(
        MacOSVMHardwareEligibility.offeredSupport(
          MacOSVMHardwareEligibility.effectiveSupport(for: "apple,k999z", in: catalog),
          developerBuild: false) == .unsupported)
    }

    @Test func anUnknownTierInTheCatalogFailsClosedWithoutRefusingTheCatalog() throws {
      let catalog = try signedCatalog(models: [
        ("apple,j314c", "experimental"), ("apple,j314s", "unverified"),
      ])
      guard case .admitted(let record) = catalog.admission(for: "apple,j314c") else {
        Issue.record("the base install must stay admitted")
        return
      }
      #expect(record.macOSVMSupport == .unsupported)
      #expect(
        MacOSVMHardwareEligibility.effectiveSupport(for: "apple,j314s", in: catalog) == .unverified)
    }
  }
#endif
