#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class HelperCatalogAuthenticatorTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_788_000_000)

    func testCompiledProductionTrustRootMatchesRepositoryTrustRootAndReleaseDescriptor() throws {
      let releaseDir = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("Release", isDirectory: true)
      let repoPublicKey = try Data(
        contentsOf: releaseDir.appendingPathComponent("trust-root.ed25519.pub"))
      let repoDescriptor = try Data(
        contentsOf: releaseDir.appendingPathComponent("release.json"))
      let config = try InstallerReleaseConfigurationLoader().load(
        descriptor: repoDescriptor,
        trustRootPublicKey: repoPublicKey
      )

      let compiled = try HelperCatalogAuthenticator.compiledProductionTrustRoot()
      XCTAssertEqual(compiled.rawRepresentation, repoPublicKey)
      XCTAssertEqual(compiled.fingerprint, config.trustRoot.fingerprint)
    }

    func testFirstRunUpgradeFromV242InitializesRootStoreAtomicallyAndRejectsRollbackAndReuse()
      throws
    {
      let fixture = try makeFixture(sequence: 40, channel: "stable")
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      // Upgrade from v2.4.2: workingDirectory exists (0700) with no accepted-catalogs yet.
      let storeDir = fixture.workingDirectory.appendingPathComponent(
        HelperCatalogAuthenticator.rootStoreDirectoryName,
        isDirectory: true
      )
      XCTAssertFalse(FileManager.default.fileExists(atPath: storeDir.path))

      let authenticator = fixture.makeAuthenticator()
      let first = try authenticator.authenticate(
        envelope: fixture.envelope,
        request: fixture.request,
        identity: fixture.identity,
        verifiedArtifacts: fixture.verifiedArtifacts,
        operation: .install
      )

      XCTAssertEqual(first.rootStoreTransition, .initializedFirstRun(sequence: 40))
      XCTAssertEqual(first.storeChannelKey, "stable")
      XCTAssertEqual(first.reconstructedPlanDigest, fixture.request.planDigest)
      XCTAssertEqual(first.reconstructedBindingDigest, fixture.identity.bindingDigest)
      XCTAssertFalse(first.allowsCustomBootArguments)

      // Root store directory (0700) and state file (0600) now exist durably.
      var dirStat = stat()
      XCTAssertEqual(lstat(storeDir.path, &dirStat), 0)
      XCTAssertEqual(dirStat.st_mode & 0o777, 0o700)
      let stateFile = storeDir.appendingPathComponent(
        AcceptedCatalogIdentityStore.fileName(for: .stable)
      )
      var fileStat = stat()
      XCTAssertEqual(lstat(stateFile.path, &fileStat), 0)
      XCTAssertEqual(fileStat.st_mode & 0o777, 0o600)

      // Re-submitting identical seq 40 succeeds with .unchanged.
      let repeatRun = try authenticator.authenticate(
        envelope: fixture.envelope,
        request: fixture.request,
        identity: fixture.identity,
        verifiedArtifacts: fixture.verifiedArtifacts,
        operation: .install
      )
      XCTAssertEqual(repeatRun.rootStoreTransition, .unchanged(sequence: 40))

      // Advancing to seq 41 succeeds with .advanced(from: 40, to: 41).
      let seq41 = try fixture.rebuilt(sequence: 41)
      let advanced = try authenticator.authenticate(
        envelope: seq41.envelope,
        request: seq41.request,
        identity: seq41.identity,
        verifiedArtifacts: seq41.verifiedArtifacts,
        operation: .install
      )
      XCTAssertEqual(advanced.rootStoreTransition, .advanced(from: 40, to: 41))

      // Replaying seq 40 is now refused as rollback even if app-side store was wiped.
      XCTAssertThrowsError(
        try authenticator.authenticate(
          envelope: fixture.envelope,
          request: fixture.request,
          identity: fixture.identity,
          verifiedArtifacts: fixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(
          error as? HelperCatalogAuthError,
          .catalogRollback(stored: 41, candidate: 40)
        )
      }

      // Submitting a different signed payload at seq 41 is refused as sequence reuse.
      let seq41Reused = try fixture.rebuilt(sequence: 41, evidenceRevision: "evidence-different")
      XCTAssertThrowsError(
        try authenticator.authenticate(
          envelope: seq41Reused.envelope,
          request: seq41Reused.request,
          identity: seq41Reused.identity,
          verifiedArtifacts: seq41Reused.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .catalogSequenceReuse(41))
      }

      // Independent channel isolation: rc seq 5 initializes independently from stable 41.
      let rcSeq5 = try fixture.rebuilt(sequence: 5, channel: "rc")
      let rcResult = try authenticator.authenticate(
        envelope: rcSeq5.envelope,
        request: rcSeq5.request,
        identity: rcSeq5.identity,
        verifiedArtifacts: rcSeq5.verifiedArtifacts,
        operation: .install
      )
      XCTAssertEqual(rcResult.rootStoreTransition, .initializedFirstRun(sequence: 5))
      XCTAssertEqual(rcResult.storeChannelKey, "rc")
    }

    func testTamperedCatalogSignatureAndWrongTrustRootAreRejectedWithoutCreatingRootStore() throws {
      let fixture = try makeFixture(sequence: 40, channel: "stable")
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      // 1. Flip 1 byte in catalog payload.
      var tamperedPayload = fixture.envelope.catalogPayload
      tamperedPayload[0] ^= 0x01
      let tamperedEnvelope = HelperCatalogEnvelope(
        catalogPayload: tamperedPayload,
        catalogSignature: fixture.envelope.catalogSignature,
        expectedChannel: fixture.envelope.expectedChannel,
        isSealedCatalog: false,
        installerVersion: "2.5.0",
        installerVersionPolicy: .failClosed
      )
      XCTAssertThrowsError(
        try fixture.makeAuthenticator().authenticate(
          envelope: tamperedEnvelope,
          request: fixture.request,
          identity: fixture.identity,
          verifiedArtifacts: fixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .invalidCatalogSignature)
      }

      // 2. Authenticate with a different compiled trust root.
      let otherKey = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
      let otherTrustRoot = try AppOwnedTrustRoot(
        rawRepresentation: otherKey,
        expectedFingerprint: SHA256Digest(hashing: otherKey).rawValue
      )
      let wrongKeyAuth = fixture.makeAuthenticator(trustRoot: otherTrustRoot)
      XCTAssertThrowsError(
        try wrongKeyAuth.authenticate(
          envelope: fixture.envelope,
          request: fixture.request,
          identity: fixture.identity,
          verifiedArtifacts: fixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .invalidCatalogSignature)
      }

      // Neither failed verification initialized any root acceptance file.
      let storeFile = fixture.workingDirectory
        .appendingPathComponent(HelperCatalogAuthenticator.rootStoreDirectoryName)
        .appendingPathComponent(AcceptedCatalogIdentityStore.fileName(for: .stable))
      XCTAssertFalse(FileManager.default.fileExists(atPath: storeFile.path))
    }

    func testChannelMismatchAndChannelStrippingRollbackBypassAreRefused() throws {
      let fixture = try makeFixture(sequence: 41, channel: "stable")
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      let authenticator = fixture.makeAuthenticator(allowSealedCatalog: true)
      _ = try authenticator.authenticate(
        envelope: fixture.envelope,
        request: fixture.request,
        identity: fixture.identity,
        verifiedArtifacts: fixture.verifiedArtifacts,
        operation: .install
      )

      // 1. Mismatched expectedChannel ("rc" vs signed "stable").
      let mismatched = HelperCatalogEnvelope(
        catalogPayload: fixture.envelope.catalogPayload,
        catalogSignature: fixture.envelope.catalogSignature,
        expectedChannel: "rc",
        isSealedCatalog: false,
        installerVersion: "2.5.0",
        installerVersionPolicy: .failClosed
      )
      XCTAssertThrowsError(
        try authenticator.authenticate(
          envelope: mismatched,
          request: fixture.request,
          identity: fixture.identity,
          verifiedArtifacts: fixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(
          error as? HelperCatalogAuthError,
          .channelMismatch(expected: "rc", found: "stable")
        )
      }

      // 2. Compromised app omits expectedChannel (or supplies expectedChannel) &
      //    sets isSealedCatalog: true on an older signed "stable" catalog (seq 40)
      //    to dodge stable's seq 41 floor. Because the catalog cryptographically
      //    signs `"channel": "stable"`, the helper always enforces `"stable"`'s floor.
      let olderStable = try fixture.rebuilt(sequence: 40, channel: "stable")
      for expectedChannel: String? in [nil, "stable"] {
        let strippedEnvelope = HelperCatalogEnvelope(
          catalogPayload: olderStable.envelope.catalogPayload,
          catalogSignature: olderStable.envelope.catalogSignature,
          expectedChannel: expectedChannel,
          isSealedCatalog: true,
          installerVersion: "2.5.0",
          installerVersionPolicy: .failClosed
        )
        XCTAssertThrowsError(
          try authenticator.authenticate(
            envelope: strippedEnvelope,
            request: olderStable.request,
            identity: olderStable.identity,
            verifiedArtifacts: olderStable.verifiedArtifacts,
            operation: .install
          )
        ) { error in
          XCTAssertEqual(
            error as? HelperCatalogAuthError,
            .catalogRollback(stored: 41, candidate: 40)
          )
        }
      }
    }

    func testTamperedBindingPlanDigestIdentityAndArtifactDigestsAreRefused() throws {
      let fixture = try makeFixture(sequence: 40, channel: "stable")
      defer { try? FileManager.default.removeItem(at: fixture.root) }
      let authenticator = fixture.makeAuthenticator()

      // 1. Tampered planDigest.
      let badPlanRequest = HelperExecutionRequest(
        operation: fixture.request.operation,
        planDigest: String(repeating: "f", count: 64),
        deviceIdentifier: fixture.request.deviceIdentifier,
        storeIdentifier: fixture.request.storeIdentifier,
        layoutDigest: fixture.request.layoutDigest,
        candidateKind: fixture.request.candidateKind,
        sourceIdentifier: fixture.request.sourceIdentifier,
        offsetBytes: fixture.request.offsetBytes,
        lengthBytes: fixture.request.lengthBytes,
        engineVersion: fixture.request.engineVersion,
        requiredHumanSteps: fixture.request.requiredHumanSteps
      )
      XCTAssertThrowsError(
        try authenticator.authenticate(
          envelope: fixture.envelope,
          request: badPlanRequest,
          identity: fixture.identity,
          verifiedArtifacts: fixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .planDigestMismatch)
      }

      // 2. Tampered bindingDigest.
      let badBindingIdentity = HelperExecutionIdentity(
        bindingDigest: "sha256:" + String(repeating: "e", count: 64),
        trustRootFingerprint: fixture.identity.trustRootFingerprint,
        catalogSequence: fixture.identity.catalogSequence,
        catalogPayloadDigest: fixture.identity.catalogPayloadDigest,
        planDigest: fixture.identity.planDigest,
        engineDigest: fixture.identity.engineDigest,
        metadataDigest: fixture.identity.metadataDigest,
        payloadDigest: fixture.identity.payloadDigest
      )
      XCTAssertThrowsError(
        try authenticator.authenticate(
          envelope: fixture.envelope,
          request: fixture.request,
          identity: badBindingIdentity,
          verifiedArtifacts: fixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .bindingDigestMismatch)
      }

      // 3. Tampered verified payload digest.
      let tamperedArtifacts = VerifiedImportedArtifacts(
        engine: fixture.verifiedArtifacts.engine,
        metadata: fixture.verifiedArtifacts.metadata,
        payload: VerifiedImportedArtifact(
          role: "payload",
          fileName: fixture.verifiedArtifacts.payload.fileName,
          digest: "sha256:" + String(repeating: "1", count: 64),
          sizeBytes: fixture.verifiedArtifacts.payload.sizeBytes
        )
      )
      XCTAssertThrowsError(
        try authenticator.authenticate(
          envelope: fixture.envelope,
          request: fixture.request,
          identity: fixture.identity,
          verifiedArtifacts: tamperedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .artifactDigestMismatch("payload"))
      }

      // 4. Tampered verified engine size.
      let wrongSizeArtifacts = VerifiedImportedArtifacts(
        engine: VerifiedImportedArtifact(
          role: "engine",
          fileName: fixture.verifiedArtifacts.engine.fileName,
          digest: fixture.verifiedArtifacts.engine.digest,
          sizeBytes: fixture.verifiedArtifacts.engine.sizeBytes + 1
        ),
        metadata: fixture.verifiedArtifacts.metadata,
        payload: fixture.verifiedArtifacts.payload
      )
      XCTAssertThrowsError(
        try authenticator.authenticate(
          envelope: fixture.envelope,
          request: fixture.request,
          identity: fixture.identity,
          verifiedArtifacts: wrongSizeArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .artifactSizeMismatch("engine"))
      }
    }

    func testLiveGeometryDriftAndResumeDeviceVerification() throws {
      let fixture = try makeFixture(sequence: 40, channel: "stable")
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      // 1. Live device mismatch.
      let wrongDevice = StubGeometryObserver(
        geometry: ObservedLiveGeometry(
          deviceIdentifier: "apple,j416s",
          systemStoreIdentifier: fixture.liveGeometry.systemStoreIdentifier,
          layoutDigest: fixture.liveGeometry.layoutDigest,
          candidates: fixture.liveGeometry.candidates
        )
      )
      XCTAssertThrowsError(
        try fixture.makeAuthenticator(geometryObserver: wrongDevice).authenticate(
          envelope: fixture.envelope,
          request: fixture.request,
          identity: fixture.identity,
          verifiedArtifacts: fixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(
          error as? HelperCatalogAuthError,
          .liveDeviceMismatch(expected: "apple,j314s", observed: "apple,j416s")
        )
      }

      // 2. Live layout digest mismatch (disk changed after planning).
      let shiftedCandidate = ValidatedEngineCandidate(
        kind: "free",
        sourceIdentifier: "disk0s3",
        offsetBytes: 447_750_000_000,
        lengthBytes: 90_000_000_000,
        minimumInstallBytes: 67_501_226_240,
        minimumContainerBytes: 0
      )
      let shiftedProvisional = ObservedLiveGeometry(
        deviceIdentifier: "apple,j314s",
        systemStoreIdentifier: "disk0",
        layoutDigest: "",
        candidates: [shiftedCandidate]
      )
      let drifted = StubGeometryObserver(
        geometry: ObservedLiveGeometry(
          deviceIdentifier: "apple,j314s",
          systemStoreIdentifier: "disk0",
          layoutDigest: shiftedProvisional.computedLayoutDigest,
          candidates: [shiftedCandidate]
        )
      )
      XCTAssertThrowsError(
        try fixture.makeAuthenticator(geometryObserver: drifted).authenticate(
          envelope: fixture.envelope,
          request: fixture.request,
          identity: fixture.identity,
          verifiedArtifacts: fixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .liveLayoutDigestMismatch)
      }

      // 3a. retryRecoveryAuthorization WITHOUT a root-owned committed mutation
      //     journal on disk must NOT bypass full live geometry verification.
      XCTAssertThrowsError(
        try fixture.makeAuthenticator(geometryObserver: drifted).authenticate(
          envelope: fixture.envelope,
          request: fixture.request,
          identity: fixture.identity,
          verifiedArtifacts: fixture.verifiedArtifacts,
          operation: .retryRecoveryAuthorization
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .liveLayoutDigestMismatch)
      }

      // 3b. A valid 4-line UNCOMMITTED `apfs_preparation_started` event journal
      //     (decoded strictly by EngineTranscriptDecoder) MUST NOT bypass full
      //     live geometry verification!
      let journalURL = try XCTUnwrap(
        EngineJournalLocator.journalURL(
          workingDirectory: fixture.workingDirectory,
          bindingDigest: fixture.identity.bindingDigest
        )
      )
      try FileManager.default.createDirectory(
        at: journalURL.deletingLastPathComponent(),
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      let baseLines = [
        #"{"schema_version":1,"sequence":1,"type":"inspection","payload":{"device_identifier":"apple,j314s","support":"supported"}}"#,
        #"{"schema_version":1,"sequence":2,"type":"inventory","payload":{"layout_digest":"\#(fixture.request.layoutDigest)","system_store_identifier":"disk0","candidates":[{"kind":"free","source_identifier":"disk0s3","offset_bytes":447750000000,"length_bytes":107374182400,"minimum_install_bytes":67501226240,"minimum_container_bytes":0}]}}"#,
        #"{"schema_version":1,"sequence":3,"type":"plan","payload":{"plan_digest":"\#(fixture.request.planDigest)","device_identifier":"apple,j314s","store_identifier":"disk0","layout_digest":"\#(fixture.request.layoutDigest)","candidate_kind":"free","source_identifier":"disk0s3","offset_bytes":447750000000,"length_bytes":107374182400,"engine_version":"\#(fixture.request.engineVersion)","engine_digest":"\#(fixture.verifiedArtifacts.engine.digest)","metadata_digest":"\#(fixture.verifiedArtifacts.metadata.digest)","payload_digest":"\#(fixture.verifiedArtifacts.payload.digest)","required_human_steps":["enterOneTrueRecovery","authenticateMachineOwner"]}}"#,
        #"{"schema_version":1,"sequence":4,"type":"event","payload":{"plan_digest":"\#(fixture.request.planDigest)","name":"apfs_preparation_started"}}"#,
      ]
      let uncommittedJournal = Data((baseLines.joined(separator: "\n") + "\n").utf8)
      try uncommittedJournal.write(to: journalURL, options: .withoutOverwriting)
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o600],
        ofItemAtPath: journalURL.path
      )

      XCTAssertThrowsError(
        try fixture.makeAuthenticator(geometryObserver: drifted).authenticate(
          envelope: fixture.envelope,
          request: fixture.request,
          identity: fixture.identity,
          verifiedArtifacts: fixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .liveLayoutDigestMismatch)
      }
      XCTAssertThrowsError(
        try fixture.makeAuthenticator(geometryObserver: drifted).authenticate(
          envelope: fixture.envelope,
          request: fixture.request,
          identity: fixture.identity,
          verifiedArtifacts: fixture.verifiedArtifacts,
          operation: .retryRecoveryAuthorization
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .liveLayoutDigestMismatch)
      }

      // 3c. Once a committed mutation checkpoint (`apfs-target-prepared`) is
      //     recorded in the root-owned journal for this exact planDigest,
      //     retryRecoveryAuthorization verifies live device+store even after
      //     the disk layout changed.
      let checkpointLine =
        #"{"schema_version":1,"sequence":5,"type":"checkpoint","payload":{"plan_digest":"\#(fixture.request.planDigest)","identifier":"apfs-target-prepared","phase":"apfs_preparation","evidence_digest":"sha256:\#(String(repeating: "e", count: 64))"}}"#
      let committedJournal = Data(
        ((baseLines + [checkpointLine]).joined(separator: "\n") + "\n").utf8
      )
      try FileManager.default.removeItem(at: journalURL)
      try committedJournal.write(to: journalURL, options: .withoutOverwriting)
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o600],
        ofItemAtPath: journalURL.path
      )

      let retryResult = try fixture.makeAuthenticator(geometryObserver: drifted).authenticate(
        envelope: fixture.envelope,
        request: fixture.request,
        identity: fixture.identity,
        verifiedArtifacts: fixture.verifiedArtifacts,
        operation: .retryRecoveryAuthorization
      )
      XCTAssertEqual(retryResult.reconstructedBindingDigest, fixture.identity.bindingDigest)

      // 4. Unprivileged app cannot toggle isSealedCatalog=true when allowSealedCatalog=false.
      let sealedFlagEnvelope = HelperCatalogEnvelope(
        catalogPayload: fixture.envelope.catalogPayload,
        catalogSignature: fixture.envelope.catalogSignature,
        expectedChannel: fixture.envelope.expectedChannel,
        isSealedCatalog: true,
        installerVersion: fixture.envelope.installerVersion,
        installerVersionPolicy: fixture.envelope.installerVersionPolicy
      )
      XCTAssertThrowsError(
        try fixture.makeAuthenticator(allowSealedCatalog: false).authenticate(
          envelope: sealedFlagEnvelope,
          request: fixture.request,
          identity: fixture.identity,
          verifiedArtifacts: fixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .sealedCatalogNotAllowed)
      }
    }

    func testCompiledHardwareCapabilityCeilingIsEnforcedAndSchema5NeverWidensCapabilities() throws {
      // 1. Admitted non-j700 board with Schema-5 hardwareProfiles: allowsCustomBootArguments == false.
      let j314 = try makeFixture(
        sequence: 40,
        channel: "stable",
        deviceIdentifier: "apple,j314s",
        includeHardwareProfiles: true
      )
      defer { try? FileManager.default.removeItem(at: j314.root) }
      let j314Result = try j314.makeAuthenticator().authenticate(
        envelope: j314.envelope,
        request: j314.request,
        identity: j314.identity,
        verifiedArtifacts: j314.verifiedArtifacts,
        operation: .install
      )
      XCTAssertNotNil(j314Result.resolvedHardwareProfile)
      XCTAssertFalse(j314Result.allowsCustomBootArguments)
      XCTAssertFalse(j314Result.resolvedHardwareProfile?.allowsCustomBootArguments ?? true)

      // 2. Admitted apple,j700 board: compiled ceiling permits custom boot args.
      let j700 = try makeFixture(
        sequence: 40,
        channel: "stable",
        deviceIdentifier: "apple,j700",
        includeHardwareProfiles: true
      )
      defer { try? FileManager.default.removeItem(at: j700.root) }
      let j700Result = try j700.makeAuthenticator().authenticate(
        envelope: j700.envelope,
        request: j700.request,
        identity: j700.identity,
        verifiedArtifacts: j700.verifiedArtifacts,
        operation: .install
      )
      XCTAssertTrue(j700Result.allowsCustomBootArguments)

      // 3. Forbidden privilege key in Schema-5 catalog fails closed.
      let forbidden = try makeFixture(
        sequence: 40,
        channel: "stable",
        deviceIdentifier: "apple,j314s",
        includeHardwareProfiles: true,
        extraModelJSON: #","allowCustomBootArguments":true"#
      )
      defer { try? FileManager.default.removeItem(at: forbidden.root) }
      XCTAssertThrowsError(
        try forbidden.makeAuthenticator().authenticate(
          envelope: forbidden.envelope,
          request: forbidden.request,
          identity: forbidden.identity,
          verifiedArtifacts: forbidden.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        guard case .hardwareCapabilityCeilingViolation = error as? HelperCatalogAuthError else {
          return XCTFail("Expected hardwareCapabilityCeilingViolation, got \(error)")
        }
      }

      // 4. Board present only in hardwareProfiles.boards (not in models) is refused.
      let unlistedRequest = HelperExecutionRequest(
        operation: j314.request.operation,
        planDigest: j314.request.planDigest,
        deviceIdentifier: "apple,j999",
        storeIdentifier: j314.request.storeIdentifier,
        layoutDigest: j314.request.layoutDigest,
        candidateKind: j314.request.candidateKind,
        sourceIdentifier: j314.request.sourceIdentifier,
        offsetBytes: j314.request.offsetBytes,
        lengthBytes: j314.request.lengthBytes,
        engineVersion: j314.request.engineVersion,
        requiredHumanSteps: j314.request.requiredHumanSteps
      )
      XCTAssertThrowsError(
        try j314.makeAuthenticator().authenticate(
          envelope: j314.envelope,
          request: unlistedRequest,
          identity: j314.identity,
          verifiedArtifacts: j314.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .unsupportedDevice("apple,j999"))
      }
    }

    func testInstallerMinimumVersionAndPerBoardRatchetAreEnforcedFailClosed() throws {
      let fixture = try makeFixture(
        sequence: 40,
        channel: "stable",
        topLevelMinVersion: "2.5.0",
        perBoardMinVersion: "2.6.0",
        latestVersion: "2.7.0"
      )
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      // Helper at 2.5.0 passes top-level 2.5.0 but fails per-board 2.6.0 even if app claims 2.7.0.
      let spoofedAppEnvelope = HelperCatalogEnvelope(
        catalogPayload: fixture.envelope.catalogPayload,
        catalogSignature: fixture.envelope.catalogSignature,
        expectedChannel: fixture.envelope.expectedChannel,
        isSealedCatalog: false,
        installerVersion: "2.7.0",
        installerVersionPolicy: .skipWhenUnknown
      )
      XCTAssertThrowsError(
        try fixture.makeAuthenticator(
          helperInstallerVersion: InstallerVersion(major: 2, minor: 5, patch: 0),
          installerVersionPolicy: .failClosed
        ).authenticate(
          envelope: spoofedAppEnvelope,
          request: fixture.request,
          identity: fixture.identity,
          verifiedArtifacts: fixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(
          error as? HelperCatalogAuthError,
          .installerOutdated(current: "2.5.0", minimum: "2.6.0")
        )
      }

      // Missing helper version under .failClosed cannot be relaxed by app's .skipWhenUnknown.
      XCTAssertThrowsError(
        try fixture.makeAuthenticator(
          helperInstallerVersion: nil,
          installerVersionPolicy: .failClosed
        ).authenticate(
          envelope: spoofedAppEnvelope,
          request: fixture.request,
          identity: fixture.identity,
          verifiedArtifacts: fixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .installerVersionUnavailable)
      }
    }

    func testSchema3RepairOperationIsRejectedByLiveHelperDefaultAndBindsManifestWhenOptedIn() throws
    {
      let repairFixture = try makeFixture(sequence: 40, channel: nil, repair: true)
      defer { try? FileManager.default.removeItem(at: repairFixture.root) }

      // Default live helper (`allowRepairOperation: false`) must fail closed on
      // `repair-installed-system` because LiveMacGeometryObserver only emits
      // free/resize/replace candidates (no mock-only live repair illusion).
      XCTAssertThrowsError(
        try repairFixture.makeAuthenticator(allowSealedCatalog: true).authenticate(
          envelope: repairFixture.envelope,
          request: repairFixture.request,
          identity: repairFixture.identity,
          verifiedArtifacts: repairFixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(
          error as? HelperCatalogAuthError,
          .unsupportedOperation("repair-installed-system")
        )
      }

      // When explicitly opted in with a repair-capable observer, repair manifest
      // binding is enforced end-to-end and tampering fails closed.
      let repairResult = try repairFixture.makeAuthenticator(
        allowSealedCatalog: true,
        allowRepairOperation: true
      )
      .authenticate(
        envelope: repairFixture.envelope,
        request: repairFixture.request,
        identity: repairFixture.identity,
        verifiedArtifacts: repairFixture.verifiedArtifacts,
        operation: .install
      )
      XCTAssertEqual(repairResult.pinnedInstaller.operation, "repair-installed-system")
      XCTAssertEqual(
        repairResult.pinnedInstaller.repairManifestDigest,
        repairFixture.verifiedArtifacts.repairManifest?.digest
      )

      // Tampering repair manifest digest fails closed.
      let badRepairArtifacts = VerifiedImportedArtifacts(
        engine: repairFixture.verifiedArtifacts.engine,
        metadata: repairFixture.verifiedArtifacts.metadata,
        payload: repairFixture.verifiedArtifacts.payload,
        repairManifest: VerifiedImportedArtifact(
          role: "repair-manifest",
          fileName: "repair.json",
          digest: "sha256:" + String(repeating: "7", count: 64),
          sizeBytes: repairFixture.verifiedArtifacts.repairManifest!.sizeBytes
        )
      )
      XCTAssertThrowsError(
        try repairFixture.makeAuthenticator(
          allowSealedCatalog: true,
          allowRepairOperation: true
        ).authenticate(
          envelope: repairFixture.envelope,
          request: repairFixture.request,
          identity: repairFixture.identity,
          verifiedArtifacts: badRepairArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .artifactDigestMismatch("repair-manifest"))
      }
    }

    func testHelperBuildProfileDerivationForStandardDeveloperOfflineAndEnclosingBundle() throws {
      // Direct helper Info.plist profile resolution.
      XCTAssertEqual(HelperBuildProfile.resolve(infoDictionary: [:]), .standard)
      XCTAssertFalse(HelperBuildProfile.standard.allowsSealedCatalog)
      XCTAssertEqual(
        HelperBuildProfile.resolve(infoDictionary: ["OmarchyDeveloperBuild": true]),
        .developer
      )
      XCTAssertTrue(HelperBuildProfile.developer.allowsSealedCatalog)
      XCTAssertEqual(
        HelperBuildProfile.resolve(infoDictionary: ["OmarchyOfflineBundle": true]),
        .offline
      )
      XCTAssertEqual(
        HelperBuildProfile.resolve(infoDictionary: ["OmarchyAllowSealedCatalog": true]),
        .offline
      )
      XCTAssertEqual(
        HelperBuildProfile.resolve(infoDictionary: ["OmarchyPrivatePlainTest": true]),
        .privatePlain
      )
      XCTAssertEqual(
        HelperBuildProfile.resolve(infoDictionary: ["OmarchyPrivateLimineTest": true]),
        .privateLimine
      )

      // Enclosing signed developer .app bundle resolution.
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(
        "omarchy-helper-profile-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      defer { try? FileManager.default.removeItem(at: root) }
      let appBundle = root.appendingPathComponent("Test.app", isDirectory: true)
      let contentsDir = appBundle.appendingPathComponent("Contents", isDirectory: true)
      let launchServicesDir = contentsDir.appendingPathComponent(
        "Library/LaunchServices",
        isDirectory: true
      )
      try FileManager.default.createDirectory(
        at: launchServicesDir,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      let helperBinary = launchServicesDir.appendingPathComponent("com.example.helper")
      try Data("helper".utf8).write(to: helperBinary)
      let infoPlist = contentsDir.appendingPathComponent("Info.plist")
      let plistData = try PropertyListSerialization.data(
        fromPropertyList: ["OmarchyDeveloperBuild": true],
        format: .xml,
        options: 0
      )
      try plistData.write(to: infoPlist)

      // Verified enclosing bundle resolves to `.developer` (allowsSealedCatalog == true).
      let verifiedProfile = HelperBuildProfile.resolveForHelper(
        helperInfoDictionary: [:],
        executableURL: helperBinary,
        clientRequirement: #"identifier "com.example.app""#,
        verifyEnclosingBundle: { url, _ in url.standardizedFileURL == appBundle.standardizedFileURL
        }
      )
      XCTAssertEqual(verifiedProfile, .developer)
      XCTAssertTrue(verifiedProfile.allowsSealedCatalog)

      // Unverified enclosing bundle MUST fail closed to `.standard` (allowsSealedCatalog == false).
      let unverifiedProfile = HelperBuildProfile.resolveForHelper(
        helperInfoDictionary: [:],
        executableURL: helperBinary,
        clientRequirement: #"identifier "com.example.app""#,
        verifyEnclosingBundle: { _, _ in false }
      )
      XCTAssertEqual(unverifiedProfile, .standard)
      XCTAssertFalse(unverifiedProfile.allowsSealedCatalog)

      // Standalone PrivilegedHelperTools path ignores enclosing path and stays `.standard`.
      let standaloneProfile = HelperBuildProfile.resolveForHelper(
        helperInfoDictionary: [:],
        executableURL: URL(fileURLWithPath: "/Library/PrivilegedHelperTools/com.example.helper"),
        clientRequirement: #"identifier "com.example.app""#,
        verifyEnclosingBundle: { _, _ in true }
      )
      XCTAssertEqual(standaloneProfile, .standard)
      XCTAssertFalse(standaloneProfile.allowsSealedCatalog)

      // End-to-end sealed catalog behavior: `.standard` rejects, `.developer` admits.
      let sealedFixture = try makeFixture(sequence: 10, channel: nil)
      defer { try? FileManager.default.removeItem(at: sealedFixture.root) }
      XCTAssertThrowsError(
        try sealedFixture.makeAuthenticator(
          allowSealedCatalog: HelperBuildProfile.standard.allowsSealedCatalog
        ).authenticate(
          envelope: sealedFixture.envelope,
          request: sealedFixture.request,
          identity: sealedFixture.identity,
          verifiedArtifacts: sealedFixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .sealedCatalogNotAllowed)
      }
      let developerAccepted = try sealedFixture.makeAuthenticator(
        allowSealedCatalog: HelperBuildProfile.developer.allowsSealedCatalog
      ).authenticate(
        envelope: sealedFixture.envelope,
        request: sealedFixture.request,
        identity: sealedFixture.identity,
        verifiedArtifacts: sealedFixture.verifiedArtifacts,
        operation: .install
      )
      XCTAssertEqual(developerAccepted.storeChannelKey, "sealed")

      // B2.2: `.standard` installerVersionPolicy is unconditionally `.failClosed`
      // even on unbundled executables without CFBundleShortVersionString.
      XCTAssertEqual(HelperBuildProfile.standard.installerVersionPolicy, .failClosed)
      let channelFixture = try makeFixture(sequence: 20, channel: "stable")
      defer { try? FileManager.default.removeItem(at: channelFixture.root) }
      XCTAssertThrowsError(
        try channelFixture.makeAuthenticator(
          helperInstallerVersion: nil,
          installerVersionPolicy: HelperBuildProfile.standard.installerVersionPolicy
        ).authenticate(
          envelope: channelFixture.envelope,
          request: channelFixture.request,
          identity: channelFixture.identity,
          verifiedArtifacts: channelFixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .installerVersionUnavailable)
      }

      // B2.3: Live `(isSealedCatalog: true, expectedChannel: "stable")` combination
      // for a channel-less sealed catalog (matching InstallerExecutionCoordinator)
      // routes to the isolated `"sealed"` store, leaves `"stable"` untouched, and
      // enforces monotonic rollback within `"sealed"`.
      let liveSealedFixture = try makeFixture(sequence: 20, channel: nil)
      defer { try? FileManager.default.removeItem(at: liveSealedFixture.root) }
      let sealedWithChannelEnvelope = HelperCatalogEnvelope(
        catalogPayload: liveSealedFixture.envelope.catalogPayload,
        catalogSignature: liveSealedFixture.envelope.catalogSignature,
        expectedChannel: "stable",
        isSealedCatalog: true,
        installerVersion: "2.6.0",
        installerVersionPolicy: .failClosed
      )
      let liveSealedAuthenticator = liveSealedFixture.makeAuthenticator(
        allowSealedCatalog: HelperBuildProfile.privateLimine.allowsSealedCatalog
      )
      let liveSealedResult = try liveSealedAuthenticator.authenticate(
        envelope: sealedWithChannelEnvelope,
        request: liveSealedFixture.request,
        identity: liveSealedFixture.identity,
        verifiedArtifacts: liveSealedFixture.verifiedArtifacts,
        operation: .install
      )
      XCTAssertEqual(liveSealedResult.storeChannelKey, "sealed")
      let storeDir = liveSealedFixture.workingDirectory.appendingPathComponent(
        HelperCatalogAuthenticator.rootStoreDirectoryName,
        isDirectory: true
      )
      let stableStore = AcceptedCatalogIdentityStore(
        directory: storeDir,
        channel: .stable,
        expectedOwner: geteuid()
      )
      let sealedStore = AcceptedCatalogIdentityStore.sealed(
        directory: storeDir,
        expectedOwner: geteuid()
      )
      XCTAssertNil(try stableStore.load())
      XCTAssertEqual(try sealedStore.load()?.sequence, 20)

      let olderSealedFixture = try liveSealedFixture.rebuilt(sequence: 19, channel: nil)
      let olderSealedEnvelope = HelperCatalogEnvelope(
        catalogPayload: olderSealedFixture.envelope.catalogPayload,
        catalogSignature: olderSealedFixture.envelope.catalogSignature,
        expectedChannel: "stable",
        isSealedCatalog: true,
        installerVersion: "2.6.0",
        installerVersionPolicy: .failClosed
      )
      XCTAssertThrowsError(
        try liveSealedAuthenticator.authenticate(
          envelope: olderSealedEnvelope,
          request: olderSealedFixture.request,
          identity: olderSealedFixture.identity,
          verifiedArtifacts: olderSealedFixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(
          error as? HelperCatalogAuthError,
          .catalogRollback(stored: 20, candidate: 19)
        )
      }

      // B2.1: Packaging-level test running `Packaging/helper-plists` and resolving
      // standalone `/Library/PrivilegedHelperTools` helper profiles from the
      // generated signed `__TEXT,__info_plist`.
      let packageRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
      let helperPlistsScript = packageRoot.appendingPathComponent("Packaging/helper-plists")
      let cases: [(env: [String: String], expected: HelperBuildProfile)] = [
        ([:], .standard),
        (["OMARCHY_PRIVATE_LIMINE_TEST": "1"], .privateLimine),
        (["OMARCHY_PRIVATE_PLAIN_TEST": "1"], .privatePlain),
        (["OMARCHY_DEVELOPER_BUILD": "1"], .developer),
        (["OMARCHY_OFFLINE_BUILD": "1"], .offline),
      ]
      for (index, item) in cases.enumerated() {
        let outDir = root.appendingPathComponent("helper-plists-\(index)", isDirectory: true)
        try FileManager.default.createDirectory(
          at: outDir,
          withIntermediateDirectories: true,
          attributes: [.posixPermissions: 0o700]
        )
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/bash")
        proc.arguments = [helperPlistsScript.path, outDir.path, "2601010000", "2.6.0"]
        var env = ProcessInfo.processInfo.environment
        for key in [
          "OMARCHY_PRIVATE_PLAIN_TEST",
          "OMARCHY_PRIVATE_LIMINE_TEST",
          "OMARCHY_DEVELOPER_BUILD",
          "OMARCHY_OFFLINE_BUILD",
        ] {
          env.removeValue(forKey: key)
        }
        for (k, v) in item.env { env[k] = v }
        proc.environment = env
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        try proc.run()
        proc.waitUntilExit()
        XCTAssertEqual(proc.terminationStatus, 0)

        let generatedData = try Data(contentsOf: outDir.appendingPathComponent("helper-info.plist"))
        let generatedPlist = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: generatedData, options: [], format: nil)
            as? [String: Any]
        )
        let resolved = HelperBuildProfile.resolveForHelper(
          helperInfoDictionary: generatedPlist,
          executableURL: URL(
            fileURLWithPath: "/Library/PrivilegedHelperTools/com.example.helper"
          ),
          clientRequirement: #"identifier "com.example.app""#,
          verifyEnclosingBundle: { _, _ in false }
        )
        XCTAssertEqual(resolved, item.expected)
        XCTAssertEqual(resolved.allowsSealedCatalog, item.expected != .standard)
      }
    }

    func testKnownAnswerVectorsForPlanDigestAndBindingDigest() throws {
      // Independent SHA-256 known-answer vectors computed outside Swift from
      // canonical length-prefixed UTF-8 strings (`<len>:<field>|...`).
      let expectedPlanDigest =
        "e306c318ae5dc924020a4f0cef218e1112bb0e23225aa4789f42836de9cc3e4d"
      let expectedBindingDigest =
        "sha256:8ce81019ecbfb34191463e0750bd681d3abda3ebe490551f0e346f18f3ae4590"
      let expectedRepairPlanDigest =
        "68aa360433057402e33f9c2bcd319976cbf07326fb92ad26a078d5de3e3d57aa"

      let planDigest = HelperCatalogAuthenticator.reconstructPlanDigest(
        deviceIdentifier: "apple,j314s",
        storeIdentifier: "disk0",
        layoutDigest: "sha256:" + String(repeating: "1", count: 64),
        candidateKind: "free",
        sourceIdentifier: "disk0s3",
        offsetBytes: 447_750_000_000,
        lengthBytes: 107_374_182_400,
        engineVersion: "v0.9.0-omarchy.29",
        engineDigest: "sha256:" + String(repeating: "2", count: 64),
        metadataDigest: "sha256:" + String(repeating: "3", count: 64),
        payloadDigest: "sha256:" + String(repeating: "4", count: 64),
        repairManifestDigest: nil,
        requiredHumanSteps: ["enterOneTrueRecovery", "authenticateMachineOwner"]
      )
      XCTAssertEqual(planDigest, expectedPlanDigest)

      let catalogIdentity = try AcceptedCatalogIdentity(
        sequence: 42,
        payloadDigest: "sha256:" + String(repeating: "6", count: 64)
      )
      let bindingDigest = HelperCatalogAuthenticator.reconstructBindingDigest(
        trustRootFingerprint: "sha256:" + String(repeating: "5", count: 64),
        catalogIdentity: catalogIdentity,
        planDigest: expectedPlanDigest,
        deviceIdentifier: "apple,j314s",
        storeIdentifier: "disk0",
        layoutDigest: "sha256:" + String(repeating: "1", count: 64),
        candidateKind: "free",
        sourceIdentifier: "disk0s3",
        offsetBytes: 447_750_000_000,
        lengthBytes: 107_374_182_400,
        engineDigest: "sha256:" + String(repeating: "2", count: 64),
        metadataDigest: "sha256:" + String(repeating: "3", count: 64),
        payloadDigest: "sha256:" + String(repeating: "4", count: 64)
      )
      XCTAssertEqual(bindingDigest, expectedBindingDigest)

      let repairPlanDigest = HelperCatalogAuthenticator.reconstructPlanDigest(
        deviceIdentifier: "apple,j314s",
        storeIdentifier: "disk0",
        layoutDigest: "sha256:" + String(repeating: "1", count: 64),
        candidateKind: "repair",
        sourceIdentifier: "disk0s3",
        offsetBytes: 447_750_000_000,
        lengthBytes: 107_374_182_400,
        engineVersion: "v0.9.0-omarchy.29",
        engineDigest: "sha256:" + String(repeating: "2", count: 64),
        metadataDigest: "sha256:" + String(repeating: "3", count: 64),
        payloadDigest: "sha256:" + String(repeating: "4", count: 64),
        repairManifestDigest: "sha256:" + String(repeating: "7", count: 64),
        requiredHumanSteps: ["authenticateMachineOwner"]
      )
      XCTAssertEqual(repairPlanDigest, expectedRepairPlanDigest)
    }

    func testSymlinkedRootAcceptanceStoreDirectoryFailsClosed() throws {
      let fixture = try makeFixture(sequence: 40, channel: "stable")
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      let external = fixture.root.appendingPathComponent("external-store", isDirectory: true)
      try FileManager.default.createDirectory(
        at: external,
        withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o700]
      )
      let storeLink = fixture.workingDirectory.appendingPathComponent(
        HelperCatalogAuthenticator.rootStoreDirectoryName
      )
      try FileManager.default.createSymbolicLink(at: storeLink, withDestinationURL: external)

      XCTAssertThrowsError(
        try fixture.makeAuthenticator().authenticate(
          envelope: fixture.envelope,
          request: fixture.request,
          identity: fixture.identity,
          verifiedArtifacts: fixture.verifiedArtifacts,
          operation: .install
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .unsafeRootAcceptanceStore)
      }
    }

    func testHelperTrustRootPropagatesFromReleaseKeyAndHelperPlistsForPrivateBuilds() throws {
      let repoRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
      let repoTrustRootBytes = try Data(
        contentsOf: repoRoot.appendingPathComponent("Release/trust-root.ed25519.pub")
      )
      XCTAssertEqual(
        Data(HelperCatalogAuthenticator.compiledProductionPublicKeyBytes),
        repoTrustRootBytes
      )

      let altKey = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
      let altFingerprint = SHA256Digest(hashing: altKey).rawValue
      let tempRoot = FileManager.default.temporaryDirectory.appendingPathComponent(
        "omarchy-trust-root-plist-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempRoot) }
      let altKeyFile = tempRoot.appendingPathComponent("trust-root.ed25519.pub")
      try altKey.write(to: altKeyFile)

      let helperPlists = repoRoot.appendingPathComponent("Packaging/helper-plists").path

      // 1. Non-standard profile embeds `OmarchyCatalogTrustRootBase64` and
      //    `HelperCatalogAuthenticator.resolveTrustRoot` resolves the exact alternate key.
      let privateOut = tempRoot.appendingPathComponent("private", isDirectory: true)
      try FileManager.default.createDirectory(at: privateOut, withIntermediateDirectories: true)
      let privateProc = Process()
      privateProc.executableURL = URL(fileURLWithPath: "/bin/bash")
      privateProc.arguments = [helperPlists, privateOut.path, "1", "2.6.0"]
      var privateEnv = ProcessInfo.processInfo.environment
      privateEnv["OMARCHY_PRIVATE_LIMINE_TEST"] = "1"
      privateEnv["OMARCHY_HELPER_TRUST_ROOT_FILE"] = altKeyFile.path
      privateProc.environment = privateEnv
      try privateProc.run()
      privateProc.waitUntilExit()
      XCTAssertEqual(privateProc.terminationStatus, 0)

      let plistData = try Data(
        contentsOf: privateOut.appendingPathComponent("helper-info.plist")
      )
      let plist = try XCTUnwrap(
        try PropertyListSerialization.propertyList(from: plistData, options: [], format: nil)
          as? [String: Any]
      )
      let resolvedPrivate = try HelperCatalogAuthenticator.resolveTrustRoot(
        profile: .privateLimine,
        helperInfoDictionary: plist
      )
      XCTAssertEqual(resolvedPrivate.fingerprint, altFingerprint)

      // 2. `.standard` ALWAYS ignores `OmarchyCatalogTrustRootBase64` and stays
      //    pinned to `Release/trust-root.ed25519.pub`.
      let resolvedStandard = try HelperCatalogAuthenticator.resolveTrustRoot(
        profile: .standard,
        helperInfoDictionary: plist
      )
      XCTAssertEqual(
        resolvedStandard.fingerprint,
        SHA256Digest(hashing: repoTrustRootBytes).rawValue
      )

      // 3. `Packaging/helper-plists` refuses an alternate key on a standard build.
      let stdOut = tempRoot.appendingPathComponent("standard", isDirectory: true)
      try FileManager.default.createDirectory(at: stdOut, withIntermediateDirectories: true)
      let stdProc = Process()
      stdProc.executableURL = URL(fileURLWithPath: "/bin/bash")
      stdProc.arguments = [helperPlists, stdOut.path, "1", "2.6.0"]
      var stdEnv = ProcessInfo.processInfo.environment
      stdEnv["OMARCHY_PRIVATE_PLAIN_TEST"] = "0"
      stdEnv["OMARCHY_PRIVATE_LIMINE_TEST"] = "0"
      stdEnv["OMARCHY_DEVELOPER_BUILD"] = "0"
      stdEnv["OMARCHY_OFFLINE_BUILD"] = "0"
      stdEnv["OMARCHY_HELPER_TRUST_ROOT_FILE"] = altKeyFile.path
      stdProc.environment = stdEnv
      stdProc.standardError = Pipe()
      try stdProc.run()
      stdProc.waitUntilExit()
      XCTAssertNotEqual(stdProc.terminationStatus, 0)

      // 4. Malformed `OmarchyCatalogTrustRootBase64` on non-standard fails closed.
      XCTAssertThrowsError(
        try HelperCatalogAuthenticator.resolveTrustRoot(
          profile: .offline,
          helperInfoDictionary: [
            HelperCatalogAuthenticator.catalogTrustRootBase64InfoKey: "not-32-bytes"
          ]
        )
      ) { error in
        XCTAssertEqual(error as? HelperCatalogAuthError, .invalidTrustRoot)
      }
    }

    func testAppAndHelperRouteChannelLessSealedCatalogsToSameIsolatedSealedStore() throws {
      let fixture = try makeFixture(sequence: 20, channel: nil)
      let appStateDir = fixture.root.appendingPathComponent("app-state", isDirectory: true)
      try FileManager.default.createDirectory(
        at: appStateDir,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      // Pre-populate public `stable` store at sequence 41 (higher than sealed 20).
      let stableStore = AcceptedCatalogIdentityStore(directory: appStateDir, channel: .stable)
      try stableStore.store(
        AcceptedCatalogIdentity(
          sequence: 41,
          payloadDigest: "sha256:" + String(repeating: "a", count: 64)
        )
      )

      let endpoints = try XCTUnwrap(
        ReleaseChannelEndpoints(endpoints: [
          .stable: URL(string: "https://example.invalid/stable/catalog.json")!,
          .rc: URL(string: "https://example.invalid/rc/catalog.json")!,
          .edge: URL(string: "https://example.invalid/edge/catalog.json")!,
        ])
      )
      let sealedConfig = InstallerReleaseConfiguration(
        channels: endpoints,
        defaultChannel: .stable,
        trustRoot: fixture.trustRoot,
        helperMachServiceName: InstallerProductIdentity.helperIdentifier,
        helperCodeSigningRequirement: "identifier \"test\"",
        sealedCatalogDocuments: InstallerReleaseCatalogDocuments(
          payload: fixture.envelope.catalogPayload,
          signature: fixture.envelope.catalogSignature
        )
      )

      // App store resolution isolates channel-less sealed catalog into `"sealed"` store,
      // matching HelperCatalogAuthenticator 1:1 (does NOT collide with stable sequence 41).
      let appResolvedStore = try AcceptedCatalogIdentityStore.resolveStoreForRelease(
        directory: appStateDir,
        configuration: sealedConfig,
        channel: .stable,
        validationTime: fixture.now
      )
      XCTAssertNil(try appResolvedStore.load())
      try appResolvedStore.store(
        AcceptedCatalogIdentity(
          sequence: 20,
          payloadDigest: fixture.identity.catalogPayloadDigest
        )
      )
      XCTAssertEqual(try stableStore.load()?.sequence, 41)
      XCTAssertEqual(
        try AcceptedCatalogIdentityStore.sealed(directory: appStateDir).load()?.sequence,
        20
      )

      // Signed-channel sealed catalog routes to `stable` store (enforcing sequence 41).
      let signedStableFixture = try makeFixture(sequence: 20, channel: "stable")
      let signedStableConfig = InstallerReleaseConfiguration(
        channels: endpoints,
        defaultChannel: .stable,
        trustRoot: signedStableFixture.trustRoot,
        helperMachServiceName: InstallerProductIdentity.helperIdentifier,
        helperCodeSigningRequirement: "identifier \"test\"",
        sealedCatalogDocuments: InstallerReleaseCatalogDocuments(
          payload: signedStableFixture.envelope.catalogPayload,
          signature: signedStableFixture.envelope.catalogSignature
        )
      )
      let signedStableResolved = try AcceptedCatalogIdentityStore.resolveStoreForRelease(
        directory: appStateDir,
        configuration: signedStableConfig,
        channel: .stable,
        validationTime: signedStableFixture.now
      )
      XCTAssertEqual(try signedStableResolved.load()?.sequence, 41)
    }

    func testSealedStoreResolutionPreservesPreambleOutdatedErrorsAndRejectsTamperedOrMismatched()
      throws
    {
      let privateKey = Curve25519.Signing.PrivateKey()
      let rawKey = privateKey.publicKey.rawRepresentation
      let trustRoot = try AppOwnedTrustRoot(
        rawRepresentation: rawKey,
        expectedFingerprint: SHA256Digest(hashing: rawKey).rawValue
      )
      let stateDir = FileManager.default.temporaryDirectory.appendingPathComponent(
        "omarchy-sealed-preamble-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      try FileManager.default.createDirectory(
        at: stateDir,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      defer { try? FileManager.default.removeItem(at: stateDir) }

      let endpoints = try XCTUnwrap(
        ReleaseChannelEndpoints(endpoints: [
          .stable: URL(string: "https://example.invalid/stable/catalog.json")!,
          .rc: URL(string: "https://example.invalid/rc/catalog.json")!,
          .edge: URL(string: "https://example.invalid/edge/catalog.json")!,
        ])
      )
      let now = Date(timeIntervalSince1970: 1_760_000_000)

      func makeSealedConfig(payload: Data, signature: Data) -> InstallerReleaseConfiguration {
        InstallerReleaseConfiguration(
          channels: endpoints,
          defaultChannel: .stable,
          trustRoot: trustRoot,
          helperMachServiceName: InstallerProductIdentity.helperIdentifier,
          helperCodeSigningRequirement: "identifier \"test\"",
          sealedCatalogDocuments: InstallerReleaseCatalogDocuments(
            payload: payload,
            signature: signature
          )
        )
      }

      // 1. Signed sealed Schema-6 catalog resolves its isolated store without throwing
      //    `unsupportedSchema(6)`, allowing full validation to emit typed `.installerOutdated`.
      let schema6JSON = Data(
        """
        {
          "schemaVersion": 6,
          "installer": {
            "minimumVersion": "3.0.0",
            "latestVersion": "3.0.0",
            "downloadURL": "https://omarchy.org/download/Omarchy.dmg"
          },
          "futureOnlyField": true
        }
        """.utf8
      )
      let schema6Sig = try privateKey.signature(for: schema6JSON)
      let schema6Store = try AcceptedCatalogIdentityStore.resolveStoreForRelease(
        directory: stateDir,
        configuration: makeSealedConfig(payload: schema6JSON, signature: schema6Sig),
        channel: .stable,
        validationTime: now
      )
      XCTAssertNil(try schema6Store.load())
      XCTAssertThrowsError(
        try AppleInstallerTrustCore().validateSupportCatalog(
          payload: schema6JSON,
          signature: schema6Sig,
          trustRoot: trustRoot,
          now: now,
          expectedChannel: "stable",
          previouslyAccepted: try schema6Store.load(),
          isSealedCatalog: true,
          currentInstallerVersion: InstallerVersion(major: 2, minor: 5, patch: 0),
          installerVersionPolicy: .failClosed
        )
      ) { error in
        guard case SupportCatalogError.installerOutdated(let current, let minimum, _) = error
        else {
          return XCTFail("Expected .installerOutdated, got \(error)")
        }
        XCTAssertEqual(current, InstallerVersion(major: 2, minor: 5, patch: 0))
        XCTAssertEqual(minimum, InstallerVersion(major: 3, minor: 0, patch: 0))
      }

      // 2. Signed sealed incompatible Schema-5 manifest also preserves `.installerOutdated`.
      let incompatible5JSON = Data(
        """
        {
          "schemaVersion": 5,
          "installer": {
            "minimumVersion": "2.9.0",
            "latestVersion": "2.9.0",
            "downloadURL": "https://omarchy.org/download/Omarchy.dmg"
          },
          "models": "breaking-future-shape"
        }
        """.utf8
      )
      let incompatible5Sig = try privateKey.signature(for: incompatible5JSON)
      let incompatible5Store = try AcceptedCatalogIdentityStore.resolveStoreForRelease(
        directory: stateDir,
        configuration: makeSealedConfig(payload: incompatible5JSON, signature: incompatible5Sig),
        channel: .stable,
        validationTime: now
      )
      XCTAssertNil(try incompatible5Store.load())
      XCTAssertThrowsError(
        try AppleInstallerTrustCore().validateSupportCatalog(
          payload: incompatible5JSON,
          signature: incompatible5Sig,
          trustRoot: trustRoot,
          now: now,
          expectedChannel: "stable",
          previouslyAccepted: try incompatible5Store.load(),
          isSealedCatalog: true,
          currentInstallerVersion: InstallerVersion(major: 2, minor: 5, patch: 0),
          installerVersionPolicy: .failClosed
        )
      ) { error in
        guard case SupportCatalogError.installerOutdated(_, let minimum, _) = error else {
          return XCTFail("Expected .installerOutdated, got \(error)")
        }
        XCTAssertEqual(minimum, InstallerVersion(major: 2, minor: 9, patch: 0))
      }

      // 3. Invalid Ed25519 signature and channel mismatch fail closed before any store mutation.
      XCTAssertThrowsError(
        try AcceptedCatalogIdentityStore.resolveStoreForRelease(
          directory: stateDir,
          configuration: makeSealedConfig(
            payload: schema6JSON, signature: Data(repeating: 0, count: 64)),
          channel: .stable,
          validationTime: now
        )
      ) { error in
        XCTAssertEqual(error as? SupportCatalogError, .invalidSignature)
      }

      let edgeSignedJSON = Data(
        """
        {
          "schemaVersion": 6,
          "channel": "edge"
        }
        """.utf8
      )
      let edgeSignedSig = try privateKey.signature(for: edgeSignedJSON)
      XCTAssertThrowsError(
        try AcceptedCatalogIdentityStore.resolveStoreForRelease(
          directory: stateDir,
          configuration: makeSealedConfig(payload: edgeSignedJSON, signature: edgeSignedSig),
          channel: .stable,
          validationTime: now
        )
      ) { error in
        XCTAssertEqual(
          error as? SupportCatalogError,
          .channelMismatch(expected: "stable", found: "edge")
        )
      }
      // No rollback files were written in `stateDir` by any of the read-only checks.
      XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: stateDir.path), [])
    }

    // MARK: Fixture builder

    private struct AuthFixture {
      let root: URL
      let workingDirectory: URL
      let privateKey: Curve25519.Signing.PrivateKey
      let trustRoot: AppOwnedTrustRoot
      let now: Date
      let deviceIdentifier: String
      let repair: Bool
      let envelope: HelperCatalogEnvelope
      let request: HelperExecutionRequest
      let identity: HelperExecutionIdentity
      let verifiedArtifacts: VerifiedImportedArtifacts
      let liveGeometry: ObservedLiveGeometry

      func makeAuthenticator(
        trustRoot: AppOwnedTrustRoot? = nil,
        helperInstallerVersion: InstallerVersion? = InstallerVersion(major: 2, minor: 6, patch: 0),
        installerVersionPolicy: InstallerVersionPolicy = .failClosed,
        allowSealedCatalog: Bool = false,
        allowRepairOperation: Bool = false,
        geometryObserver: (any LiveGeometryObserving)? = nil
      ) -> HelperCatalogAuthenticator {
        HelperCatalogAuthenticator(
          trustRoot: trustRoot ?? self.trustRoot,
          workingDirectory: workingDirectory,
          expectedOwner: geteuid(),
          helperInstallerVersion: helperInstallerVersion,
          installerVersionPolicy: installerVersionPolicy,
          allowSealedCatalog: allowSealedCatalog,
          allowRepairOperation: allowRepairOperation,
          now: { [now] in now },
          liveGeometryObserver: geometryObserver ?? StubGeometryObserver(geometry: liveGeometry)
        )
      }

      func rebuilt(
        sequence: UInt64,
        channel: String? = "stable",
        evidenceRevision: String = "evidence-1"
      ) throws -> AuthFixture {
        try HelperCatalogAuthenticatorTests.buildFixture(
          root: root,
          workingDirectory: workingDirectory,
          privateKey: privateKey,
          now: now,
          sequence: sequence,
          channel: channel,
          deviceIdentifier: deviceIdentifier,
          repair: repair,
          includeHardwareProfiles: true,
          extraModelJSON: "",
          topLevelMinVersion: "2.5.0",
          perBoardMinVersion: nil,
          latestVersion: "2.7.0",
          evidenceRevision: evidenceRevision
        )
      }
    }

    private func makeFixture(
      sequence: UInt64,
      channel: String?,
      deviceIdentifier: String = "apple,j314s",
      repair: Bool = false,
      includeHardwareProfiles: Bool = false,
      extraModelJSON: String = "",
      topLevelMinVersion: String = "2.5.0",
      perBoardMinVersion: String? = nil,
      latestVersion: String = "2.7.0"
    ) throws -> AuthFixture {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(
        "omarchy-helper-auth-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      let workingDirectory = root.appendingPathComponent("helper-work", isDirectory: true)
      try FileManager.default.createDirectory(
        at: workingDirectory,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      return try Self.buildFixture(
        root: root,
        workingDirectory: workingDirectory,
        privateKey: Curve25519.Signing.PrivateKey(),
        now: now,
        sequence: sequence,
        channel: channel,
        deviceIdentifier: deviceIdentifier,
        repair: repair,
        includeHardwareProfiles: includeHardwareProfiles,
        extraModelJSON: extraModelJSON,
        topLevelMinVersion: topLevelMinVersion,
        perBoardMinVersion: perBoardMinVersion,
        latestVersion: latestVersion,
        evidenceRevision: "evidence-1"
      )
    }

    private static func buildFixture(
      root: URL,
      workingDirectory: URL,
      privateKey: Curve25519.Signing.PrivateKey,
      now: Date,
      sequence: UInt64,
      channel: String?,
      deviceIdentifier: String,
      repair: Bool,
      includeHardwareProfiles: Bool,
      extraModelJSON: String,
      topLevelMinVersion: String,
      perBoardMinVersion: String?,
      latestVersion: String,
      evidenceRevision: String
    ) throws -> AuthFixture {
      let engineData = Data("engine-payload".utf8)
      let metadataData = Data(#"{"os_list":[]}"#.utf8)
      let payloadData = Data("os-payload-bytes".utf8)
      let repairData = Data(#"{"operation":"repair-installed-system"}"#.utf8)

      let engineDigest = SHA256Digest(hashing: engineData).rawValue
      let metadataDigest = SHA256Digest(hashing: metadataData).rawValue
      let payloadDigest = SHA256Digest(hashing: payloadData).rawValue
      let repairDigest = SHA256Digest(hashing: repairData).rawValue

      let verifiedArtifacts = VerifiedImportedArtifacts(
        engine: VerifiedImportedArtifact(
          role: "engine",
          fileName: "engine.tar.gz",
          digest: engineDigest,
          sizeBytes: UInt64(engineData.count)
        ),
        metadata: VerifiedImportedArtifact(
          role: "metadata",
          fileName: "installer_data.json",
          digest: metadataDigest,
          sizeBytes: UInt64(metadataData.count)
        ),
        payload: VerifiedImportedArtifact(
          role: "payload",
          fileName: "omarchy.zip",
          digest: payloadDigest,
          sizeBytes: UInt64(payloadData.count)
        ),
        repairManifest: repair
          ? VerifiedImportedArtifact(
            role: "repair-manifest",
            fileName: "repair.json",
            digest: repairDigest,
            sizeBytes: UInt64(repairData.count)
          ) : nil
      )

      let issued = ISO8601DateFormatter().string(from: now.addingTimeInterval(-3_600))
      let expires = ISO8601DateFormatter().string(from: now.addingTimeInterval(86_400))
      let schemaVersion = repair ? 3 : 5
      let channelField = channel.map { #""channel":"\#($0)","# } ?? ""
      let expiresField = repair ? #""expiresAt":"\#(expires)","# : ""
      let installerBlock =
        repair
        ? ""
        : """
        "installer":{"minimumVersion":"\(topLevelMinVersion)","latestVersion":"\(latestVersion)","downloadURL":"https://downloads.example.com/Omarchy-Installer.zip"},
        """
      let perBoardField = perBoardMinVersion.map { #","minimumInstallerVersion":"\#($0)""# } ?? ""
      let operationField = repair ? #","operation":"repair-installed-system""# : ""
      let repairFields =
        repair
        ? """
        ,"repairManifestDigest":"\(repairDigest)","repairManifestArtifact":{"sourceURL":"https://downloads.example.com/repair.json","fileName":"repair.json","sizeBytes":\(repairData.count)}
        """
        : ""
      let hardwareProfilesBlock =
        (includeHardwareProfiles && !repair)
        ? """
        "hardwareProfiles":{"chips":{"0x6000":{"minMacOSVersion":"13.5"}},"boards":{"\(deviceIdentifier)":{"displayName":"Test Mac","chipIdentifier":"0x6000","minMacOSVersion":"13.5","cameraDaemons":["appleh13camerad"],"ispSetfiles":[]},"apple,j999":{"displayName":"Unlisted Board","chipIdentifier":"0x6000","minMacOSVersion":"15.0","cameraDaemons":[],"ispSetfiles":[]}},"ipsws":[{"version":"13.5","minMacOSVersion":"13.5","minIBootVersion":"iBoot-8422.141.2","minSFRVersion":"22.6.82,0","expertOnly":false,"url":"https://updates.cdn-apple.com/2023SummerFCS/fullrestores/test.ipsw"}]},
        """
        : ""

      let engineVersion = "v0.9.0-omarchy.29"
      let catalogJSON = """
        {"schemaVersion":\(schemaVersion),\(channelField)"sequence":\(sequence),"issuedAt":"\(issued)",\(expiresField)\(installerBlock)\(hardwareProfilesBlock)"models":[{"deviceIdentifier":"\(deviceIdentifier)","status":"enabled"\(operationField),"asahiInstallerTag":"v0.9.0","asahiInstallerRevision":"\(String(repeating: "a", count: 40))","asahiInstallerDataRevision":"\(String(repeating: "b", count: 40))","downstreamRevision":"\(String(repeating: "c", count: 40))","engineVersion":"\(engineVersion)","engineDigest":"\(engineDigest)","metadataDigest":"\(metadataDigest)","payloadDigest":"\(payloadDigest)"\(repairFields)\(perBoardField)\(extraModelJSON),"evidenceRevision":"\(evidenceRevision)","engineArtifact":{"sourceURL":"https://downloads.example.com/engine.tar.gz","fileName":"engine.tar.gz","sizeBytes":\(engineData.count)},"metadataArtifact":{"sourceURL":"https://downloads.example.com/installer_data.json","fileName":"installer_data.json","sizeBytes":\(metadataData.count)},"payloadArtifact":{"sourceURL":"https://downloads.example.com/omarchy.zip","fileName":"omarchy.zip","sizeBytes":\(payloadData.count)}}]}
        """
      let catalogPayload = Data(catalogJSON.utf8)
      let catalogSignature = try privateKey.signature(for: catalogPayload)
      let publicKey = privateKey.publicKey.rawRepresentation
      let trustRoot = try AppOwnedTrustRoot(
        rawRepresentation: publicKey,
        expectedFingerprint: SHA256Digest(hashing: publicKey).rawValue
      )
      let catalogIdentity = try AcceptedCatalogIdentity(
        sequence: sequence,
        payloadDigest: SHA256Digest(hashing: catalogPayload).rawValue
      )

      let candidateKind = repair ? "repair" : "free"
      let identityDigest = repair ? "sha256:" + String(repeating: "9", count: 64) : nil
      let offsetBytes: UInt64 = 447_750_000_000
      let lengthBytes: UInt64 = 107_374_182_400
      let candidate = ValidatedEngineCandidate(
        kind: candidateKind,
        sourceIdentifier: "disk0s3",
        offsetBytes: offsetBytes,
        lengthBytes: lengthBytes,
        minimumInstallBytes: repair ? lengthBytes : 67_501_226_240,
        minimumContainerBytes: 0,
        identityDigest: identityDigest
      )
      let provisionalGeometry = ObservedLiveGeometry(
        deviceIdentifier: deviceIdentifier,
        systemStoreIdentifier: "disk0",
        layoutDigest: "",
        candidates: [candidate]
      )
      let layoutDigest = provisionalGeometry.computedLayoutDigest
      let liveGeometry = ObservedLiveGeometry(
        deviceIdentifier: deviceIdentifier,
        systemStoreIdentifier: "disk0",
        layoutDigest: layoutDigest,
        candidates: [candidate]
      )

      let requiredSteps =
        repair
        ? ["authenticateMachineOwner"]
        : ["enterOneTrueRecovery", "authenticateMachineOwner"]
      let planDigest = HelperCatalogAuthenticator.reconstructPlanDigest(
        deviceIdentifier: deviceIdentifier,
        storeIdentifier: "disk0",
        layoutDigest: layoutDigest,
        candidateKind: candidateKind,
        sourceIdentifier: "disk0s3",
        offsetBytes: offsetBytes,
        lengthBytes: lengthBytes,
        engineVersion: engineVersion,
        engineDigest: engineDigest,
        metadataDigest: metadataDigest,
        payloadDigest: payloadDigest,
        repairManifestDigest: repair ? repairDigest : nil,
        requiredHumanSteps: requiredSteps
      )
      let bindingDigest = HelperCatalogAuthenticator.reconstructBindingDigest(
        trustRootFingerprint: trustRoot.fingerprint,
        catalogIdentity: catalogIdentity,
        planDigest: planDigest,
        deviceIdentifier: deviceIdentifier,
        storeIdentifier: "disk0",
        layoutDigest: layoutDigest,
        candidateKind: candidateKind,
        sourceIdentifier: "disk0s3",
        offsetBytes: offsetBytes,
        lengthBytes: lengthBytes,
        engineDigest: engineDigest,
        metadataDigest: metadataDigest,
        payloadDigest: payloadDigest
      )

      let request = HelperExecutionRequest(
        operation: repair ? "repair-installed-system" : "install",
        planDigest: planDigest,
        deviceIdentifier: deviceIdentifier,
        storeIdentifier: "disk0",
        layoutDigest: layoutDigest,
        candidateKind: candidateKind,
        sourceIdentifier: "disk0s3",
        offsetBytes: offsetBytes,
        lengthBytes: lengthBytes,
        engineVersion: engineVersion,
        requiredHumanSteps: requiredSteps
      )
      let identity = HelperExecutionIdentity(
        bindingDigest: bindingDigest,
        trustRootFingerprint: trustRoot.fingerprint,
        catalogSequence: sequence,
        catalogPayloadDigest: catalogIdentity.payloadDigest,
        planDigest: planDigest,
        engineDigest: engineDigest,
        metadataDigest: metadataDigest,
        payloadDigest: payloadDigest,
        repairManifestDigest: repair ? repairDigest : nil
      )
      let envelope = HelperCatalogEnvelope(
        catalogPayload: catalogPayload,
        catalogSignature: catalogSignature,
        expectedChannel: channel,
        isSealedCatalog: channel == nil,
        installerVersion: "2.6.0",
        installerVersionPolicy: .failClosed
      )
      return AuthFixture(
        root: root,
        workingDirectory: workingDirectory,
        privateKey: privateKey,
        trustRoot: trustRoot,
        now: now,
        deviceIdentifier: deviceIdentifier,
        repair: repair,
        envelope: envelope,
        request: request,
        identity: identity,
        verifiedArtifacts: verifiedArtifacts,
        liveGeometry: liveGeometry
      )
    }
  }

  private struct StubGeometryObserver: LiveGeometryObserving {
    let geometry: ObservedLiveGeometry

    func observeLiveGeometry(
      metadataURL: URL?,
      resolvedHardwareProfile: ResolvedBoardHardwareProfile?
    ) throws -> ObservedLiveGeometry {
      geometry
    }

    func observeLiveDeviceIdentity() throws -> ObservedLiveDeviceIdentity {
      ObservedLiveDeviceIdentity(
        deviceIdentifier: geometry.deviceIdentifier,
        systemStoreIdentifier: geometry.systemStoreIdentifier
      )
    }
  }
#endif
