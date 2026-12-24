#if os(macOS)
  import Darwin
  import Foundation
  @testable import RecoveryAccountCore
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class RecoveryBundleInventoryTests: XCTestCase {
    private let team = "ABCDE12345"
    private let espUUID = "180190F8-1111-4222-8333-444444444444"
    private let target = RecoveryAccountTarget(
      volumeName: "Omarchy",
      systemUUID: "11111111-1111-4111-8111-111111111111",
      dataUUID: "22222222-2222-4222-8222-222222222222",
      groupUUID: "33333333-3333-4333-8333-333333333333",
      prebootUUID: "44444444-4444-4444-8444-444444444444"
    )

    private var devIDEnvironment: [String: String] {
      [
        InstallerProductIdentity.clientRequirementEnvironmentVariable:
          "anchor apple generic and identifier \"\(InstallerProductIdentity.appIdentifier)\""
          + " and certificate leaf[subject.OU] = \"\(team)\""
      ]
    }

    private var validDevIDRequirement: String {
      HelperCodeSigningIdentity.developerIDRequirement(
        identifier: RecoveryTemplateIdentity.identifier,
        team: team
      )
    }

    func testHelperCodeSigningIdentitySharesTeamExtractionAndRejectsWeakRequirements() throws {
      let client = devIDEnvironment[InstallerProductIdentity.clientRequirementEnvironmentVariable]!
      XCTAssertEqual(HelperCodeSigningIdentity.teamIdentifier(inClientRequirement: client), team)
      XCTAssertEqual(RestoreImageHelper.teamIdentifier(inClientRequirement: client), team)
      XCTAssertEqual(
        RecoveryTemplateIdentity.requirement(environment: devIDEnvironment),
        validDevIDRequirement
      )

      // Accepted requirements: pinned CDHash (40-64 hex) and TN3127 DevID for RecoveryTemplateIdentity.
      XCTAssertTrue(HelperCodeSigningIdentity.isAcceptedRecoveryRequirement(validDevIDRequirement))
      XCTAssertTrue(
        HelperCodeSigningIdentity.isAcceptedRecoveryRequirement(
          #"cdhash H"0123456789abcdef0123456789abcdef01234567""#
        )
      )
      XCTAssertTrue(
        HelperCodeSigningIdentity.isAcceptedRecoveryRequirement(
          #"cdhash H"\#(String(repeating: "a", count: 64))""#
        )
      )

      // Rejected weak/spoofed requirements:
      for bad in [
        "",
        "always",
        "true",
        "identifier \"com.evil.app\"",
        #"cdhash H"short""#,
        #"cdhash H"0123456789abcdef0123456789abcdef01234567" or always"#,
        HelperCodeSigningIdentity.developerIDRequirement(
          identifier: "com.wrong.identifier", team: team),
        validDevIDRequirement + "\n",
      ] {
        XCTAssertFalse(HelperCodeSigningIdentity.isAcceptedRecoveryRequirement(bad), bad)
      }

      // LiveCodesignBundleVerifier rejects "always" fail-closed BEFORE spawning /usr/bin/codesign!
      let tempApp = FileManager.default.temporaryDirectory
        .appendingPathComponent("weak-req-\(UUID().uuidString).app", isDirectory: true)
      try buildTemplateApp(at: tempApp, executablePayload: "binary")
      defer { try? FileManager.default.removeItem(at: tempApp) }

      XCTAssertThrowsError(
        try LiveCodesignBundleVerifier().verifyBundle(at: tempApp, requirement: "always")
      ) {
        XCTAssertEqual($0 as? RecoveryBundleInventoryError, .signatureRejected)
      }
    }

    func testExactInventoryDetectsOneByteDriftHardlinksXattrsSetuidAndAppleDouble() throws {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("inventory-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let appA = root.appendingPathComponent("A.app", isDirectory: true)
      let appB = root.appendingPathComponent("B.app", isDirectory: true)
      try buildTemplateApp(at: appA, executablePayload: "binary-v1")
      try buildTemplateApp(at: appB, executablePayload: "binary-v2")

      // Both apps carry identical CFBundleShortVersionString = "0.1", yet exact
      // SHA-256 inventory MUST distinguish them.
      let invA = try RecoveryBundleInventory.compute(for: appA)
      let invB = try RecoveryBundleInventory.compute(for: appB)
      XCTAssertNotEqual(invA, invB)

      // Manifest JSON round-trip preserves exact equality.
      let decoded = try RecoveryBundleInventory.decodeManifest(try invA.encodedManifestData())
      XCTAssertEqual(decoded, invA)

      // Symlink inside bundle rejected fail-closed.
      let symlinkApp = root.appendingPathComponent("Link.app", isDirectory: true)
      try buildTemplateApp(at: symlinkApp, executablePayload: "binary-v1")
      try FileManager.default.createSymbolicLink(
        at: symlinkApp.appendingPathComponent("Contents/MacOS/link"),
        withDestinationURL: symlinkApp.appendingPathComponent("Contents/Info.plist")
      )
      XCTAssertThrowsError(try RecoveryBundleInventory.compute(for: symlinkApp))

      // Group/world-writable file rejected fail-closed.
      let writableApp = root.appendingPathComponent("Writable.app", isDirectory: true)
      try buildTemplateApp(at: writableApp, executablePayload: "binary-v1")
      _ = Darwin.chmod(
        writableApp.appendingPathComponent("Contents/MacOS/OmarchyRecovery").path,
        0o777
      )
      XCTAssertThrowsError(try RecoveryBundleInventory.compute(for: writableApp))

      // Hardlinked file (st_nlink > 1) rejected fail-closed!
      let hardlinkApp = root.appendingPathComponent("Hardlink.app", isDirectory: true)
      try buildTemplateApp(at: hardlinkApp, executablePayload: "binary-v1")
      let outsideLink = root.appendingPathComponent("outside-hardlink")
      XCTAssertEqual(
        Darwin.link(
          hardlinkApp.appendingPathComponent("Contents/MacOS/OmarchyRecovery").path,
          outsideLink.path
        ),
        0
      )
      XCTAssertThrowsError(try RecoveryBundleInventory.compute(for: hardlinkApp))

      // Disallowed extended attribute (com.apple.quarantine / custom xattr) rejected fail-closed!
      let xattrApp = root.appendingPathComponent("Xattr.app", isDirectory: true)
      try buildTemplateApp(at: xattrApp, executablePayload: "binary-v1")
      let xattrTarget = xattrApp.appendingPathComponent("Contents/MacOS/OmarchyRecovery").path
      let value = Array("0081;00000000;Test;".utf8)
      XCTAssertEqual(
        Darwin.setxattr(xattrTarget, "com.apple.quarantine", value, value.count, 0, 0),
        0
      )
      XCTAssertThrowsError(try RecoveryBundleInventory.compute(for: xattrApp))

      // Setuid/sticky special mode bits rejected fail-closed!
      let stickyApp = root.appendingPathComponent("Sticky.app", isDirectory: true)
      try buildTemplateApp(at: stickyApp, executablePayload: "binary-v1")
      _ = Darwin.chmod(
        stickyApp.appendingPathComponent("Contents/MacOS/OmarchyRecovery").path,
        0o1755
      )
      XCTAssertThrowsError(try RecoveryBundleInventory.compute(for: stickyApp))

      // Embedded legacy install-config.json inside bundle rejected fail-closed.
      let legacyApp = root.appendingPathComponent("Legacy.app", isDirectory: true)
      try buildTemplateApp(at: legacyApp, executablePayload: "binary-v1")
      try FileManager.default.createDirectory(
        at: legacyApp.appendingPathComponent("Contents/Resources"),
        withIntermediateDirectories: true
      )
      try Data("{}".utf8).write(
        to: legacyApp.appendingPathComponent("Contents/Resources/install-config.json")
      )
      XCTAssertThrowsError(try RecoveryBundleInventory.compute(for: legacyApp))

      // UTF-8 byte-level AppleDouble companion resolution
      XCTAssertEqual(
        RecoveryBundleInventory.appleDoubleCompanionName(for: "._Info.plist"), "Info.plist")
      XCTAssertEqual(RecoveryBundleInventory.appleDoubleCompanionName(for: "._."), ".")
      XCTAssertNil(RecoveryBundleInventory.appleDoubleCompanionName(for: "._.."))
      XCTAssertNil(RecoveryBundleInventory.appleDoubleCompanionName(for: "._"))
      XCTAssertEqual(
        RecoveryBundleInventory.appleDoubleCompanionName(for: "._\u{0301}a"),
        "\u{0301}a"
      )

      // Genuine AppleDouble sidecars ignored only when opted in; fake "._" files remain!
      let fatApp = root.appendingPathComponent("FAT.app", isDirectory: true)
      try buildTemplateApp(at: fatApp, executablePayload: "binary-v1")
      try Data([0x00, 0x05, 0x16, 0x07, 0x00, 0x02]).write(
        to: fatApp.appendingPathComponent("Contents/._Info.plist")
      )
      let fatInv = try RecoveryBundleInventory.compute(
        for: fatApp,
        options: .init(ignoreAppleDoubleSidecars: true)
      )
      XCTAssertEqual(fatInv, invA)
      try Data("not-appledouble".utf8).write(
        to: fatApp.appendingPathComponent("Contents/._Info.plist")
      )
      let taintedInv = try RecoveryBundleInventory.compute(
        for: fatApp,
        options: .init(ignoreAppleDoubleSidecars: true)
      )
      XCTAssertNotEqual(taintedInv, invA)
    }

    func testHandoffSkipsOnExactAuditMatchAndForcesUpdateOnInventoryModeBootModeOrSigDrift() throws
    {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("handoff-skip-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let clientBundle = root.appendingPathComponent("Client.app", isDirectory: true)
      let template = clientBundle.appendingPathComponent(
        "Contents/Resources/RecoveryTemplate/\(InstallerProductIdentity.recoveryAppBundleName)",
        isDirectory: true
      )
      let system = root.appendingPathComponent("StubVolume", isDirectory: true)
      let esp = root.appendingPathComponent("ESP", isDirectory: true)
      try buildTemplateApp(at: template, executablePayload: "approved-recovery-v2")
      try seedFreshInstall(
        system: system, esp: esp, template: template, deviceID: "apple,j314s", chipID: 0x6000)

      let verifier = PathFilteringBundleVerifier()
      let operations = makeTestOperations(
        system: system, deviceID: "apple,j314s", chipID: 0x6000, verifier: verifier)

      // 1. Fresh install with exact inventory + mode parity + signature + chip boot-mode -> SKIP!
      let skipOutcome = try RecoveryAccountHandoff.updateRecoveryApp(
        for: target,
        clientBundle: clientBundle,
        expectedDeviceIdentifier: "apple,j314s",
        expectedChipID: 0x6000,
        environment: devIDEnvironment,
        operations: operations
      )
      XCTAssertEqual(skipOutcome, .skippedExactMatch)
      XCTAssertFalse(
        FileManager.default.fileExists(
          atPath: system.appendingPathComponent("Aurora/Recovery/AppBackups").path
        )
      )
      XCTAssertFalse(
        FileManager.default.fileExists(
          atPath: system.appendingPathComponent("Aurora/Recovery/State/app-update.pending.json")
            .path
        )
      )
      XCTAssertTrue(
        FileManager.default.fileExists(atPath: system.appendingPathComponent("setup").path)
      )
      let stateDir = system.appendingPathComponent("Aurora/Recovery/State", isDirectory: true)
      let skipLeftovers = try FileManager.default.contentsOfDirectory(atPath: stateDir.path)
        .filter { $0.hasPrefix("app-update-") }
      XCTAssertEqual(skipLeftovers, [], "exact-match skip must remove its app-update snapshot")

      // 2. Mode drift ONLY (Info.plist 0o600 vs template 0o644) -> FORCED UPDATE (.modeMismatch)!
      let stagedInfo = system.appendingPathComponent(
        "\(InstallerProductIdentity.recoveryAppBundleName)/Contents/Info.plist"
      )
      _ = Darwin.chmod(stagedInfo.path, 0o600)
      let modeOutcome = try RecoveryAccountHandoff.updateRecoveryApp(
        for: target,
        clientBundle: clientBundle,
        expectedDeviceIdentifier: "apple,j314s",
        expectedChipID: 0x6000,
        environment: devIDEnvironment,
        operations: operations
      )
      XCTAssertEqual(modeOutcome, .replaced(reason: .modeMismatch))
      let replaceLeftovers = try FileManager.default.contentsOfDirectory(atPath: stateDir.path)
        .filter { $0.hasPrefix("app-update-") }
      XCTAssertEqual(replaceLeftovers, [], "replacement must remove its app-update snapshot")

      // 3. Modified file inside staged app (same CFBundleShortVersionString = "0.1"!) -> FORCED UPDATE!
      let stagedExec = system.appendingPathComponent(
        "\(InstallerProductIdentity.recoveryAppBundleName)/Contents/MacOS/OmarchyRecovery"
      )
      try Data("tampered-recovery-v1".utf8).write(to: stagedExec)
      _ = Darwin.chmod(stagedExec.path, 0o755)
      let modifiedOutcome = try RecoveryAccountHandoff.updateRecoveryApp(
        for: target,
        clientBundle: clientBundle,
        expectedDeviceIdentifier: "apple,j314s",
        expectedChipID: 0x6000,
        environment: devIDEnvironment,
        operations: operations
      )
      XCTAssertEqual(modifiedOutcome, .replaced(reason: .inventoryMismatch))
      XCTAssertEqual(try Data(contentsOf: stagedExec), Data("approved-recovery-v2".utf8))

      // 4. Staged bundle fails codesign requirement -> FORCED UPDATE!
      let stagedAppPath = system.appendingPathComponent(
        InstallerProductIdentity.recoveryAppBundleName
      ).path
      verifier.rejectExactPath = stagedAppPath
      let sigOutcome = try RecoveryAccountHandoff.updateRecoveryApp(
        for: target,
        clientBundle: clientBundle,
        expectedDeviceIdentifier: "apple,j314s",
        expectedChipID: 0x6000,
        environment: devIDEnvironment,
        operations: operations
      )
      XCTAssertEqual(sigOutcome, .replaced(reason: .signatureRejected))
      verifier.rejectExactPath = nil

      // 5. Wrong chip boot mode (M4 execute-window chip 0x8132 with bootMode: "raw") -> FAIL CLOSED!
      //    Replacing the app binary cannot repair an incompatible external install-config.json.
      let m4Ops = makeTestOperations(
        system: system, deviceID: "apple,j713", chipID: 0x8132, verifier: verifier)
      XCTAssertThrowsError(
        try RecoveryAccountHandoff.updateRecoveryApp(
          for: target,
          clientBundle: clientBundle,
          expectedDeviceIdentifier: "apple,j713",
          expectedChipID: 0x8132,
          environment: devIDEnvironment,
          operations: m4Ops
        )
      )

      // 6. Malformed bootstrap in install-config.json -> FAIL CLOSED (NEVER return .replaced)!
      let configURL = system.appendingPathComponent(
        "Aurora/Recovery/InstallData/install-config.json"
      )
      let originalConfigData = try Data(contentsOf: configURL)
      var badBootstrap = try XCTUnwrap(
        JSONSerialization.jsonObject(with: originalConfigData) as? [String: Any]
      )
      badBootstrap["bootstrap"] = ["mode": "bogus"]
      try JSONSerialization.data(withJSONObject: badBootstrap).write(to: configURL)
      XCTAssertThrowsError(
        try RecoveryAccountHandoff.updateRecoveryApp(
          for: target,
          clientBundle: clientBundle,
          expectedDeviceIdentifier: "apple,j314s",
          expectedChipID: 0x6000,
          environment: devIDEnvironment,
          operations: operations
        )
      )
    }

    func testStandardMachOHandoffExactMatchSkipAndNeoRejection() throws {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("handoff-std-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let clientBundle = root.appendingPathComponent("Client.app", isDirectory: true)
      let template = clientBundle.appendingPathComponent(
        "Contents/Resources/RecoveryTemplate/\(InstallerProductIdentity.recoveryAppBundleName)",
        isDirectory: true
      )
      let system = root.appendingPathComponent("StubVolume", isDirectory: true)
      let esp = root.appendingPathComponent("ESP", isDirectory: true)
      try buildTemplateApp(
        at: template,
        executablePayload: "approved-recovery-v2",
        supportedBootModes: ["raw", "macho-standard", "macho"]
      )
      try seedFreshInstall(
        system: system,
        esp: esp,
        template: template,
        deviceID: "apple,j274",
        chipID: 0x8103,
        bootMode: .standard
      )

      let verifier = PathFilteringBundleVerifier()
      let m1Ops = makeTestOperations(
        system: system, deviceID: "apple,j274", chipID: 0x8103, verifier: verifier)
      let skipOutcome = try RecoveryAccountHandoff.updateRecoveryApp(
        for: target,
        clientBundle: clientBundle,
        expectedDeviceIdentifier: "apple,j274",
        expectedChipID: 0x8103,
        environment: devIDEnvironment,
        operations: m1Ops
      )
      XCTAssertEqual(skipOutcome, .skippedExactMatch)

      // Neo (0x8140, apple,j700) must reject macho-standard via shared compatibility rule.
      let neoOps = makeTestOperations(
        system: system, deviceID: "apple,j700", chipID: 0x8140, verifier: verifier)
      XCTAssertThrowsError(
        try RecoveryAccountHandoff.updateRecoveryApp(
          for: target,
          clientBundle: clientBundle,
          expectedDeviceIdentifier: "apple,j700",
          expectedChipID: 0x8140,
          environment: devIDEnvironment,
          operations: neoOps
        )
      )

      // Legacy replacement template (omitting OmarchyRecoveryBootModes) must NOT skip
      // or overwrite the compatible staged macho-standard Recovery app.
      let legacyClientBundle = root.appendingPathComponent("LegacyClient.app", isDirectory: true)
      let legacyTemplate = legacyClientBundle.appendingPathComponent(
        "Contents/Resources/RecoveryTemplate/\(InstallerProductIdentity.recoveryAppBundleName)",
        isDirectory: true
      )
      try buildTemplateApp(at: legacyTemplate, executablePayload: "legacy-recovery-v1")
      let legacyAudit = try RecoveryBundleInventory.computeAudit(
        for: legacyTemplate,
        options: .init(requiredOwner: geteuid())
      )
      let stagedAppURL = system.appendingPathComponent(
        InstallerProductIdentity.recoveryAppBundleName, isDirectory: true)
      let eval = RecoveryStagedBundleEvaluator.evaluate(
        stagedAppURL: stagedAppURL,
        approvedSourceAudit: legacyAudit,
        systemURL: system,
        target: target,
        signingRequirement: validDevIDRequirement,
        expectedDeviceIdentifier: "apple,j274",
        expectedChipID: 0x8103,
        walkOptions: .init(requiredOwner: geteuid()),
        signatureVerifier: verifier,
        protectedRead: m1Ops.protectedRead
      )
      XCTAssertEqual(eval, .requiresUpdate(.templateUnsupportedBootMode))
      XCTAssertThrowsError(
        try RecoveryAccountHandoff.updateRecoveryApp(
          for: target,
          clientBundle: legacyClientBundle,
          expectedDeviceIdentifier: "apple,j274",
          expectedChipID: 0x8103,
          environment: devIDEnvironment,
          operations: m1Ops
        )
      )
      let stagedExec = stagedAppURL.appendingPathComponent("Contents/MacOS/OmarchyRecovery")
      XCTAssertEqual(try Data(contentsOf: stagedExec), Data("approved-recovery-v2".utf8))
      XCTAssertFalse(
        FileManager.default.fileExists(
          atPath: system.appendingPathComponent("Aurora/Recovery/AppBackups").path
        )
      )
    }

    func testHandoffEnforcesTargetCompatibilityAndFailsClosedOnDisallowedCustomBootArgs() throws {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("handoff-target-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let clientBundle = root.appendingPathComponent("Client.app", isDirectory: true)
      let template = clientBundle.appendingPathComponent(
        "Contents/Resources/RecoveryTemplate/\(InstallerProductIdentity.recoveryAppBundleName)",
        isDirectory: true
      )
      let system = root.appendingPathComponent("StubVolume", isDirectory: true)
      let esp = root.appendingPathComponent("ESP", isDirectory: true)
      try buildTemplateApp(at: template, executablePayload: "approved-recovery")
      try seedFreshInstall(
        system: system, esp: esp, template: template, deviceID: "apple,j314s", chipID: 0x6000)

      let verifier = PathFilteringBundleVerifier()

      // Case A: Capability ceiling mismatch (config has allowCustomBootArguments=false on J700
      // where compiled ceiling expects true) -> FAIL CLOSED (cannot fix external config via app swap)!
      let j700Ops = makeTestOperations(
        system: system, deviceID: "apple,j700", chipID: 0x8140, verifier: verifier)
      XCTAssertThrowsError(
        try RecoveryAccountHandoff.updateRecoveryApp(
          for: target,
          clientBundle: clientBundle,
          expectedDeviceIdentifier: "apple,j700",
          expectedChipID: 0x8140,
          environment: devIDEnvironment,
          operations: j700Ops
        )
      )

      // Case B: Privilege escalation (install-config.json claims allowCustomBootArguments=true on
      // M1 Pro apple,j314s) -> MUST FAIL CLOSED!
      let configURL = system.appendingPathComponent(
        "Aurora/Recovery/InstallData/install-config.json"
      )
      var configObj = try XCTUnwrap(
        JSONSerialization.jsonObject(with: Data(contentsOf: configURL)) as? [String: Any]
      )
      configObj["allowCustomBootArguments"] = true
      try JSONSerialization.data(withJSONObject: configObj).write(to: configURL)

      let m1Ops = makeTestOperations(
        system: system, deviceID: "apple,j314s", chipID: 0x6000, verifier: verifier)
      XCTAssertThrowsError(
        try RecoveryAccountHandoff.updateRecoveryApp(
          for: target,
          clientBundle: clientBundle,
          expectedDeviceIdentifier: "apple,j314s",
          expectedChipID: 0x6000,
          environment: devIDEnvironment,
          operations: m1Ops
        )
      )
    }

    func testExactMatchSkipStillRunsHideForInitialRecoveryInsideJournaledTransactionAndRollsBack()
      throws
    {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("handoff-skip-tx-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let clientBundle = root.appendingPathComponent("Client.app", isDirectory: true)
      let template = clientBundle.appendingPathComponent(
        "Contents/Resources/RecoveryTemplate/\(InstallerProductIdentity.recoveryAppBundleName)",
        isDirectory: true
      )
      let system = root.appendingPathComponent("StubVolume", isDirectory: true)
      let esp = root.appendingPathComponent("ESP", isDirectory: true)
      try buildTemplateApp(at: template, executablePayload: "approved-recovery")
      try seedFreshInstall(
        system: system, esp: esp, template: template, deviceID: "apple,j314s", chipID: 0x6000)

      // Seed a CORRUPTED SystemVersion-disabled.plist with SystemVersion.plist absent;
      // exact-match skip MUST still call hideForInitialRecovery (validating the disabled plist),
      // fail, and roll back cleanly leaving NO dangling app-update.pending.json!
      let fm = FileManager.default
      let coreServices = system.appendingPathComponent(
        "System/Library/CoreServices", isDirectory: true)
      let disabledVersion = coreServices.appendingPathComponent("SystemVersion-disabled.plist")
      try Data("corrupted-not-a-plist".utf8).write(to: disabledVersion)

      var hideCallCount = 0
      var ops = makeTestOperations(
        system: system, deviceID: "apple,j314s", chipID: 0x6000,
        verifier: PathFilteringBundleVerifier()
      )
      let baseHide = ops.hideForInitialRecovery
      ops.hideForInitialRecovery = { sys in
        hideCallCount += 1
        try baseHide(sys)
      }

      XCTAssertThrowsError(
        try RecoveryAccountHandoff.updateRecoveryApp(
          for: target,
          clientBundle: clientBundle,
          expectedDeviceIdentifier: "apple,j314s",
          expectedChipID: 0x6000,
          environment: devIDEnvironment,
          operations: ops
        )
      )
      XCTAssertEqual(hideCallCount, 1)
      XCTAssertFalse(
        fm.fileExists(
          atPath: system.appendingPathComponent("Aurora/Recovery/State/app-update.pending.json")
            .path
        )
      )
    }

    func testDeferredSetUpRecoveryPasswordRearmsLauncherAndHidesVersionEvenWhenBundleMatches()
      throws
    {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("handoff-deferred-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let clientBundle = root.appendingPathComponent("Client.app", isDirectory: true)
      let template = clientBundle.appendingPathComponent(
        "Contents/Resources/RecoveryTemplate/\(InstallerProductIdentity.recoveryAppBundleName)",
        isDirectory: true
      )
      let system = root.appendingPathComponent("StubVolume", isDirectory: true)
      let esp = root.appendingPathComponent("ESP", isDirectory: true)
      try buildTemplateApp(at: template, executablePayload: "approved-recovery")
      try seedFreshInstall(
        system: system, esp: esp, template: template, deviceID: "apple,j314s", chipID: 0x6000)

      // Simulate Recovery finishing enrollment with "Skip recovery account":
      // .IAPhysicalMedia moved to IAPhysicalMedia-disabled.plist, SystemVersion.plist visible,
      // and installation.json has recoveryAccountDeferred = true.
      let fm = FileManager.default
      let coreServices = system.appendingPathComponent(
        "System/Library/CoreServices", isDirectory: true)
      let stateDir = system.appendingPathComponent("Aurora/Recovery/State", isDirectory: true)
      try fm.createDirectory(at: coreServices, withIntermediateDirectories: true)
      try fm.createDirectory(at: stateDir, withIntermediateDirectories: true)

      let markerURL = system.appendingPathComponent(".IAPhysicalMedia")
      let disabledMarkerURL = system.appendingPathComponent("IAPhysicalMedia-disabled.plist")
      try fm.moveItem(at: markerURL, to: disabledMarkerURL)

      let versionPlist = try PropertyListSerialization.data(
        fromPropertyList: [
          "ProductName": "macOS",
          "ProductVersion": "14.8.3",
          "ProductBuildVersion": "23J220",
        ],
        format: .xml,
        options: 0
      )
      let enabledVersionURL = coreServices.appendingPathComponent("SystemVersion.plist")
      let hiddenVersionURL = coreServices.appendingPathComponent("SystemVersion-disabled.plist")
      try versionPlist.write(to: enabledVersionURL)

      try JSONSerialization.data(
        withJSONObject: [
          "status": "installed",
          "recoveryAccountRequired": true,
          "recoveryAccountDeferred": true,
        ]
      ).write(to: stateDir.appendingPathComponent("installation.json"))

      let verifier = PathFilteringBundleVerifier()
      let operations = makeTestOperations(
        system: system, deviceID: "apple,j314s", chipID: 0x6000, verifier: verifier)

      // Even though the Recovery app matches exact inventory (skips copy),
      // deferred Set Up Recovery Password MUST re-arm .IAPhysicalMedia and hide SystemVersion.plist!
      let outcome = try RecoveryAccountHandoff.updateRecoveryApp(
        for: target,
        clientBundle: clientBundle,
        expectedDeviceIdentifier: "apple,j314s",
        expectedChipID: 0x6000,
        environment: devIDEnvironment,
        operations: operations
      )
      XCTAssertEqual(outcome, .skippedExactMatch)
      XCTAssertTrue(fm.fileExists(atPath: markerURL.path))
      var markerStat = stat()
      XCTAssertEqual(lstat(markerURL.path, &markerStat), 0)
      XCTAssertEqual(markerStat.st_mode & 0o777, 0o644)
      XCTAssertFalse(fm.fileExists(atPath: enabledVersionURL.path))
      XCTAssertEqual(try Data(contentsOf: hiddenVersionURL), versionPlist)
      XCTAssertTrue(fm.fileExists(atPath: system.appendingPathComponent("setup").path))
    }

    func testLegacyEmbeddedBundleMigratesInstallDataAndForcesAppReplacement() throws {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("handoff-legacy-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let clientBundle = root.appendingPathComponent("Client.app", isDirectory: true)
      let template = clientBundle.appendingPathComponent(
        "Contents/Resources/RecoveryTemplate/\(InstallerProductIdentity.recoveryAppBundleName)",
        isDirectory: true
      )
      try buildTemplateApp(at: template, executablePayload: "approved-new-recovery")

      let system = root.appendingPathComponent("StubVolume", isDirectory: true)
      let fm = FileManager.default
      try fm.createDirectory(
        at: system.appendingPathComponent("System/Library/CoreServices"),
        withIntermediateDirectories: true
      )
      try PropertyListSerialization.data(
        fromPropertyList: ["AppName": InstallerProductIdentity.recoveryAppBundleName],
        format: .xml,
        options: 0
      ).write(to: system.appendingPathComponent(".IAPhysicalMedia"))

      let legacyApp = system.appendingPathComponent(
        InstallerProductIdentity.recoveryAppBundleName,
        isDirectory: true
      )
      try buildTemplateApp(at: legacyApp, executablePayload: "old-embedded-recovery")
      let resources = legacyApp.appendingPathComponent("Contents/Resources", isDirectory: true)
      let payloads = resources.appendingPathComponent("AuraPayloads", isDirectory: true)
      try fm.createDirectory(at: payloads, withIntermediateDirectories: true)
      let legacyConfig = try JSONSerialization.data(
        withJSONObject: [
          "schema": 2,
          "volumeName": target.volumeName,
          "systemUUID": target.systemUUID,
          "groupUUID": target.groupUUID,
          "prebootUUID": target.prebootUUID,
          "espUUID": espUUID,
          "bootMode": "raw",
          "stage2Path": "m1n1/boot.bin",
          "bootstrap": NSNull(),
          "allowCustomBootArguments": false,
        ]
      )
      try legacyConfig.write(to: resources.appendingPathComponent("install-config.json"))
      let names = [
        "raw/aura-raw.bin", "raw/boot.bin", "vendorfw/firmware.tar",
        "vendorfw/firmware.cpio", "vendorfw/manifest.txt",
      ]
      var entries = [String: [String: Any]]()
      for name in names {
        let url = payloads.appendingPathComponent(name)
        try fm.createDirectory(
          at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let data = Data(name.utf8)
        try data.write(to: url)
        entries[name] = [
          "bytes": data.count,
          "sha256": SHA256Digest(hashing: data).hexadecimal,
        ]
      }
      try JSONSerialization.data(withJSONObject: ["schema": 2, "files": entries])
        .write(to: payloads.appendingPathComponent("manifest.json"))

      let operations = makeTestOperations(
        system: system,
        deviceID: "apple,j314s",
        chipID: 0x6000,
        verifier: PathFilteringBundleVerifier()
      )
      let outcome = try RecoveryAccountHandoff.updateRecoveryApp(
        for: target,
        clientBundle: clientBundle,
        expectedDeviceIdentifier: "apple,j314s",
        expectedChipID: 0x6000,
        environment: devIDEnvironment,
        operations: operations
      )
      // Must migrate legacy InstallData externally AND replace the embedded bundle.
      XCTAssertEqual(outcome, .replaced(reason: .unsafeOrCorruptBundle))
      XCTAssertTrue(
        fm.fileExists(
          atPath: system.appendingPathComponent("Aurora/Recovery/InstallData/install-config.json")
            .path
        )
      )
      XCTAssertEqual(
        try Data(
          contentsOf: legacyApp.appendingPathComponent("Contents/MacOS/OmarchyRecovery")
        ),
        Data("approved-new-recovery".utf8)
      )
    }

    func testPendingAppUpdateRollsBackBothBackupAndNoBackupJournalsBeforeReevaluating() throws {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("handoff-resume-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let clientBundle = root.appendingPathComponent("Client.app", isDirectory: true)
      let template = clientBundle.appendingPathComponent(
        "Contents/Resources/RecoveryTemplate/\(InstallerProductIdentity.recoveryAppBundleName)",
        isDirectory: true
      )
      let system = root.appendingPathComponent("StubVolume", isDirectory: true)
      let esp = root.appendingPathComponent("ESP", isDirectory: true)
      try buildTemplateApp(at: template, executablePayload: "approved-recovery")
      try seedFreshInstall(
        system: system, esp: esp, template: template, deviceID: "apple,j314s", chipID: 0x6000)

      let fm = FileManager.default
      let backupName = "\(UUID().uuidString).app"
      let snapshotName = "app-update-\(UUID().uuidString)"
      let backupsDir = system.appendingPathComponent(
        "Aurora/Recovery/AppBackups", isDirectory: true)
      let stateDir = system.appendingPathComponent("Aurora/Recovery/State", isDirectory: true)
      try fm.createDirectory(at: backupsDir, withIntermediateDirectories: true)
      try fm.createDirectory(at: stateDir, withIntermediateDirectories: true)

      let destination = system.appendingPathComponent(
        InstallerProductIdentity.recoveryAppBundleName)
      let backupURL = backupsDir.appendingPathComponent(backupName)
      try fm.moveItem(at: destination, to: backupURL)
      try buildTemplateApp(at: destination, executablePayload: "partial-broken-binary")

      let files = [
        system.appendingPathComponent("System/Library/CoreServices/SystemVersion.plist"),
        system.appendingPathComponent("System/Library/CoreServices/SystemVersion-disabled.plist"),
        system.appendingPathComponent(".IAPhysicalMedia"),
      ]
      let snapshotDir = stateDir.appendingPathComponent(snapshotName)
      _ = try RecoveryFileTransaction(directory: snapshotDir, files: files)

      let pending: [String: Any] = [
        "target": [
          "volumeName": target.volumeName,
          "systemUUID": target.systemUUID,
          "dataUUID": target.dataUUID,
          "groupUUID": target.groupUUID,
          "prebootUUID": target.prebootUUID,
        ],
        "backup": backupName,
        "snapshot": snapshotName,
        "originalFiles": files.map(\.path),
      ]
      let pendingURL = stateDir.appendingPathComponent("app-update.pending.json")
      try JSONSerialization.data(withJSONObject: pending).write(to: pendingURL)

      let operations = makeTestOperations(
        system: system,
        deviceID: "apple,j314s",
        chipID: 0x6000,
        verifier: PathFilteringBundleVerifier()
      )
      // 1. Interrupted replacement journal restores backup, clears pending, then skips cleanly!
      let outcome = try RecoveryAccountHandoff.updateRecoveryApp(
        for: target,
        clientBundle: clientBundle,
        expectedDeviceIdentifier: "apple,j314s",
        expectedChipID: 0x6000,
        environment: devIDEnvironment,
        operations: operations
      )
      XCTAssertEqual(outcome, .skippedExactMatch)
      XCTAssertFalse(fm.fileExists(atPath: pendingURL.path))
      XCTAssertFalse(
        fm.fileExists(atPath: snapshotDir.path),
        "resumeAppUpdate must remove the resumed replacement snapshot directory"
      )
      XCTAssertEqual(
        try fm.contentsOfDirectory(atPath: stateDir.path).filter { $0.hasPrefix("app-update-") },
        []
      )
      XCTAssertEqual(
        try Data(contentsOf: destination.appendingPathComponent("Contents/MacOS/OmarchyRecovery")),
        Data("approved-recovery".utf8)
      )

      // 2. Interrupted exact-match-skip journal (backup == nil) restores file transaction cleanly!
      let skipSnapshotName = "app-update-\(UUID().uuidString)"
      let skipSnapshotDir = stateDir.appendingPathComponent(skipSnapshotName)
      _ = try RecoveryFileTransaction(directory: skipSnapshotDir, files: files)
      let markerURL = system.appendingPathComponent(".IAPhysicalMedia")
      let originalMarker = try Data(contentsOf: markerURL)
      try Data("mutated-mid-skip".utf8).write(to: markerURL)
      let noBackupPending: [String: Any] = [
        "target": [
          "volumeName": target.volumeName,
          "systemUUID": target.systemUUID,
          "dataUUID": target.dataUUID,
          "groupUUID": target.groupUUID,
          "prebootUUID": target.prebootUUID,
        ],
        "snapshot": skipSnapshotName,
        "originalFiles": files.map(\.path),
      ]
      try JSONSerialization.data(withJSONObject: noBackupPending).write(to: pendingURL)

      let skipResumeOutcome = try RecoveryAccountHandoff.updateRecoveryApp(
        for: target,
        clientBundle: clientBundle,
        expectedDeviceIdentifier: "apple,j314s",
        expectedChipID: 0x6000,
        environment: devIDEnvironment,
        operations: operations
      )
      XCTAssertEqual(skipResumeOutcome, .skippedExactMatch)
      XCTAssertFalse(fm.fileExists(atPath: pendingURL.path))
      XCTAssertFalse(
        fm.fileExists(atPath: skipSnapshotDir.path),
        "resumeAppUpdate must remove the resumed skip snapshot directory"
      )
      XCTAssertEqual(
        try fm.contentsOfDirectory(atPath: stateDir.path).filter { $0.hasPrefix("app-update-") },
        []
      )
      XCTAssertEqual(try Data(contentsOf: markerURL), originalMarker)
    }

    func testInterruptedAppUpdateReconcilesVolumeBootableOnRollback() throws {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("handoff-volboot-resume-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let clientBundle = root.appendingPathComponent("Client.app", isDirectory: true)
      let template = clientBundle.appendingPathComponent(
        "Contents/Resources/RecoveryTemplate/\(InstallerProductIdentity.recoveryAppBundleName)",
        isDirectory: true
      )
      let system = root.appendingPathComponent("StubVolume", isDirectory: true)
      let esp = root.appendingPathComponent("ESP", isDirectory: true)
      try buildTemplateApp(at: template, executablePayload: "approved-recovery")
      try seedFreshInstall(
        system: system, esp: esp, template: template, deviceID: "apple,j314s", chipID: 0x6000)

      let fm = FileManager.default
      let coreServices = system.appendingPathComponent(
        "System/Library/CoreServices", isDirectory: true)
      let stateDir = system.appendingPathComponent("Aurora/Recovery/State", isDirectory: true)
      try fm.createDirectory(at: coreServices, withIntermediateDirectories: true)
      try fm.createDirectory(at: stateDir, withIntermediateDirectories: true)

      let enabledVersionURL = coreServices.appendingPathComponent("SystemVersion.plist")
      let hiddenVersionURL = coreServices.appendingPathComponent("SystemVersion-disabled.plist")
      let markerURL = system.appendingPathComponent(".IAPhysicalMedia")
      let disabledMarkerURL = system.appendingPathComponent("IAPhysicalMedia-disabled.plist")
      let versionPlist = try PropertyListSerialization.data(
        fromPropertyList: [
          "ProductName": "macOS",
          "ProductVersion": "14.8.3",
          "ProductBuildVersion": "23J220",
        ],
        format: .xml,
        options: 0
      )
      try fm.moveItem(at: markerURL, to: disabledMarkerURL)
      try versionPlist.write(to: enabledVersionURL)
      try JSONSerialization.data(
        withJSONObject: [
          "status": "installed",
          "recoveryAccountRequired": true,
          "recoveryAccountDeferred": true,
        ]
      ).write(to: stateDir.appendingPathComponent("installation.json"))

      // Simulate interruption after deferred re-arm hid SystemVersion.plist and wrote .IAPhysicalMedia.
      let files = [enabledVersionURL, hiddenVersionURL, markerURL]
      let snapshotName = "app-update-\(UUID().uuidString)"
      let snapshotDir = stateDir.appendingPathComponent(snapshotName)
      _ = try RecoveryFileTransaction(directory: snapshotDir, files: files)
      try fm.moveItem(at: enabledVersionURL, to: hiddenVersionURL)
      try fm.copyItem(at: disabledMarkerURL, to: markerURL)

      let pending: [String: Any] = [
        "target": [
          "volumeName": target.volumeName,
          "systemUUID": target.systemUUID,
          "dataUUID": target.dataUUID,
          "groupUUID": target.groupUUID,
          "prebootUUID": target.prebootUUID,
        ],
        "snapshot": snapshotName,
        "originalFiles": files.map(\.path),
      ]
      try JSONSerialization.data(withJSONObject: pending).write(
        to: stateDir.appendingPathComponent("app-update.pending.json"))

      var bootableCalls = [(URL, Bool)]()
      var operations = makeTestOperations(
        system: system,
        deviceID: "apple,j314s",
        chipID: 0x6000,
        verifier: PathFilteringBundleVerifier()
      )
      operations.reconcileVolumeBootable = { sys in
        try RecoveryVersionMetadata.reconcileVolumeBootable(
          system: sys, setBootable: { url, bootable in bootableCalls.append((url, bootable)) })
      }

      let outcome = try RecoveryAccountHandoff.updateRecoveryApp(
        for: target,
        clientBundle: clientBundle,
        expectedDeviceIdentifier: "apple,j314s",
        expectedChipID: 0x6000,
        environment: devIDEnvironment,
        operations: operations
      )
      XCTAssertEqual(outcome, .skippedExactMatch)
      XCTAssertEqual(bootableCalls.count, 1)
      XCTAssertEqual(bootableCalls.first?.0, system)
      XCTAssertEqual(bootableCalls.first?.1, true)

      // Inconsistent rollback state (armed marker + visible SystemVersion.plist) must throw
      // and preserve app-update.pending.json.
      let badSnapshotName = "app-update-\(UUID().uuidString)"
      let badSnapshotDir = stateDir.appendingPathComponent(badSnapshotName)
      if !fm.fileExists(atPath: markerURL.path) {
        try fm.copyItem(at: disabledMarkerURL, to: markerURL)
      }
      if fm.fileExists(atPath: hiddenVersionURL.path) {
        try fm.moveItem(at: hiddenVersionURL, to: enabledVersionURL)
      }
      _ = try RecoveryFileTransaction(directory: badSnapshotDir, files: files)
      let pendingURL = stateDir.appendingPathComponent("app-update.pending.json")
      let badPending: [String: Any] = [
        "target": [
          "volumeName": target.volumeName,
          "systemUUID": target.systemUUID,
          "dataUUID": target.dataUUID,
          "groupUUID": target.groupUUID,
          "prebootUUID": target.prebootUUID,
        ],
        "snapshot": badSnapshotName,
        "originalFiles": files.map(\.path),
      ]
      try JSONSerialization.data(withJSONObject: badPending).write(to: pendingURL)
      XCTAssertThrowsError(
        try RecoveryAccountHandoff.updateRecoveryApp(
          for: target,
          clientBundle: clientBundle,
          expectedDeviceIdentifier: "apple,j314s",
          expectedChipID: 0x6000,
          environment: devIDEnvironment,
          operations: operations
        )
      )
      XCTAssertTrue(fm.fileExists(atPath: pendingURL.path))
    }

    func testNonDeferredExisting0600MarkerIsNormalizedTo0644() throws {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("handoff-0644-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let clientBundle = root.appendingPathComponent("Client.app", isDirectory: true)
      let template = clientBundle.appendingPathComponent(
        "Contents/Resources/RecoveryTemplate/\(InstallerProductIdentity.recoveryAppBundleName)",
        isDirectory: true
      )
      let system = root.appendingPathComponent("StubVolume", isDirectory: true)
      let esp = root.appendingPathComponent("ESP", isDirectory: true)
      try buildTemplateApp(at: template, executablePayload: "approved-recovery")
      try seedFreshInstall(
        system: system, esp: esp, template: template, deviceID: "apple,j314s", chipID: 0x6000)

      let fm = FileManager.default
      let coreServices = system.appendingPathComponent(
        "System/Library/CoreServices", isDirectory: true)
      try fm.createDirectory(at: coreServices, withIntermediateDirectories: true)
      let versionPlist = try PropertyListSerialization.data(
        fromPropertyList: [
          "ProductName": "macOS",
          "ProductVersion": "14.8.3",
          "ProductBuildVersion": "23J220",
        ],
        format: .xml,
        options: 0
      )
      try versionPlist.write(to: coreServices.appendingPathComponent("SystemVersion.plist"))
      let markerURL = system.appendingPathComponent(".IAPhysicalMedia")
      XCTAssertEqual(Darwin.chmod(markerURL.path, 0o600), 0)

      let operations = makeTestOperations(
        system: system, deviceID: "apple,j314s", chipID: 0x6000,
        verifier: PathFilteringBundleVerifier())
      let outcome = try RecoveryAccountHandoff.updateRecoveryApp(
        for: target,
        clientBundle: clientBundle,
        expectedDeviceIdentifier: "apple,j314s",
        expectedChipID: 0x6000,
        environment: devIDEnvironment,
        operations: operations
      )
      XCTAssertEqual(outcome, .skippedExactMatch)
      var markerStat = stat()
      XCTAssertEqual(lstat(markerURL.path, &markerStat), 0)
      XCTAssertEqual(markerStat.st_mode & 0o777, 0o644)
    }

    // MARK: - Helpers

    private func buildTemplateApp(
      at appURL: URL,
      executablePayload: String,
      supportedBootModes: [String]? = nil
    ) throws {
      let fm = FileManager.default
      try fm.createDirectory(
        at: appURL.appendingPathComponent("Contents/MacOS"),
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o755]
      )
      var info: [String: Any] = [
        "CFBundleExecutable": "OmarchyRecovery",
        "CFBundleIdentifier": RecoveryTemplateIdentity.identifier,
        "CFBundleShortVersionString": "0.1",
        "CFBundleDisplayName": InstallerProductIdentity.appName,
        "OmarchyRecoveryBuildMode": "recovery",
        "OmarchyRecoveryDataLayout": "external-install-data-v1",
      ]
      if let supportedBootModes {
        info[RecoveryBundleInventory.bootModesInfoPlistKey] = supportedBootModes
      }
      let infoURL = appURL.appendingPathComponent("Contents/Info.plist")
      try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
        .write(to: infoURL)
      _ = Darwin.chmod(infoURL.path, 0o644)
      let exec = appURL.appendingPathComponent("Contents/MacOS/OmarchyRecovery")
      try Data(executablePayload.utf8).write(to: exec)
      _ = Darwin.chmod(exec.path, 0o755)
    }

    private func seedFreshInstall(
      system: URL,
      esp: URL,
      template: URL,
      deviceID: String,
      chipID: UInt32,
      bootMode: RecoveryBootMode = .raw
    ) throws {
      let fm = FileManager.default
      try fm.createDirectory(
        at: system.appendingPathComponent("System/Library/CoreServices"),
        withIntermediateDirectories: true
      )
      try fm.createDirectory(
        at: system.appendingPathComponent("Finish Installation.app/Contents/Resources"),
        withIntermediateDirectories: true
      )
      try Data("#!/bin/sh\necho legacy\n".utf8).write(
        to: system.appendingPathComponent("Finish Installation.app/Contents/Resources/step2.sh")
      )
      try PropertyListSerialization.data(
        fromPropertyList: ["AppName": "Finish Installation.app"],
        format: .xml,
        options: 0
      ).write(to: system.appendingPathComponent(".IAPhysicalMedia"))
      try Data("stage1-bytes".utf8).write(to: system.appendingPathComponent("boot.bin"))

      try fm.createDirectory(
        at: esp.appendingPathComponent("m1n1"), withIntermediateDirectories: true)
      try fm.createDirectory(
        at: esp.appendingPathComponent("vendorfw"), withIntermediateDirectories: true)
      try Data("stage2-bytes".utf8).write(to: esp.appendingPathComponent("m1n1/boot.bin"))
      try Data("tar-bytes".utf8).write(to: esp.appendingPathComponent("vendorfw/firmware.tar"))
      try Data("cpio-bytes".utf8).write(to: esp.appendingPathComponent("vendorfw/firmware.cpio"))
      try Data("LINK firmware\n".utf8).write(
        to: esp.appendingPathComponent("vendorfw/manifest.txt"))

      let capturedTarget = self.target
      let capturedESPUUID = self.espUUID
      let capturedReq = self.validDevIDRequirement
      let fixtureBootstrap = RecoverySourceBootstrap(
        sourceSystemUUID: "55555555-5555-4555-8555-555555555555",
        sourceGroupUUID: "66666666-6666-4666-8666-666666666666",
        ownerUUIDs: ["77777777-7777-4777-8777-777777777777"]
      )
      let targetVerifier = HelperLiveRecoveryStagingVerifier(
        hostReader: TestHostFirmwareReader(deviceID: deviceID, chipID: chipID),
        diskInfo: { arg in
          if arg == system.path {
            return [
              "VolumeUUID": capturedTarget.systemUUID,
              "APFSVolumeGroupID": capturedTarget.groupUUID,
              "APFSContainerReference": "disk5",
              "VolumeName": capturedTarget.volumeName,
              "MountPoint": system.path,
            ]
          }
          if arg == capturedTarget.prebootUUID {
            return [
              "VolumeUUID": capturedTarget.prebootUUID,
              "APFSContainerReference": "disk5",
            ]
          }
          return ["DiskUUID": capturedESPUUID, "Content": "EFI", "MountPoint": esp.path]
        },
        apfsList: {
          [
            "Containers": [
              [
                "ContainerReference": "disk5",
                "Volumes": [
                  ["APFSVolumeUUID": capturedTarget.systemUUID, "Roles": ["System"]],
                  ["APFSVolumeUUID": capturedTarget.dataUUID, "Roles": ["Data"]],
                  ["APFSVolumeUUID": capturedTarget.prebootUUID, "Roles": ["Preboot"]],
                ],
              ]
            ]
          ]
        },
        expectedSigningRequirementProvider: { capturedReq },
        sourceBootstrapDeriver: { _ in fixtureBootstrap },
        expectedJournalOwner: geteuid()
      )
      let stager = BootAndRecoveryStager(
        signatureVerifier: PathFilteringBundleVerifier(),
        targetVerifier: targetVerifier
      )
      _ = try stager.stageFreshRecovery(
        FreshRecoveryStagingRequest(
          target: target,
          espUUID: espUUID,
          deviceIdentifier: deviceID,
          bootMode: bootMode,
          systemVolumeURL: system,
          espMountURL: esp,
          bootObjectURL: system.appendingPathComponent("boot.bin"),
          templateAppURL: template,
          signingRequirement: validDevIDRequirement,
          bootstrap: fixtureBootstrap,
          walkOptions: .init(requiredOwner: geteuid())
        )
      )
    }

    private func makeTestOperations(
      system: URL,
      deviceID: String,
      chipID: UInt64,
      verifier: PathFilteringBundleVerifier
    ) -> RecoveryAccountHandoff.RecoveryAppUpdateOperations {
      RecoveryAccountHandoff.RecoveryAppUpdateOperations(
        diskInfo: { uuid in
          [
            "VolumeUUID": uuid,
            "MountPoint": system.path,
          ]
        },
        remountWritable: { _ in },
        refreshMountedGroup: { _ in },
        signatureVerifier: verifier,
        protectedRead: { url, limit in
          let bytes = try Data(contentsOf: url)
          guard !bytes.isEmpty, bytes.count <= limit else {
            throw AccountSetupFailure("invalid fixture read")
          }
          return bytes
        },
        hideForInitialRecovery: { sys in
          let fm = FileManager.default
          let marker = sys.appendingPathComponent(".IAPhysicalMedia")
          guard fm.fileExists(atPath: marker.path) else { return }
          let enabled = sys.appendingPathComponent(
            "System/Library/CoreServices/SystemVersion.plist")
          let hidden = sys.appendingPathComponent(
            "System/Library/CoreServices/SystemVersion-disabled.plist"
          )
          if fm.fileExists(atPath: enabled.path) {
            let data = try Data(contentsOf: enabled)
            try RecoveryVersionMetadata.validate(data)
            if fm.fileExists(atPath: hidden.path) { try fm.removeItem(at: hidden) }
            try fm.moveItem(at: enabled, to: hidden)
          } else if fm.fileExists(atPath: hidden.path) {
            // Parity with RecoveryVersionMetadata.hideForInitialRecovery:
            // validate existing disabled plist even when enabled plist is absent!
            let data = try Data(contentsOf: hidden)
            try RecoveryVersionMetadata.validate(data)
          }
        },
        reconcileVolumeBootable: { _ in },
        hostFirmwareIdentity: { (deviceID, chipID) },
        walkOptions: .init(
          requiredOwner: nil,
          rejectGroupOrWorldWritable: true,
          requireExecutableBit: true,
          ignoreAppleDoubleSidecars: false,
          requireLocalizedLaunchName: false
        ),
        requireVolumesMountPrefix: false
      )
    }
  }

  private struct TestHostFirmwareReader: HostFirmwareReading {
    let deviceID: String
    let chipID: UInt32
    func read() throws -> HostFirmwareProfile {
      let suffix =
        deviceID.hasPrefix("apple,")
        ? String(deviceID.dropFirst("apple,".count))
        : deviceID
      return HostFirmwareProfile(
        deviceClass: "\(suffix)ap",
        chipID: chipID,
        systemFirmwareVersion: "11881.101.1",
        macOSVersion: "15.4",
        sfrRestoreVersion: "14.8.3"
      )
    }
  }

  private final class PathFilteringBundleVerifier: BundleCodeSigningVerifying, @unchecked Sendable {
    var rejectExactPath: String?

    func verifyBundle(at url: URL, requirement: String) throws {
      _ = requirement
      if let rejectExactPath, url.path == rejectExactPath {
        throw RecoveryBundleInventoryError.signatureRejected
      }
    }
  }
#endif
