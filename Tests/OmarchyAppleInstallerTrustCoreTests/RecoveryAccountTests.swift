#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  @testable import RecoveryAccountCore
  import XCTest
  @testable import OmarchyAppleInstallerTrustCore

  final class RecoveryAccountTests: XCTestCase {
    func testExternalRecoveryConfigurationDoesNotFallBackFromAnIncompleteBaseline() throws {
      let fm = FileManager.default
      let system = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      try fm.createDirectory(at: system, withIntermediateDirectories: true)
      defer { try? fm.removeItem(at: system) }
      let appName = InstallerProductIdentity.recoveryAppBundleName
      let legacy = system.appendingPathComponent(
        appName + "/Contents/Resources/install-config.json")
      XCTAssertEqual(
        try RecoveryInstallData.configuration(system: system, appName: appName), legacy)
      let external = try RecoveryInstallData.directory(system: system)
      try fm.createDirectory(at: external, withIntermediateDirectories: true)
      XCTAssertEqual(
        try RecoveryInstallData.configuration(system: system, appName: appName),
        external.appendingPathComponent("install-config.json"))
      try fm.removeItem(at: external)
      try fm.createSymbolicLink(at: external, withDestinationURL: system)
      XCTAssertThrowsError(try RecoveryInstallData.directory(system: system))
    }

    func testLegacyRecoveryDataMigratesWithoutChangingTheSignedBundleOrAccountState() throws {
      let fm = FileManager.default
      let system = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      let appName = InstallerProductIdentity.recoveryAppBundleName
      let resources = system.appendingPathComponent(appName + "/Contents/Resources")
      let payloads = resources.appendingPathComponent("AuraPayloads")
      try fm.createDirectory(at: payloads, withIntermediateDirectories: true)
      defer { try? fm.removeItem(at: system) }
      let config = try JSONSerialization.data(withJSONObject: [
        "schema": 2, "systemUUID": target.systemUUID, "groupUUID": target.groupUUID,
        "prebootUUID": target.prebootUUID,
      ])
      try config.write(to: resources.appendingPathComponent("install-config.json"))
      let names = [
        "raw/aura-raw.bin", "raw/boot.bin", "vendorfw/firmware.tar",
        "vendorfw/firmware.cpio", "vendorfw/manifest.txt",
      ]
      var entries: [String: [String: Any]] = [:]
      for name in names {
        let path = payloads.appendingPathComponent(name)
        let data = Data(name.utf8)
        try fm.createDirectory(
          at: path.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: path)
        entries[name] = [
          "bytes": data.count,
          "sha256": SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined(),
        ]
      }
      let manifest = try JSONSerialization.data(withJSONObject: ["schema": 2, "files": entries])
      try manifest.write(to: payloads.appendingPathComponent("manifest.json"))
      let state = system.appendingPathComponent("Aurora/Recovery/State")
      try fm.createDirectory(at: state, withIntermediateDirectories: true)
      let sentinel = Data("account journal".utf8)
      try sentinel.write(to: state.appendingPathComponent("keep.json"))
      let output = try RecoveryInstallData.migrateLegacy(
        system: system, appName: appName, target: target, read: fixtureRead)
      XCTAssertEqual(
        try Data(contentsOf: output.appendingPathComponent("install-config.json")), config)
      XCTAssertEqual(
        try Data(contentsOf: resources.appendingPathComponent("install-config.json")), config)
      XCTAssertEqual(try Data(contentsOf: state.appendingPathComponent("keep.json")), sentinel)
      for name in names {
        XCTAssertEqual(
          try Data(contentsOf: output.appendingPathComponent("AuraPayloads/" + name)),
          Data(name.utf8))
        XCTAssertEqual(try Data(contentsOf: payloads.appendingPathComponent(name)), Data(name.utf8))
      }
      // A later app update uses the published baseline, even if the old app is gone.
      try fm.removeItem(at: system.appendingPathComponent(appName))
      XCTAssertEqual(
        try RecoveryInstallData.migrateLegacy(
          system: system, appName: appName, target: target, read: fixtureRead),
        output)
      // A retry must revalidate all payloads, even after a prior publication.
      let firmware = output.appendingPathComponent("AuraPayloads/vendorfw/firmware.tar")
      try Data("tampered".utf8).write(to: firmware)
      XCTAssertThrowsError(
        try RecoveryInstallData.migrateLegacy(
          system: system, appName: appName, target: target, read: fixtureRead))
      try Data("vendorfw/firmware.tar".utf8).write(to: firmware)
      let payloadRoot = output.appendingPathComponent("AuraPayloads")
      try fm.moveItem(at: payloadRoot, to: output.appendingPathComponent("saved-payloads"))
      try fm.createSymbolicLink(
        at: payloadRoot, withDestinationURL: output.appendingPathComponent("saved-payloads"))
      XCTAssertThrowsError(try RecoveryInstallData.payloadDirectory(system: system))
      XCTAssertThrowsError(
        try RecoveryInstallData.migrateLegacy(
          system: system, appName: appName, target: target, read: fixtureRead))
    }

    /// Install data as omarchy_recovery.stage writes it for BOOT_MODE, holding NAMES.
    private func writeInstallData(
      system: URL, bootMode: String?, names: [String]
    ) throws {
      let fm = FileManager.default
      let data = try RecoveryInstallData.directory(system: system)
      let payloads = data.appendingPathComponent("AuraPayloads")
      try fm.createDirectory(at: payloads, withIntermediateDirectories: true)
      var config: [String: Any] = [
        "schema": 2, "systemUUID": target.systemUUID, "groupUUID": target.groupUUID,
        "prebootUUID": target.prebootUUID,
      ]
      if let bootMode { config["bootMode"] = bootMode }
      try JSONSerialization.data(withJSONObject: config).write(
        to: data.appendingPathComponent("install-config.json"))
      var entries: [String: [String: Any]] = [:]
      for name in names {
        let path = payloads.appendingPathComponent(name)
        let bytes = Data(name.utf8)
        try fm.createDirectory(
          at: path.deletingLastPathComponent(), withIntermediateDirectories: true)
        try bytes.write(to: path)
        entries[name] = [
          "bytes": bytes.count,
          "sha256": SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined(),
        ]
      }
      try JSONSerialization.data(withJSONObject: ["schema": 2, "files": entries]).write(
        to: payloads.appendingPathComponent("manifest.json"))
    }

    func testAnExecuteWindowInstallationsBaselineKeepsItsMachOStage1() throws {
      // An M4 install stages macho/aura-boot.macho (omarchy_recovery.py BOOT_MODES), never raw.
      let fm = FileManager.default
      let appName = InstallerProductIdentity.recoveryAppBundleName
      let firmware = [
        "raw/boot.bin", "vendorfw/firmware.tar", "vendorfw/firmware.cpio", "vendorfw/manifest.txt",
      ]
      let cases: [(String?, [String], Bool)] = [
        ("macho", ["macho/aura-boot.macho"] + firmware, true),
        ("raw", ["raw/aura-raw.bin"] + firmware, true),
        (nil, ["raw/aura-raw.bin"] + firmware, true),
        ("macho", ["raw/aura-raw.bin"] + firmware, false),
        ("raw", ["macho/aura-boot.macho"] + firmware, false),
        ("macho", ["macho/aura-boot.macho", "raw/aura-raw.bin"] + firmware, false),
        ("vm", ["raw/aura-raw.bin"] + firmware, false),
      ]
      for (bootMode, names, accepted) in cases {
        let system = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? fm.removeItem(at: system) }
        try writeInstallData(system: system, bootMode: bootMode, names: names)
        let attempt = {
          try RecoveryInstallData.migrateLegacy(
            system: system, appName: appName, target: self.target, read: self.fixtureRead)
        }
        if accepted {
          XCTAssertEqual(
            try attempt(), try RecoveryInstallData.directory(system: system),
            "\(bootMode ?? "unrecorded") with \(names[0])")
        } else {
          XCTAssertThrowsError(try attempt(), "\(bootMode ?? "unrecorded") with \(names)")
        }
      }
    }

    func testTokenAuthorityWaitsForNativePersistence() throws {
      let id = UUID().uuidString
      let hashes = [Data("fixture-hash".utf8)]
      var reads = 0
      try RecoveryAccountInstaller.waitForTokenAuthority(
        generatedUID: id, passwordHashes: hashes,
        read: {
          reads += 1
          return [
            "generateduid": [id], "ShadowHashData": hashes,
            "authentication_authority": reads < 3 ? [] : [";SecureToken;"],
          ]
        }, pause: {})
      XCTAssertEqual(reads, 3)
    }

    func testTokenAuthorityRejectsChangedIdentityOrPasswordHash() {
      let id = UUID().uuidString
      let hashes = [Data("fixture-hash".utf8)]
      let changes: [[String: Any]] = [
        ["generateduid": [UUID().uuidString], "ShadowHashData": hashes],
        ["generateduid": [id], "ShadowHashData": [Data("changed".utf8)]],
      ]
      for changed in changes {
        XCTAssertThrowsError(
          try RecoveryAccountInstaller.waitForTokenAuthority(
            generatedUID: id, passwordHashes: hashes,
            read: {
              changed.merging(["authentication_authority": [";SecureToken;"]]) { _, new in new }
            },
            pause: {}))
      }
    }

    func testTokenAuthorityDoesNotAcceptAnUnpersistedMarker() {
      let id = UUID().uuidString
      let hashes = [Data("fixture-hash".utf8)]
      XCTAssertThrowsError(
        try RecoveryAccountInstaller.waitForTokenAuthority(
          generatedUID: id, passwordHashes: hashes, timeout: 0,
          read: { ["generateduid": [id], "ShadowHashData": hashes] }, pause: {}))
    }

    func testShutdownRequiresSelectedTargetVolumeGroup() throws {
      try RecoveryAccountHandoff.requireStartupSelection(
        target, info: ["APFSVolumeGroupID": target.groupUUID])
      // bless may identify either member of the same APFS volume group.
      try RecoveryAccountHandoff.requireStartupSelection(
        target, info: ["APFSVolumeGroupID": target.groupUUID, "VolumeUUID": target.dataUUID])
      XCTAssertThrowsError(
        try RecoveryAccountHandoff.requireStartupSelection(
          target, info: ["APFSVolumeGroupID": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"]))
      XCTAssertThrowsError(try RecoveryAccountHandoff.requireStartupSelection(target, info: [:]))
    }

    func testHandoffTakesRecoveryFromTheInstallerThatAsked() {
      let name = InstallerProductIdentity.recoveryAppBundleName
      let helperCopy = InstallerProductIdentity.installedRecoveryTemplateDirectory + "/" + name
      let fromDiskImage = "/Volumes/Installer/\(InstallerProductIdentity.appName).app"
      let candidates = RecoveryAccountHandoff.recoveryTemplateCandidates(
        clientBundle: URL(fileURLWithPath: fromDiskImage)
      ).map(\.path)
      XCTAssertEqual(
        candidates, [fromDiskImage + "/Contents/Resources/RecoveryTemplate/" + name, helperCopy])
      // An app elsewhere never stands in for the one asking: an older copy in
      // /Applications once put its Recovery app on a newer installation.
      XCTAssertFalse(candidates.contains { $0.hasPrefix("/Applications/") })
      XCTAssertEqual(
        RecoveryAccountHandoff.recoveryTemplateCandidates(clientBundle: nil).map(\.path),
        [helperCopy])
    }

    func testClientBundleResolvesOnlyAProcessMeetingTheRequirement() throws {
      let bundle = try XCTUnwrap(
        RecoveryAccountHandoff.clientBundle(pid: getpid(), requirement: "always"))
      XCTAssertTrue(FileManager.default.fileExists(atPath: bundle.path))
      // Whoever owns the PID now must still satisfy the client requirement.
      XCTAssertNil(RecoveryAccountHandoff.clientBundle(pid: getpid(), requirement: "never"))
      XCTAssertNil(RecoveryAccountHandoff.clientBundle(pid: -1, requirement: "always"))
    }

    func testCompletedInstallationRequiresLivePartitionIdentities() throws {
      let ids = (1...4).map { String(format: "%08d-1111-4111-8111-111111111111", $0) }
      let evidence = [
        "apfs-target-prepared": try JSONSerialization.data(withJSONObject: [
          "uuid": ids[0], "size_bytes": 6000,
        ]),
        "stub-and-esp-installed": try JSONSerialization.data(withJSONObject: [
          "populated_partitions": (1...3).map {
            ["partition_uuid": ids[$0], "partition_size_bytes": 1000] as [String: Any]
          }
        ]),
      ]
      let parts: [[String: Any]] = ids.enumerated().map {
        [
          "DiskUUID": $0.element, "Size": $0.offset == 0 ? 6000 : 1000,
          "DeviceIdentifier": "disk9s\($0.offset + 3)",
        ]
      }
      func check(_ partitions: [[String: Any]]) throws {
        let bytes = try PropertyListSerialization.data(
          fromPropertyList: ["AllDisksAndPartitions": [["Partitions": partitions]]],
          format: .xml, options: 0)
        let listing = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: bytes, format: nil) as? [String: Any])
        try RecoveryAccountHandoff.requireLivePartitions(
          evidence: evidence, listing: listing)
      }
      try check(parts)
      // Device renumbering is harmless; UUID and size carry the identity.
      try check(parts.map { $0.merging(["DeviceIdentifier": "renumbered"]) { _, new in new } })
      XCTAssertThrowsError(try check(Array(parts.dropLast())))
      XCTAssertThrowsError(try check(parts + [parts[0]]))
      var resized = parts
      resized[3]["Size"] = 2000
      XCTAssertThrowsError(try check(resized))
      XCTAssertThrowsError(try check([]))
    }

    func testNativeStartupDiskRequiresValidStubVersionMetadata() throws {
      let valid = try PropertyListSerialization.data(
        fromPropertyList: [
          "ProductName": "macOS", "ProductVersion": "26.6.2", "ProductBuildVersion": "25G83",
        ], format: .xml, options: 0)
      try RecoveryVersionMetadata.validate(valid)
      for value in [
        [String: String](), ["ProductName": "macOS"],
        ["ProductName": "macOS", "ProductVersion": "26.6.2", "ProductBuildVersion": ""],
      ] {
        let data = try PropertyListSerialization.data(
          fromPropertyList: value, format: .xml, options: 0)
        XCTAssertThrowsError(try RecoveryVersionMetadata.validate(data))
      }
    }
    private func fixtureRead(_ path: URL, _ limit: Int) throws -> Data {
      let bytes = try Data(contentsOf: path)
      guard !bytes.isEmpty && bytes.count <= limit else {
        throw AccountSetupFailure("Invalid test fixture")
      }
      return bytes
    }

    func testDeferredHandoffFinalizationDisarmsLauncherAndRestoresVersion() throws {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      let core = root.appendingPathComponent("System/Library/CoreServices")
      let state = root.appendingPathComponent("Aurora/Recovery/State")
      try FileManager.default.createDirectory(at: core, withIntermediateDirectories: true)
      try FileManager.default.createDirectory(at: state, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }
      let version = try PropertyListSerialization.data(
        fromPropertyList: [
          "ProductName": "macOS", "ProductVersion": "26.6.2",
          "ProductBuildVersion": "25G83",
        ], format: .xml, options: 0)
      let enabled = core.appendingPathComponent("SystemVersion.plist")
      let hidden = core.appendingPathComponent("SystemVersion-disabled.plist")
      let marker = root.appendingPathComponent(".IAPhysicalMedia")
      let disabled = root.appendingPathComponent("IAPhysicalMedia-disabled.plist")
      let receipt = state.appendingPathComponent("installation.json")
      let launch = try PropertyListSerialization.data(
        fromPropertyList: ["AppName": InstallerProductIdentity.recoveryAppBundleName],
        format: .xml, options: 0)
      // Skip leaves the completed install visible, with its launcher disabled.
      try RecoveryFileTransaction.write(version, to: enabled)
      try RecoveryFileTransaction.write(launch, to: disabled)
      try RecoveryFileTransaction.write(
        JSONSerialization.data(withJSONObject: [
          "status": "installed",
          "recoveryAccountRequired": true, "recoveryAccountDeferred": true,
        ]), to: receipt)
      var bootableCalls = [(URL, Bool)]()
      let recordBootable: (URL, Bool) throws -> Void = { url, bootable in
        bootableCalls.append((url, bootable))
      }
      // The macOS handoff re-arms initial Recovery and hides its metadata.
      try RecoveryFileTransaction.write(launch, to: marker)
      try RecoveryVersionMetadata.hideForInitialRecovery(
        system: root, read: fixtureRead, setBootable: recordBootable)
      XCTAssertTrue(FileManager.default.fileExists(atPath: hidden.path))
      XCTAssertEqual(bootableCalls.last?.1, false)
      // Calling again when already hidden still reconciles VolBootable = false (self-healing).
      try RecoveryVersionMetadata.hideForInitialRecovery(
        system: root, read: fixtureRead, setBootable: recordBootable)
      XCTAssertEqual(bootableCalls.count, 2)
      XCTAssertEqual(bootableCalls.last?.1, false)
      let transaction = try RecoveryFileTransaction(
        directory: root.appendingPathComponent("snapshot"),
        files: [enabled, hidden, marker, disabled, receipt])
      try transaction.clearImmutableFlags()
      // Account ownership may finish before boot enrollment. A policy/enrollment
      // failure must leave the original autolaunch and version available to retry.
      let pending = try RecoveryVersionMetadata.finishAccountSetup(
        system: root, installationPending: true, read: fixtureRead, setBootable: recordBootable)
      XCTAssertTrue(pending.isEmpty)
      XCTAssertEqual(bootableCalls.count, 2)
      XCTAssertEqual(try Data(contentsOf: marker), launch)
      XCTAssertEqual(try Data(contentsOf: hidden), version)
      let stillDeferred =
        try JSONSerialization.jsonObject(
          with: Data(contentsOf: receipt)) as? [String: Any]
      XCTAssertEqual(stillDeferred?["recoveryAccountDeferred"] as? Bool, true)
      let relocated = try RecoveryVersionMetadata.finishAccountSetup(
        system: root, read: fixtureRead, setBootable: recordBootable)
      try transaction.commit(relocated: relocated)
      XCTAssertEqual(bootableCalls.count, 3)
      XCTAssertEqual(bootableCalls.last?.1, true)
      XCTAssertFalse(FileManager.default.fileExists(atPath: marker.path))
      XCTAssertFalse(FileManager.default.fileExists(atPath: hidden.path))
      XCTAssertEqual(try Data(contentsOf: enabled), version)
      XCTAssertEqual(try Data(contentsOf: disabled), launch)
      let record =
        try JSONSerialization.jsonObject(with: Data(contentsOf: receipt)) as? [String: Any]
      XCTAssertEqual(record?["recoveryAccountDeferred"] as? Bool, false)
      XCTAssertEqual(record?["recoveryAccountRequired"] as? Bool, true)
      // Repeated completion is harmless and self-heals VolBootable = true.
      try RecoveryVersionMetadata.finishAccountSetup(
        system: root, read: fixtureRead, setBootable: recordBootable)
      XCTAssertEqual(bootableCalls.count, 4)
      XCTAssertEqual(bootableCalls.last?.1, true)
      // showForStartupDisk also self-heals VolBootable = true when SystemVersion.plist exists.
      try RecoveryVersionMetadata.showForStartupDisk(
        system: root, read: fixtureRead, setBootable: recordBootable)
      XCTAssertEqual(bootableCalls.count, 5)
      XCTAssertEqual(bootableCalls.last?.1, true)
      try transaction.restore()
      XCTAssertEqual(try Data(contentsOf: marker), launch)
      XCTAssertEqual(try Data(contentsOf: hidden), version)
    }

    func testAccountCompletionRestoresRelocatedVersionFlags() throws {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      let core = root.appendingPathComponent("System/Library/CoreServices")
      try FileManager.default.createDirectory(at: core, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }
      let hidden = core.appendingPathComponent("SystemVersion-disabled.plist")
      let visible = core.appendingPathComponent("SystemVersion.plist")
      let version = try PropertyListSerialization.data(
        fromPropertyList: [
          "ProductName": "macOS", "ProductVersion": "26.6.2",
          "ProductBuildVersion": "25G83",
        ], format: .xml, options: 0)
      try RecoveryFileTransaction.write(version, to: hidden)
      guard chflags(hidden.path, UInt32(UF_NODUMP)) == 0 else {
        throw XCTSkip("The test filesystem does not support file flags")
      }
      let transaction = try RecoveryFileTransaction(
        directory: root.appendingPathComponent("snapshot"), files: [hidden, visible])
      try transaction.clearImmutableFlags()
      var bootableCalls = [(URL, Bool)]()
      let relocated = try RecoveryVersionMetadata.finishAccountSetup(
        system: root, read: fixtureRead,
        setBootable: { url, bootable in bootableCalls.append((url, bootable)) })
      try transaction.commit(relocated: relocated)
      XCTAssertEqual(bootableCalls.count, 1)
      XCTAssertEqual(bootableCalls.last?.1, true)
      var info = stat()
      XCTAssertEqual(lstat(visible.path, &info), 0)
      XCTAssertEqual(info.st_flags & UInt32(UF_NODUMP), UInt32(UF_NODUMP))
      XCTAssertEqual(try Data(contentsOf: visible), version)
    }

    let target = RecoveryAccountTarget(
      volumeName: "Omarchy", systemUUID: "11111111-1111-4111-8111-111111111111",
      dataUUID: "22222222-2222-4222-8222-222222222222",
      groupUUID: "33333333-3333-4333-8333-333333333333",
      prebootUUID: "44444444-4444-4444-8444-444444444444")

    func testRecoveryAccountInputAndIdentityValidation() throws {
      try target.validate()
      XCTAssertTrue(RecoveryAccountInstaller.validName("omarchy-owner"))
      for name in ["root", "daemon", "nobody", "../owner", "name\nquit", "OWNER", "-owner"] {
        XCTAssertFalse(RecoveryAccountInstaller.validName(name))
      }
      try RecoveryAccountInstaller.validatePassword(Data("short".utf8))
      for value in [Data(), Data([0]), Data("line\nbreak".utf8), Data(repeating: 65, count: 4097)] {
        XCTAssertThrowsError(try RecoveryAccountInstaller.validatePassword(value))
      }
      let record = RecoveryAccountRecord(
        target: target, username: "owner", generatedUID: UUID().uuidString, phase: "prepared")
      try record.validate()
      XCTAssertEqual(
        try JSONDecoder().decode(RecoveryAccountRecord.self, from: JSONEncoder().encode(record)),
        record)
    }

    func testRelativeAccountLookupHandlesDifferentMountSuffixes() {
      XCTAssertEqual(
        RecoveryAccountInstaller.relativePath(
          from: URL(fileURLWithPath: "/Volumes/Omarchy 1/private"),
          to: URL(fileURLWithPath: "/Volumes/Omarchy - Data 2/private/var")),
        "../../Omarchy - Data 2/private/var")
      XCTAssertEqual(
        RecoveryAccountInstaller.relativePath(
          from: URL(fileURLWithPath: "/Volumes/Omarchy 1"),
          to: URL(fileURLWithPath: "/Volumes/Omarchy - Data 2/private/var")),
        "../Omarchy - Data 2/private/var")
    }

    func testCommandUsesStdinAndBoundsOutputAndTime() throws {
      let secret = Data("unit-test-only\n".utf8)
      let echoed = try AccountNativeCommand.run("/bin/cat", [], input: secret)
      XCTAssertEqual(echoed.status, 0)
      XCTAssertEqual(echoed.output, secret)
      let earlyExit = try AccountNativeCommand.run(
        "/usr/bin/true", [], input: Data(repeating: 65, count: 8192))
      XCTAssertEqual(earlyExit.status, 0)
      XCTAssertThrowsError(try AccountNativeCommand.run("/bin/sleep", ["5"], timeout: 1))
      XCTAssertThrowsError(try AccountNativeCommand.run("/usr/bin/yes", [], timeout: 3))
    }

    func testCompletedCheckpointBindsTargetAndRejectsDamage() throws {
      let digest = String(repeating: "a", count: 64)
      let ids = ["apfs-target-prepared", "stub-and-esp-installed", "recovery-handoff-prepared"]
      let esp = "55555555-5555-4555-8555-555555555555"
      var evidence = [String: Data]()
      for id in ids {
        var value: [String: Any] = ["plan_digest": digest]
        if id == "stub-and-esp-installed" {
          value["apfs_vgid"] = target.groupUUID
          value["efi_partition"] = esp
          value["populated_partitions"] = [
            ["name": "EFI", "partition_uuid": esp], ["name": "Boot"], ["name": "Root"],
          ]
        }
        evidence[id] = try JSONSerialization.data(withJSONObject: value)
      }
      var rows: [[String: Any]] = []
      func add(_ type: String, _ payload: [String: Any]) {
        rows.append([
          "schema_version": 1, "sequence": rows.count + 1, "type": type, "payload": payload,
        ])
      }
      add("inspection", ["device_identifier": "apple,j700", "support": "supported"])
      add("inventory", [:])
      add("plan", ["plan_digest": digest])
      for id in ids {
        add("event", ["name": id, "plan_digest": digest])
        let hash = SHA256.hash(data: evidence[id]!).map { String(format: "%02x", $0) }.joined()
        add(
          "checkpoint",
          ["identifier": id, "plan_digest": digest, "evidence_digest": "sha256:" + hash])
      }
      add("completion", ["plan_digest": digest, "outcome": "awaiting_recovery"])
      var transcript = Data()
      for row in rows {
        transcript.append(try JSONSerialization.data(withJSONObject: row))
        transcript.append(10)
      }
      let result = try RecoveryAccountHandoff.completedEvidence(
        transcript: transcript, evidence: evidence)
      XCTAssertEqual(result.group, target.groupUUID)
      XCTAssertEqual(result.esp, esp)
      var damaged = evidence
      damaged[ids[1]]!.append(32)
      XCTAssertThrowsError(
        try RecoveryAccountHandoff.completedEvidence(transcript: transcript, evidence: damaged))
      XCTAssertThrowsError(
        try RecoveryAccountHandoff.completedEvidence(
          transcript: transcript.dropLast(), evidence: evidence))
    }

    func testOnlyAnInstalledRecoveryReceiptMeansRecoveryFinished() {
      XCTAssertTrue(
        RecoveryAccountHandoff.isFinishedRecoveryReceipt(
          Data(#"{"schema":1,"status":"installed","mode":"raw"}"#.utf8)))
      XCTAssertFalse(
        RecoveryAccountHandoff.isFinishedRecoveryReceipt(
          Data(#"{"status":"prepared"}"#.utf8)))
      XCTAssertFalse(
        RecoveryAccountHandoff.isFinishedRecoveryReceipt(
          Data(#"{"status":"installed","recoveryAccountDeferred":true}"#.utf8)))
      XCTAssertFalse(RecoveryAccountHandoff.isFinishedRecoveryReceipt(Data("not json".utf8)))
      XCTAssertFalse(
        RecoveryAccountHandoff.isFinishedRecoveryReceipt(
          Data(#"{"schema":1,"status":"installed","mode":"raw"}"#.utf8),
          hasPendingOperation: true))
    }

    func testOnlyAnInstalledReceiptThatSkippedTheAccountIsDeferred() {
      XCTAssertTrue(
        RecoveryAccountHandoff.isAccountDeferredReceipt(
          Data(#"{"status":"installed","recoveryAccountDeferred":true}"#.utf8)))
      XCTAssertFalse(
        RecoveryAccountHandoff.isAccountDeferredReceipt(
          Data(#"{"schema":1,"status":"installed","mode":"raw"}"#.utf8)))
      XCTAssertFalse(
        RecoveryAccountHandoff.isAccountDeferredReceipt(
          Data(#"{"status":"installed","recoveryAccountDeferred":false}"#.utf8)))
      XCTAssertFalse(
        RecoveryAccountHandoff.isAccountDeferredReceipt(
          Data(#"{"status":"prepared","recoveryAccountDeferred":true}"#.utf8)))
      XCTAssertFalse(RecoveryAccountHandoff.isAccountDeferredReceipt(Data("not json".utf8)))
      XCTAssertFalse(
        RecoveryAccountHandoff.isAccountDeferredReceipt(
          Data(#"{"status":"installed","recoveryAccountDeferred":true}"#.utf8),
          hasPendingOperation: true))
    }

    func testOnlyAFinishedReceiptEndsTheHandoffAndOnlyASkippedAccountIsDeferred() {
      func state(_ json: String?, pending: Bool = false) -> Bool? {
        RecoveryAccountHandoff.handoffAccountDeferred(
          receipt: json.map { (Data($0.utf8), pending) })
      }
      XCTAssertNil(state(#"{"schema":1,"status":"installed","mode":"raw"}"#))
      XCTAssertEqual(state(#"{"status":"installed","recoveryAccountDeferred":true}"#), true)
      XCTAssertEqual(state(nil), false)
      XCTAssertEqual(state(#"{"status":"prepared"}"#), false)
      XCTAssertEqual(state("not json"), false)
      XCTAssertEqual(state(#"{"status":"installed"}"#, pending: true), false)
      XCTAssertEqual(
        state(#"{"status":"installed","recoveryAccountDeferred":true}"#, pending: true), false)
    }

    func testAHandoffMatchesItsInstallationWhateverTheReceiptSaid() {
      let target = RecoveryAccountTarget(
        volumeName: "Omarchy", systemUUID: "11111111-1111-4111-8111-111111111111",
        dataUUID: "22222222-2222-4222-8222-222222222222",
        groupUUID: "33333333-3333-4333-8333-333333333333",
        prebootUUID: "44444444-4444-4444-8444-444444444444")
      let esp = "55555555-5555-4555-8555-555555555555"
      let approved = CompletedRecoveryInstallation(
        binding: "binding", target: target, espUUID: esp, accountDeferred: false)
      XCTAssertTrue(
        CompletedRecoveryInstallation(
          binding: "binding", target: target, espUUID: esp, accountDeferred: true
        ).isSameInstallation(as: approved))
      let other = RecoveryAccountTarget(
        volumeName: "Omarchy", systemUUID: "66666666-6666-4666-8666-666666666666",
        dataUUID: target.dataUUID, groupUUID: target.groupUUID, prebootUUID: target.prebootUUID)
      XCTAssertFalse(
        CompletedRecoveryInstallation(binding: "binding", target: other, espUUID: esp)
          .isSameInstallation(as: approved))
      XCTAssertFalse(
        CompletedRecoveryInstallation(
          binding: "binding", target: target, espUUID: "77777777-7777-4777-8777-777777777777"
        ).isSameInstallation(as: approved))
      XCTAssertFalse(
        CompletedRecoveryInstallation(binding: "other", target: target, espUUID: esp)
          .isSameInstallation(as: approved))
    }

    func testDeferredFlagSurvivesTheHelperReply() throws {
      let reply = RecoveryAccountReply(ticket: "t", accountDeferred: true)
      let decoded = try JSONDecoder().decode(
        RecoveryAccountReply.self, from: JSONEncoder().encode(reply))
      XCTAssertEqual(decoded.accountDeferred, true)
      // A reply without the field is an unfinished installation, as before.
      let older = try JSONDecoder().decode(
        RecoveryAccountReply.self, from: Data(#"{"ticket":"t"}"#.utf8))
      XCTAssertNil(older.accountDeferred)
    }

    func testManualSetupLauncherIsExecutableAndReplacesSymlinksSafely() throws {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }
      let decoy = root.appendingPathComponent("decoy")
      try Data("untouched".utf8).write(to: decoy)
      let setup = root.appendingPathComponent(RecoveryAccountHandoff.manualSetupLauncherName)
      try FileManager.default.createSymbolicLink(at: setup, withDestinationURL: decoy)

      try RecoveryAccountHandoff.writeManualSetupLauncher(in: root)

      var info = stat()
      XCTAssertEqual(lstat(setup.path, &info), 0)
      XCTAssertEqual(info.st_mode & S_IFMT, S_IFREG)
      XCTAssertEqual(info.st_mode & 0o777, 0o755)
      XCTAssertEqual(try Data(contentsOf: decoy), Data("untouched".utf8))
      let writtenBytes = try Data(contentsOf: setup)
      // Enforce true cross-package byte-for-byte parity between the helper's
      // launcher writer and Recovery's `EnrollmentGate.expectedSetupLauncherScript`.
      let enrollmentGateSource = try String(
        contentsOf: URL(fileURLWithPath: #filePath)
          .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
          .appendingPathComponent("Recovery/Sources/EnrollmentGate.swift"),
        encoding: .utf8)
      let marker = "static let expectedSetupLauncherScript ="
      let markerRange = try XCTUnwrap(enrollmentGateSource.range(of: marker))
      let afterMarker = enrollmentGateSource[markerRange.upperBound...]
      let openTriple = try XCTUnwrap(afterMarker.range(of: "\"\"\"\n"))
      let afterOpen = afterMarker[openTriple.upperBound...]
      let closeTriple = try XCTUnwrap(afterOpen.range(of: "\"\"\" + \"\\n\""))
      let rawBlock = String(afterOpen[..<closeTriple.lowerBound])
      let blockLines = rawBlock.split(separator: "\n", omittingEmptySubsequences: false)
      let closingIndent = String(blockLines.last ?? "")
      let verifiedLines = blockLines.dropLast().map { line -> String in
        XCTAssertTrue(line.hasPrefix(closingIndent), "Unexpected indentation in EnrollmentGate")
        return String(line.dropFirst(closingIndent.count))
      }
      let verifierExpectedBytes = Data((verifiedLines.joined(separator: "\n") + "\n").utf8)
      XCTAssertEqual(writtenBytes, verifierExpectedBytes)
      XCTAssertEqual(
        Data(RecoveryAccountHandoff.manualSetupLauncherScript.utf8), verifierExpectedBytes)
    }

    func testManualSetupLauncherObstacleThrowsAndCleansUpTempFile() throws {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }
      let obstacle = root.appendingPathComponent(RecoveryAccountHandoff.manualSetupLauncherName)
      try FileManager.default.createDirectory(at: obstacle, withIntermediateDirectories: false)

      XCTAssertThrowsError(try RecoveryAccountHandoff.writeManualSetupLauncher(in: root))
      let entries = try FileManager.default.contentsOfDirectory(atPath: root.path)
      XCTAssertEqual(entries, [RecoveryAccountHandoff.manualSetupLauncherName])
    }

    func testStageManualSetupLauncherIfNeededWritesWhenMissingAndSkipsRemountWhenVerified() throws {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let target = RecoveryAccountTarget(
        volumeName: "Omarchy",
        systemUUID: "11111111-1111-4111-8111-111111111111",
        dataUUID: "22222222-2222-4222-8222-222222222222",
        groupUUID: "33333333-3333-4333-8333-333333333333",
        prebootUUID: "44444444-4444-4444-8444-444444444444"
      )
      var remountCount = 0
      let ops = RecoveryAccountHandoff.RecoveryAppUpdateOperations(
        diskInfo: { _ in ["VolumeUUID": target.systemUUID, "MountPoint": root.path] },
        remountWritable: { _ in remountCount += 1 },
        refreshMountedGroup: { _ in },
        signatureVerifier: LiveCodesignBundleVerifier(),
        protectedRead: { url, _ in try Data(contentsOf: url) },
        hideForInitialRecovery: { _ in },
        reconcileVolumeBootable: { _ in },
        hostFirmwareIdentity: { nil },
        walkOptions: RecoveryBundleInventory.WalkOptions(),
        requireVolumesMountPrefix: false
      )

      // 1. Missing launcher -> remounts writable and stages verified executable launcher.
      RecoveryAccountHandoff.stageManualSetupLauncherIfNeeded(for: target, operations: ops)
      XCTAssertEqual(remountCount, 1)
      XCTAssertTrue(RecoveryAccountHandoff.hasVerifiedManualSetupLauncher(in: root))

      // 2. Already verified -> skips remount entirely.
      RecoveryAccountHandoff.stageManualSetupLauncherIfNeeded(for: target, operations: ops)
      XCTAssertEqual(remountCount, 1)

      // 3. Non-executable or modified launcher -> remounts and repairs.
      let setup = root.appendingPathComponent(RecoveryAccountHandoff.manualSetupLauncherName)
      _ = Darwin.chmod(setup.path, 0o644)
      XCTAssertFalse(RecoveryAccountHandoff.hasVerifiedManualSetupLauncher(in: root))
      RecoveryAccountHandoff.stageManualSetupLauncherIfNeeded(for: target, operations: ops)
      XCTAssertEqual(remountCount, 2)
      XCTAssertTrue(RecoveryAccountHandoff.hasVerifiedManualSetupLauncher(in: root))
    }

    func testStageManualSetupLauncherWorkingDirectoryOverloadNormalizesPrefixedBindingDigest()
      throws
    {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      let workDir = root.appendingPathComponent("work", isDirectory: true)
      let systemRoot = root.appendingPathComponent("stub", isDirectory: true)
      try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
      try FileManager.default.createDirectory(at: systemRoot, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let hex = String(repeating: "a", count: 64)
      let prefixed = "sha256:" + hex
      XCTAssertEqual(RecoveryAccountHandoff.journalBindingStem(for: prefixed), hex)
      XCTAssertEqual(RecoveryAccountHandoff.journalBindingStem(for: hex), hex)
      XCTAssertNil(RecoveryAccountHandoff.journalBindingStem(for: "sha256:not-hex"))
      XCTAssertNil(RecoveryAccountHandoff.journalBindingStem(for: "../../etc/passwd"))

      let target = RecoveryAccountTarget(
        volumeName: "Omarchy",
        systemUUID: "11111111-1111-4111-8111-111111111111",
        dataUUID: "22222222-2222-4222-8222-222222222222",
        groupUUID: "33333333-3333-4333-8333-333333333333",
        prebootUUID: "44444444-4444-4444-8444-444444444444"
      )
      var discoveredStems = [String]()
      let ops = RecoveryAccountHandoff.RecoveryAppUpdateOperations(
        diskInfo: { _ in ["VolumeUUID": target.systemUUID, "MountPoint": systemRoot.path] },
        remountWritable: { _ in },
        refreshMountedGroup: { _ in },
        signatureVerifier: LiveCodesignBundleVerifier(),
        protectedRead: { url, _ in try Data(contentsOf: url) },
        hideForInitialRecovery: { _ in },
        reconcileVolumeBootable: { _ in },
        hostFirmwareIdentity: { nil },
        walkOptions: RecoveryBundleInventory.WalkOptions(),
        requireVolumesMountPrefix: false
      )

      // Passing the `sha256:<64hex>` bindingDigest from `ImportedEngineHandoffPackage`
      // must normalize to the 64-hex journal filename stem before discovery.
      RecoveryAccountHandoff.stageManualSetupLauncherIfNeeded(
        in: workDir,
        binding: prefixed,
        discoverTarget: { dir, stem in
          XCTAssertEqual(dir, workDir)
          discoveredStems.append(stem)
          return CompletedRecoveryInstallation(
            binding: stem,
            target: target,
            espUUID: "55555555-5555-4555-8555-555555555555",
            accountDeferred: false
          )
        },
        operations: ops
      )
      XCTAssertEqual(discoveredStems, [hex])
      XCTAssertTrue(RecoveryAccountHandoff.hasVerifiedManualSetupLauncher(in: systemRoot))

      // Malformed binding digests fail closed without invoking discovery.
      RecoveryAccountHandoff.stageManualSetupLauncherIfNeeded(
        in: workDir,
        binding: "sha256:bad",
        discoverTarget: { _, _ in
          XCTFail("discovery must not run for malformed binding digest")
          return nil
        },
        operations: ops
      )
    }

    func testReconcileVolumeBootableHandlesValidAndRejectsInvalidStates() throws {
      let fm = FileManager.default
      let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      let core = root.appendingPathComponent("System/Library/CoreServices")
      try fm.createDirectory(at: core, withIntermediateDirectories: true)
      defer { try? fm.removeItem(at: root) }

      let marker = root.appendingPathComponent(".IAPhysicalMedia")
      let visible = core.appendingPathComponent("SystemVersion.plist")
      let hidden = core.appendingPathComponent("SystemVersion-disabled.plist")
      var calls = [Bool]()
      let record: (URL, Bool) throws -> Void = { _, b in calls.append(b) }

      // Neither plist -> throws without calling setBootable.
      XCTAssertThrowsError(
        try RecoveryVersionMetadata.reconcileVolumeBootable(system: root, setBootable: record))
      XCTAssertTrue(calls.isEmpty)

      // Armed + hidden -> false.
      try Data("m".utf8).write(to: marker)
      try Data("v".utf8).write(to: hidden)
      try RecoveryVersionMetadata.reconcileVolumeBootable(system: root, setBootable: record)
      XCTAssertEqual(calls, [false])

      // Armed + visible -> throws when Startup Disk handoff is disallowed; restores true when allowed.
      try fm.moveItem(at: hidden, to: visible)
      XCTAssertThrowsError(
        try RecoveryVersionMetadata.reconcileVolumeBootable(system: root, setBootable: record))
      XCTAssertEqual(calls, [false])
      try RecoveryVersionMetadata.reconcileVolumeBootable(
        system: root, allowStartupDiskHandoff: true, setBootable: record)
      XCTAssertEqual(calls, [false, true])

      // Disarmed + visible -> true.
      try fm.removeItem(at: marker)
      try RecoveryVersionMetadata.reconcileVolumeBootable(system: root, setBootable: record)
      XCTAssertEqual(calls, [false, true, true])

      // Disarmed + hidden -> throws even when allowStartupDiskHandoff is true.
      try fm.moveItem(at: visible, to: hidden)
      XCTAssertThrowsError(
        try RecoveryVersionMetadata.reconcileVolumeBootable(system: root, setBootable: record))
      XCTAssertThrowsError(
        try RecoveryVersionMetadata.reconcileVolumeBootable(
          system: root, allowStartupDiskHandoff: true, setBootable: record))
      XCTAssertEqual(calls, [false, true, true])

      // Both plists present -> throws without calling setBootable.
      try Data("v".utf8).write(to: visible)
      XCTAssertThrowsError(
        try RecoveryVersionMetadata.reconcileVolumeBootable(system: root, setBootable: record))
      XCTAssertEqual(calls, [false, true, true])

      // Symlink marker -> throws without calling setBootable.
      try fm.removeItem(at: hidden)
      let symTarget = root.appendingPathComponent("symtarget")
      try Data("t".utf8).write(to: symTarget)
      try fm.createSymbolicLink(at: marker, withDestinationURL: symTarget)
      XCTAssertThrowsError(
        try RecoveryVersionMetadata.reconcileVolumeBootable(system: root, setBootable: record))
      XCTAssertEqual(calls, [false, true, true])

      // Setter failure propagates.
      try fm.removeItem(at: marker)
      struct InjectedError: Error {}
      XCTAssertThrowsError(
        try RecoveryVersionMetadata.reconcileVolumeBootable(
          system: root, setBootable: { _, _ in throw InjectedError() })
      ) { error in
        XCTAssertTrue(error is InjectedError)
      }
    }

    func testShowForStartupDiskUpdateBootableFalseAndFinishAccountSetupOrdering() throws {
      let fm = FileManager.default
      let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      let core = root.appendingPathComponent("System/Library/CoreServices")
      let state = root.appendingPathComponent("Aurora/Recovery/State")
      try fm.createDirectory(at: core, withIntermediateDirectories: true)
      try fm.createDirectory(at: state, withIntermediateDirectories: true)
      defer { try? fm.removeItem(at: root) }

      let version = try PropertyListSerialization.data(
        fromPropertyList: [
          "ProductName": "macOS", "ProductVersion": "26.6.2",
          "ProductBuildVersion": "25G83",
        ], format: .xml, options: 0)
      let hidden = core.appendingPathComponent("SystemVersion-disabled.plist")
      let visible = core.appendingPathComponent("SystemVersion.plist")
      let marker = root.appendingPathComponent(".IAPhysicalMedia")
      let receipt = state.appendingPathComponent("installation.json")
      let launch = try PropertyListSerialization.data(
        fromPropertyList: ["AppName": InstallerProductIdentity.recoveryAppBundleName],
        format: .xml, options: 0)
      try RecoveryFileTransaction.write(version, to: hidden)
      var calls = [Bool]()
      try RecoveryVersionMetadata.showForStartupDisk(
        system: root, read: fixtureRead, setBootable: { _, b in calls.append(b) },
        updateBootable: false)
      XCTAssertTrue(fm.fileExists(atPath: visible.path))
      XCTAssertTrue(calls.isEmpty, "updateBootable: false must defer enabling VolBootable")

      // finishAccountSetup writes the updated receipt and removes .IAPhysicalMedia before setBootable(true).
      try fm.moveItem(at: visible, to: hidden)
      try RecoveryFileTransaction.write(launch, to: marker)
      try RecoveryFileTransaction.write(
        JSONSerialization.data(withJSONObject: [
          "status": "installed",
          "recoveryAccountRequired": true, "recoveryAccountDeferred": true,
        ]), to: receipt)
      var receiptDeferredWhenFlagEnabled: Bool?
      var markerPresentWhenFlagEnabled: Bool?
      _ = try RecoveryVersionMetadata.finishAccountSetup(
        system: root, read: fixtureRead,
        setBootable: { _, bootable in
          calls.append(bootable)
          markerPresentWhenFlagEnabled = fm.fileExists(atPath: marker.path)
          let obj =
            try JSONSerialization.jsonObject(with: Data(contentsOf: receipt)) as? [String: Any]
          receiptDeferredWhenFlagEnabled = obj?["recoveryAccountDeferred"] as? Bool
        })
      XCTAssertEqual(calls, [true])
      XCTAssertEqual(markerPresentWhenFlagEnabled, false)
      XCTAssertEqual(receiptDeferredWhenFlagEnabled, false)

      // When receipt write fails (simulated via a symlink/directory at receipt path),
      // finishAccountSetup must throw BEFORE enabling VolBootable = true.
      try fm.removeItem(at: receipt)
      let receiptReadBackup = try JSONSerialization.data(withJSONObject: [
        "status": "installed",
        "recoveryAccountRequired": true, "recoveryAccountDeferred": true,
      ])
      try fm.moveItem(at: visible, to: hidden)
      try RecoveryFileTransaction.write(launch, to: marker)
      var failureCalls = [Bool]()
      let failRoot = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      let failCore = failRoot.appendingPathComponent("System/Library/CoreServices")
      let failState = failRoot.appendingPathComponent("Aurora/Recovery/State")
      try fm.createDirectory(at: failCore, withIntermediateDirectories: true)
      try fm.createDirectory(at: failState, withIntermediateDirectories: true)
      defer { try? fm.removeItem(at: failRoot) }
      try RecoveryFileTransaction.write(
        version, to: failCore.appendingPathComponent("SystemVersion-disabled.plist"))
      try RecoveryFileTransaction.write(
        launch, to: failRoot.appendingPathComponent(".IAPhysicalMedia"))
      let failReceipt = failState.appendingPathComponent("installation.json")
      try RecoveryFileTransaction.write(receiptReadBackup, to: failReceipt)
      // Make state directory read-only so atomic write of the updated receipt fails.
      let readOnlyState = fm.fileExists(atPath: failState.path)
      XCTAssertTrue(readOnlyState)
      XCTAssertEqual(Darwin.chmod(failState.path, 0o555), 0)
      defer { _ = Darwin.chmod(failState.path, 0o755) }
      XCTAssertThrowsError(
        try RecoveryVersionMetadata.finishAccountSetup(
          system: failRoot, read: fixtureRead,
          setBootable: { _, b in failureCalls.append(b) })
      )
      XCTAssertTrue(
        failureCalls.isEmpty,
        "VolBootable must never be enabled when receipt write fails")
    }

    func testResumeFinalizationReconcilesBootableAndPreservesPendingOnFailure() throws {
      let fm = FileManager.default
      let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      let system = root.appendingPathComponent("system")
      let data = root.appendingPathComponent("data")
      let preboot = root.appendingPathComponent("preboot")
      let core = system.appendingPathComponent("System/Library/CoreServices")
      let stateDir = data.appendingPathComponent(RecoveryAccountInstaller.stateRelativePath)
        .deletingLastPathComponent()
      let dbUsers = data.appendingPathComponent("private/var/db/dslocal/nodes/Default/users")
      let metadata = preboot.appendingPathComponent(target.groupUUID + "/var/db")
      let installState = system.appendingPathComponent("Aurora/Recovery/State")
      for dir in [core, stateDir, dbUsers, metadata, installState] {
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
      }
      defer { try? fm.removeItem(at: root) }

      let ctx = RecoveryAccountInstaller.Context(
        target: target, system: system, data: data, preboot: preboot)
      let username = "owner"
      let files: [URL] =
        [
          "AdminUserRecoveryInfo.plist", "AllUsersInfo.plist", "CryptoUserInfo.plist",
          "secureaccesstoken.plist",
        ].map { metadata.appendingPathComponent($0) }
        + [
          dbUsers.appendingPathComponent("\(username).plist"),
          ctx.state,
          system.appendingPathComponent(RecoveryAccountInstaller.pointerRelativePath),
          core.appendingPathComponent("SystemVersion.plist"),
          core.appendingPathComponent("SystemVersion-disabled.plist"),
          system.appendingPathComponent(".IAPhysicalMedia"),
          system.appendingPathComponent("IAPhysicalMedia-disabled.plist"),
          installState.appendingPathComponent("installation.json"),
        ]
      try Data("hidden".utf8).write(to: core.appendingPathComponent("SystemVersion-disabled.plist"))
      try Data("marker".utf8).write(to: system.appendingPathComponent(".IAPhysicalMedia"))
      let backupDirName = "finalize-\(UUID().uuidString)"
      let backupDir = stateDir.appendingPathComponent(backupDirName)
      _ = try RecoveryFileTransaction(directory: backupDir, files: files)
      let pending = stateDir.appendingPathComponent("finalize.pending.json")
      let journal: [String: Any] = [
        "target": [
          "volumeName": target.volumeName,
          "systemUUID": target.systemUUID,
          "dataUUID": target.dataUUID,
          "groupUUID": target.groupUUID,
          "prebootUUID": target.prebootUUID,
        ],
        "username": username,
        "directory": backupDirName,
        "files": files.map(\.path),
      ]
      try RecoveryFileTransaction.write(
        JSONSerialization.data(withJSONObject: journal), to: pending)

      // Simulate crash after enabling bootability & flipping version plist before commit.
      try fm.moveItem(
        at: core.appendingPathComponent("SystemVersion-disabled.plist"),
        to: core.appendingPathComponent("SystemVersion.plist"))
      try fm.removeItem(at: system.appendingPathComponent(".IAPhysicalMedia"))

      // 1. If reconcileBootable fails, finalize.pending.json must remain on disk for retry.
      struct ReconcileError: Error {}
      XCTAssertThrowsError(
        try RecoveryAccountInstaller.resumeFinalization(
          ctx, target: target, read: fixtureRead,
          reconcileBootable: { _ in throw ReconcileError() })
      ) { error in
        XCTAssertTrue(error is ReconcileError)
      }
      XCTAssertTrue(fm.fileExists(atPath: pending.path))
      XCTAssertTrue(fm.fileExists(atPath: system.appendingPathComponent(".IAPhysicalMedia").path))
      XCTAssertTrue(
        fm.fileExists(atPath: core.appendingPathComponent("SystemVersion-disabled.plist").path))

      // 2. Retry succeeds, reconciles VolBootable = false, and clears finalize.pending.json.
      var bootableCalls = [Bool]()
      try RecoveryAccountInstaller.resumeFinalization(
        ctx, target: target, read: fixtureRead,
        reconcileBootable: { sys in
          try RecoveryVersionMetadata.reconcileVolumeBootable(
            system: sys, setBootable: { _, b in bootableCalls.append(b) })
        })
      XCTAssertEqual(bootableCalls, [false])
      XCTAssertFalse(fm.fileExists(atPath: pending.path))
    }

    func testResumeFinalizationAllowsStartupDiskHandoffRollbackAndClearsPendingJournal() throws {
      let fm = FileManager.default
      let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      defer { try? fm.removeItem(at: root) }
      let system = root.appendingPathComponent("system", isDirectory: true)
      let data = root.appendingPathComponent("data", isDirectory: true)
      let preboot = root.appendingPathComponent("preboot", isDirectory: true)
      let core = system.appendingPathComponent("System/Library/CoreServices", isDirectory: true)
      let installState = system.appendingPathComponent("Aurora/Recovery/State", isDirectory: true)
      let pointerDir = system.appendingPathComponent("Aurora/Recovery", isDirectory: true)
      let stateDir = data.appendingPathComponent(RecoveryAccountInstaller.stateRelativePath)
        .deletingLastPathComponent()
      let dbUsers = data.appendingPathComponent(
        "private/var/db/dslocal/nodes/Default/users", isDirectory: true)
      let target = RecoveryAccountTarget(
        volumeName: "Omarchy",
        systemUUID: "11111111-1111-4111-8111-111111111111",
        dataUUID: "22222222-2222-4222-8222-222222222222",
        groupUUID: "33333333-3333-4333-8333-333333333333",
        prebootUUID: "44444444-4444-4444-8444-444444444444"
      )
      let metadata = preboot.appendingPathComponent(
        "\(target.groupUUID)/var/db", isDirectory: true)
      for dir in [core, installState, pointerDir, stateDir, dbUsers, metadata] {
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
      }
      let ctx = RecoveryAccountInstaller.Context(
        target: target, system: system, data: data, preboot: preboot)
      let username = "owner"
      let files: [URL] =
        [
          "AdminUserRecoveryInfo.plist", "AllUsersInfo.plist", "CryptoUserInfo.plist",
          "secureaccesstoken.plist",
        ].map { metadata.appendingPathComponent($0) }
        + [
          dbUsers.appendingPathComponent("\(username).plist"),
          ctx.state,
          system.appendingPathComponent(RecoveryAccountInstaller.pointerRelativePath),
          core.appendingPathComponent("SystemVersion.plist"),
          core.appendingPathComponent("SystemVersion-disabled.plist"),
          system.appendingPathComponent(".IAPhysicalMedia"),
          system.appendingPathComponent("IAPhysicalMedia-disabled.plist"),
          installState.appendingPathComponent("installation.json"),
        ]
      // Deferred account setup after `prepareStartupDiskHandoff`: SystemVersion.plist
      // visible AND `.IAPhysicalMedia` still present.
      try Data("visible".utf8).write(to: core.appendingPathComponent("SystemVersion.plist"))
      try Data("marker".utf8).write(to: system.appendingPathComponent(".IAPhysicalMedia"))
      let backupDirName = "finalize-\(UUID().uuidString)"
      let backupDir = stateDir.appendingPathComponent(backupDirName)
      _ = try RecoveryFileTransaction(directory: backupDir, files: files)
      let pending = stateDir.appendingPathComponent("finalize.pending.json")
      let journal: [String: Any] = [
        "target": [
          "volumeName": target.volumeName,
          "systemUUID": target.systemUUID,
          "dataUUID": target.dataUUID,
          "groupUUID": target.groupUUID,
          "prebootUUID": target.prebootUUID,
        ],
        "username": username,
        "directory": backupDirName,
        "files": files.map(\.path),
      ]
      try RecoveryFileTransaction.write(
        JSONSerialization.data(withJSONObject: journal), to: pending)

      // Simulate interruption after removing `.IAPhysicalMedia` before commit.
      try fm.removeItem(at: system.appendingPathComponent(".IAPhysicalMedia"))

      var bootableCalls = [Bool]()
      try RecoveryAccountInstaller.resumeFinalization(
        ctx, target: target, read: fixtureRead,
        reconcileBootable: { sys in
          try RecoveryVersionMetadata.reconcileVolumeBootable(
            system: sys, allowStartupDiskHandoff: true,
            setBootable: { _, b in bootableCalls.append(b) })
        })
      XCTAssertEqual(bootableCalls, [true])
      XCTAssertTrue(fm.fileExists(atPath: system.appendingPathComponent(".IAPhysicalMedia").path))
      XCTAssertTrue(
        fm.fileExists(atPath: core.appendingPathComponent("SystemVersion.plist").path))
      XCTAssertFalse(fm.fileExists(atPath: pending.path))
    }
  }
#endif
