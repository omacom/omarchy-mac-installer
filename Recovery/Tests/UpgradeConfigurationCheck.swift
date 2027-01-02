import Foundation

@main struct UpgradeConfigurationCheck {
  static func main() throws {
    let sysNew = "11111111-1111-4111-8111-111111111111"
    let grpNew = "22222222-2222-4222-8222-222222222222"
    let preNew = "33333333-3333-4333-8333-333333333333"
    let cntNew = "44444444-4444-4444-8444-444444444444"
    let espNew = "55555555-5555-4555-8555-555555555555"

    let sysOld = "66666666-6666-4666-8666-666666666666"
    let grpOld = "77777777-7777-4777-8777-777777777777"
    let cntOld = "88888888-8888-4888-8888-888888888888"
    let espOld = "99999999-9999-4999-8999-999999999999"

    let srcSys = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"
    let srcGrp = "BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBBBB"
    let ownerUUID = "CCCCCCCC-CCCC-4CCC-8CCC-CCCCCCCCCCCC"

    let baseInstall: [String: Any] = [
      "schema": 2, "volumeName": "Omarchy 27.2",
      "systemUUID": sysNew, "groupUUID": grpNew,
      "prebootUUID": preNew, "espUUID": espOld,
      "bootMode": "macho-standard", "stage2Path": "m1n1/boot.bin",
      "bootstrap": [
        "mode": "source-volume-owner",
        "sourceSystemUUID": srcSys,
        "sourceGroupUUID": srcGrp,
        "ownerUUIDs": [ownerUUID],
      ],
    ]
    let validUpgrade: [String: Any] = [
      "schema": 1, "operation": "upgrade", "targetFirmware": "27.2",
      "targetVolumeName": "Omarchy 27.2",
      "targetSystemUUID": sysNew, "targetGroupUUID": grpNew,
      "targetPrebootUUID": preNew, "targetContainerUUID": cntNew,
      "targetESPUUID": espOld,
      "oldVolumeName": "Omarchy",
      "oldSystemUUID": sysOld, "oldGroupUUID": grpOld,
      "oldContainerUUID": cntOld, "oldESPUUID": espOld,
      "sharedESP": true,
    ]

    func encode(_ obj: [String: Any]) throws -> Data {
      try JSONSerialization.data(withJSONObject: obj)
    }

    // 1. Fresh install (no operation, no upgrade-config.json) behaves identically.
    let freshConfig = try InstallConfiguration.decode(encode(baseInstall))
    let freshMode = try RecoveryOperationMode.resolve(config: freshConfig, upgradeData: nil)
    precondition(freshMode == .freshInstall)

    // 2. Fresh install config + unexpected upgrade-config.json MUST refuse.
    do {
      _ = try RecoveryOperationMode.resolve(config: freshConfig, upgradeData: encode(validUpgrade))
      preconditionFailure("accepted unexpected upgrade file on fresh install")
    } catch UpgradeConfigurationError.unexpectedUpgradeFile {}

    // 3. Upgrade config with missing upgrade-config.json MUST refuse.
    var upgInstall = baseInstall
    upgInstall["operation"] = "upgrade"
    let upgConfig = try InstallConfiguration.decode(encode(upgInstall))
    do {
      _ = try RecoveryOperationMode.resolve(config: upgConfig, upgradeData: nil)
      preconditionFailure("accepted upgrade mode without upgrade-config.json")
    } catch UpgradeConfigurationError.missingOrInvalid {}

    // 4. Valid shared-ESP (macho-standard) upgrade decodes cleanly.
    let resolved = try RecoveryOperationMode.resolve(
      config: upgConfig, upgradeData: encode(validUpgrade))
    guard case .upgrade(let decoded) = resolved else {
      preconditionFailure("expected .upgrade mode")
    }
    precondition(decoded.operation == "upgrade")
    precondition(decoded.targetVolumeName == "Omarchy 27.2")
    precondition(decoded.oldVolumeName == "Omarchy")
    precondition(decoded.sharedESP && decoded.targetESPUUID == espOld)

    // 5. Valid shared-ESP (M4+ execute-window macho) upgrade decodes cleanly.
    var sharedInstall = upgInstall
    sharedInstall["espUUID"] = espOld
    sharedInstall["bootMode"] = "macho"
    sharedInstall["stage2Path"] = "m1n1/boot-ctxr.bin"
    let sharedConfig = try InstallConfiguration.decode(encode(sharedInstall))
    guard
      case .upgrade(let decodedShared) = try RecoveryOperationMode.resolve(
        config: sharedConfig, upgradeData: encode(validUpgrade))
    else { preconditionFailure("expected shared-ESP .upgrade mode") }
    precondition(decodedShared.sharedESP && decodedShared.targetESPUUID == espOld)

    // 5b. Dual-ESP (`sharedESP: false`) is rejected under single-ESP schema 1.
    var dualInstall = upgInstall
    dualInstall["espUUID"] = espNew
    let dualConfig = try InstallConfiguration.decode(encode(dualInstall))
    var dualUpgrade = validUpgrade
    dualUpgrade["targetESPUUID"] = espNew
    dualUpgrade["sharedESP"] = false
    do {
      _ = try RecoveryOperationMode.resolve(config: dualConfig, upgradeData: encode(dualUpgrade))
      preconditionFailure("accepted sharedESP=false under single-ESP schema 1")
    } catch UpgradeConfigurationError.missingOrInvalid {}

    // 6. Raw boot mode on 27.2 upgrade MUST be refused.
    var rawInstall = upgInstall
    rawInstall["bootMode"] = "raw"
    rawInstall["stage2Path"] = "m1n1/boot.bin"
    let rawConfig = try InstallConfiguration.decode(encode(rawInstall))
    do {
      _ = try RecoveryOperationMode.resolve(config: rawConfig, upgradeData: encode(validUpgrade))
      preconditionFailure("accepted raw boot mode in upgrade")
    } catch UpgradeConfigurationError.invalidBootMode {}

    // 7. Strict UUID and field refusal matrix (every mutation must throw).
    let mutations: [(String, Any)] = [
      ("schema", 2),
      ("schema", true),
      ("operation", "fresh"),
      ("mode", "upgrade"),  // old key name replaced by "operation"
      ("targetFirmware", "27.2-beta"),
      ("targetVolumeName", "Wrong Name"),
      ("targetSystemUUID", sysOld),
      ("targetGroupUUID", grpOld),
      ("targetPrebootUUID", "00000000-0000-0000-0000-000000000000"),
      ("targetContainerUUID", "44444444-4444-4444-8444-44444444444a"),
      ("targetESPUUID", espNew),  // mismatches upgConfig.espUUID and oldESPUUID
      ("oldVolumeName", "Omarchy 27.2"),  // collides with target
      ("oldSystemUUID", sysNew),  // collides with target
      ("oldGroupUUID", grpNew),  // collides with target
      ("oldContainerUUID", cntNew),  // collides with target
      ("oldESPUUID", espNew),  // sharedESP=true requires equal ESPs
      ("sharedESP", false),  // single-ESP schema 1 forbids sharedESP=false
      ("sharedESP", 1),
      ("preserveDefaultGroupUUID", grpOld),  // removed in schema 1
      ("oldGroupUUID", srcGrp),  // collides with macOS source group
      ("extraKey", "disallowed"),
    ]
    for (key, bad) in mutations {
      var mutated = validUpgrade
      mutated[key] = bad
      do {
        _ = try UpgradeConfiguration.decode(encode(mutated), matching: upgConfig)
        preconditionFailure("accepted invalid upgrade field \(key)=\(bad)")
      } catch {}
    }

    // 8. Missing any required key MUST fail closed.
    for key in validUpgrade.keys {
      var mutated = validUpgrade
      mutated.removeValue(forKey: key)
      do {
        _ = try UpgradeConfiguration.decode(encode(mutated), matching: upgConfig)
        preconditionFailure("accepted upgrade config missing \(key)")
      } catch {}
    }

    // 9. Wrong Recovery in upgrade mode offers "Set Startup Disk and Shut Down"
    // (password -> set -> read back -> shut down), then paired 1TR passes the gate.
    for issue in [
      EnrollmentGateIssue.wrongPair, .powerButtonRequired, .optionsRecoveryRequired,
    ] {
      precondition(issue.canRepairStartupSelection(upgradeMode: true))
      let msg = issue.message(
        volumePath: "/Volumes/Omarchy 27.2", volumeName: "Omarchy 27.2",
        systemUUID: sysNew, hasSetupLauncher: true, upgradeMode: true)
      precondition(msg.contains("Omarchy 27.2"), "upgrade message missing target name: \(msg)")
      if issue == .wrongPair || issue == .powerButtonRequired {
        precondition(
          msg.contains("will select"),
          "wrong-Recovery repair message should explain selection: \(msg)")
        precondition(issue.repairButtonTitle == "Set Startup Disk and Shut Down")
      }
      let title = issue.title(volumeName: "Omarchy 27.2", upgradeMode: true)
      precondition(title.contains("Omarchy 27.2"), "upgrade title missing target name: \(title)")
    }
    for nonRepairIssue in [EnrollmentGateIssue.notRecovery, .cannotVerify] {
      precondition(!nonRepairIssue.canRepairStartupSelection(upgradeMode: true))
    }
    precondition(EnrollmentGateIssue.wrongPair.canRepairStartupSelection(upgradeMode: false))

    // 9a. Wrong Recovery repair on a hidden 27.2 volume:
    // (i) plain bless succeeds + readback true -> never remounts/shows/hides.
    let unpairedPolicy = "Current OS environment: One True RecoveryOS\nLocal policy: Unpaired\n"
    let pairedPolicy = "Current OS environment: One True RecoveryOS\nLocal policy: Paired\n"
    var targetIsDefaultBoot = false
    let wrongIssue = EnrollmentGate.issue(
      isRecovery: true, isRoot: true, policy: unpairedPolicy, targetIsDefault: targetIsDefaultBoot)
    precondition(wrongIssue == .wrongPair)
    precondition(wrongIssue!.canRepairStartupSelection(upgradeMode: true))
    var plainSteps: [String] = []
    var hiddenVolume = true
    try RecoveryBootRepair.perform(
      isTargetDefault: { targetIsDefaultBoot },
      selectTarget: {
        plainSteps.append("bless")
        targetIsDefaultBoot = true
      },
      isPasswordError: { _ in false },
      isHiddenVolume: { hiddenVolume },
      remountWritable: { plainSteps.append("remount") },
      showForStartupDisk: {
        plainSteps.append("show")
        hiddenVolume = false
      },
      hideForInitialRecovery: {
        plainSteps.append("hide")
        hiddenVolume = true
      },
      shutDown: { plainSteps.append("shutdown") })
    precondition(plainSteps == ["bless", "shutdown"] && targetIsDefaultBoot && hiddenVolume)
    let rightIssue = EnrollmentGate.issue(
      isRecovery: true, isRoot: true, policy: pairedPolicy, targetIsDefault: targetIsDefaultBoot)
    precondition(
      rightIssue == nil,
      "Expected paired 1TR after repair to pass gate, got \(String(describing: rightIssue))")

    // (ii) plain bless fails on hidden volume -> remounts, shows, retries bless, hides again, reads back, shuts down.
    struct HiddenBlessFailure: Error {}
    struct RepairPasswordRejected: Error {}
    var fbDefault = false
    var fbHidden = true
    var fbWritable = false
    var fbSteps: [String] = []
    try RecoveryBootRepair.perform(
      isTargetDefault: { fbDefault },
      selectTarget: {
        fbSteps.append("bless")
        if fbHidden { throw HiddenBlessFailure() }
        fbDefault = true
      },
      isPasswordError: { $0 is RepairPasswordRejected },
      isHiddenVolume: { fbHidden },
      remountWritable: {
        fbSteps.append("remount")
        fbWritable = true
      },
      showForStartupDisk: {
        precondition(fbWritable)
        fbSteps.append("show")
        fbHidden = false
      },
      hideForInitialRecovery: {
        fbSteps.append("hide")
        fbHidden = true
      },
      shutDown: { fbSteps.append("shutdown") })
    precondition(
      fbSteps == ["bless", "remount", "show", "bless", "hide", "shutdown"]
        && fbDefault && fbHidden)

    // (iii) plain bless returns without error but readback is false -> fallback reveals, retries, hides again, shuts down.
    var rbDefault = false
    var rbHidden = true
    var rbSteps: [String] = []
    try RecoveryBootRepair.perform(
      isTargetDefault: { rbDefault },
      selectTarget: {
        rbSteps.append("bless")
        if !rbHidden { rbDefault = true }
      },
      isPasswordError: { _ in false },
      isHiddenVolume: { rbHidden },
      remountWritable: { rbSteps.append("remount") },
      showForStartupDisk: {
        rbSteps.append("show")
        rbHidden = false
      },
      hideForInitialRecovery: {
        rbSteps.append("hide")
        rbHidden = true
      },
      shutDown: { rbSteps.append("shutdown") })
    precondition(
      rbSteps == ["bless", "remount", "show", "bless", "hide", "shutdown"]
        && rbDefault && rbHidden)

    // (iv) fallback bless fails -> volume is STILL hidden again and Mac does not shut down.
    var failHidden = true
    var failSteps: [String] = []
    do {
      try RecoveryBootRepair.perform(
        isTargetDefault: { false },
        selectTarget: {
          failSteps.append("bless")
          throw HiddenBlessFailure()
        },
        isPasswordError: { $0 is RepairPasswordRejected },
        isHiddenVolume: { failHidden },
        remountWritable: { failSteps.append("remount") },
        showForStartupDisk: {
          failSteps.append("show")
          failHidden = false
        },
        hideForInitialRecovery: {
          failSteps.append("hide")
          failHidden = true
        },
        shutDown: { failSteps.append("shutdown") })
      preconditionFailure("expected failed fallback bless to throw")
    } catch is HiddenBlessFailure {}
    precondition(failSteps == ["bless", "remount", "show", "bless", "hide"] && failHidden)

    // A failed reveal still hides the volume again and never shuts down.
    var revealHidden = true
    var revealSteps: [String] = []
    do {
      try RecoveryBootRepair.perform(
        isTargetDefault: { false },
        selectTarget: {
          revealSteps.append("bless")
          throw RepairPasswordRejected()
        },
        isPasswordError: { _ in false },
        isHiddenVolume: { revealHidden },
        remountWritable: { revealSteps.append("remount") },
        showForStartupDisk: {
          revealSteps.append("show")
          revealHidden = false
          throw HiddenBlessFailure()
        },
        hideForInitialRecovery: {
          revealSteps.append("hide")
          revealHidden = true
        },
        shutDown: { revealSteps.append("shutdown") })
      preconditionFailure("expected the failed reveal to throw")
    } catch is HiddenBlessFailure {}
    precondition(revealSteps == ["bless", "remount", "show", "hide"] && revealHidden)

    // (v) wrong password on plain bless rethrows immediately without remounting or showing.
    var pwHidden = true
    var pwSteps: [String] = []
    do {
      try RecoveryBootRepair.perform(
        isTargetDefault: { false },
        selectTarget: {
          pwSteps.append("bless")
          throw RepairPasswordRejected()
        },
        isPasswordError: { $0 is RepairPasswordRejected },
        isHiddenVolume: { pwHidden },
        remountWritable: { pwSteps.append("remount") },
        showForStartupDisk: {
          pwSteps.append("show")
          pwHidden = false
        },
        hideForInitialRecovery: {
          pwSteps.append("hide")
          pwHidden = true
        },
        shutDown: { pwSteps.append("shutdown") })
      preconditionFailure("expected password error to rethrow immediately")
    } catch is RepairPasswordRejected {}
    precondition(pwSteps == ["bless"] && pwHidden)

    // 9b. Single-ESP Stage1Configuration (AURORA-S1-CFG01) stores and reads back
    // "omarchy/upgrade-272/boot.bin" on the shared ESP with a valid CRC-32.
    var cfgBody = [UInt8](repeating: 0, count: 240)
    cfgBody[0] = 1  // version = 1
    let uuidBytes = Array(espOld.lowercased().utf8)
    cfgBody.replaceSubrange(8..<(8 + uuidBytes.count), with: uuidBytes)
    let defaultPathBytes = Array(";m1n1/boot.bin".utf8)
    cfgBody.replaceSubrange(48..<(48 + defaultPathBytes.count), with: defaultPathBytes)
    let crc = withUnsafeBytes(of: Stage1Configuration.crc32(cfgBody).littleEndian, Array.init)
    let sampleStage1 = Data("AURORA-S1-CFG01\0".utf8) + Data(cfgBody) + Data(crc)
    let retargeted = try Stage1Configuration.retargeted(
      sampleStage1, stage2Path: "omarchy/upgrade-272/boot.bin")
    let parsedCfg = try Stage1Configuration.read(retargeted)
    precondition(parsedCfg.espUUID.uppercased() == espOld)
    precondition(parsedCfg.stage2Path == "omarchy/upgrade-272/boot.bin")

    var oneEspInstall = upgInstall
    oneEspInstall["espUUID"] = espOld
    oneEspInstall["bootMode"] = "macho-standard"
    oneEspInstall["stage2Path"] = "omarchy/upgrade-272/boot.bin"
    let oneEspConfig = try InstallConfiguration.decode(encode(oneEspInstall))
    guard
      case .upgrade(let decodedOneEsp) = try RecoveryOperationMode.resolve(
        config: oneEspConfig, upgradeData: encode(validUpgrade))
    else { preconditionFailure("expected one-ESP sidecar .upgrade mode") }
    precondition(decodedOneEsp.sharedESP && decodedOneEsp.targetESPUUID == espOld)

    // 10. Second run after enrollment opens upgradeAlreadyComplete (Restart only),
    // never Repair startup, Restore, Debug, or Proxy.
    precondition(
      UpgradeRuntime.launchSurface(isUpgrade: true, hasInstallationReceipt: true)
        == .upgradeAlreadyComplete)
    precondition(
      UpgradeRuntime.launchSurface(isUpgrade: true, hasInstallationReceipt: false) == .install)
    precondition(
      UpgradeRuntime.launchSurface(isUpgrade: false, hasInstallationReceipt: true) == .repairStartup
    )
    precondition(!UpgradeRuntime.allowsRepairOrTuning(isUpgrade: true))
    precondition(UpgradeRuntime.allowsRepairOrTuning(isUpgrade: false))

    // 11. Progress steps are simplified and ordered (Finishing upgrade before Selecting startup disk).
    let progressSteps = UpgradeRuntime.progressSteps(targetVolumeName: "Omarchy 27.2")
    let finishIdx = progressSteps.firstIndex(of: "Finishing upgrade")
    let selectIdx = progressSteps.firstIndex(of: "Selecting Omarchy 27.2 as startup disk")
    precondition(finishIdx != nil && selectIdx != nil && finishIdx! < selectIdx!)
    precondition(!progressSteps.contains("Selecting the startup volume"))

    // 12. completionMessage never claims "Restart to start Omarchy on 27.2"
    // unless .selected was confirmed live, and includes the fallback help.
    let ctx = decoded.promptContext
    let doneMsg = UpgradeRuntime.completionMessage(
      upgrade: ctx, outcome: .selected, alreadyComplete: false)
    precondition(
      doneMsg
        == "Restart to start Omarchy on 27.2.\n\nIf it doesn’t start, hold the power button and choose Omarchy.",
      doneMsg)
    precondition(
      UpgradeRuntime.completionMessage(upgrade: ctx, outcome: .selected, alreadyComplete: true)
        .contains("Restart to start Omarchy on 27.2."))
    for unchecked in [
      UpgradeRuntime.completionMessage(upgrade: ctx, outcome: nil, alreadyComplete: false),
      UpgradeRuntime.completionMessage(upgrade: ctx, outcome: nil, alreadyComplete: true),
    ] {
      precondition(!unchecked.contains("Restart to start Omarchy on 27.2"), unchecked)
      precondition(unchecked.contains("Omarchy 27.2"), unchecked)
    }

    var selectCalls = 0
    let alreadySelected = UpgradeRuntime.selectTargetStartupDisk(
      targetVolumeName: "Omarchy 27.2", oldVolumeName: "Omarchy",
      isTargetDefault: { true },
      selectTarget: { selectCalls += 1 })
    precondition(alreadySelected == .selected && selectCalls == 0)

    var targetNowDefault = false
    let newlySelected = UpgradeRuntime.selectTargetStartupDisk(
      targetVolumeName: "Omarchy 27.2", oldVolumeName: "Omarchy",
      isTargetDefault: { targetNowDefault },
      selectTarget: {
        selectCalls += 1
        targetNowDefault = true
      })
    precondition(newlySelected == .selected && selectCalls == 1)

    struct BlessFailed: Error, LocalizedError {
      var errorDescription: String? { "bless failed" }
    }
    struct WrongPassword: Error {}
    let failedOutcome = UpgradeRuntime.selectTargetStartupDisk(
      targetVolumeName: "Omarchy 27.2", oldVolumeName: "Omarchy",
      isTargetDefault: { false },
      selectTarget: { throw BlessFailed() })
    guard case .selectionFailed(let targetName, let oldName, _) = failedOutcome else {
      preconditionFailure("expected non-throwing .selectionFailed, got \(failedOutcome)")
    }
    precondition(targetName == "Omarchy 27.2" && oldName == "Omarchy")
    let failedMsg = UpgradeRuntime.completionMessage(
      upgrade: ctx, outcome: failedOutcome, alreadyComplete: false)
    precondition(!failedMsg.contains("Restart to start Omarchy on 27.2"))
    precondition(failedMsg.contains("Omarchy 27.2"))
    precondition(failedMsg.contains("Omarchy"))
    precondition(failedMsg.contains("Startup Disk"))
    precondition(failedMsg.contains("power button"))
    // Password rejections rethrow on second-run startup-disk prompt; non-password bless errors do not.
    do {
      _ = try UpgradeRuntime.selectTargetStartupDisk(
        targetVolumeName: "Omarchy 27.2", oldVolumeName: "Omarchy",
        isTargetDefault: { false },
        selectTarget: { throw WrongPassword() },
        isPasswordError: { $0 is WrongPassword })
      preconditionFailure("expected WrongPassword to rethrow for retry")
    } catch is WrongPassword {}

    // 13. Second-run state machine: outside Recovery -> .requireRecovery,
    // in Recovery + default -> .completeSelected, not default + owner -> prompt.
    precondition(
      UpgradeRuntime.secondRunAction(
        inRecovery: false, targetVolumeName: "Omarchy 27.2", oldVolumeName: "Omarchy",
        isTargetDefault: { true }, hasOwner: true) == .requireRecovery)
    precondition(
      UpgradeRuntime.secondRunAction(
        inRecovery: true, targetVolumeName: "Omarchy 27.2", oldVolumeName: "Omarchy",
        isTargetDefault: { true }, hasOwner: true) == .completeSelected)
    guard
      case .promptStartupDiskSelection(let promptOutcome) = UpgradeRuntime.secondRunAction(
        inRecovery: true, targetVolumeName: "Omarchy 27.2", oldVolumeName: "Omarchy",
        isTargetDefault: { false }, hasOwner: true)
    else { preconditionFailure("expected promptStartupDiskSelection when not default with owner") }
    precondition(
      !UpgradeRuntime.completionMessage(
        upgrade: ctx, outcome: promptOutcome, alreadyComplete: true
      ).contains("Restart to start Omarchy on 27.2"))
    guard
      case .completeNotSelected(let noOwnerOutcome) = UpgradeRuntime.secondRunAction(
        inRecovery: true, targetVolumeName: "Omarchy 27.2", oldVolumeName: "Omarchy",
        isTargetDefault: { throw BlessFailed() }, hasOwner: false)
    else { preconditionFailure("expected completeNotSelected when unreadable without owner") }
    precondition(
      !UpgradeRuntime.completionMessage(
        upgrade: ctx, outcome: noOwnerOutcome, alreadyComplete: true
      ).contains("Restart to start Omarchy on 27.2"))

    // 14. prepareStartupDiskHandoff remounts writable before showForStartupDisk.
    var isWritable = false
    struct ReadOnlyVolume: Error {}
    try UpgradeRuntime.prepareStartupDiskHandoff(
      remountWritable: { isWritable = true },
      showForStartupDisk: {
        guard isWritable else { throw ReadOnlyVolume() }
      })
    precondition(isWritable)

    // 15. Upgrade bundle-changed message omits disabled Restore; returning from
    // Startup Disk.app refreshes live selection to .selected.
    let upgChanged = UpgradeRuntime.bundleChangedMessage(isUpgrade: true)
    precondition(!upgChanged.contains("Restore"), upgChanged)
    precondition(
      UpgradeRuntime.bundleChangedMessage(isUpgrade: false)
        == "The installed startup bundle changed. Restore it before restarting.")
    precondition(
      UpgradeRuntime.refreshedStartupSelection(
        targetVolumeName: "Omarchy 27.2", oldVolumeName: "Omarchy", isTargetDefault: { true })
        == .selected)
    guard
      case .selectionFailed = UpgradeRuntime.refreshedStartupSelection(
        targetVolumeName: "Omarchy 27.2", oldVolumeName: "Omarchy", isTargetDefault: { false })
    else { preconditionFailure("expected selectionFailed while still not default") }

    // 16. Vendor firmware baseline is unconditionally required in upgrade manifests.
    let tmpRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("upgrade-baseline-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpRoot) }
    try FileManager.default.createDirectory(
      at: tmpRoot.appendingPathComponent("vendorfw"), withIntermediateDirectories: true)
    let fwBytes: [(String, Data)] = [
      ("vendorfw/firmware.tar", Data("tar-payload".utf8)),
      ("vendorfw/firmware.cpio", Data("cpio-payload".utf8)),
      ("vendorfw/manifest.txt", Data("manifest-payload\n".utf8)),
    ]
    var filesMap: [String: [String: Any]] = [:]
    for (rel, data) in fwBytes {
      try data.write(to: tmpRoot.appendingPathComponent(rel))
      filesMap[rel] = ["sha256": RecoveryBaseline.hash(data), "bytes": data.count]
    }
    let missingVendorManifest: [String: Any] = [
      "schema": 2,
      "modes": ["macho-standard": ["espPath": "omarchy/upgrade-272/boot.bin"]],
      "files": filesMap,
    ]
    do {
      _ = try RecoveryBaseline.firmware(manifest: missingVendorManifest, root: tmpRoot)
      preconditionFailure("accepted upgrade manifest missing vendorFirmware")
    } catch is RecoveryBaselineFailure {}
    var completeManifest = missingVendorManifest
    completeManifest["vendorFirmware"] = RecoveryBaseline.vendorPaths
    let verifiedFw = try RecoveryBaseline.firmware(manifest: completeManifest, root: tmpRoot)
    precondition(Set(verifiedFw.keys) == Set(RecoveryBaseline.vendorPaths))

    print(
      "PASS upgrade configuration schema 1, vendorfw baseline, wrong-Recovery repair, second-run startup-disk recovery, and copy"
    )
  }
}
