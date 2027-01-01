#if os(macOS)
  import Darwin
  import Foundation
  import RecoveryAccountCore
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class BootAndRecoveryStagerTests: XCTestCase {
    private let espUUIDLower = "180190f8-1111-4222-8333-444444444444"
    private let espUUIDUpper = "180190F8-1111-4222-8333-444444444444"
    private let validPinnedRequirement =
      #"cdhash H"0123456789abcdef0123456789abcdef01234567""#
    private let validBootstrap = RecoverySourceBootstrap(
      sourceSystemUUID: "55555555-5555-4555-8555-555555555555",
      sourceGroupUUID: "66666666-6666-4666-8666-666666666666",
      ownerUUIDs: ["77777777-7777-4777-8777-777777777777"]
    )

    // MARK: - Path 1: Blank-Config Aurora Stage 1 Fill + Proxy Window & Boundary Checks

    func testBlankConfigAuroraStage1FillAndProxyWindowBoundaryChecks() throws {
      let blank = makeBlankAuroraRawStage1()
      let filled = try Stage1BootObjectBuilder.fillAuroraStage1(
        image: blank,
        espUUID: espUUIDLower,
        stage2Path: "m1n1/boot.bin",
        proxyWindowMs: 5_000
      )
      XCTAssertEqual(filled.count, blank.count)
      XCTAssertTrue(filled.suffix(8) == Data("STACKBOT".utf8))

      // Cross-check with RecoveryAccountCore.Stage1Configuration and RemovalEvidence.
      let parsed = try Stage1Configuration.read(filled)
      XCTAssertEqual(parsed.espUUID, espUUIDLower)
      XCTAssertEqual(parsed.stage2Path, "m1n1/boot.bin")
      XCTAssertEqual(RemovalEvidence.auroraStage1Partition(bootObject: filled), espUUIDUpper)

      // Proxy window boundaries: 0 and 99_999 accepted, 100_000 rejected.
      _ = try Stage1BootObjectBuilder.fillAuroraStage1(
        image: blank, espUUID: espUUIDLower, stage2Path: "m1n1/boot.bin", proxyWindowMs: 0)
      _ = try Stage1BootObjectBuilder.fillAuroraStage1(
        image: blank, espUUID: espUUIDLower, stage2Path: "m1n1/boot.bin", proxyWindowMs: 99_999)
      XCTAssertThrowsError(
        try Stage1BootObjectBuilder.fillAuroraStage1(
          image: blank, espUUID: espUUIDLower, stage2Path: "m1n1/boot.bin", proxyWindowMs: 100_000
        )
      ) {
        XCTAssertEqual($0 as? BootAndRecoveryStagingError, .invalidProxyWindow(100_000))
      }

      // Missing STACKBOT tail rejected.
      XCTAssertThrowsError(
        try Stage1BootObjectBuilder.fillAuroraStage1(
          image: Data(blank.dropLast(4)),
          espUUID: espUUIDLower,
          stage2Path: "m1n1/boot.bin",
          proxyWindowMs: 0
        )
      ) {
        XCTAssertEqual($0 as? BootAndRecoveryStagingError, .missingStackbotTail)
      }

      // Config block extending past STACKBOT boundary rejected.
      var overlapping = Data(repeating: 0, count: 64)
      overlapping.append(Data("AURORA-S1-CFG01\0".utf8))
      overlapping.append(contentsOf: [1, 0, 0, 0])
      overlapping.append(Data(repeating: 0, count: 200))
      overlapping.append(Data("STACKBOT".utf8))
      XCTAssertThrowsError(
        try Stage1BootObjectBuilder.fillAuroraStage1(
          image: overlapping,
          espUUID: espUUIDLower,
          stage2Path: "m1n1/boot.bin",
          proxyWindowMs: 0
        )
      )

      // Duplicate config block magic rejected.
      var duplicated = Data(blank.dropLast(8))
      duplicated.append(Data("AURORA-S1-CFG01\0".utf8))
      duplicated.append(Data("STACKBOT".utf8))
      XCTAssertThrowsError(
        try Stage1BootObjectBuilder.fillAuroraStage1(
          image: duplicated,
          espUUID: espUUIDLower,
          stage2Path: "m1n1/boot.bin",
          proxyWindowMs: 0
        )
      )

      // Unsupported config version (!= 1) rejected.
      let v2 = makeBlankAuroraRawStage1(version: 2)
      XCTAssertThrowsError(
        try Stage1BootObjectBuilder.fillAuroraStage1(
          image: v2,
          espUUID: espUUIDLower,
          stage2Path: "m1n1/boot.bin",
          proxyWindowMs: 0
        )
      )

      // Uppercase UUID & invalid Stage 2 paths (including trailing newline) rejected.
      XCTAssertThrowsError(
        try Stage1BootObjectBuilder.fillAuroraStage1(
          image: blank, espUUID: espUUIDUpper, stage2Path: "m1n1/boot.bin", proxyWindowMs: 0))
      for badPath in [
        "", "/m1n1/boot.bin", "m1n1/../boot.bin", "m1n1;boot.bin", "m1n1/boot.bin\n",
        String(repeating: "a", count: 192),
      ] {
        XCTAssertThrowsError(
          try Stage1BootObjectBuilder.fillAuroraStage1(
            image: blank, espUUID: espUUIDLower, stage2Path: badPath, proxyWindowMs: 0),
          badPath
        )
      }
    }

    // MARK: - Path 2: Legacy m1n1 Chainload Appends

    func testLegacyM1N1ChainloadAppendsVarsDTBsAndUBoot() throws {
      let base = Data("M1N1_BINARY_##m1n1_ver##v1.4.20\0PADDING".utf8) + Data("STACKBOT".utf8)

      // Exact parity with .28/osinstall.py:189-200 + .28/m1n1.py:3-11
      let plain = try Stage1BootObjectBuilder.buildLegacyM1N1BootObject(
        baseImage: base,
        efiPartitionUUID: espUUIDUpper,
        nextObject: "m1n1/boot.bin",
        requireStackbotTail: true
      )
      let expectedVars = Data(
        "chosen.asahi,efi-system-partition=\(espUUIDLower)\nchainload=\(espUUIDLower);m1n1/boot.bin\n\0\0\0\0"
          .utf8
      )
      XCTAssertEqual(plain, base + expectedVars)
      XCTAssertEqual(
        Stage1BootObjectBuilder.extractLegacyM1N1Variables(from: plain),
        [
          "chosen.asahi,efi-system-partition=\(espUUIDLower)",
          "chainload=\(espUUIDLower);m1n1/boot.bin",
        ]
      )
      XCTAssertEqual(RemovalEvidence.efiPartitions(bootObject: plain), [espUUIDLower])

      // With opt-in extra config vars, DTB (0xD00DFEED), and u-boot.bin appended
      var dtb = Data([0xD0, 0x0D, 0xFE, 0xED])
      dtb.append(Data(repeating: 0x11, count: 60))
      let uBoot = Data("U-BOOT-PAYLOAD".utf8)
      let bundled = try Stage1BootObjectBuilder.buildLegacyM1N1BootObject(
        baseImage: base,
        efiPartitionUUID: espUUIDLower,
        nextObject: "m1n1/boot.bin",
        extraVariables: ["chosen.asahi,iboot-debug=0"],
        dtbs: [dtb],
        uBoot: uBoot,
        requireStackbotTail: true
      )
      XCTAssertEqual(
        Stage1BootObjectBuilder.extractLegacyM1N1Variables(from: bundled),
        [
          "chosen.asahi,efi-system-partition=\(espUUIDLower)",
          "chainload=\(espUUIDLower);m1n1/boot.bin",
          "chosen.asahi,iboot-debug=0",
        ]
      )
      XCTAssertEqual(RemovalEvidence.efiPartitions(bootObject: bundled), [espUUIDLower])
      XCTAssertTrue(bundled.suffix(uBoot.count) == uBoot)

      // Malformed DTB magic rejected
      XCTAssertThrowsError(
        try Stage1BootObjectBuilder.buildLegacyM1N1BootObject(
          baseImage: base,
          efiPartitionUUID: espUUIDLower,
          nextObject: "m1n1/boot.bin",
          dtbs: [Data(repeating: 0x00, count: 64)]
        )
      )
    }

    // MARK: - Path 3: J613 Board-Specific Aurora Raw & Common Raw Selection

    func testJ613AndCommonRawAndPreMachOSelection() throws {
      let fullMembers = [
        "esp/EFI/BOOT/BOOTAA64.EFI",
        "esp/aurora/stage1.bin",
        "esp/aurora/stage1-j613.bin",
        "esp/aurora/stage1-j700.bin",
        "esp/m1n1/boot.bin",
        "esp/m1n1/boot-j700.bin",
      ]

      // J613 on 26.6.2 without common policy -> J613 board-specific Aurora raw
      let j613New = try Stage1BootObjectBuilder.resolveStrategy(
        deviceClass: "j613ap",
        chipID: 0x8122,
        osFirmware: "26.6.2",
        espMembers: fullMembers,
        commonStage1Policy: nil
      )
      XCTAssertEqual(
        j613New,
        .boardAuroraRaw(Stage1BootObjectBuilder.boardStage1Table["j613ap"]!)
      )

      // J613 on 14.8.3 -> legacy m1n1
      let j613Old = try Stage1BootObjectBuilder.resolveStrategy(
        deviceClass: "j613ap",
        chipID: 0x8122,
        osFirmware: "14.8.3",
        espMembers: fullMembers,
        commonStage1Policy: nil
      )
      XCTAssertEqual(j613Old, .legacyM1N1)

      // Common raw policy qualified -> commonAuroraRaw
      let commonPolicy = CommonStage1Policy(qualifiedMachines: ["j314sap": ["14.8.3"]])
      let m1Common = try Stage1BootObjectBuilder.resolveStrategy(
        deviceClass: "j314sap",
        chipID: 0x6000,
        osFirmware: "14.8.3",
        espMembers: fullMembers,
        commonStage1Policy: commonPolicy
      )
      XCTAssertEqual(m1Common, .commonAuroraRaw(Stage1BootObjectBuilder.commonStage1))

      // Pre-Mach-O Neo (no stage1.macho in payload) -> boardAuroraRaw stage1-j700.bin (window 5000 ms)
      let neoRaw = try Stage1BootObjectBuilder.resolveStrategy(
        deviceClass: "j700ap",
        chipID: 0x8140,
        osFirmware: "26.6.2",
        espMembers: fullMembers
      )
      XCTAssertEqual(
        neoRaw,
        .boardAuroraRaw(Stage1BootObjectBuilder.preMachOStage1Table["j700ap"]!)
      )
    }

    // MARK: - Path 4: Confined Mach-O Stage 1 (Delegating to AuraStage1)

    func testConfinedMachOStage1StrategyFillAndRetargetEnforceTextExecContainment() throws {
      let members = [
        "esp/EFI/BOOT/BOOTAA64.EFI",
        "esp/aurora/stage1.macho",
        "esp/aurora/stage1-j700.bin",
        "esp/m1n1/boot.bin",
        "esp/m1n1/boot-j700.bin",
        "esp/m1n1/boot-ctxr.bin",
        "esp/m1n1/boot-ctxr-j713.bin",
      ]

      // M4 J713 selects board-specific boot-ctxr-j713.bin
      let m4Strategy = try Stage1BootObjectBuilder.resolveStrategy(
        deviceClass: "j713ap",
        chipID: 0x8132,
        osFirmware: "26.6.2",
        espMembers: members,
        nativeRecoveryGUI: true
      )
      XCTAssertEqual(
        m4Strategy,
        .confinedMachO(
          ConfinedStage1Selection(
            stage1Member: "esp/aurora/stage1.macho",
            stage2Member: "esp/m1n1/boot-ctxr-j713.bin"
          )
        )
      )
      XCTAssertEqual(m4Strategy.bootMode, .macho)

      // M5 Max (0x6050) selects confined Mach-O with shared boot-ctxr.bin
      let m5Strategy = try Stage1BootObjectBuilder.resolveStrategy(
        deviceClass: "j775cap",
        chipID: 0x6050,
        osFirmware: "26.6.2",
        espMembers: members,
        nativeRecoveryGUI: true
      )
      XCTAssertEqual(
        m5Strategy,
        .confinedMachO(
          ConfinedStage1Selection(
            stage1Member: "esp/aurora/stage1.macho",
            stage2Member: "esp/m1n1/boot-ctxr.bin"
          )
        )
      )

      // Neo (A18 Pro, 0x8140) with Mach-O selects shared boot-ctxr.bin (never falls back to raw!)
      let neoMachO = try Stage1BootObjectBuilder.resolveStrategy(
        deviceClass: "j700ap",
        chipID: 0x8140,
        osFirmware: "26.6.2",
        espMembers: members,
        nativeRecoveryGUI: true
      )
      XCTAssertEqual(
        neoMachO,
        .confinedMachO(
          ConfinedStage1Selection(
            stage1Member: "esp/aurora/stage1.macho",
            stage2Member: "esp/m1n1/boot-ctxr.bin"
          )
        )
      )

      // Neo with Mach-O present but unreadable chipID refuses instead of falling back to raw
      XCTAssertThrowsError(
        try Stage1BootObjectBuilder.resolveStrategy(
          deviceClass: "j700ap",
          chipID: nil,
          osFirmware: "26.6.2",
          espMembers: members
        )
      )

      // Mach-O build, fill, expand verification, and retargeting via AuraStage1
      let rawStage1 = makeBlankAuroraRawStage1()
      let macho = makeMinimalValidMachOStage1(rawStage1: rawStage1)
      try Stage1BootObjectBuilder.validateMachOStage1(image: macho)

      let filled = try Stage1BootObjectBuilder.fillMachOStage1(
        image: macho,
        espUUID: espUUIDLower
      )
      XCTAssertEqual(filled.count, macho.count)
      try MachOBootObject.check(filled)
      let parsed = try Stage1Configuration.read(filled)
      XCTAssertEqual(parsed.espUUID, espUUIDLower)
      XCTAssertEqual(parsed.stage2Path, "m1n1/boot-ctxr.bin")

      // Retarget delegates to Stage1Configuration.retargeted and enforces __TEXT_EXEC containment
      let retargeted = try Stage1BootObjectBuilder.retargetMachOStage1(
        image: filled,
        stage2Path: "m1n1/boot-alt.bin"
      )
      XCTAssertEqual(try Stage1Configuration.read(retargeted).stage2Path, "m1n1/boot-alt.bin")

      // Config block placed outside __TEXT_EXEC (in __PRELINK_INFO) MUST be rejected by BOTH
      // fillMachOStage1 AND retargetMachOStage1!
      let outsideMachO = makeMinimalValidMachOStage1(
        rawStage1: Data(repeating: 0, count: 0x1000),
        putConfigBlockInPrelinkInfo: true
      )
      XCTAssertThrowsError(
        try Stage1BootObjectBuilder.fillMachOStage1(image: outsideMachO, espUUID: espUUIDLower)
      )
      XCTAssertThrowsError(
        try Stage1BootObjectBuilder.retargetMachOStage1(
          image: outsideMachO,
          stage2Path: "m1n1/boot-alt.bin"
        )
      )
    }

    // MARK: - Per-Board ESP Layout (Issue #288 Fix + Stale Case-Varied Sweep)

    func testPerBoardESPLayoutNeverLeavesStage1J700OnM1OrM2AndSweepsCaseVariedStaleFiles() throws {
      let members = [
        "esp/EFI/BOOT/BOOTAA64.EFI",
        "esp/aurora/stage1.bin",
        "esp/aurora/stage1.macho",
        "esp/aurora/stage1-j613.bin",
        "esp/aurora/stage1-j700.bin",
        "esp/m1n1/boot.bin",
        "esp/m1n1/boot-j700.bin",
        "esp/m1n1/boot-ctxr.bin",
        "esp/m1n1/boot-ctxr-j713.bin",
      ]

      // M1 Pro (j314sap) and M2 Max (j414sap) — Issue #288: NEVER stage1-j700.bin or stage1-j613.bin!
      for board in ["j314sap", "j414sap"] {
        let layout = try ESPBoardLayout.plan(
          deviceClass: board,
          osFirmware: "14.8.3",
          members: members,
          strategy: .legacyM1N1
        )
        XCTAssertEqual(
          layout,
          [
            "esp/EFI/BOOT/BOOTAA64.EFI": "EFI/BOOT/BOOTAA64.EFI",
            "esp/m1n1/boot.bin": "m1n1/boot.bin",
          ],
          board
        )
      }

      // J613 on 26.6.2 keeps ONLY stage1-j613.bin (drops stage1-j700.bin!)
      let j613Layout = try ESPBoardLayout.plan(
        deviceClass: "j613ap",
        osFirmware: "26.6.2",
        members: members,
        strategy: .boardAuroraRaw(Stage1BootObjectBuilder.boardStage1Table["j613ap"]!)
      )
      XCTAssertEqual(
        j613Layout,
        [
          "esp/EFI/BOOT/BOOTAA64.EFI": "EFI/BOOT/BOOTAA64.EFI",
          "esp/aurora/stage1-j613.bin": "aurora/stage1-j613.bin",
          "esp/m1n1/boot.bin": "m1n1/boot.bin",
        ]
      )

      // Confined Mach-O (Neo/M4/M5) drops ALL raw stage1-*.bin and maps confined Stage 2 cleanly
      let neoMachOLayout = try ESPBoardLayout.plan(
        deviceClass: "j700ap",
        osFirmware: "26.6.2",
        members: members,
        strategy: .confinedMachO(
          ConfinedStage1Selection(
            stage1Member: "esp/aurora/stage1.macho",
            stage2Member: "esp/m1n1/boot-ctxr.bin"
          )
        )
      )
      XCTAssertEqual(
        neoMachOLayout,
        [
          "esp/EFI/BOOT/BOOTAA64.EFI": "EFI/BOOT/BOOTAA64.EFI",
          "esp/m1n1/boot.bin": "m1n1/boot.bin",
          "esp/m1n1/boot-ctxr.bin": "m1n1/boot-ctxr.bin",
        ]
      )

      // Pre-Mach-O Neo (no stage1.macho) maps boot-j700.bin -> m1n1/boot.bin and keeps stage1-j700.bin
      let preMachOMembers = members.filter { $0 != "esp/aurora/stage1.macho" }
      let neoRawLayout = try ESPBoardLayout.plan(
        deviceClass: "j700ap",
        osFirmware: "26.6.2",
        members: preMachOMembers,
        strategy: .boardAuroraRaw(Stage1BootObjectBuilder.preMachOStage1Table["j700ap"]!)
      )
      XCTAssertEqual(
        neoRawLayout,
        [
          "esp/EFI/BOOT/BOOTAA64.EFI": "EFI/BOOT/BOOTAA64.EFI",
          "esp/aurora/stage1-j700.bin": "aurora/stage1-j700.bin",
          "esp/m1n1/boot-j700.bin": "m1n1/boot.bin",
        ]
      )

      // Verify on-disk ESP application removes stage1-j700.bin, sweeps pre-existing foreign
      // case-varied stale files not even in allPayloadMembers, prunes empty aurora/, and strips AppleDouble.
      let espRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("esp-layout-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: espRoot, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: espRoot) }
      for member in members {
        let rel = String(member.dropFirst(4))
        let file = espRoot.appendingPathComponent(rel)
        try FileManager.default.createDirectory(
          at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(member.utf8).write(to: file)
      }
      // Seed stale foreign board payloads outside allPayloadMembers (simulating reuse/upgrade)
      let staleAurora = espRoot.appendingPathComponent("aurora/STAGE1-J999.BIN")
      let staleBoot = espRoot.appendingPathComponent("m1n1/BOOT-CTXR-J999.BIN")
      try Data("stale".utf8).write(to: staleAurora)
      try Data("stale".utf8).write(to: staleBoot)
      // Seed genuine AppleDouble sidecar beside m1n1/boot.bin
      let sidecar = espRoot.appendingPathComponent("m1n1/._boot.bin")
      try Data([0x00, 0x05, 0x16, 0x07, 0x00, 0x02]).write(to: sidecar)

      let m1Layout = try ESPBoardLayout.plan(
        deviceClass: "j314sap",
        osFirmware: "14.8.3",
        members: members,
        strategy: .legacyM1N1
      )
      try ESPBoardLayout.apply(layout: m1Layout, allPayloadMembers: members, to: espRoot)

      XCTAssertFalse(
        FileManager.default.fileExists(
          atPath: espRoot.appendingPathComponent("aurora/stage1-j700.bin").path))
      XCTAssertFalse(FileManager.default.fileExists(atPath: staleAurora.path))
      XCTAssertFalse(FileManager.default.fileExists(atPath: staleBoot.path))
      XCTAssertFalse(
        FileManager.default.fileExists(atPath: espRoot.appendingPathComponent("aurora").path))
      XCTAssertFalse(FileManager.default.fileExists(atPath: sidecar.path))
      XCTAssertEqual(
        try Data(contentsOf: espRoot.appendingPathComponent("m1n1/boot.bin")),
        Data("esp/m1n1/boot.bin".utf8)
      )
    }

    // MARK: - In-Session install.conf (Bound Extent, Durable Replay Guard, Authorized Retry Path)

    func testInSessionInstallConfEnforcesTargetBindingDurableReplayAndRetryAuthorization() throws {
      let tempRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("esp-in-session-\(UUID().uuidString)", isDirectory: true)
      let espRoot = tempRoot.appendingPathComponent("ESP", isDirectory: true)
      try FileManager.default.createDirectory(at: espRoot, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempRoot) }

      let targetBinding = InSessionInstallConfTargetBinding(
        storeIdentifier: "disk0",
        offsetBytes: 100_000_000_000,
        lengthBytes: 100_000_000_000
      )
      let storeFile = tempRoot.appendingPathComponent("consumed.json")
      let durableStore = DurableInstallConfConsumptionStore(fileURL: storeFile)
      let matchingPartitions: @Sendable (String) throws -> [InstallConfESPPartition] = { _ in
        [
          InstallConfESPPartition(
            identifier: "disk0s5",
            storeIdentifier: "disk0",
            type: "EFI",
            name: "EFI - OMARC",
            offsetBytes: 102_500_000_000,
            lengthBytes: 524_288_000
          )
        ]
      }
      let openESP: @Sendable (String, URL) throws -> Int32 = { identifier, url in
        XCTAssertEqual(identifier, "disk0s5")
        let fd = Darwin.open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw InstallConfESPError.mountFailed }
        return fd
      }

      let syncCounter = SyncCounter()
      let writer = InSessionInstallConfWriter(
        approvedTarget: targetBinding,
        partitionsProvider: matchingPartitions,
        consumptionStore: durableStore,
        openMount: openESP,
        synchronizeDirectory: { _ in syncCounter.increment() }
      )
      let stager = BootAndRecoveryStager(installConfWriter: writer)
      let conf = try InstallConf(encrypt: false, lane: "edge")

      // 1. Non-enterRecovery next action refused
      XCTAssertThrowsError(
        try stager.stageInstallConf(
          conf,
          storeIdentifier: targetBinding.storeIdentifier,
          offsetBytes: targetBinding.offsetBytes,
          lengthBytes: targetBinding.lengthBytes,
          mountedAt: espRoot,
          operation: .install,
          nextAction: .verifyInstalledSystem
        )
      ) {
        XCTAssertEqual(
          $0 as? BootAndRecoveryStagingError,
          .installConfFailed(.notEligibleForOperation)
        )
      }

      // 2. Target extent mismatch refused fail-closed!
      XCTAssertThrowsError(
        try stager.stageInstallConf(
          conf,
          storeIdentifier: "disk0",
          offsetBytes: targetBinding.offsetBytes + 4096,
          lengthBytes: targetBinding.lengthBytes,
          mountedAt: espRoot
        )
      ) {
        XCTAssertEqual($0 as? BootAndRecoveryStagingError, .installConfFailed(.targetMismatch))
      }

      // 3. First valid write succeeds on mounted ESP
      let outcome = try stager.stageInstallConf(
        conf,
        storeIdentifier: targetBinding.storeIdentifier,
        offsetBytes: targetBinding.offsetBytes,
        lengthBytes: targetBinding.lengthBytes,
        mountedAt: espRoot,
        operation: .install,
        nextAction: .enterRecovery
      )
      XCTAssertEqual(outcome, .recorded)
      XCTAssertEqual(
        try Data(contentsOf: espRoot.appendingPathComponent("omarchy/install.conf")),
        conf.serializedData
      )
      XCTAssertGreaterThanOrEqual(syncCounter.count, 2)

      // 4. Replay in a BRAND-NEW writer instance backed by the SAME DurableInstallConfConsumptionStore
      //    is rejected fail-closed (survives helper restart!).
      let restartedWriter = InSessionInstallConfWriter(
        approvedTarget: targetBinding,
        partitionsProvider: matchingPartitions,
        consumptionStore: DurableInstallConfConsumptionStore(fileURL: storeFile),
        openMount: openESP
      )
      XCTAssertThrowsError(
        try restartedWriter.write(
          try InstallConf(encrypt: true, lane: "stable"),
          storeIdentifier: targetBinding.storeIdentifier,
          offsetBytes: targetBinding.offsetBytes,
          lengthBytes: targetBinding.lengthBytes,
          mountedAt: espRoot
        )
      ) {
        XCTAssertEqual($0 as? InSessionInstallConfError, .replayRejected)
      }

      // 5. .retryRecoveryAuthorization without explicit authorization token MUST fail closed!
      XCTAssertThrowsError(
        try restartedWriter.write(
          try InstallConf(encrypt: true, lane: "rc"),
          storeIdentifier: targetBinding.storeIdentifier,
          offsetBytes: targetBinding.offsetBytes,
          lengthBytes: targetBinding.lengthBytes,
          mountedAt: espRoot,
          operation: .retryRecoveryAuthorization,
          nextAction: .enterRecovery
        )
      ) {
        XCTAssertEqual($0 as? InSessionInstallConfError, .retryAuthorizationRequired)
      }

      // 6. Explicit InSessionInstallConfRetryAuthorization allows ONE authorized retry;
      //    readback mismatch returns .unconfirmed(encrypt:) via BOTH write() and record()
      //    (NEVER .notRecorded once ESP write landed!) AND blocks reuse of that token!
      let retryAuth = InSessionInstallConfRetryAuthorization(binding: targetBinding)
      let unconfirmedWriter = InSessionInstallConfWriter(
        approvedTarget: targetBinding,
        partitionsProvider: matchingPartitions,
        consumptionStore: DurableInstallConfConsumptionStore(fileURL: storeFile),
        openMount: openESP,
        contentsOf: { _ in Data("corrupted".utf8) }
      )
      let retryOutcome = unconfirmedWriter.record(
        try InstallConf(encrypt: true, lane: "rc"),
        storeIdentifier: targetBinding.storeIdentifier,
        offsetBytes: targetBinding.offsetBytes,
        lengthBytes: targetBinding.lengthBytes,
        mountedAt: espRoot,
        operation: .retryRecoveryAuthorization,
        nextAction: .enterRecovery,
        retryAuthorization: retryAuth
      )
      XCTAssertEqual(retryOutcome, .unconfirmed(encrypt: true))
      XCTAssertThrowsError(
        try unconfirmedWriter.write(
          conf,
          storeIdentifier: targetBinding.storeIdentifier,
          offsetBytes: targetBinding.offsetBytes,
          lengthBytes: targetBinding.lengthBytes,
          mountedAt: espRoot,
          operation: .retryRecoveryAuthorization,
          nextAction: .enterRecovery,
          retryAuthorization: retryAuth
        )
      ) {
        XCTAssertEqual($0 as? InSessionInstallConfError, .replayRejected)
      }

      // 7. Concurrent racing writers sharing DurableInstallConfConsumptionStore serialize via
      //    omarchy_installer_flock: EXACTLY ONE succeeds, ALL others fail with .replayRejected!
      let raceStoreFile = tempRoot.appendingPathComponent("race-consumed.json")
      let raceTracker = RaceOutcomeTracker()
      DispatchQueue.concurrentPerform(iterations: 8) { _ in
        let racingWriter = InSessionInstallConfWriter(
          approvedTarget: targetBinding,
          partitionsProvider: matchingPartitions,
          consumptionStore: DurableInstallConfConsumptionStore(fileURL: raceStoreFile),
          openMount: openESP
        )
        do {
          let outcome = try racingWriter.write(
            conf,
            storeIdentifier: targetBinding.storeIdentifier,
            offsetBytes: targetBinding.offsetBytes,
            lengthBytes: targetBinding.lengthBytes,
            mountedAt: espRoot
          )
          if outcome == .recorded {
            raceTracker.recordSuccess()
          }
        } catch InSessionInstallConfError.replayRejected {
          raceTracker.recordReplayRejected()
        } catch {
          raceTracker.recordOtherError(String(describing: error))
        }
      }
      let raceSummary = raceTracker.snapshot()
      XCTAssertEqual(raceSummary.recorded, 1)
      XCTAssertEqual(raceSummary.replayRejected, 7)
      XCTAssertTrue(
        raceSummary.otherErrors.isEmpty, "Unexpected race errors: \(raceSummary.otherErrors)")

      // 8. Symlink omarchy directory must be refused without touching sentinel outside ESP or consuming.
      let linkESP = tempRoot.appendingPathComponent("LinkESP", isDirectory: true)
      let outside = tempRoot.appendingPathComponent("Outside", isDirectory: true)
      try FileManager.default.createDirectory(at: linkESP, withIntermediateDirectories: true)
      try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: true)
      let sentinel = outside.appendingPathComponent("install.conf")
      try Data("untouched".utf8).write(to: sentinel)
      try FileManager.default.createSymbolicLink(
        at: linkESP.appendingPathComponent("omarchy"),
        withDestinationURL: outside
      )
      let freshStore = InMemoryInstallConfConsumptionStore()
      let linkWriter = InSessionInstallConfWriter(
        approvedTarget: targetBinding,
        partitionsProvider: matchingPartitions,
        consumptionStore: freshStore,
        openMount: openESP
      )
      XCTAssertThrowsError(
        try linkWriter.write(
          conf,
          storeIdentifier: targetBinding.storeIdentifier,
          offsetBytes: targetBinding.offsetBytes,
          lengthBytes: targetBinding.lengthBytes,
          mountedAt: linkESP
        )
      ) {
        XCTAssertEqual($0 as? InSessionInstallConfError, .espError(.writeFailed))
      }
      XCTAssertEqual(try Data(contentsOf: sentinel), Data("untouched".utf8))
      XCTAssertFalse(try freshStore.isConsumed(key: targetBinding.canonicalKey))
    }

    func testDefaultInSessionInstallConfWritersShareReplayStoreAcrossInstances() throws {
      let tempRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("omarchy-default-store-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempRoot) }

      let espDir = tempRoot.appendingPathComponent("ESP", isDirectory: true)
      try FileManager.default.createDirectory(at: espDir, withIntermediateDirectories: true)

      let uniqueStoreID = "disk\(UInt32.random(in: 100...99_999))"
      let targetBinding = InSessionInstallConfTargetBinding(
        storeIdentifier: uniqueStoreID,
        offsetBytes: 100_000_000_000,
        lengthBytes: 100_000_000_000
      )
      let espPartition = InstallConfESPPartition(
        identifier: "\(uniqueStoreID)s5",
        storeIdentifier: uniqueStoreID,
        type: "EFI",
        name: "EFI - OMARC",
        offsetBytes: 102_500_000_000,
        lengthBytes: 524_288_000
      )
      let openESP: @Sendable (String, URL) throws -> Int32 = { _, url in
        let fd = Darwin.open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw InstallConfESPError.mountFailed }
        return fd
      }

      // Neither writer injects a consumptionStore; both must share the default store.
      let writerOne = InSessionInstallConfWriter(
        approvedTarget: targetBinding,
        partitionsProvider: { _ in [espPartition] },
        openMount: openESP
      )
      let writerTwo = InSessionInstallConfWriter(
        approvedTarget: targetBinding,
        partitionsProvider: { _ in [espPartition] },
        openMount: openESP
      )
      let conf = try InstallConf(encrypt: true, lane: "edge")
      let first = try writerOne.write(
        conf,
        storeIdentifier: targetBinding.storeIdentifier,
        offsetBytes: targetBinding.offsetBytes,
        lengthBytes: targetBinding.lengthBytes,
        mountedAt: espDir
      )
      XCTAssertEqual(first, .recorded)

      XCTAssertThrowsError(
        try writerTwo.write(
          try InstallConf(encrypt: false, lane: "edge"),
          storeIdentifier: targetBinding.storeIdentifier,
          offsetBytes: targetBinding.offsetBytes,
          lengthBytes: targetBinding.lengthBytes,
          mountedAt: espDir
        )
      ) {
        XCTAssertEqual($0 as? InSessionInstallConfError, .replayRejected)
      }
      let onDisk = try Data(contentsOf: espDir.appendingPathComponent("omarchy/install.conf"))
      XCTAssertEqual(onDisk, conf.serializedData)
    }

    func testQuarantinedSourceRecoveryTemplateIsAcceptedAndStagedCleanly() throws {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("omarchy-quarantine-tpl-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let system = root.appendingPathComponent("System", isDirectory: true)
      let esp = root.appendingPathComponent("ESP", isDirectory: true)
      let template = root.appendingPathComponent(
        "Template/\(InstallerProductIdentity.recoveryAppBundleName)", isDirectory: true)
      try createMinimalRecoveryTemplate(at: template)
      try createStubAndESPFixtures(system: system, esp: esp)

      // Simulate Safari attaching com.apple.quarantine on an unpacked download ZIP.
      let quarantineValue = Array("0083;67000000;Safari;".utf8)
      XCTAssertEqual(
        setxattr(
          template.path, "com.apple.quarantine", quarantineValue, quarantineValue.count, 0,
          XATTR_NOFOLLOW),
        0
      )
      let execURL = template.appendingPathComponent("Contents/MacOS/OmarchyRecovery")
      XCTAssertEqual(
        setxattr(
          execURL.path, "com.apple.quarantine", quarantineValue, quarantineValue.count, 0,
          XATTR_NOFOLLOW),
        0
      )

      // Strict default audit (used on staged copies) STILL rejects com.apple.quarantine.
      XCTAssertThrowsError(try RecoveryBundleInventory.computeAudit(for: template))

      // Source template archival accepts the signed quarantined template cleanly.
      let archived = try NativeRecoveryTemplate.archiveData(from: template)
      XCTAssertFalse(archived.isEmpty)

      // Fresh Recovery staging accepts the quarantined source template and produces
      // a clean staged copy passing strict default WalkOptions (no quarantine xattr).
      let target = RecoveryAccountTarget(
        volumeName: "Omarchy",
        systemUUID: "11111111-1111-4111-8111-111111111111",
        dataUUID: "22222222-2222-4222-8222-222222222222",
        groupUUID: "33333333-3333-4333-8333-333333333333",
        prebootUUID: "44444444-4444-4444-8444-444444444444"
      )
      let verifier = makeMockLiveRecoveryVerifier(
        deviceIdentifier: "apple,j314s",
        chipID: 0x6000,
        target: target,
        espUUID: espUUIDUpper,
        system: system,
        esp: esp
      )
      let stager = BootAndRecoveryStager(
        signatureVerifier: AlwaysPassBundleVerifier(),
        targetVerifier: verifier
      )
      _ = try stager.stageFreshRecovery(
        FreshRecoveryStagingRequest(
          target: target,
          espUUID: espUUIDUpper,
          deviceIdentifier: "apple,j314s",
          bootMode: .raw,
          systemVolumeURL: system,
          espMountURL: esp,
          bootObjectURL: system.appendingPathComponent("boot.bin"),
          templateAppURL: template,
          signingRequirement: validPinnedRequirement,
          bootstrap: validBootstrap,
          walkOptions: .init(requiredOwner: geteuid())
        )
      )
      let stagedApp = system.appendingPathComponent(
        InstallerProductIdentity.recoveryAppBundleName, isDirectory: true)
      _ = try RecoveryBundleInventory.computeAudit(
        for: stagedApp,
        options: .init(requiredOwner: geteuid())
      )
    }

    func testStageFreshRecoveryRejectsTemplateMissingRequestedBootMode() throws {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("omarchy-unsupported-mode-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let system = root.appendingPathComponent("System", isDirectory: true)
      let esp = root.appendingPathComponent("ESP", isDirectory: true)
      let template = root.appendingPathComponent(
        "Template/\(InstallerProductIdentity.recoveryAppBundleName)", isDirectory: true)
      // Legacy template omits OmarchyRecoveryBootModes -> defaults to [.raw, .macho] (no .standard).
      try createMinimalRecoveryTemplate(at: template)
      try createStubAndESPFixtures(system: system, esp: esp)

      let target = RecoveryAccountTarget(
        volumeName: "Omarchy",
        systemUUID: "11111111-1111-4111-8111-111111111111",
        dataUUID: "22222222-2222-4222-8222-222222222222",
        groupUUID: "33333333-3333-4333-8333-333333333333",
        prebootUUID: "44444444-4444-4444-8444-444444444444"
      )
      let verifier = makeMockLiveRecoveryVerifier(
        deviceIdentifier: "apple,j314s",
        chipID: 0x6000,
        target: target,
        espUUID: espUUIDUpper,
        system: system,
        esp: esp
      )
      let stager = BootAndRecoveryStager(
        signatureVerifier: AlwaysPassBundleVerifier(),
        targetVerifier: verifier
      )
      XCTAssertThrowsError(
        try stager.stageFreshRecovery(
          FreshRecoveryStagingRequest(
            target: target,
            espUUID: espUUIDUpper,
            deviceIdentifier: "apple,j314s",
            bootMode: .standard,
            systemVolumeURL: system,
            espMountURL: esp,
            bootObjectURL: system.appendingPathComponent("boot.bin"),
            templateAppURL: template,
            signingRequirement: validPinnedRequirement,
            bootstrap: validBootstrap,
            walkOptions: .init(requiredOwner: geteuid())
          )
        )
      ) { error in
        guard case BootAndRecoveryStagingError.recoveryStagingFailed(let detail) = error else {
          return XCTFail("expected recoveryStagingFailed, got \(error)")
        }
        XCTAssertTrue(detail.contains("macho-standard"), "unexpected detail: \(detail)")
      }
    }

    // MARK: - Single-Pass Fresh Recovery Staging (B6 + B7 Hardening)

    func testFreshRecoveryStagingEnforcesSigningLiveHostVerificationCeilingAndNonDestructiveResume()
      throws
    {
      let target = RecoveryAccountTarget(
        volumeName: "Omarchy",
        systemUUID: "11111111-1111-4111-8111-111111111111",
        dataUUID: "22222222-2222-4222-8222-222222222222",
        groupUUID: "33333333-3333-4333-8333-333333333333",
        prebootUUID: "44444444-4444-4444-8444-444444444444"
      )

      // 1. Compiled capability ceiling & live host/diskutil verification (M1 Pro vs Neo)
      for (deviceID, chipID, expectedCustomArgs) in [
        ("apple,j314s", UInt32(0x6000), false),
        ("apple,j700", UInt32(0x8140), true),
      ] {
        let root = FileManager.default.temporaryDirectory
          .appendingPathComponent("fresh-stage-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let system = root.appendingPathComponent("SystemStub", isDirectory: true)
        let esp = root.appendingPathComponent("ESP", isDirectory: true)
        let template = root.appendingPathComponent(
          "Template/\(InstallerProductIdentity.recoveryAppBundleName)", isDirectory: true)
        try createMinimalRecoveryTemplate(at: template)
        try createStubAndESPFixtures(system: system, esp: esp)

        let liveVerifier = makeMockLiveRecoveryVerifier(
          deviceIdentifier: deviceID,
          chipID: chipID,
          target: target,
          espUUID: espUUIDUpper,
          system: system,
          esp: esp
        )
        let stager = BootAndRecoveryStager(
          signatureVerifier: AlwaysPassBundleVerifier(),
          targetVerifier: liveVerifier
        )

        // Live default walkOptions enforces root owner (0); unprivileged tests pass geteuid().
        let defaultReq = FreshRecoveryStagingRequest(
          target: target,
          espUUID: espUUIDUpper,
          deviceIdentifier: deviceID,
          bootMode: .raw,
          systemVolumeURL: system,
          espMountURL: esp,
          bootObjectURL: system.appendingPathComponent("boot.bin"),
          templateAppURL: template,
          signingRequirement: validPinnedRequirement
        )
        XCTAssertEqual(defaultReq.walkOptions.requiredOwner, 0)
        let testWalkOptions = RecoveryBundleInventory.WalkOptions(requiredOwner: geteuid())

        // Weak / arbitrary signing requirement ("always") AND a syntactically valid CDHash
        // that disagrees with the helper's RecoveryTemplateIdentity MUST BOTH be rejected!
        for badReq in [
          "always",
          #"cdhash H"ffffffffffffffffffffffffffffffffffffffff""#,
        ] {
          XCTAssertThrowsError(
            try stager.stageFreshRecovery(
              FreshRecoveryStagingRequest(
                target: target,
                espUUID: espUUIDUpper,
                deviceIdentifier: deviceID,
                bootMode: .raw,
                systemVolumeURL: system,
                espMountURL: esp,
                bootObjectURL: system.appendingPathComponent("boot.bin"),
                templateAppURL: template,
                signingRequirement: badReq,
                walkOptions: testWalkOptions
              )
            ),
            badReq
          ) {
            XCTAssertEqual(
              $0 as? BootAndRecoveryStagingError,
              .invalidSigningRequirement(badReq)
            )
          }
        }

        // Valid helper-derived pinned CDHash requirement + verified non-nil bootstrap succeeds
        let result = try stager.stageFreshRecovery(
          FreshRecoveryStagingRequest(
            target: target,
            espUUID: espUUIDUpper,
            deviceIdentifier: deviceID,
            bootMode: .raw,
            systemVolumeURL: system,
            espMountURL: esp,
            bootObjectURL: system.appendingPathComponent("boot.bin"),
            templateAppURL: template,
            signingRequirement: validPinnedRequirement,
            bootstrap: validBootstrap,
            walkOptions: testWalkOptions
          )
        )
        XCTAssertEqual(result.configuration.allowCustomBootArguments, expectedCustomArgs, deviceID)
        XCTAssertEqual(result.configuration.bootstrap, validBootstrap)
        XCTAssertFalse(
          FileManager.default.fileExists(
            atPath: system.appendingPathComponent(".omarchy-recovery-publication.json").path
          )
        )
        XCTAssertTrue(
          FileManager.default.fileExists(
            atPath: system.appendingPathComponent(
              "\(InstallerProductIdentity.recoveryAppBundleName)/Contents/MacOS/OmarchyRecovery"
            ).path
          )
        )
        XCTAssertTrue(
          FileManager.default.fileExists(atPath: system.appendingPathComponent("setup").path)
        )

        // Re-running identical fresh staging on already-staged volume verifies & succeeds
        // non-destructively!
        let rerun = try stager.stageFreshRecovery(
          FreshRecoveryStagingRequest(
            target: target,
            espUUID: espUUIDUpper,
            deviceIdentifier: deviceID,
            bootMode: .raw,
            systemVolumeURL: system,
            espMountURL: esp,
            bootObjectURL: system.appendingPathComponent("boot.bin"),
            templateAppURL: template,
            signingRequirement: validPinnedRequirement,
            bootstrap: validBootstrap,
            walkOptions: testWalkOptions
          )
        )
        XCTAssertEqual(rerun, result)
      }

      // 2. Host device mismatch and M1 Mach-O boot-mode mismatch fail closed inside HelperLiveRecoveryStagingVerifier!
      let mismatchRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("fresh-mismatch-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: mismatchRoot, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: mismatchRoot) }
      let mSystem = mismatchRoot.appendingPathComponent("SystemStub", isDirectory: true)
      let mESP = mismatchRoot.appendingPathComponent("ESP", isDirectory: true)
      let mTemplate = mismatchRoot.appendingPathComponent(
        "Template/\(InstallerProductIdentity.recoveryAppBundleName)", isDirectory: true)
      try createMinimalRecoveryTemplate(at: mTemplate)
      try createStubAndESPFixtures(system: mSystem, esp: mESP)

      let m1Verifier = makeMockLiveRecoveryVerifier(
        deviceIdentifier: "apple,j314s",
        chipID: 0x6000,
        target: target,
        espUUID: espUUIDUpper,
        system: mSystem,
        esp: mESP
      )
      let m1Stager = BootAndRecoveryStager(
        signatureVerifier: AlwaysPassBundleVerifier(),
        targetVerifier: m1Verifier
      )
      // Claiming apple,j700 on an M1 Pro host fails closed!
      XCTAssertThrowsError(
        try m1Stager.stageFreshRecovery(
          FreshRecoveryStagingRequest(
            target: target,
            espUUID: espUUIDUpper,
            deviceIdentifier: "apple,j700",
            bootMode: .raw,
            systemVolumeURL: mSystem,
            espMountURL: mESP,
            bootObjectURL: mSystem.appendingPathComponent("boot.bin"),
            templateAppURL: mTemplate,
            signingRequirement: validPinnedRequirement
          )
        )
      )
      // Requesting Mach-O boot mode on non-execute-window M1 Pro fails closed!
      XCTAssertThrowsError(
        try m1Stager.stageFreshRecovery(
          FreshRecoveryStagingRequest(
            target: target,
            espUUID: espUUIDUpper,
            deviceIdentifier: "apple,j314s",
            bootMode: .macho,
            systemVolumeURL: mSystem,
            espMountURL: mESP,
            bootObjectURL: mSystem.appendingPathComponent("boot.bin"),
            templateAppURL: mTemplate,
            signingRequirement: validPinnedRequirement,
            walkOptions: .init(requiredOwner: geteuid())
          )
        )
      )

      // Preboot UUID in a DIFFERENT APFS container (or missing Preboot role) fails closed!
      let foreignPrebootVerifier = makeMockLiveRecoveryVerifier(
        deviceIdentifier: "apple,j314s",
        chipID: 0x6000,
        target: target,
        espUUID: espUUIDUpper,
        system: mSystem,
        esp: mESP,
        putPrebootInDifferentContainer: true
      )
      XCTAssertThrowsError(
        try BootAndRecoveryStager(
          signatureVerifier: AlwaysPassBundleVerifier(),
          targetVerifier: foreignPrebootVerifier
        ).stageFreshRecovery(
          FreshRecoveryStagingRequest(
            target: target,
            espUUID: espUUIDUpper,
            deviceIdentifier: "apple,j314s",
            bootMode: .raw,
            systemVolumeURL: mSystem,
            espMountURL: mESP,
            bootObjectURL: mSystem.appendingPathComponent("boot.bin"),
            templateAppURL: mTemplate,
            signingRequirement: validPinnedRequirement,
            walkOptions: .init(requiredOwner: geteuid())
          )
        )
      )

      // Caller-supplied bootstrap disagreeing with live verified source owner fails closed!
      let forgedBootstrap = RecoverySourceBootstrap(
        sourceSystemUUID: "88888888-8888-4888-8888-888888888888",
        sourceGroupUUID: "99999999-9999-4999-8999-999999999999",
        ownerUUIDs: ["AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"]
      )
      XCTAssertThrowsError(
        try m1Stager.stageFreshRecovery(
          FreshRecoveryStagingRequest(
            target: target,
            espUUID: espUUIDUpper,
            deviceIdentifier: "apple,j314s",
            bootMode: .raw,
            systemVolumeURL: mSystem,
            espMountURL: mESP,
            bootObjectURL: mSystem.appendingPathComponent("boot.bin"),
            templateAppURL: mTemplate,
            signingRequirement: validPinnedRequirement,
            bootstrap: forgedBootstrap,
            walkOptions: .init(requiredOwner: geteuid())
          )
        )
      )

      // Missing / nil live source-owner bootstrap (e.g. unset OMARCHY_MACHINE_OWNER) MUST fail
      // closed and NEVER publish "bootstrap": null!
      let nilBootstrapVerifier = makeMockLiveRecoveryVerifier(
        deviceIdentifier: "apple,j314s",
        chipID: 0x6000,
        target: target,
        espUUID: espUUIDUpper,
        system: mSystem,
        esp: mESP,
        derivedBootstrap: .some(nil)
      )
      XCTAssertThrowsError(
        try BootAndRecoveryStager(
          signatureVerifier: AlwaysPassBundleVerifier(),
          targetVerifier: nilBootstrapVerifier
        ).stageFreshRecovery(
          FreshRecoveryStagingRequest(
            target: target,
            espUUID: espUUIDUpper,
            deviceIdentifier: "apple,j314s",
            bootMode: .raw,
            systemVolumeURL: mSystem,
            espMountURL: mESP,
            bootObjectURL: mSystem.appendingPathComponent("boot.bin"),
            templateAppURL: mTemplate,
            signingRequirement: validPinnedRequirement,
            bootstrap: nil,
            walkOptions: .init(requiredOwner: geteuid())
          )
        )
      ) { error in
        guard case .liveTargetVerificationFailed = error as? BootAndRecoveryStagingError else {
          return XCTFail("Expected liveTargetVerificationFailed on nil bootstrap, got \(error)")
        }
      }

      // 3. Interrupted publication journal from a DIFFERENT identity (using exact omarchy_recovery.py
      //    schema) fails closed AND NEVER deletes the pre-existing staged recovery app!
      let conflictRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("fresh-conflict-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: conflictRoot, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: conflictRoot) }
      let cSystem = conflictRoot.appendingPathComponent("SystemStub", isDirectory: true)
      let cESP = conflictRoot.appendingPathComponent("ESP", isDirectory: true)
      let cTemplate = conflictRoot.appendingPathComponent(
        "Template/\(InstallerProductIdentity.recoveryAppBundleName)", isDirectory: true)
      try createMinimalRecoveryTemplate(at: cTemplate)
      try createStubAndESPFixtures(system: cSystem, esp: cESP)
      let existingApp = cSystem.appendingPathComponent(
        InstallerProductIdentity.recoveryAppBundleName, isDirectory: true)
      try createMinimalRecoveryTemplate(at: existingApp, executablePayload: "existing-untouched")

      let foreignJournal: [String: Any] = [
        "identity": [
          "configuration": ["schema": 2, "volumeName": "DifferentOS"],
          "files": ["manifest.json": ["bytes": 1, "sha256": String(repeating: "0", count: 64)]],
          "template": ["schema": 1, "buildMode": "recovery", "files": [:]],
        ],
        "launcher": "",
        "marker": "",
        "markerMode": 0o644,
      ]
      let journalURL = cSystem.appendingPathComponent(".omarchy-recovery-publication.json")
      try AtomicProtectedFileWriter.write(
        try JSONSerialization.data(withJSONObject: foreignJournal),
        to: journalURL,
        mode: 0o600
      )

      let cStager = BootAndRecoveryStager(
        signatureVerifier: AlwaysPassBundleVerifier(),
        targetVerifier: makeMockLiveRecoveryVerifier(
          deviceIdentifier: "apple,j314s",
          chipID: 0x6000,
          target: target,
          espUUID: espUUIDUpper,
          system: cSystem,
          esp: cESP
        )
      )
      XCTAssertThrowsError(
        try cStager.stageFreshRecovery(
          FreshRecoveryStagingRequest(
            target: target,
            espUUID: espUUIDUpper,
            deviceIdentifier: "apple,j314s",
            bootMode: .raw,
            systemVolumeURL: cSystem,
            espMountURL: cESP,
            bootObjectURL: cSystem.appendingPathComponent("boot.bin"),
            templateAppURL: cTemplate,
            signingRequirement: validPinnedRequirement,
            walkOptions: .init(requiredOwner: geteuid())
          )
        )
      )
      // Pre-existing staged recovery app MUST remain completely untouched!
      XCTAssertEqual(
        try Data(contentsOf: existingApp.appendingPathComponent("Contents/MacOS/OmarchyRecovery")),
        Data("existing-untouched".utf8)
      )

      // 4. Removing the foreign journal still refuses to overwrite a mismatched pre-existing app!
      try FileManager.default.removeItem(at: journalURL)
      XCTAssertThrowsError(
        try cStager.stageFreshRecovery(
          FreshRecoveryStagingRequest(
            target: target,
            espUUID: espUUIDUpper,
            deviceIdentifier: "apple,j314s",
            bootMode: .raw,
            systemVolumeURL: cSystem,
            espMountURL: cESP,
            bootObjectURL: cSystem.appendingPathComponent("boot.bin"),
            templateAppURL: cTemplate,
            signingRequirement: validPinnedRequirement,
            walkOptions: .init(requiredOwner: geteuid())
          )
        )
      )
      XCTAssertEqual(
        try Data(contentsOf: existingApp.appendingPathComponent("Contents/MacOS/OmarchyRecovery")),
        Data("existing-untouched".utf8)
      )
    }

    func testFreshRecoveryResumesPythonGeneratedPublicationJournalAndInstallData() throws {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("fresh-python-resume-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let system = root.appendingPathComponent("SystemStub", isDirectory: true)
      let esp = root.appendingPathComponent("ESP", isDirectory: true)
      let template = root.appendingPathComponent(
        "Template/\(InstallerProductIdentity.recoveryAppBundleName)", isDirectory: true)
      try createMinimalRecoveryTemplate(at: template)
      try createStubAndESPFixtures(system: system, esp: esp)

      let target = RecoveryAccountTarget(
        volumeName: "Omarchy",
        systemUUID: "11111111-1111-4111-8111-111111111111",
        dataUUID: "22222222-2222-4222-8222-222222222222",
        groupUUID: "33333333-3333-4333-8333-333333333333",
        prebootUUID: "44444444-4444-4444-8444-444444444444"
      )

      // Invoke REAL Python (Engine/overlay/src/omarchy_recovery.py) to generate:
      // 1. Aurora/Recovery/InstallData/install-config.json & AuraPayloads/manifest.json
      //    using Python's json.dumps(..., sort_keys=True, indent=2)
      // 2. .omarchy-recovery-publication.json using Python's exact identity hash
      //    digest(json.dumps(app_inventory(template), sort_keys=True).encode())
      // Simulating a crash after Python moved InstallData but before moving the recovery app!
      let overlaySrc = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("Engine/overlay/src")
      let pyScript = """
        import base64, hashlib, json, os, sys
        from pathlib import Path
        sys.path.insert(0, sys.argv[1])
        import omarchy_recovery as rec

        system = Path(sys.argv[2])
        esp = Path(sys.argv[3])
        template = Path(sys.argv[4])

        config = {
            "schema": 2,
            "volumeName": "Omarchy",
            "systemUUID": "11111111-1111-4111-8111-111111111111",
            "groupUUID": "33333333-3333-4333-8333-333333333333",
            "prebootUUID": "44444444-4444-4444-8444-444444444444",
            "espUUID": "180190F8-1111-4222-8333-444444444444",
            "bootMode": "raw",
            "stage2Path": "m1n1/boot.bin",
            "bootstrap": {
                "mode": "source-volume-owner",
                "sourceSystemUUID": "55555555-5555-4555-8555-555555555555",
                "sourceGroupUUID": "66666666-6666-4666-8666-666666666666",
                "ownerUUIDs": ["77777777-7777-4777-8777-777777777777"],
            },
            "allowCustomBootArguments": False,
        }
        stage1 = (system / "boot.bin").read_bytes()
        stage2 = (esp / "m1n1/boot.bin").read_bytes()
        fw = {
            "vendorfw/firmware.tar": (esp / "vendorfw/firmware.tar").read_bytes(),
            "vendorfw/firmware.cpio": (esp / "vendorfw/firmware.cpio").read_bytes(),
            "vendorfw/manifest.txt": (esp / "vendorfw/manifest.txt").read_bytes(),
        }
        files = {"raw/aura-raw.bin": stage1, "raw/boot.bin": stage2, **fw}
        manifest = {
            "schema": 2,
            "defaultMode": "raw",
            "nestedVirtualization": False,
            "modes": {"raw": {"espPath": "m1n1/boot.bin"}},
            "vendorFirmware": sorted(fw),
            "files": {k: {"sha256": rec.digest(v), "bytes": len(v)} for k, v in files.items()},
        }
        install_data = system / "Aurora/Recovery/InstallData"
        payloads = install_data / "AuraPayloads"
        for k, v in files.items():
            p = payloads / k
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(v)
            os.chmod(p, 0o600)
        (install_data / "install-config.json").write_text(
            json.dumps(config, sort_keys=True, indent=2) + "\\n"
        )
        (payloads / "manifest.json").write_text(
            json.dumps(manifest, sort_keys=True, indent=2) + "\\n"
        )
        identity = {
            "configuration": config,
            "files": {k: rec.digest(v) for k, v in files.items()},
            "template": rec.digest(json.dumps(rec.app_inventory(template), sort_keys=True).encode()),
        }
        step2 = system / "Finish Installation.app/Contents/Resources/step2.sh"
        marker = system / ".IAPhysicalMedia"
        journal = {
            "identity": identity,
            "launcher": base64.b64encode(step2.read_bytes()).decode(),
            "marker": base64.b64encode(marker.read_bytes()).decode(),
            "markerMode": marker.stat().st_mode & 0o777,
        }
        pending = system / ".omarchy-recovery-publication.json"
        pending.write_text(json.dumps(journal, sort_keys=True))
        os.chmod(pending, 0o600)
        """
      let py = Process()
      py.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
      py.arguments = ["-c", pyScript, overlaySrc.path, system.path, esp.path, template.path]
      let stderrPipe = Pipe()
      py.standardError = stderrPipe
      try py.run()
      let stderrData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
      py.waitUntilExit()
      XCTAssertEqual(
        py.terminationStatus, 0,
        "Python helper failed: \(String(decoding: stderrData, as: UTF8.self))"
      )

      // Swift BootAndRecoveryStager MUST validate Python's exact identity hash & InstallData
      // JSON equality, stage only the missing recovery app, switch step2.sh + marker,
      // and unlink Python's .omarchy-recovery-publication.json!
      let verifier = makeMockLiveRecoveryVerifier(
        deviceIdentifier: "apple,j314s",
        chipID: 0x6000,
        target: target,
        espUUID: espUUIDUpper,
        system: system,
        esp: esp
      )
      let stager = BootAndRecoveryStager(
        signatureVerifier: AlwaysPassBundleVerifier(),
        targetVerifier: verifier
      )
      let result = try stager.stageFreshRecovery(
        FreshRecoveryStagingRequest(
          target: target,
          espUUID: espUUIDUpper,
          deviceIdentifier: "apple,j314s",
          bootMode: .raw,
          systemVolumeURL: system,
          espMountURL: esp,
          bootObjectURL: system.appendingPathComponent("boot.bin"),
          templateAppURL: template,
          signingRequirement: validPinnedRequirement,
          bootstrap: validBootstrap,
          walkOptions: .init(requiredOwner: geteuid())
        )
      )
      XCTAssertEqual(result.configuration.allowCustomBootArguments, false)
      XCTAssertEqual(result.configuration.bootstrap, validBootstrap)
      XCTAssertFalse(
        FileManager.default.fileExists(
          atPath: system.appendingPathComponent(".omarchy-recovery-publication.json").path
        )
      )
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: system.appendingPathComponent(
            "\(InstallerProductIdentity.recoveryAppBundleName)/Contents/MacOS/OmarchyRecovery"
          ).path
        )
      )
    }

    func testFreshRecoveryResumeRejectsWritableWrongOwnerEmptyOrOversizedInstallData() throws {
      let fm = FileManager.default
      let espUUIDUpper = "180190F8-1111-4222-8333-444444444444"
      let target = RecoveryAccountTarget(
        volumeName: "Omarchy",
        systemUUID: "11111111-1111-4111-8111-111111111111",
        dataUUID: "22222222-2222-4222-8222-222222222222",
        groupUUID: "33333333-3333-4333-8333-333333333333",
        prebootUUID: "44444444-4444-4444-8444-444444444444"
      )

      enum TamperCase {
        case groupWritableDir
        case groupWritableConfig
        case wrongOwner
        case emptyConfig
        case oversizedConfig
        case oversizedManifest
      }

      for tamper in [
        TamperCase.groupWritableDir,
        .groupWritableConfig,
        .wrongOwner,
        .emptyConfig,
        .oversizedConfig,
        .oversizedManifest,
      ] {
        let root = fm.temporaryDirectory.appendingPathComponent(
          "omarchy-installdata-tamper-\(UUID().uuidString.lowercased())",
          isDirectory: true
        )
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }

        let system = root.appendingPathComponent("System", isDirectory: true)
        let esp = root.appendingPathComponent("ESP", isDirectory: true)
        let template = root.appendingPathComponent(
          InstallerProductIdentity.recoveryAppBundleName, isDirectory: true)
        try createMinimalRecoveryTemplate(at: template)
        try createStubAndESPFixtures(system: system, esp: esp)

        let verifier = makeMockLiveRecoveryVerifier(
          deviceIdentifier: "apple,j314s",
          chipID: 0x6000,
          target: target,
          espUUID: espUUIDUpper,
          system: system,
          esp: esp
        )
        let stager = BootAndRecoveryStager(
          signatureVerifier: AlwaysPassBundleVerifier(),
          targetVerifier: verifier
        )
        // First stage cleanly, then remove the destination app to simulate an
        // interrupted install where existing `InstallData` is inspected on resume.
        _ = try stager.stageFreshRecovery(
          FreshRecoveryStagingRequest(
            target: target,
            espUUID: espUUIDUpper,
            deviceIdentifier: "apple,j314s",
            bootMode: .raw,
            systemVolumeURL: system,
            espMountURL: esp,
            bootObjectURL: system.appendingPathComponent("boot.bin"),
            templateAppURL: template,
            signingRequirement: validPinnedRequirement,
            bootstrap: validBootstrap,
            walkOptions: .init(requiredOwner: geteuid())
          )
        )
        try fm.removeItem(
          at: system.appendingPathComponent(InstallerProductIdentity.recoveryAppBundleName)
        )
        let installData = system.appendingPathComponent("Aurora/Recovery/InstallData")
        let configURL = installData.appendingPathComponent("install-config.json")
        let manifestURL = installData.appendingPathComponent("AuraPayloads/manifest.json")

        var requiredOwner = geteuid()
        switch tamper {
        case .groupWritableDir:
          XCTAssertEqual(Darwin.chmod(installData.path, 0o775), 0)
        case .groupWritableConfig:
          XCTAssertEqual(Darwin.chmod(configURL.path, 0o664), 0)
        case .wrongOwner:
          requiredOwner = geteuid() &+ 1
        case .emptyConfig:
          try Data().write(to: configURL)
        case .oversizedConfig:
          let padded =
            try Data(contentsOf: configURL) + Data(repeating: 0x20, count: 70_000)
          try padded.write(to: configURL)
        case .oversizedManifest:
          let padded =
            try Data(contentsOf: manifestURL) + Data(repeating: 0x20, count: 1_100_000)
          try padded.write(to: manifestURL)
        }

        XCTAssertThrowsError(
          try stager.stageFreshRecovery(
            FreshRecoveryStagingRequest(
              target: target,
              espUUID: espUUIDUpper,
              deviceIdentifier: "apple,j314s",
              bootMode: .raw,
              systemVolumeURL: system,
              espMountURL: esp,
              bootObjectURL: system.appendingPathComponent("boot.bin"),
              templateAppURL: template,
              signingRequirement: validPinnedRequirement,
              bootstrap: validBootstrap,
              walkOptions: .init(requiredOwner: requiredOwner)
            )
          ),
          "Tamper case \(tamper) must be rejected on resume"
        )
      }
    }

    // MARK: - Synthetic Fixture Builders

    private func makeMockLiveRecoveryVerifier(
      deviceIdentifier: String,
      chipID: UInt32,
      target: RecoveryAccountTarget,
      espUUID: String,
      system: URL,
      esp: URL,
      putPrebootInDifferentContainer: Bool = false,
      expectedRequirement: String? = nil,
      derivedBootstrap: RecoverySourceBootstrap?? = nil
    ) -> HelperLiveRecoveryStagingVerifier {
      let suffix =
        deviceIdentifier.hasPrefix("apple,")
        ? String(deviceIdentifier.dropFirst("apple,".count))
        : deviceIdentifier
      let hostReader = StaticHostFirmwareReader(
        profile: HostFirmwareProfile(
          deviceClass: "\(suffix)ap",
          chipID: chipID,
          systemFirmwareVersion: "11881.101.1",
          macOSVersion: "15.4",
          sfrRestoreVersion: "14.8.3"
        )
      )
      let requiredReq = expectedRequirement ?? validPinnedRequirement
      let resolvedBootstrap: RecoverySourceBootstrap? =
        switch derivedBootstrap {
        case .none:
          validBootstrap
        case .some(let explicit):
          explicit
        }
      return HelperLiveRecoveryStagingVerifier(
        hostReader: hostReader,
        diskInfo: { arg in
          if arg == system.path {
            return [
              "VolumeUUID": target.systemUUID,
              "APFSVolumeGroupID": target.groupUUID,
              "APFSContainerReference": "disk5",
              "VolumeName": target.volumeName,
              "MountPoint": system.path,
            ]
          }
          if arg == target.prebootUUID {
            return [
              "VolumeUUID": target.prebootUUID,
              "APFSContainerReference": putPrebootInDifferentContainer ? "disk3" : "disk5",
            ]
          }
          if arg == esp.path {
            return [
              "DiskUUID": espUUID,
              "Content": "EFI",
              "MountPoint": esp.path,
            ]
          }
          throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
            "unexpected diskInfo \(arg)")
        },
        apfsList: {
          if putPrebootInDifferentContainer {
            return [
              "Containers": [
                [
                  "ContainerReference": "disk5",
                  "Volumes": [
                    ["APFSVolumeUUID": target.systemUUID, "Roles": ["System"]],
                    ["APFSVolumeUUID": target.dataUUID, "Roles": ["Data"]],
                  ],
                ],
                [
                  "ContainerReference": "disk3",
                  "Volumes": [
                    ["APFSVolumeUUID": target.prebootUUID, "Roles": ["Preboot"]]
                  ],
                ],
              ]
            ]
          }
          return [
            "Containers": [
              [
                "ContainerReference": "disk5",
                "Volumes": [
                  ["APFSVolumeUUID": target.systemUUID, "Roles": ["System"]],
                  ["APFSVolumeUUID": target.dataUUID, "Roles": ["Data"]],
                  ["APFSVolumeUUID": target.prebootUUID, "Roles": ["Preboot"]],
                ],
              ]
            ]
          ]
        },
        expectedSigningRequirementProvider: { requiredReq },
        sourceBootstrapDeriver: { _ in resolvedBootstrap },
        expectedJournalOwner: geteuid()
      )
    }

    private func makeBlankAuroraRawStage1(version: UInt32 = 1) -> Data {
      var data = Data(repeating: 0, count: 0x820)
      data.replaceSubrange(0x808..<0x810, with: Data("AURALOAD".utf8))
      var memSize = UInt64(1 << 20).littleEndian
      withUnsafeBytes(of: &memSize) { data.replaceSubrange(0x818..<0x820, with: $0) }

      data.append(Data("AURORA-S1-CFG01\0".utf8))
      var verLE = version.littleEndian
      withUnsafeBytes(of: &verLE) { data.append(contentsOf: $0) }
      data.append(Data(repeating: 0, count: 240))
      data.append(Data("##aura_ver##1.0.0\0".utf8))
      data.append(Data("STACKBOT".utf8))
      return data
    }

    private func makeMinimalValidMachOStage1(
      rawStage1: Data,
      putConfigBlockInPrelinkInfo: Bool = false
    ) -> Data {
      let pageSize = 0x4000
      let baseVM: UInt64 = 0xFFFF_FE00_0700_4000
      let textSize = UInt64(pageSize)
      let textExecOff = textSize
      let textExecSize = UInt64(((rawStage1.count + pageSize - 1) / pageSize) * pageSize)
      let prelinkOff = textExecOff + textExecSize
      let prelinkSize = UInt64(pageSize)
      let linkeditOff = prelinkOff + prelinkSize
      let linkeditSize = UInt64(pageSize)
      let totalSize = Int(linkeditOff + linkeditSize)

      func segmentCmd(
        name: String, vmaddr: UInt64, vmsize: UInt64, fileoff: UInt64, filesize: UInt64
      ) -> Data {
        var cmd = Data()
        appendU32(&cmd, 0x19)
        appendU32(&cmd, 72)
        var nameBytes = Array(name.utf8.prefix(16))
        nameBytes.append(contentsOf: [UInt8](repeating: 0, count: 16 - nameBytes.count))
        cmd.append(contentsOf: nameBytes)
        appendU64(&cmd, vmaddr)
        appendU64(&cmd, vmsize)
        appendU64(&cmd, fileoff)
        appendU64(&cmd, filesize)
        appendU32(&cmd, 7)
        appendU32(&cmd, 5)
        appendU32(&cmd, 0)
        appendU32(&cmd, 0)
        return cmd
      }

      var unixThread = Data()
      let threadLen = UInt32(16 + 34 * 8)
      appendU32(&unixThread, 0x5)
      appendU32(&unixThread, threadLen)
      appendU32(&unixThread, 6)
      appendU32(&unixThread, 68)
      for reg in 0..<34 {
        let value: UInt64 = reg == 32 ? (baseVM + textExecOff + 0x800) : 0
        appendU64(&unixThread, value)
      }

      var loadCommands = Data()
      loadCommands.append(
        segmentCmd(name: "__TEXT", vmaddr: baseVM, vmsize: textSize, fileoff: 0, filesize: textSize)
      )
      loadCommands.append(
        segmentCmd(
          name: "__TEXT_EXEC",
          vmaddr: baseVM + textExecOff,
          vmsize: textExecSize,
          fileoff: textExecOff,
          filesize: textExecSize
        )
      )
      loadCommands.append(
        segmentCmd(
          name: "__PRELINK_INFO",
          vmaddr: baseVM + prelinkOff,
          vmsize: prelinkSize,
          fileoff: prelinkOff,
          filesize: prelinkSize
        )
      )
      loadCommands.append(
        segmentCmd(
          name: "__LINKEDIT",
          vmaddr: baseVM + linkeditOff,
          vmsize: linkeditSize,
          fileoff: linkeditOff,
          filesize: linkeditSize
        )
      )
      loadCommands.append(unixThread)

      var header = Data()
      appendU32(&header, 0xFEED_FACF)
      appendU32(&header, 0x0100_000C)
      appendU32(&header, 0)
      appendU32(&header, 12)
      appendU32(&header, 5)
      appendU32(&header, UInt32(loadCommands.count))
      appendU32(&header, 0)
      appendU32(&header, 0)

      var image = Data(repeating: 0, count: totalSize)
      image.replaceSubrange(0..<header.count, with: header)
      image.replaceSubrange(header.count..<(header.count + loadCommands.count), with: loadCommands)

      let execStart = Int(textExecOff)
      if putConfigBlockInPrelinkInfo {
        var minimalAura = Data(repeating: 0, count: 0x820)
        minimalAura.replaceSubrange(0x808..<0x810, with: Data("AURALOAD".utf8))
        var memSize = UInt64(1 << 20).littleEndian
        withUnsafeBytes(of: &memSize) { minimalAura.replaceSubrange(0x818..<0x820, with: $0) }
        image.replaceSubrange(execStart..<(execStart + minimalAura.count), with: minimalAura)
        // Place a valid filled config block inside __PRELINK_INFO so Stage1Configuration.read
        // would find it if __TEXT_EXEC containment were not enforced!
        var strayBlock = Data("AURORA-S1-CFG01\0".utf8)
        appendU32(&strayBlock, 1)
        strayBlock.append(Data(repeating: 0, count: 240))
        let prelinkStart = Int(prelinkOff)
        image.replaceSubrange(prelinkStart..<(prelinkStart + strayBlock.count), with: strayBlock)
      } else {
        image.replaceSubrange(execStart..<(execStart + rawStage1.count), with: rawStage1)
      }
      return image
    }

    private func appendU32(_ data: inout Data, _ value: UInt32) {
      var le = value.littleEndian
      withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    private func appendU64(_ data: inout Data, _ value: UInt64) {
      var le = value.littleEndian
      withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    private func createMinimalRecoveryTemplate(
      at appURL: URL,
      executablePayload: String = "synthetic-recovery-binary",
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

    private func createStubAndESPFixtures(system: URL, esp: URL) throws {
      let fm = FileManager.default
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
    }

    func testMachOStage1QualificationPolicyRunsAfterConfinedResolution() throws {
      let metadata = try NativeFullOSPackageMetadata.parse(
        from: try JSONSerialization.data(
          withJSONObject: [
            "os_list": [
              [
                "omarchy_target": "apple-silicon-full-os",
                "default_os_name": "Omarchy",
                "boot_object": "m1n1.bin",
                "next_object": "m1n1/boot.bin",
                "icon": "omarchy-volume.icns",
                "package": "payload.zip",
                "supported_fw": ["26.6.2", "27.2"],
                "aurora_stage1": [
                  "kind": "common-raw-v1",
                  "qualified_machines": ["j314sap": ["27.2"]],
                ],
                "aura_macho_stage1": [
                  "kind": "aura-macho-v1",
                  "qualified_machines": ["j773gap": ["27.2"]],
                ],
                "partitions": [
                  [
                    "name": "EFI", "type": "EFI", "size": "500MB", "format": "fat",
                    "source": "esp", "copy_firmware": true, "copy_installer_data": true,
                  ],
                  ["name": "Boot", "type": "Linux", "size": "1GB", "image": "boot.img"],
                  [
                    "name": "Root", "type": "Linux", "size": "10GB", "image": "root.img",
                    "expand": true,
                  ],
                ],
              ]
            ]
          ]
        )
      )
      let policy = try XCTUnwrap(metadata.auraMachOStage1)
      let rawPolicy = try XCTUnwrap(metadata.auroraStage1)
      let espMembers = [
        "esp/aurora/stage1.macho",
        "esp/aurora/stage1.bin",
        "esp/m1n1/boot-ctxr-j773g.bin",
        "esp/m1n1/boot.bin",
      ]

      // Confined execute-window M4 (`0x8132`, `j773gap`) resolves `.confinedMachO`
      // after `resolveConfinedStage1` without tripping `CommonStage1Policy`, and
      // passes `MachOStage1Policy` when `aura_macho_stage1` qualifies `j773gap`.
      let admitted = try Stage1BootObjectBuilder.resolveStrategy(
        deviceClass: "j773gap",
        chipID: 0x8132,
        osFirmware: "27.2",
        espMembers: espMembers,
        commonStage1Policy: rawPolicy,
        machoStage1Policy: policy
      )
      XCTAssertEqual(
        admitted,
        .confinedMachO(
          ConfinedStage1Selection(
            stage1Member: "esp/aurora/stage1.macho",
            stage2Member: "esp/m1n1/boot-ctxr-j773g.bin"
          )
        )
      )
      XCTAssertNoThrow(
        try Stage1BootObjectBuilder.verifyMachOQualification(
          strategy: admitted,
          deviceClass: "j773gap",
          osFirmware: "27.2",
          machoStage1Policy: policy
        )
      )

      // Omitting `aura_macho_stage1` (nil) on 27.2 refuses `j773gap` so images
      // lacking J773g bootloader qualification never stage 27.2 Mach-O Stage 1.
      XCTAssertThrowsError(
        try Stage1BootObjectBuilder.resolveStrategy(
          deviceClass: "j773gap",
          chipID: 0x8132,
          osFirmware: "27.2",
          espMembers: espMembers,
          commonStage1Policy: rawPolicy,
          machoStage1Policy: nil
        )
      ) {
        if case BootAndRecoveryStagingError.unsupportedBootStrategy = $0 {
        } else {
          XCTFail("expected unsupportedBootStrategy when policy is nil on j773gap 27.2, got \($0)")
        }
      }

      // Unqualified firmware or board under an explicit `aura-macho-v1` policy
      // fails closed before any boot object write.
      XCTAssertThrowsError(
        try Stage1BootObjectBuilder.resolveStrategy(
          deviceClass: "j773gap",
          chipID: 0x8132,
          osFirmware: "26.6.2",
          espMembers: espMembers,
          commonStage1Policy: rawPolicy,
          machoStage1Policy: policy
        )
      ) {
        if case BootAndRecoveryStagingError.unsupportedBootStrategy = $0 {
        } else {
          XCTFail("expected unsupportedBootStrategy, got \($0)")
        }
      }

      // Unread chipID on macOS 27.2 refuses instead of falling through to
      // standardMachO or legacyM1N1.
      for allowStandard in [true, false] {
        XCTAssertThrowsError(
          try Stage1BootObjectBuilder.resolveStrategy(
            deviceClass: "j773gap",
            chipID: nil,
            osFirmware: "27.2",
            espMembers: espMembers,
            commonStage1Policy: rawPolicy,
            machoStage1Policy: policy,
            allowStandardMachO: allowStandard
          )
        ) {
          if case BootAndRecoveryStagingError.unsupportedBootStrategy = $0 {
          } else {
            XCTFail(
              "expected unsupportedBootStrategy (allowStandard=\(allowStandard)), got \($0)"
            )
          }
        }
      }
    }
  }

  private struct StaticHostFirmwareReader: HostFirmwareReading {
    let profile: HostFirmwareProfile
    func read() throws -> HostFirmwareProfile { profile }
  }

  private final class RaceOutcomeTracker: @unchecked Sendable {
    private let lock = NSLock()
    private var recorded = 0
    private var replayRejected = 0
    private var otherErrors = [String]()

    func recordSuccess() { lock.withLock { recorded += 1 } }
    func recordReplayRejected() { lock.withLock { replayRejected += 1 } }
    func recordOtherError(_ error: String) { lock.withLock { otherErrors.append(error) } }
    func snapshot() -> (recorded: Int, replayRejected: Int, otherErrors: [String]) {
      lock.withLock { (recorded, replayRejected, otherErrors) }
    }
  }

  private final class SyncCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0
    func increment() { lock.withLock { value += 1 } }
    var count: Int { lock.withLock { value } }
  }

  private struct AlwaysPassBundleVerifier: BundleCodeSigningVerifying {
    func verifyBundle(at url: URL, requirement: String) throws {
      _ = url
      _ = requirement
    }
  }
#endif
