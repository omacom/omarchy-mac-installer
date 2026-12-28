#if os(macOS)
  import Darwin
  import Foundation
  import XCTest
  @testable import OmarchyAppleInstallerTrustCore

  /// Installations made with the #317..#357 engine builds omitted `New partition:`
  /// lines from `asahi/installer.log` (#345). When `asahi/installer.log` matches
  /// that affected Python wrapper signature (valid UTF-8, zero `New partition:`
  /// entries, not a native Swift log, exact four ordered `DiskUtil.addPartition(...)`
  /// calls), Remove Omarchy bridges only the partition list using the helper's
  /// root-owned completed Stage 1 journal, all three checkpoint evidence files,
  /// and `.partitions.receipt`—while keeping every ESP and startup container check
  /// intact.
  final class OmarchyRemovalCompletedReceiptTests: XCTestCase {
    typealias F = RemovalFixtures

    static let affectedEngine = "v0.9.2-omarchy.20261219.c1990b7d33e0"
    static let fixedEngine = "v0.9.2-omarchy.20261226.84c12fd0118d"
    static let olderEngine = "v0.9.2-omarchy.20261210.011d17428953"

    static let expectedAffectedEngines: [String] = [
      "v0.9.2-omarchy.20261216.c150f3d51c00",
      "v0.9.2-omarchy.20261216.12a0cadddbbd",
      "v0.9.2-omarchy.20261219.9f877747764c",
      "v0.9.2-omarchy.20261219.0dc827028cb8",
      "v0.9.2-omarchy.20261219.c9f5616536df",
      "v0.9.2-omarchy.20261219.c1990b7d33e0",
      "v0.9.2-omarchy.20261222.9347131d2f9a",
      "v0.9.2-omarchy.20261223.f682ec0434ee",
    ]

    struct CompletedJournal {
      enum Tail {
        case atInstalled
        case recoveryStarted
        case recoveryPrepared
        case completed
      }

      var planOffset: UInt64
      var planLength: UInt64
      var stub: RemovalPartition
      var recorded: [RemovalPartition]
      var apfsVGID: String
      var efiUUID: String? = nil
      var systemVolume = "disk3s1"
      var candidateKind = "resize"
      var includeReplacePrefix = false
      var tail: Tail = .completed
      var engine = OmarchyRemovalCompletedReceiptTests.affectedEngine
      var stubUUID: String? = nil
      var stubOffset: UInt64? = nil
      var populatedNames = ["EFI", "Boot", "Root"]
      var populatedPopulations = ["esp", "boot.img", "root.img"]
      var populatedVerifications = [
        PopulatedPartitionEvidence.copiedTreeVerification,
        NativeRawPartitionWriter.rawPrefixReadbackVerification,
        NativeRawPartitionWriter.writeFlushedVerification,
      ]
      var populatedInstalledBytes: [UInt64] = [1024, 1024, 1024]
      var populatedContentSHA256 = String(repeating: "1", count: 64)
      var populatedSizeOverride: [Int: UInt64] = [:]
      var populatedUUIDOverride: [Int: String] = [:]
      var iconMember = NativeFullOSPackageMetadata.expectedIcon
      var iconInstalledBytes: UInt64 = 512
      var iconVerification = StartupVolumeIconEvidence.expectedVerification
      var iconContentSHA256 = String(repeating: "2", count: 64)
      var handoffOutcome = "awaiting_recovery"
      var completionOutcome = "awaiting_recovery"
      var overridePlanDigest: String? = nil

      var sourceIdentifier: String {
        candidateKind == "free" ? "disk0" : "disk0s2"
      }

      var replaceIdentityDigest: String? {
        candidateKind == "replace" ? "sha256:" + String(repeating: "9", count: 64) : nil
      }

      var inventoryMessage: EngineInventoryMessage {
        let macOSOffset = F.converged().partitions[1].offset
        let candidateOffset = candidateKind == "resize" ? macOSOffset : planOffset
        let candidateLength =
          candidateKind == "resize" ? (planOffset - macOSOffset) + planLength : planLength
        let minContainer =
          candidateKind == "resize" ? min(planOffset - macOSOffset, 320_952_336_384) : 0
        let candidate = EngineInstallCandidate(
          kind: candidateKind,
          sourceIdentifier: sourceIdentifier,
          offsetBytes: candidateOffset,
          lengthBytes: candidateLength,
          minimumInstallBytes: 39_531_315_200,
          minimumContainerBytes: minContainer,
          identityDigest: replaceIdentityDigest,
          recommendedInstallBytes: nil,
          recommendedContainerBytes: nil
        )
        let provisional = EngineInventoryMessage(
          layoutDigest: "", systemStoreIdentifier: "disk0", candidates: [candidate])
        return EngineInventoryMessage(
          layoutDigest: provisional.computedLayoutDigest,
          systemStoreIdentifier: "disk0",
          candidates: [candidate]
        )
      }

      var planMessage: EnginePlanMessage {
        let inventory = inventoryMessage
        let provisional = EnginePlanMessage(
          planDigest: "",
          deviceIdentifier: "apple,j314s",
          storeIdentifier: "disk0",
          layoutDigest: inventory.layoutDigest,
          candidateKind: candidateKind,
          sourceIdentifier: sourceIdentifier,
          offsetBytes: planOffset,
          lengthBytes: planLength,
          engineVersion: engine,
          engineDigest: "sha256:" + String(repeating: "3", count: 64),
          metadataDigest: "sha256:" + String(repeating: "4", count: 64),
          payloadDigest: "sha256:" + String(repeating: "5", count: 64),
          repairManifestDigest: nil,
          requiredHumanSteps: ["enterOneTrueRecovery", "authenticateMachineOwner"]
        )
        return EnginePlanMessage(
          planDigest: overridePlanDigest ?? provisional.computedPlanDigest,
          deviceIdentifier: provisional.deviceIdentifier,
          storeIdentifier: provisional.storeIdentifier,
          layoutDigest: provisional.layoutDigest,
          candidateKind: provisional.candidateKind,
          sourceIdentifier: provisional.sourceIdentifier,
          offsetBytes: provisional.offsetBytes,
          lengthBytes: provisional.lengthBytes,
          engineVersion: provisional.engineVersion,
          engineDigest: provisional.engineDigest,
          metadataDigest: provisional.metadataDigest,
          payloadDigest: provisional.payloadDigest,
          repairManifestDigest: nil,
          requiredHumanSteps: provisional.requiredHumanSteps
        )
      }

      var planDigest: String { planMessage.planDigest }

      var target: Data {
        let object: [String: Any] = [
          "plan_digest": planDigest,
          "partition_identifier": stub.identifier,
          "offset_bytes": stubOffset ?? stub.offset,
          "size_bytes": stub.size,
          "uuid": (stubUUID ?? stub.uuid).uppercased(),
        ]
        return try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
      }

      var installed: Data {
        let espUUID = efiUUID ?? recorded[1].uuid.lowercased()
        let populated: [[String: Any]] = (0..<3).map { idx in
          let part = recorded[idx + 1]
          let uuid = populatedUUIDOverride[idx] ?? part.uuid.lowercased()
          let size = populatedSizeOverride[idx] ?? part.size
          return [
            "name": populatedNames[idx],
            "partition_identifier": part.identifier,
            "partition_uuid": uuid,
            "partition_size_bytes": size,
            "population": populatedPopulations[idx],
            "installed_bytes": populatedInstalledBytes[idx],
            "verification": populatedVerifications[idx],
            "content_sha256": populatedContentSHA256,
          ]
        }
        let icon: [String: Any] = [
          "member": iconMember,
          "installed_bytes": iconInstalledBytes,
          "verification": iconVerification,
          "content_sha256": iconContentSHA256,
        ]
        let object: [String: Any] = [
          "plan_digest": planDigest,
          "apfs_vgid": apfsVGID,
          "system_volume": systemVolume,
          "efi_partition": espUUID,
          "startup_volume_icon": icon,
          "populated_partitions": populated,
        ]
        return try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
      }

      var handoff: Data {
        let object: [String: Any] = [
          "plan_digest": planDigest,
          "outcome": handoffOutcome,
        ]
        return try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
      }

      var receipt: Data {
        let object: [String: Any] = [
          "plan_digest": planDigest,
          "partitions": recorded.map {
            ["uuid": $0.uuid, "offset_bytes": $0.offset, "size_bytes": $0.size] as [String: Any]
          },
        ]
        return try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
      }

      var transcript: Data {
        let inventory = inventoryMessage
        let plan = planMessage
        let digest = plan.planDigest
        let cand = inventory.candidates[0]
        var candObject: [String: Any] = [
          "kind": cand.kind,
          "source_identifier": cand.sourceIdentifier,
          "offset_bytes": cand.offsetBytes,
          "length_bytes": cand.lengthBytes,
          "minimum_install_bytes": cand.minimumInstallBytes,
          "minimum_container_bytes": cand.minimumContainerBytes,
        ]
        if let identity = cand.identityDigest {
          candObject["identity_digest"] = identity
        }
        var records: [(String, [String: Any])] = [
          ("inspection", ["device_identifier": plan.deviceIdentifier, "support": "supported"]),
          (
            "inventory",
            [
              "layout_digest": inventory.layoutDigest,
              "system_store_identifier": inventory.systemStoreIdentifier,
              "candidates": [candObject],
            ]
          ),
          (
            "plan",
            [
              "plan_digest": digest,
              "device_identifier": plan.deviceIdentifier,
              "store_identifier": plan.storeIdentifier,
              "layout_digest": plan.layoutDigest,
              "candidate_kind": plan.candidateKind,
              "source_identifier": plan.sourceIdentifier,
              "offset_bytes": plan.offsetBytes,
              "length_bytes": plan.lengthBytes,
              "engine_version": plan.engineVersion,
              "engine_digest": plan.engineDigest,
              "metadata_digest": plan.metadataDigest,
              "payload_digest": plan.payloadDigest,
              "required_human_steps": plan.requiredHumanSteps,
            ]
          ),
        ]
        if includeReplacePrefix {
          records.append(("event", ["plan_digest": digest, "name": "existing_removal_started"]))
          records.append(
            (
              "checkpoint",
              [
                "plan_digest": digest,
                "identifier": "existing-install-removed",
                "phase": "existing_removal",
                "evidence_digest": "sha256:" + String(repeating: "aa", count: 32),
              ]
            ))
        }
        records.append(("event", ["plan_digest": digest, "name": "apfs_preparation_started"]))
        records.append(
          (
            "checkpoint",
            [
              "plan_digest": digest,
              "identifier": "apfs-target-prepared",
              "phase": "apfs_preparation",
              "evidence_digest": SHA256Digest(hashing: target).rawValue,
            ]
          ))
        records.append(("event", ["plan_digest": digest, "name": "stub_and_esp_started"]))
        records.append(
          (
            "checkpoint",
            [
              "plan_digest": digest,
              "identifier": "stub-and-esp-installed",
              "phase": "stub_and_esp",
              "evidence_digest": SHA256Digest(hashing: installed).rawValue,
            ]
          ))
        switch tail {
        case .atInstalled:
          break
        case .recoveryStarted:
          records.append(("event", ["plan_digest": digest, "name": "recovery_handoff_started"]))
        case .recoveryPrepared:
          records.append(("event", ["plan_digest": digest, "name": "recovery_handoff_started"]))
          records.append(
            (
              "checkpoint",
              [
                "plan_digest": digest,
                "identifier": "recovery-handoff-prepared",
                "phase": "awaiting_recovery",
                "evidence_digest": SHA256Digest(hashing: handoff).rawValue,
              ]
            ))
        case .completed:
          records.append(("event", ["plan_digest": digest, "name": "recovery_handoff_started"]))
          records.append(
            (
              "checkpoint",
              [
                "plan_digest": digest,
                "identifier": "recovery-handoff-prepared",
                "phase": "awaiting_recovery",
                "evidence_digest": SHA256Digest(hashing: handoff).rawValue,
              ]
            ))
          records.append(("completion", ["plan_digest": digest, "outcome": completionOutcome]))
        }

        var data = Data()
        for (index, record) in records.enumerated() {
          let line: [String: Any] = [
            "schema_version": 1,
            "sequence": index + 1,
            "type": record.0,
            "payload": record.1,
          ]
          data.append(try! JSONSerialization.data(withJSONObject: line, options: [.sortedKeys]))
          data.append(10)
        }
        return data
      }

      var parsed: RemovalCompletedInstallReceipt? {
        RemovalCompletedInstallReceipt.parse(
          transcript: transcript, target: target, installed: installed, handoff: handoff,
          receipt: receipt)
      }
    }

    static var members: [RemovalPartition] {
      let snapshot = F.converged()
      return ([F.convergedInstall.stub, F.convergedInstall.esp] + F.convergedInstall.linux).map {
        uuid in snapshot.partitions.first { $0.uuid == uuid }!
      }
    }

    static let affectedPythonLog = Data(
      """
      12-22 14:12 root         INFO     Version: v0.9.2
      12-22 14:12 root         INFO     DiskUtil.addPartition(disk0s2, apfs, Omarchy, 2499805184)
      12-22 14:13 root         INFO     DiskUtil.addPartition(disk0s3, %EFI%, %noformat%, 524288000)
      12-22 14:13 root         INFO     DiskUtil.addPartition(disk0s4, %Linux%, %noformat%, 2147483648)
      12-22 14:13 root         INFO     DiskUtil.addPartition(disk0s5, %Linux%, %noformat%, 132300000000)
      12-22 14:14 root         INFO     m1n1 vars:
      """.utf8)

    func completedJournal() -> CompletedJournal {
      let parts = Self.members
      return CompletedJournal(
        planOffset: parts[0].offset,
        planLength: parts[3].end - parts[0].offset,
        stub: parts[0],
        recorded: parts,
        apfsVGID: F.convergedInstall.group
      )
    }

    /// Simulates a Dec 18-27 install affected by #345: valid stub_info.json,
    /// m1n1, and install.conf, but `asahi/installer.log` has only the #317..#357
    /// wrapper's `DiskUtil.addPartition(...)` lines and zero `New partition:` lines.
    func affectedDisk(_ receipts: [RemovalCompletedInstallReceipt]) -> FakeRemovalDisk {
      let disk = FakeRemovalDisk()
      disk.files?.installerLog = Self.affectedPythonLog
      disk.files?.espOmarchyInstallConf = try! InstallConf(encrypt: true, lane: "stable")
        .serializedData
      disk.files?.completedInstallReceipts = receipts
      return disk
    }

    let refusal =
      "Found the installation “Omarchy” (disk0s3, disk0s4, disk0s5, disk0s6), but %@. It can’t be confirmed as one installation, so nothing was changed."

    func assertRefusal(
      _ disk: FakeRemovalDisk, _ reason: String, file: StaticString = #filePath, line: UInt = #line
    ) {
      XCTAssertThrowsError(try OmarchyRemovalPlan(disks: disk), file: file, line: line) { error in
        XCTAssertEqual(
          (error as? RemovalFailure)?.message, String(format: refusal, reason), file: file,
          line: line)
      }
      XCTAssertTrue(disk.operations.isEmpty, file: file, line: line)
    }

    // MARK: Parsing

    func testCompletedJournalFromAffectedEngineParsesAndExcludesInterruptedParser() throws {
      let journal = completedJournal()
      let parsed = try XCTUnwrap(journal.parsed)
      XCTAssertEqual(parsed.stubUUID, F.convergedInstall.stub)
      XCTAssertEqual(parsed.stubOffset, journal.stub.offset)
      XCTAssertEqual(parsed.stubSize, journal.stub.size)
      XCTAssertEqual(parsed.apfsVGID, F.convergedInstall.group)
      XCTAssertEqual(parsed.efiPartitionUUID, F.convergedInstall.esp)
      XCTAssertEqual(parsed.engineVersion, Self.affectedEngine)
      XCTAssertEqual(
        parsed.partitions,
        Self.members.map {
          RemovalRecordedPartition(uuid: $0.uuid, offset: $0.offset, size: $0.size)
        })
      XCTAssertEqual(parsed.journal, SHA256Digest(hashing: journal.transcript))
      XCTAssertEqual(parsed.targetEvidence, SHA256Digest(hashing: journal.target))
      XCTAssertEqual(parsed.installedEvidence, SHA256Digest(hashing: journal.installed))
      XCTAssertEqual(parsed.handoffEvidence, SHA256Digest(hashing: journal.handoff))
      XCTAssertEqual(parsed.receipt, SHA256Digest(hashing: journal.receipt))

      // Mutually exclusive with RemovalInterruptedInstall.
      XCTAssertNil(
        RemovalInterruptedInstall.parse(
          transcript: journal.transcript, target: journal.target, receipt: journal.receipt))
    }

    func testAllEightAffectedEnginesParseAcrossFreeResizeAndReplaceAndUnaffectedAreRejected() {
      for version in Self.expectedAffectedEngines {
        for kind in ["free", "resize", "replace"] {
          var journal = completedJournal()
          journal.engine = version
          journal.candidateKind = kind
          journal.includeReplacePrefix = (kind == "replace")
          XCTAssertNotNil(journal.parsed, "Expected \(version) (\(kind)) to parse")
        }
      }
      XCTAssertEqual(
        RemovalCompletedInstallReceipt.affectedEngineVersions,
        Set(Self.expectedAffectedEngines))

      for version in [
        Self.olderEngine,
        "v0.9.2-omarchy.20261106.0f73bea79639",
        Self.fixedEngine,
        "v0.9.2-omarchy.20261219.000000000000",
        "v0.9.2-omarchy.20270101.abcdef012345",
      ] {
        var journal = completedJournal()
        journal.engine = version
        XCTAssertNil(journal.parsed, "Expected unaffected version \(version) to be rejected")
      }
    }

    func testIncompleteStage1JournalsAndMismatchedReplacePrefixesAreRejected() {
      // Only full completed Stage 1 transcripts (awaiting_recovery) qualify.
      for tail in [
        CompletedJournal.Tail.atInstalled, .recoveryStarted, .recoveryPrepared,
      ] {
        var journal = completedJournal()
        journal.tail = tail
        XCTAssertNil(journal.parsed, "Expected incomplete tail \(tail) to be rejected")
      }

      var replaceMissingPrefix = completedJournal()
      replaceMissingPrefix.candidateKind = "replace"
      replaceMissingPrefix.includeReplacePrefix = false
      XCTAssertNil(replaceMissingPrefix.parsed)

      var resizeWithReplacePrefix = completedJournal()
      resizeWithReplacePrefix.candidateKind = "resize"
      resizeWithReplacePrefix.includeReplacePrefix = true
      XCTAssertNil(resizeWithReplacePrefix.parsed)
    }

    func testPlanDigestAuthenticationRejectsRewrittenVersionOrExtent() {
      let fixed = { () -> CompletedJournal in
        var j = completedJournal()
        j.engine = Self.fixedEngine
        return j
      }()

      // Rewriting engine_version from a fixed engine to an affected version while
      // leaving plan_digest untouched must fail computedPlanDigest verification.
      let rewrittenVersion = String(decoding: fixed.transcript, as: UTF8.self)
        .replacingOccurrences(of: Self.fixedEngine, with: Self.affectedEngine)
      XCTAssertNil(
        RemovalCompletedInstallReceipt.parse(
          transcript: Data(rewrittenVersion.utf8), target: fixed.target,
          installed: fixed.installed, handoff: fixed.handoff, receipt: fixed.receipt))

      // Rewriting length_bytes while leaving plan_digest untouched must fail.
      let base = completedJournal()
      let rewrittenExtent = String(decoding: base.transcript, as: UTF8.self)
        .replacingOccurrences(
          of: "\"length_bytes\":\(base.planLength)",
          with: "\"length_bytes\":\(base.planLength + 4096)")
      XCTAssertNil(
        RemovalCompletedInstallReceipt.parse(
          transcript: Data(rewrittenExtent.utf8), target: base.target,
          installed: base.installed, handoff: base.handoff, receipt: base.receipt))

      // Empty lines in JSONL framing must be rejected.
      let withBlankLine = Data(
        String(decoding: base.transcript, as: UTF8.self)
          .replacingOccurrences(of: "\n", with: "\n\n").utf8)
      XCTAssertNil(
        RemovalCompletedInstallReceipt.parse(
          transcript: withBlankLine, target: base.target,
          installed: base.installed, handoff: base.handoff, receipt: base.receipt))

      // Unsupported inspection or device_identifier mismatch against plan must fail.
      let unsupportedInspection = String(decoding: base.transcript, as: UTF8.self)
        .replacingOccurrences(of: "\"support\":\"supported\"", with: "\"support\":\"unsupported\"")
      XCTAssertNil(
        RemovalCompletedInstallReceipt.parse(
          transcript: Data(unsupportedInspection.utf8), target: base.target,
          installed: base.installed, handoff: base.handoff, receipt: base.receipt))

      let mismatchedDevice = String(decoding: base.transcript, as: UTF8.self)
        .replacingOccurrences(
          of: "\"device_identifier\":\"apple,j314s\",\"support\":\"supported\"",
          with: "\"device_identifier\":\"apple,j416c\",\"support\":\"supported\"")
      XCTAssertNil(
        RemovalCompletedInstallReceipt.parse(
          transcript: Data(mismatchedDevice.utf8), target: base.target,
          installed: base.installed, handoff: base.handoff, receipt: base.receipt))
    }

    func testTamperedOrSemanticallyInvalidEvidenceAndFloatJSONProveNothing() {
      let base = completedJournal()

      // Torn trailing newline.
      XCTAssertNil(
        RemovalCompletedInstallReceipt.parse(
          transcript: base.transcript.dropLast(), target: base.target, installed: base.installed,
          handoff: base.handoff, receipt: base.receipt))

      // Tampered target, installed, or handoff evidence (SHA-256 mismatch).
      var badTarget = base.target
      badTarget.append(32)
      XCTAssertNil(
        RemovalCompletedInstallReceipt.parse(
          transcript: base.transcript, target: badTarget, installed: base.installed,
          handoff: base.handoff, receipt: base.receipt))

      var badInstalled = base.installed
      badInstalled.append(32)
      XCTAssertNil(
        RemovalCompletedInstallReceipt.parse(
          transcript: base.transcript, target: base.target, installed: badInstalled,
          handoff: base.handoff, receipt: base.receipt))

      var badHandoff = base.handoff
      badHandoff.append(32)
      XCTAssertNil(
        RemovalCompletedInstallReceipt.parse(
          transcript: base.transcript, target: base.target, installed: base.installed,
          handoff: badHandoff, receipt: base.receipt))

      // Semantic contract checks on stub-and-esp-installed.evidence.
      var wrongNames = base
      wrongNames.populatedNames = ["EFI", "Data", "Root"]
      XCTAssertNil(wrongNames.parsed)

      var wrongPopulation = base
      wrongPopulation.populatedPopulations[0] = "esp/"
      XCTAssertNil(wrongPopulation.parsed)

      var wrongVerification = base
      wrongVerification.populatedVerifications[1] = "unknown"
      XCTAssertNil(wrongVerification.parsed)

      var zeroInstalledBytes = base
      zeroInstalledBytes.populatedInstalledBytes[0] = 0
      XCTAssertNil(zeroInstalledBytes.parsed)

      var oversizedInstalledBytes = base
      oversizedInstalledBytes.populatedInstalledBytes[1] = base.recorded[2].size + 1
      XCTAssertNil(oversizedInstalledBytes.parsed)

      var badContentHash = base
      badContentHash.populatedContentSHA256 = "not-hex"
      XCTAssertNil(badContentHash.parsed)

      var badIconMember = base
      badIconMember.iconMember = "icon.icns"
      XCTAssertNil(badIconMember.parsed)

      var badIconVerification = base
      badIconVerification.iconVerification = "raw-prefix-sha256"
      XCTAssertNil(badIconVerification.parsed)

      var uppercaseEFI = base
      uppercaseEFI.efiUUID = base.recorded[1].uuid.uppercased()
      XCTAssertNil(uppercaseEFI.parsed)

      var mismatchedEFI = base
      mismatchedEFI.efiUUID = F.id(901).lowercased()
      XCTAssertNil(mismatchedEFI.parsed)

      var badSystemVolume = base
      badSystemVolume.systemVolume = "System"
      XCTAssertNil(badSystemVolume.parsed)

      // Cross-checkpoint receipt consistency checks.
      var sizeDrift = base
      sizeDrift.populatedSizeOverride[2] = base.recorded[3].size - 4096
      XCTAssertNil(sizeDrift.parsed)

      var uuidDrift = base
      uuidDrift.populatedUUIDOverride[1] = F.id(902).lowercased()
      XCTAssertNil(uuidDrift.parsed)

      var swappedStub = base
      swappedStub.stubUUID = F.id(903)
      XCTAssertNil(swappedStub.parsed)

      var overlapping = base
      let esp = overlapping.recorded[1]
      overlapping.recorded[1] = RemovalPartition(
        identifier: esp.identifier, uuid: esp.uuid, type: esp.type,
        offset: overlapping.recorded[0].offset + 4096, size: esp.size, name: esp.name)
      XCTAssertNil(overlapping.parsed)

      var shortPlan = base
      shortPlan.planLength -= 1
      XCTAssertNil(shortPlan.parsed)

      // Floating-point JSON numbers (e.g. `1.0`) must be rejected.
      let floatReceipt = String(decoding: base.receipt, as: UTF8.self)
        .replacingOccurrences(
          of: "\"size_bytes\":\(base.recorded[0].size)",
          with: "\"size_bytes\":\(base.recorded[0].size).0")
      XCTAssertNil(
        RemovalCompletedInstallReceipt.parse(
          transcript: base.transcript, target: base.target, installed: base.installed,
          handoff: base.handoff, receipt: Data(floatReceipt.utf8)))
    }

    // MARK: Recognition & Execution

    func testAffectedInstallRemovesCleanlyWithVerifiedCompletedReceipt() throws {
      let record = try XCTUnwrap(completedJournal().parsed)
      let disk = affectedDisk([record])
      let plan = try OmarchyRemovalPlan(disks: disk)
      XCTAssertEqual(plan.kind, .installation)
      XCTAssertEqual(plan.members.map(\.uuid), Self.members.map(\.uuid))

      let installation = try XCTUnwrap(plan.installation)
      let evidence = try XCTUnwrap(plan.evidence)
      XCTAssertTrue(evidence.provenByCompletedInstallReceipt(installation))
      XCTAssertFalse(evidence.provenByStoppedInstall(installation))
      XCTAssertTrue(evidence.provesOmarchy(for: installation))

      let ticket = plan.ticket(id: UUID())
      XCTAssertTrue(
        ticket.notes.contains {
          $0.contains("EFI log omitted its partition entries")
        })
      XCTAssertFalse(
        ticket.notes.contains {
          $0.hasPrefix("An earlier install stopped partway")
        })

      try OmarchyRemovalExecutor(disks: disk).execute(plan) { _ in }
      XCTAssertFalse(disk.operations.isEmpty)
      XCTAssertEqual(disk.state.partitions.count, 3)
    }

    func testExecutionRefusesIfCompletedReceiptChangesAfterReview() throws {
      let record = try XCTUnwrap(completedJournal().parsed)
      let disk = affectedDisk([record])
      let plan = try OmarchyRemovalPlan(disks: disk)
      disk.files?.completedInstallReceipts = []

      XCTAssertThrowsError(try OmarchyRemovalExecutor(disks: disk).execute(plan) { _ in }) {
        error in
        XCTAssertEqual(
          (error as? RemovalFailure)?.message,
          "The installation changed since you reviewed it. Close this window and review removal again."
        )
      }
      XCTAssertTrue(disk.operations.isEmpty)
    }

    func testEvidenceEqualityIsOrderIndependentAndBackwardCompatible() throws {
      let first = try XCTUnwrap(completedJournal().parsed)
      var other = completedJournal()
      other.engine = "v0.9.2-omarchy.20261223.f682ec0434ee"
      let second = try XCTUnwrap(other.parsed)

      var files = RemovalFixtures.files(for: F.convergedInstall, in: F.converged())
      files.completedInstallReceipts = [first, second]
      let ab = RemovalEvidence(files: files)
      files.completedInstallReceipts = [second, first]
      XCTAssertEqual(RemovalEvidence(files: files), ab)

      // Removal records saved before the new optional fields existed still decode.
      let baseline = RemovalEvidence(
        files: RemovalFixtures.files(for: F.convergedInstall, in: F.converged()))
      var object =
        try JSONSerialization.jsonObject(with: JSONEncoder().encode(baseline)) as! [String: Any]
      XCTAssertNil(object["completedInstallReceipts"])
      XCTAssertNil(object["installerLogShowsAffectedPartitionWrapper"])
      object.removeValue(forKey: "completedInstallReceipts")
      object.removeValue(forKey: "installerLogShowsAffectedPartitionWrapper")
      let decoded = try JSONDecoder().decode(
        RemovalEvidence.self, from: JSONSerialization.data(withJSONObject: object))
      XCTAssertEqual(decoded, baseline)
    }

    // MARK: Strict Fail-Closed Boundaries

    func testWithoutReceiptEmptyInstallerLogIsStillRefused() {
      assertRefusal(
        affectedDisk([]),
        "the installer record on its EFI partition doesn’t match the disk: disk0s3, disk0s4, disk0s5, disk0s6 weren’t created by that installer"
      )
    }

    func testMalformedTruncatedNonUTF8ArbitraryOrNativeLogsNeverQualifyForCompletedReceipt() throws
    {
      let record = try XCTUnwrap(completedJournal().parsed)
      let unmatched =
        "the installer record on its EFI partition doesn’t match the disk: disk0s3, disk0s4, disk0s5, disk0s6 weren’t created by that installer"

      // Truncated short marker (`New partition: Partit`) -> refused by journal fallback.
      let truncatedMarker = affectedDisk([record])
      truncatedMarker.files?.installerLog = Data(
        String(decoding: Self.affectedPythonLog, as: UTF8.self).appending(
          "\n12-22 14:14 root INFO New partition: Partit\n"
        ).utf8)
      assertRefusal(truncatedMarker, unmatched)

      // Invalid UTF-8 bytes (standalone or appended to the affected wrapper log) -> refused by journal fallback.
      let invalidUTF8 = affectedDisk([record])
      invalidUTF8.files?.installerLog = Data([0xFF, 0xFE, 0x80, 0x0A])
      assertRefusal(invalidUTF8, unmatched)

      let invalidUTF8WithWrapper = affectedDisk([record])
      var wrapperPlusBadBytes = Self.affectedPythonLog
      wrapperPlusBadBytes.append(contentsOf: [0x0A, 0xFF, 0xFE, 0x80, 0x0A])
      invalidUTF8WithWrapper.files?.installerLog = wrapperPlusBadBytes
      assertRefusal(invalidUTF8WithWrapper, unmatched)

      // Arbitrary text with no DiskUtil.addPartition wrapper signature -> refused.
      let unrelated = affectedDisk([record])
      unrelated.files?.installerLog = Data("no records here\n".utf8)
      assertRefusal(unrelated, unmatched)

      // Truncated native Swift Stage 1 log header -> refused even when 4 valid wrapper
      // calls also appear in the log.
      let nativeHeader = affectedDisk([record])
      nativeHeader.files?.installerLog = Data(
        ("Omarchy native Swift Stage 1 installation log\n"
          + String(decoding: Self.affectedPythonLog, as: UTF8.self)).utf8)
      assertRefusal(nativeHeader, unmatched)

      // Three complete calls followed by a torn fourth DiskUtil.addPartition call -> refused.
      let tornFourthCall = affectedDisk([record])
      tornFourthCall.files?.installerLog = Data(
        """
        12-22 14:12 root         INFO     DiskUtil.addPartition(disk0s2, apfs, Omarchy, 2499805184)
        12-22 14:13 root         INFO     DiskUtil.addPartition(disk0s3, %EFI%, %noformat%, 524288000)
        12-22 14:13 root         INFO     DiskUtil.addPartition(disk0s4, %Linux%, %noformat%, 2147483648)
        12-22 14:13 root         INFO     DiskUtil.addPartition(disk0s5, %Linux%
        """.utf8)
      assertRefusal(tornFourthCall, unmatched)

      // Four complete calls followed by a fifth truncated DiskUtil.addPartition line missing `(` -> refused.
      let tornFifthCall = affectedDisk([record])
      tornFifthCall.files?.installerLog = Data(
        (String(decoding: Self.affectedPythonLog, as: UTF8.self)
          + "\n12-22 14:14 root         INFO     DiskUtil.addPartition\n").utf8)
      assertRefusal(tornFifthCall, unmatched)

      // Fewer than 4 DiskUtil.addPartition calls (for example resumed 3-call log) -> refused.
      let threeWrapperCalls = affectedDisk([record])
      threeWrapperCalls.files?.installerLog = Data(
        """
        12-22 14:13 root         INFO     DiskUtil.addPartition(disk0s3, %EFI%, %noformat%, 524288000)
        12-22 14:13 root         INFO     DiskUtil.addPartition(disk0s4, %Linux%, %noformat%, 2147483648)
        12-22 14:13 root         INFO     DiskUtil.addPartition(disk0s5, %Linux%, %noformat%, 132300000000)
        """.utf8)
      assertRefusal(threeWrapperCalls, unmatched)
    }

    func testNormalInstallLogsWithDebugVolumeNameOrInvalidUTF8StayRemovable() throws {
      let validFourLines = Self.members.map { part in
        "12-22 14:14 root INFO New partition: Partition(name='\(part.identifier)', offset=\(part.offset), size=\(part.size), free=False, type='\(part.type)', uuid='\(part.uuid)', desc=None)"
      }.joined(separator: "\n")

      // A DEBUG diskutil line naming a volume `New partition: Scratch` alongside four valid
      // creation records must still parse and keep an ordinary install removable.
      let withDebugVolumeName = affectedDisk([])
      withDebugVolumeName.files?.installerLog = Data(
        ("12-22 14:11 root DEBUG VolumeName: 'New partition: Scratch'\n" + validFourLines + "\n")
          .utf8)
      let planWithVolumeName = try OmarchyRemovalPlan(disks: withDebugVolumeName)
      XCTAssertEqual(planWithVolumeName.kind, .installation)
      XCTAssertEqual(planWithVolumeName.members.map(\.uuid), Self.members.map(\.uuid))

      // An invalid UTF-8 byte in an unrelated log line alongside four valid creation records
      // must keep parity with `NativeRawPartitionWriter.parseInstallerLog` and stay removable.
      let withInvalidUTF8 = affectedDisk([])
      var bytes = Data("12-22 14:11 root DEBUG raw=".utf8)
      bytes.append(contentsOf: [0xFF, 0xFE, 0x0A])
      bytes.append(Data((validFourLines + "\n").utf8))
      withInvalidUTF8.files?.installerLog = bytes
      let planWithInvalidUTF8 = try OmarchyRemovalPlan(disks: withInvalidUTF8)
      XCTAssertEqual(planWithInvalidUTF8.kind, .installation)
      XCTAssertEqual(planWithInvalidUTF8.members.map(\.uuid), Self.members.map(\.uuid))
    }

    func testAllESPAndStartupContainerChecksStillApplyWithCompletedReceipt() throws {
      let record = try XCTUnwrap(completedJournal().parsed)

      let noESPBoot = affectedDisk([record])
      noESPBoot.files?.espBootObject = nil
      assertRefusal(
        noESPBoot,
        "its EFI partition has no m1n1 boot object (m1n1/boot.bin or m1n1/boot-ctxr.bin)")

      let noStubInfo = affectedDisk([record])
      noStubInfo.files?.stubInfo = nil
      assertRefusal(noStubInfo, "its EFI partition has no readable asahi/stub_info.json")

      let wrongStubInfo = affectedDisk([record])
      wrongStubInfo.files?.stubInfo = Data(#"{"vgid":"\#(F.id(701))"}"#.utf8)
      assertRefusal(
        wrongStubInfo,
        "the asahi/stub_info.json on its EFI partition names a different startup container")

      let fullSystem = affectedDisk([record])
      fullSystem.files?.stubHasLibrary = true
      assertRefusal(
        fullSystem,
        "its startup container holds a full system (a Library folder), unlike a startup container made by the Asahi installer"
      )

      let noStubBoot = affectedDisk([record])
      noStubBoot.files?.stubBootObject = nil
      assertRefusal(
        noStubBoot,
        "its startup container has no m1n1 boot object (Finish Installation.app or Aurora/Recovery/InstallData)"
      )

      let wrongESPLink = affectedDisk([record])
      wrongESPLink.files?.stubBootObject = Data(
        "##m1n1_ver##1\0STACKBOTchosen.asahi,efi-system-partition=\(F.id(77).lowercased())\n\0"
          .utf8)
      assertRefusal(
        wrongESPLink,
        "the m1n1 boot object in its startup container doesn’t point to this EFI partition")
    }

    func testMissingUnreadableOrNonEmptyInstallerLogNeverUsesCompletedReceipt() throws {
      let record = try XCTUnwrap(completedJournal().parsed)

      let missing = affectedDisk([record])
      missing.files?.installerLog = nil
      assertRefusal(missing, "its EFI partition has no installer record (asahi/installer.log)")

      let unreadable = affectedDisk([record])
      unreadable.files?.installerLog = Data(
        "INFO New partition: Partition(name='disk0s3', malformed\n".utf8)
      assertRefusal(
        unreadable,
        "the installer record on its EFI partition (asahi/installer.log) has entries that couldn’t be read"
      )

      // Partial log naming only 3 of 4 partitions must NOT fall back to the completed receipt.
      let partial = affectedDisk([record])
      let threeLines = Self.members.prefix(3).map { part in
        "INFO New partition: Partition(name='\(part.identifier)', offset=\(part.offset), size=\(part.size), free=False, type='\(part.type)', uuid='\(part.uuid)', desc=None)"
      }.joined(separator: "\n")
      partial.files?.installerLog = Data(threeLines.utf8)
      assertRefusal(
        partial,
        "the installer record on its EFI partition doesn’t match the disk: disk0s6 wasn’t created by that installer"
      )
    }

    func testProvenByCompletedInstallReceiptIsDisjointFromStoppedInstallProof() throws {
      // Synthetic double-record case: stub_info.json is missing, so stoppedInstallProof
      // succeeds via interruptedInstalls. provenByCompletedInstallReceipt must stay false.
      let completed = try XCTUnwrap(completedJournal().parsed)
      var interrupted = OmarchyRemovalInterruptedInstallTests.Journal(
        planOffset: Self.members[0].offset,
        planLength: Self.members[3].end - Self.members[0].offset,
        stub: Self.members[0]
      )
      interrupted.engine = "v0.9.2-omarchy.20261106.2a7496426118"
      interrupted.recorded = Self.members
      let stopped = try XCTUnwrap(interrupted.parsed)

      let disk = affectedDisk([completed])
      disk.files?.stubInfo = nil
      disk.files?.interruptedInstalls = [stopped]
      let plan = try OmarchyRemovalPlan(disks: disk)
      let installation = try XCTUnwrap(plan.installation)
      let evidence = try XCTUnwrap(plan.evidence)
      XCTAssertTrue(evidence.provenByStoppedInstall(installation))
      XCTAssertFalse(evidence.provenByCompletedInstallReceipt(installation))
    }

    func testMismatchedOrAmbiguousCompletedReceiptsAreRefused() throws {
      let mismatch = "the installer’s verified record of this installation doesn’t match the disk"

      // Wrong apfs_vgid.
      var wrongVGID = completedJournal()
      wrongVGID.apfsVGID = F.id(801)
      assertRefusal(affectedDisk([try XCTUnwrap(wrongVGID.parsed)]), mismatch)

      // Wrong root partition UUID.
      var wrongRoot = completedJournal()
      let root = wrongRoot.recorded[3]
      wrongRoot.recorded[3] = RemovalPartition(
        identifier: root.identifier, uuid: F.id(802), type: root.type, offset: root.offset,
        size: root.size, name: root.name)
      assertRefusal(affectedDisk([try XCTUnwrap(wrongRoot.parsed)]), mismatch)

      // Wrong root partition size.
      var wrongSize = completedJournal()
      wrongSize.recorded[3] = RemovalPartition(
        identifier: root.identifier, uuid: root.uuid, type: root.type, offset: root.offset,
        size: root.size - 4096, name: root.name)
      assertRefusal(affectedDisk([try XCTUnwrap(wrongSize.parsed)]), mismatch)

      // Receipt for a different startup container proves nothing about this one.
      var otherStub = completedJournal()
      otherStub.recorded[0] = RemovalPartition(
        identifier: otherStub.stub.identifier, uuid: F.id(803), type: otherStub.stub.type,
        offset: otherStub.stub.offset, size: otherStub.stub.size, name: otherStub.stub.name)
      otherStub.stub = otherStub.recorded[0]
      assertRefusal(
        affectedDisk([try XCTUnwrap(otherStub.parsed)]),
        "the installer record on its EFI partition doesn’t match the disk: disk0s3, disk0s4, disk0s5, disk0s6 weren’t created by that installer"
      )

      // Two completed receipts naming the same startup container are ambiguous.
      let first = try XCTUnwrap(completedJournal().parsed)
      var secondJournal = completedJournal()
      secondJournal.engine = "v0.9.2-omarchy.20261223.f682ec0434ee"
      let second = try XCTUnwrap(secondJournal.parsed)
      assertRefusal(
        affectedDisk([first, second]),
        "the installer record on its EFI partition doesn’t match the disk: disk0s3, disk0s4, disk0s5, disk0s6 weren’t created by that installer"
      )
    }

    // MARK: Reading the Helper's Directory & End-to-End Helper Flow

    func testCompletedReceiptsRequirePrivateUnlinkedFilesAndVetoConflictingSiblingJournal() throws {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      let directory = root.appendingPathComponent("execution-journals")
      try FileManager.default.createDirectory(
        at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      defer { try? FileManager.default.removeItem(at: root) }

      let journal = completedJournal()
      let name = String(repeating: "2", count: 64) + ".jsonl"
      func write(_ data: Data, _ file: String) throws {
        let url = directory.appendingPathComponent(file)
        try data.write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
      }
      try write(journal.transcript, name)
      try write(journal.target, name + ".apfs-target-prepared.evidence")
      try write(journal.installed, name + ".stub-and-esp-installed.evidence")
      try write(journal.handoff, name + ".recovery-handoff-prepared.evidence")
      try write(journal.receipt, name + ".partitions.receipt")

      let read = { MacRemovalDiskOperator.completedInstallReceipts(in: directory, owner: getuid()) }
      XCTAssertEqual(read(), [try XCTUnwrap(journal.parsed)])

      // Wrong owner is rejected.
      XCTAssertEqual(MacRemovalDiskOperator.completedInstallReceipts(in: directory, owner: 0), [])

      // Non-private (0644) or executable (0700) evidence file is rejected.
      let installedURL = directory.appendingPathComponent(name + ".stub-and-esp-installed.evidence")
      for badMode in [0o644, 0o700] {
        try FileManager.default.setAttributes(
          [.posixPermissions: badMode], ofItemAtPath: installedURL.path)
        XCTAssertEqual(read(), [])
      }
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o600], ofItemAtPath: installedURL.path)
      XCTAssertEqual(read(), [try XCTUnwrap(journal.parsed)])

      // Hard-linked companion file (nlink > 1) is rejected.
      let hardlinkURL = root.appendingPathComponent("hardlink-installed.evidence")
      XCTAssertEqual(Darwin.link(installedURL.path, hardlinkURL.path), 0)
      XCTAssertEqual(read(), [])
      try FileManager.default.removeItem(at: hardlinkURL)
      XCTAssertEqual(read(), [try XCTUnwrap(journal.parsed)])

      // Symlinked companion file is rejected.
      try FileManager.default.removeItem(at: installedURL)
      try FileManager.default.createSymbolicLink(
        at: installedURL, withDestinationURL: directory.appendingPathComponent(name))
      XCTAssertEqual(read(), [])

      // Missing handoff evidence is rejected.
      try FileManager.default.removeItem(at: installedURL)
      try write(journal.installed, name + ".stub-and-esp-installed.evidence")
      let handoffURL = directory.appendingPathComponent(
        name + ".recovery-handoff-prepared.evidence")
      try FileManager.default.removeItem(at: handoffURL)
      XCTAssertEqual(read(), [])
      try write(journal.handoff, name + ".recovery-handoff-prepared.evidence")
      XCTAssertEqual(read(), [try XCTUnwrap(journal.parsed)])

      // Non-0700 (0755, 0500) or symlinked directory is rejected.
      for badDirMode in [0o755, 0o500] {
        try FileManager.default.setAttributes(
          [.posixPermissions: badDirMode], ofItemAtPath: directory.path)
        XCTAssertEqual(read(), [])
      }
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o700], ofItemAtPath: directory.path)
      let link = root.appendingPathComponent("linked")
      try FileManager.default.createSymbolicLink(at: link, withDestinationURL: directory)
      XCTAssertEqual(MacRemovalDiskOperator.completedInstallReceipts(in: link, owner: getuid()), [])

      // Unrelated older journal naming a DIFFERENT stub and partition UUIDs is cleanly ignored.
      let otherName = String(repeating: "3", count: 64) + ".jsonl"
      var other = completedJournal()
      other.engine = Self.olderEngine
      other.recorded = Self.members.enumerated().map { idx, part in
        RemovalPartition(
          identifier: part.identifier, uuid: F.id(950 + idx), type: part.type, offset: part.offset,
          size: part.size, name: part.name)
      }
      other.stub = other.recorded[0]
      try write(other.transcript, otherName)
      try write(other.target, otherName + ".apfs-target-prepared.evidence")
      try write(other.installed, otherName + ".stub-and-esp-installed.evidence")
      try write(other.handoff, otherName + ".recovery-handoff-prepared.evidence")
      try write(other.receipt, otherName + ".partitions.receipt")
      XCTAssertEqual(read(), [try XCTUnwrap(journal.parsed)])

      // A damaged sibling journal naming the SAME stub UUID vetoes that stub as ambiguous.
      let siblingName = String(repeating: "4", count: 64) + ".jsonl"
      try write(journal.transcript, siblingName)
      try write(journal.target, siblingName + ".apfs-target-prepared.evidence")
      try write(Data("{corrupt".utf8), siblingName + ".partitions.receipt")
      XCTAssertEqual(read(), [])
      try FileManager.default.removeItem(at: directory.appendingPathComponent(siblingName))
      try FileManager.default.removeItem(
        at: directory.appendingPathComponent(siblingName + ".apfs-target-prepared.evidence"))
      try FileManager.default.removeItem(
        at: directory.appendingPathComponent(siblingName + ".partitions.receipt"))
      XCTAssertEqual(read(), [try XCTUnwrap(journal.parsed)])

      // Leftover sibling `.apfs-target-prepared.evidence` WITHOUT its `.jsonl` still vetoes.
      let orphanTargetBase = String(repeating: "5", count: 64) + ".jsonl"
      let orphanTargetURL = directory.appendingPathComponent(
        orphanTargetBase + ".apfs-target-prepared.evidence")
      try write(journal.target, orphanTargetBase + ".apfs-target-prepared.evidence")
      XCTAssertEqual(read(), [])
      try FileManager.default.removeItem(at: orphanTargetURL)
      XCTAssertEqual(read(), [try XCTUnwrap(journal.parsed)])

      // Sibling with missing/corrupt target evidence whose `.partitions.receipt` names the same
      // startup partition (even with different Linux partitions) still vetoes.
      let siblingReceiptName = String(repeating: "6", count: 64) + ".jsonl"
      var conflictingReceiptJournal = completedJournal()
      conflictingReceiptJournal.recorded[3] = RemovalPartition(
        identifier: Self.members[3].identifier, uuid: F.id(960), type: Self.members[3].type,
        offset: Self.members[3].offset, size: Self.members[3].size, name: Self.members[3].name)
      try write(conflictingReceiptJournal.transcript, siblingReceiptName)
      try write(Data("{corrupt".utf8), siblingReceiptName + ".apfs-target-prepared.evidence")
      try write(conflictingReceiptJournal.receipt, siblingReceiptName + ".partitions.receipt")
      XCTAssertEqual(read(), [])
      // Also vetoes when target evidence AND `.jsonl` are both missing, leaving only the receipt.
      try FileManager.default.removeItem(at: directory.appendingPathComponent(siblingReceiptName))
      try FileManager.default.removeItem(
        at: directory.appendingPathComponent(siblingReceiptName + ".apfs-target-prepared.evidence"))
      XCTAssertEqual(read(), [])
      try FileManager.default.removeItem(
        at: directory.appendingPathComponent(siblingReceiptName + ".partitions.receipt"))
      XCTAssertEqual(read(), [try XCTUnwrap(journal.parsed)])

      // A damaged sibling receipt whose first partition names the same startup UUID followed by
      // a corrupt (`null`) second element still vetoes.
      let damagedReceiptName =
        String(repeating: "7", count: 64) + ".jsonl.PARTITIONS.RECEIPT"
      let damagedReceipt = Data(
        #"{"plan_digest":"deadbeef","partitions":[{"uuid":"\#(journal.stub.uuid)","offset_bytes":0,"size_bytes":1},null]}"#
          .utf8)
      try write(damagedReceipt, damagedReceiptName)
      XCTAssertEqual(read(), [])
      try FileManager.default.removeItem(at: directory.appendingPathComponent(damagedReceiptName))
      XCTAssertEqual(read(), [try XCTUnwrap(journal.parsed)])

      // An unrelated sibling receipt whose first UUID is a different startup partition does NOT
      // falsely veto even if a later (non-startup) slot happens to mention the candidate UUID.
      let nonStartupSlotReceiptName =
        String(repeating: "8", count: 64) + ".jsonl.partitions.receipt"
      let nonStartupSlotReceipt = Data(
        #"{"plan_digest":"deadbeef","partitions":[{"uuid":"\#(F.id(970))","offset_bytes":0,"size_bytes":1},{"uuid":"\#(journal.stub.uuid)","offset_bytes":1,"size_bytes":1}]}"#
          .utf8)
      try write(nonStartupSlotReceipt, nonStartupSlotReceiptName)
      XCTAssertEqual(read(), [try XCTUnwrap(journal.parsed)])
      try FileManager.default.removeItem(
        at: directory.appendingPathComponent(nonStartupSlotReceiptName))
    }

    func testHelperEndToEndRemovesAffectedInstallAndRetiresCompletedJournal() async throws {
      let workingDirectory = FileManager.default.temporaryDirectory.appendingPathComponent(
        "completed-receipt-e2e-\(UUID().uuidString)")
      let journalsDir = workingDirectory.appendingPathComponent(
        "execution-journals", isDirectory: true)
      try FileManager.default.createDirectory(
        at: journalsDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o700], ofItemAtPath: workingDirectory.path)
      defer { try? FileManager.default.removeItem(at: workingDirectory) }

      let journal = completedJournal()
      let stem = journal.planDigest
      let name = stem + ".jsonl"
      func write(_ data: Data, _ file: String) throws {
        let url = journalsDir.appendingPathComponent(file)
        try data.write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
      }
      try write(journal.transcript, name)
      try write(journal.target, name + ".apfs-target-prepared.evidence")
      try write(journal.installed, name + ".stub-and-esp-installed.evidence")
      try write(journal.handoff, name + ".recovery-handoff-prepared.evidence")
      try write(journal.receipt, name + ".partitions.receipt")

      let disk = affectedDisk([])
      disk.afterReviewEvidence = { _ in }
      let journalsReloadingDisk = ReloadingCompletedReceiptDisk(
        base: disk, journalsDir: journalsDir, owner: getuid())
      let service = ClosedEngineHelperServer(
        workingDirectory: workingDirectory,
        executor: CompletedReceiptUnusedHandoffExecutor(),
        credentialValidator: CompletedReceiptAllowCredentials(),
        removalDisks: journalsReloadingDisk,
        removalAdminValidator: { _ in },
        selfUninstaller: CompletedReceiptRecordingUninstaller()
      )

      let inspection = try await service.removal(
        ticketID: nil, confirmation: "", authorization: nil)
      let ticket = try XCTUnwrap(inspection.ticket)
      XCTAssertTrue(
        ticket.notes.contains { $0.contains("EFI log omitted its partition entries") })

      let authorization = try MachineOwnerAuthorization(
        username: "tester", password: Data("secret".utf8))
      let result = try await service.removal(
        ticketID: ticket.id, confirmation: ticket.confirmation, authorization: authorization)
      XCTAssertTrue(result.completed, result.message)
      XCTAssertEqual(disk.state.partitions.count, 3)
      XCTAssertEqual(journalsReloadingDisk.receiptReloadCount, 2)

      // Execution journal directory is retired under retired-execution-journals/.
      XCTAssertFalse(FileManager.default.fileExists(atPath: journalsDir.path))
      let retiredDir = workingDirectory.appendingPathComponent(
        "retired-execution-journals", isDirectory: true)
      let retiredEntries = try FileManager.default.contentsOfDirectory(
        at: retiredDir, includingPropertiesForKeys: nil)
      XCTAssertEqual(retiredEntries.count, 1)
      let retiredJournal = retiredEntries[0].appendingPathComponent(name)
      XCTAssertTrue(FileManager.default.fileExists(atPath: retiredJournal.path))
    }
  }

  private struct CompletedReceiptAllowCredentials: MachineOwnerCredentialValidating {
    func validate(_ authorization: MachineOwnerAuthorization) throws {}
  }

  private struct CompletedReceiptUnusedHandoffExecutor: ImportedEngineHandoffExecuting {
    func execute(
      _ package: ImportedEngineHandoffPackage, authorization: MachineOwnerAuthorization,
      operation: EngineHandoffOperation
    ) async throws -> Data {
      XCTFail("Removal must not use the install engine")
      throw RemovalFailure(message: "unexpected install")
    }
  }

  private final class CompletedReceiptRecordingUninstaller: HelperSelfUninstalling,
    @unchecked Sendable
  {
    let uninstallsAfterRemoval = true
    func uninstallAfterRemoval() {}
  }

  /// Wraps `FakeRemovalDisk` so every `evidence(for:disk:)` call reloads completed
  /// install receipts live from `execution-journals/` via `MacRemovalDiskOperator`,
  /// exercising both review-time discovery and pre-execution re-verification.
  private final class ReloadingCompletedReceiptDisk: RemovalDiskOperating, @unchecked Sendable {
    let base: FakeRemovalDisk
    let journalsDir: URL
    let owner: uid_t
    private(set) var receiptReloadCount = 0

    init(base: FakeRemovalDisk, journalsDir: URL, owner: uid_t) {
      self.base = base
      self.journalsDir = journalsDir
      self.owner = owner
    }

    func snapshot() throws -> RemovalSnapshot { try base.snapshot() }
    func evidence(for installation: RemovalInstallation, disk: String) throws -> RemovalEvidence {
      receiptReloadCount += 1
      base.files?.completedInstallReceipts = MacRemovalDiskOperator.completedInstallReceipts(
        in: journalsDir, owner: owner)
      return try base.evidence(for: installation, disk: disk)
    }
    func startup(_ snapshot: RemovalSnapshot) throws -> RemovalStartup {
      try base.startup(snapshot)
    }
    func setMacOSStartup(
      _ snapshot: RemovalSnapshot, nextOnly: Bool, authorization: MachineOwnerAuthorization
    ) throws {
      try base.setMacOSStartup(snapshot, nextOnly: nextOnly, authorization: authorization)
    }
    func growLimit(_ macOS: RemovalPartition, disk: String) throws -> UInt64 {
      try base.growLimit(macOS, disk: disk)
    }
    func deleteContainer(_ stub: RemovalPartition, disk: String) throws {
      try base.deleteContainer(stub, disk: disk)
    }
    func erasePartition(_ partition: RemovalPartition, disk: String) throws {
      try base.erasePartition(partition, disk: disk)
    }
    func growContainer(
      _ macOS: RemovalPartition,
      expectedContainerUUID: String,
      expectedCeiling: UInt64?,
      disk: String
    ) throws {
      try base.growContainer(
        macOS, expectedContainerUUID: expectedContainerUUID, expectedCeiling: expectedCeiling,
        disk: disk)
    }
  }
#endif
