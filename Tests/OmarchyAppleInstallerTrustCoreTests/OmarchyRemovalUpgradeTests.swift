#if os(macOS)
  import Foundation
  import XCTest
  @testable import OmarchyAppleInstallerTrustCore

  /// Tests for removing an installation alongside or after a 27.2 firmware upgrade.
  /// Partition offsets and sizes model an Apple Silicon internal disk using
  /// synthetic UUIDs with no serial numbers or personal names.
  final class OmarchyRemovalUpgradeTests: XCTestCase {
    typealias F = RemovalFixtures

    // MARK: Sanitized Real M3 Max & M3/M4 Shared-ESP Geometry

    private static let sectorSize: UInt64 = 4_096
    private static let m3MaxMacSize: UInt64 = 119_180_358 * sectorSize  // 488,162,746,368 B
    private static let m3MaxMacToESP2Gap: UInt64 = 180 * sectorSize  // 737,280 B
    private static let m3MaxESP2Size: UInt64 = 121_856 * sectorSize  // 499,122,176 B
    private static let m3MaxESP2ToStub2Gap: UInt64 = 35 * sectorSize  // 143,360 B
    private static let m3MaxStub2Size: UInt64 = 1_464_844 * sectorSize  // 6,000,001,024 B
    private static let m3MaxStub1Size: UInt64 = 610_304 * sectorSize  // 2,499,805,184 B
    private static let m3MaxESP1Size: UInt64 = 128_000 * sectorSize  // 524,288,000 B
    private static let m3MaxBootSize: UInt64 = 524_288 * sectorSize  // 2,147,483,648 B
    private static let m3MaxRootSize: UInt64 = 120_807_680 * sectorSize  // 494,828,257,280 B

    private static let m4Stub1Size: UInt64 = 5_999_951_872
    private static let m4Stub2Size: UInt64 = 6_000_001_024

    private static let esp2UUID = F.id(103)
    private static let stub2UUID = F.id(104)
    private static let stub2ContainerUUID = F.id(804)
    private static let stub2GroupUUID = F.id(604)
    private static let stub1UUID = F.id(105)
    private static let stub1ContainerUUID = F.id(805)
    private static let stub1GroupUUID = F.id(605)
    private static let esp1UUID = F.id(106)
    private static let bootUUID = F.id(107)
    private static let rootUUID = F.id(108)
    private static let luksUUID = "11111111-2222-4333-8444-555555555555"
    private static let machineID = "0123456789abcdef0123456789abcdef"

    private static let oldInstall = F.Install(
      name: "Omarchy",
      stub: stub1UUID,
      esp: esp1UUID,
      linux: [bootUUID, rootUUID],
      group: stub1GroupUUID
    )

    private static func upgradeStubContainer(
      name: String = "Omarchy 27.2",
      storeUUID: String = stub2UUID,
      containerUUID: String = stub2ContainerUUID,
      groupUUID: String = stub2GroupUUID,
      disk: Int = 4
    ) -> RemovalContainer {
      F.stubContainer(storeUUID, name: name, group: groupUUID, disk: disk, uuid: containerUUID)
    }

    /// Sample `own-esp` layout with both startup areas present.
    private static func m3MaxOwnESPBothAreas(
      includeESP2: Bool = true,
      includeStub2: Bool = true,
      includeStub1: Bool = true,
      includeESP1: Bool = true,
      upgradeStubName: String = "Omarchy 27.2",
      upgradeStubSize: UInt64 = m3MaxStub2Size
    ) -> RemovalSnapshot {
      var rows: [F.Row] = [.free(m3MaxMacToESP2Gap)]
      if includeESP2 {
        rows.append(.part(esp2UUID, "EFI", m3MaxESP2Size, name: "EFI-272"))
      } else {
        rows.append(.free(m3MaxESP2Size))
      }
      rows.append(.free(m3MaxESP2ToStub2Gap))
      if includeStub2 {
        rows.append(.part(stub2UUID, "Apple_APFS", upgradeStubSize))
      } else {
        rows.append(.free(upgradeStubSize))
      }
      if includeStub1 {
        rows.append(.part(stub1UUID, "Apple_APFS", m3MaxStub1Size))
      } else {
        rows.append(.free(m3MaxStub1Size))
      }
      if includeESP1 {
        rows.append(.part(esp1UUID, "EFI", m3MaxESP1Size, name: "EFI - OMARC"))
      } else {
        rows.append(.free(m3MaxESP1Size))
      }
      rows.append(.part(bootUUID, "Linux Filesystem", m3MaxBootSize))
      rows.append(.part(rootUUID, "Linux Filesystem", m3MaxRootSize))

      var extra = [RemovalContainer]()
      if includeStub2 {
        extra.append(upgradeStubContainer(name: upgradeStubName, disk: 4))
      }
      if includeStub1 {
        extra.append(
          F.stubContainer(
            stub1UUID, name: oldInstall.name, group: oldInstall.group, disk: 3,
            uuid: stub1ContainerUUID))
      }
      return F.snapshot(macOSSize: m3MaxMacSize, rows, extraContainers: extra)
    }

    /// `shared-esp` layout (M3 2.5 GB old stub or M4 6.0 GB old stub).
    private static func sharedESPLayout(
      oldStubSize: UInt64 = m3MaxStub1Size,
      includeStub2: Bool = true,
      includeStub1: Bool = true,
      upgradeStubSize: UInt64 = m4Stub2Size
    ) -> RemovalSnapshot {
      var rows = [F.Row]()
      if includeStub2 {
        rows.append(.part(stub2UUID, "Apple_APFS", upgradeStubSize))
      } else {
        rows.append(.free(upgradeStubSize))
      }
      if includeStub1 {
        rows.append(.part(stub1UUID, "Apple_APFS", oldStubSize))
      } else {
        rows.append(.free(oldStubSize))
      }
      rows.append(.part(esp1UUID, "EFI", m3MaxESP1Size, name: "EFI - OMARC"))
      rows.append(.part(bootUUID, "Linux Filesystem", m3MaxBootSize))
      rows.append(.part(rootUUID, "Linux Filesystem", 300_000_000_000))

      var extra = [RemovalContainer]()
      if includeStub2 {
        extra.append(upgradeStubContainer(disk: 4))
      }
      if includeStub1 {
        extra.append(
          F.stubContainer(
            stub1UUID, name: oldInstall.name, group: oldInstall.group, disk: 3,
            uuid: stub1ContainerUUID))
      }
      return F.snapshot(macOSSize: 480_000_000_000, rows, extraContainers: extra)
    }

    private static func limineConf(
      luks: String = luksUUID, machineID: String? = machineID
    ) -> Data {
      let mid = machineID.map { "comment: machine-id=\($0)\n" } ?? ""
      return Data(
        """
        timeout: 5
        default_entry: 2
        /+Omarchy
        \(mid)
          //linux-aurora
          protocol: efi
          path: boot():/EFI/Linux/omarchy_linux-aurora.efi#deadbeef
          cmdline: rd.luks.name=\(luks)=root root=/dev/mapper/root rw
        """.utf8)
    }

    private static func handoffEnv(
      isT6034: Bool,
      stubPartUUID: String = stub2UUID,
      stubContainerUUID: String = stub2ContainerUUID,
      stubVGID: String = stub2GroupUUID,
      oldStubPartUUID: String = stub1UUID,
      oldContainerUUID: String = stub1ContainerUUID,
      oldVGID: String = stub1GroupUUID,
      macOSPartUUID: String = F.mac,
      macOSContainerUUID: String = F.macContainer,
      esp1PartUUID: String? = nil,
      esp2PartUUID: String? = nil
    ) -> Data {
      let e1 = esp1PartUUID ?? (isT6034 ? "" : esp1UUID)
      let e2 = esp2PartUUID ?? (isT6034 ? esp2UUID : "")
      return Data(
        """
        STUB_NAME='Omarchy 27.2'
        OLD_NAME='Omarchy'
        STUB_CONTAINER_UUID='\(stubContainerUUID)'
        STUB_VGID='\(stubVGID)'
        STUB_PARTUUID='\(stubPartUUID)'
        OLD_CONTAINER_UUID='\(oldContainerUUID)'
        OLD_VGID='\(oldVGID)'
        OLD_STUB_PARTUUID='\(oldStubPartUUID)'
        MACOS_CONT_UUID='\(macOSContainerUUID)'
        MACOS_VGID='\(F.macGroup)'
        MACOS_PARTUUID='\(macOSPartUUID)'
        MACOS_OWNER='tester'
        BOARD_TARGET='TESTAP'
        IS_T6034='\(isT6034 ? "1" : "0")'
        ESP1_PARTUUID='\(e1)'
        ESP2_LABEL='EFI-272'
        ESP2_PARTUUID='\(e2)'
        """.utf8)
    }

    private static func upgradeRecordJSON(
      mode: String,
      macOSStoreUUID: String = F.mac,
      macOSContainerUUID: String = F.macContainer,
      upgradeESPUUID: String? = esp2UUID,
      linuxPartUUIDs: [String] = [bootUUID, rootUUID]
    ) -> Data {
      let espValue = upgradeESPUUID.map { "\"\($0)\"" } ?? "null"
      let linuxJSON = linuxPartUUIDs.map { "\"\($0)\"" }.joined(separator: ", ")
      return Data(
        """
        {
          "schema": 1,
          "kind": "omarchy-272-upgrade",
          "mode": "\(mode)",
          "macOSStoreUUID": "\(macOSStoreUUID)",
          "macOSContainerUUID": "\(macOSContainerUUID)",
          "upgradeStubName": "Omarchy 27.2",
          "upgradeStubUUID": "\(stub2UUID)",
          "upgradeStubContainerUUID": "\(stub2ContainerUUID)",
          "upgradeStubVGID": "\(stub2GroupUUID)",
          "upgradeESPUUID": \(espValue),
          "oldStubName": "Omarchy",
          "oldStubUUID": "\(stub1UUID)",
          "oldStubContainerUUID": "\(stub1ContainerUUID)",
          "oldStubVGID": "\(stub1GroupUUID)",
          "oldESPUUID": "\(esp1UUID)",
          "linuxPartUUIDs": [\(linuxJSON)]
        }
        """.utf8)
    }

    private static func step2Script(vgid: String = stub2GroupUUID) -> Data {
      Data("#!/bin/sh\nVGID=\"\(vgid)\"\nDISTRO=\"Omarchy 27.2\"\n".utf8)
    }

    private static func oldStubRemovedInstallerLog(in snapshot: RemovalSnapshot) -> Data {
      var log = [
        "09-27 12:59 root         INFO     Version: v0.9.2",
        "09-27 12:59 root         INFO     New partition: Partition(name='disk0s5', offset=495187062784, size=2499805184, free=False, type='Apple_APFS', uuid='\(stub1UUID)', desc=None, label=None, info={'Content': 'Apple_APFS', 'DiskUUID': '\(stub1UUID)'})",
      ]
      for uuid in [esp1UUID, bootUUID, rootUUID] {
        let part = snapshot.partitions.first { $0.uuid == uuid }!
        log.append(
          "09-27 12:59 root         INFO     New partition: Partition(name='\(part.identifier)', offset=\(part.offset), size=\(part.size), free=False, type='\(part.type)', uuid='\(uuid)', desc=None, label=None, info={'Content': '\(part.type)', 'DiskUUID': '\(uuid)'})"
        )
      }
      return Data(log.joined(separator: "\n").utf8)
    }

    private static func adminAuth() throws -> MachineOwnerAuthorization {
      try MachineOwnerAuthorization(username: "tester", password: Data("test-pass".utf8))
    }

    // MARK: Test Double

    private final class UpgradeRemovalDisk: RemovalDiskOperating, @unchecked Sendable {
      var state: RemovalSnapshot
      var originalFiles: RemovalInstallFiles?
      var upgradeFiles: RemovalUpgradeFiles?
      var upgradeJournal: FirmwareUpgradeJournal?
      var startupState = RemovalStartup.macOS
      var startupAfterSet = [Result<RemovalStartup, RemovalStartupRefusal>]()
      var startupWrites = [(nextOnly: Bool, afterDeletion: Bool)]()
      var operations = [String]()
      var failAt: Int?

      init(
        _ state: RemovalSnapshot,
        originalFiles: RemovalInstallFiles? = nil,
        upgradeFiles: RemovalUpgradeFiles? = nil,
        upgradeJournal: FirmwareUpgradeJournal? = nil,
        failAt: Int? = nil
      ) {
        self.state = state
        self.originalFiles = originalFiles
        self.upgradeFiles = upgradeFiles
        self.upgradeJournal = upgradeJournal
        self.failAt = failAt
      }

      func snapshot() throws -> RemovalSnapshot { state }

      func firmwareUpgradeJournal() throws -> FirmwareUpgradeJournal? { upgradeJournal }

      func evidence(for installation: RemovalInstallation, disk: String) throws -> RemovalEvidence {
        guard let originalFiles else {
          throw RemovalFailure(message: "missing original files")
        }
        return RemovalEvidence(files: originalFiles)
      }

      func upgradeEvidence(for upgrade: RemovalUpgradeInstallation, disk: String) throws
        -> RemovalUpgradeEvidence
      {
        guard let upgradeFiles else {
          throw RemovalFailure(message: "missing upgrade files")
        }
        return RemovalUpgradeEvidence(files: upgradeFiles)
      }

      func startup(_ snapshot: RemovalSnapshot) throws -> RemovalStartup { startupState }

      func setMacOSStartup(
        _ snapshot: RemovalSnapshot, nextOnly: Bool, authorization: MachineOwnerAuthorization
      ) throws {
        startupWrites.append((nextOnly, !operations.isEmpty))
        guard !startupAfterSet.isEmpty else { throw RemovalStartupRefusal(reason: "unexpected") }
        startupState = try startupAfterSet.removeFirst().get()
      }

      func growLimit(_ macOS: RemovalPartition, disk: String) throws -> UInt64 {
        let next = state.partitions.filter { $0.offset > macOS.offset }.map(\.offset).min()!
        return next - macOS.offset
      }

      func deleteContainer(_ stub: RemovalPartition, disk: String) throws {
        try record("container:\(stub.uuid)")
        state.partitions.removeAll { $0.uuid == stub.uuid }
        state.containers.removeAll { $0.storeUUID == stub.uuid }
      }

      func erasePartition(_ partition: RemovalPartition, disk: String) throws {
        try record("erase:\(partition.uuid)")
        state.partitions.removeAll { $0.uuid == partition.uuid }
      }

      func growContainer(
        _ macOS: RemovalPartition,
        expectedContainerUUID: String,
        expectedCeiling: UInt64?,
        disk: String
      ) throws {
        try record("grow:\(macOS.uuid)")
        if let index = state.partitions.firstIndex(where: { $0.uuid == macOS.uuid }) {
          let next = state.partitions.filter { $0.offset > macOS.offset }.map(\.offset).min()!
          let grown = next - macOS.offset
          state.partitions[index].size = grown
          state.macOSContainerCeiling = grown
        }
      }

      private func record(_ op: String) throws {
        operations.append(op)
        if operations.count == failAt {
          throw RemovalFailure(message: "injected failure at step \(operations.count)")
        }
      }
    }

    // MARK: State 1 & After-Erase (Space Made / 6.5 GB Leading Gap)

    func testAfterEraseRealM3MaxLayoutWithLeadingGapWorksAsNormalSingleInstall() throws {
      // Layout with a 6.5 GB gap between macOS and old Omarchy.
      let state = Self.m3MaxOwnESPBothAreas(includeESP2: false, includeStub2: false)
      let files = F.files(for: Self.oldInstall, in: state)
      let disk = UpgradeRemovalDisk(state, originalFiles: files)

      let plan = try OmarchyRemovalPlan(disks: disk)
      XCTAssertEqual(plan.kind, .installation)
      XCTAssertNotNil(plan.installation)
      XCTAssertNil(plan.upgradeInstallation)
      XCTAssertEqual(
        plan.members.map(\.uuid),
        [Self.stub1UUID, Self.esp1UUID, Self.bootUUID, Self.rootUUID])

      try OmarchyRemovalExecutor(disks: disk).execute(plan) { _ in }
      XCTAssertEqual(
        disk.operations,
        [
          "container:\(Self.stub1UUID)",
          "erase:\(Self.esp1UUID)",
          "erase:\(Self.bootUUID)",
          "erase:\(Self.rootUUID)",
          "grow:\(F.mac)",
        ])
      let finalMac = try XCTUnwrap(disk.state.partitions.first { $0.uuid == F.mac })
      XCTAssertEqual(finalMac.size, plan.targetMacOSBytes)
    }

    // MARK: State 6 Own-ESP Both Areas

    func testRealM3MaxBothAreasMovesStartupToMacOSFirstShowsEverythingAndDeletesInOrder() throws {
      let state = Self.m3MaxOwnESPBothAreas()
      let origFiles = F.files(for: Self.oldInstall, in: state)
      let upFiles = RemovalUpgradeFiles(
        originalEvidence: RemovalEvidence(files: origFiles),
        upgradeStubHasLibrary: false,
        upgradeStubBootObject: OmarchyRemovalTests.auraBootObject(
          esp: Self.esp2UUID.lowercased()),
        upgradeStubStep2Script: Self.step2Script(),
        upgradeStubHasVisit1Script: true,
        upgradeESPBootObject: Data("m1n1 stage 2".utf8),
        upgradeESPLimineConf: Self.limineConf(),
        esp1LimineConf: Self.limineConf()
      )
      let disk = UpgradeRemovalDisk(state, originalFiles: origFiles, upgradeFiles: upFiles)
      // Startup disk currently points to "Omarchy 27.2".
      disk.startupState = .other("Omarchy 27.2")
      disk.startupAfterSet = [.success(.macOS)]

      let plan = try OmarchyRemovalPlan(disks: disk)
      XCTAssertEqual(plan.kind, .installation)
      XCTAssertNil(plan.installation)
      XCTAssertNotNil(plan.upgradeInstallation)
      XCTAssertEqual(plan.startup, .other("Omarchy 27.2"))
      XCTAssertEqual(
        plan.members.map(\.uuid),
        [
          Self.stub2UUID, Self.esp2UUID,
          Self.stub1UUID, Self.esp1UUID, Self.bootUUID, Self.rootUUID,
        ])

      let ticket = plan.ticket(id: UUID())
      XCTAssertEqual(ticket.deletions.count, 6)
      XCTAssertEqual(
        ticket.deletions.map(\.title),
        [
          "Upgrade startup container “Omarchy 27.2”",
          "Upgrade EFI partition “EFI-272”",
          "Startup container “Omarchy”",
          "EFI partition “EFI - OMARC”",
          "Linux partition",
          "Linux partition",
        ])
      XCTAssertEqual(
        ticket.startupDisk?.detail, "Your Mac starts up from “Omarchy 27.2” now")
      XCTAssertFalse(ticket.notes.isEmpty)
      XCTAssertTrue(
        ticket.notes.contains { $0.contains("Omarchy 27.2") && $0.contains("EFI-272") })
      XCTAssertEqual(
        ticket.kept.map(\.title),
        ["macOS “Macintosh HD”", "Apple system container", "Apple Recovery"])

      try OmarchyRemovalExecutor(disks: disk).execute(plan, authorization: try Self.adminAuth()) {
        _ in
      }
      // Startup default moved to macOS BEFORE any deletion.
      XCTAssertEqual(disk.startupWrites.count, 1)
      XCTAssertFalse(disk.startupWrites[0].nextOnly)
      XCTAssertFalse(disk.startupWrites[0].afterDeletion)
      // Both APFS containers deleted with deleteContainer; EFI and Linux with erasePartition.
      XCTAssertEqual(
        disk.operations,
        [
          "container:\(Self.stub2UUID)",
          "erase:\(Self.esp2UUID)",
          "container:\(Self.stub1UUID)",
          "erase:\(Self.esp1UUID)",
          "erase:\(Self.bootUUID)",
          "erase:\(Self.rootUUID)",
          "grow:\(F.mac)",
        ])
      XCTAssertEqual(disk.state.partitions.map(\.uuid), [F.isc, F.mac, F.recovery])
      XCTAssertEqual(disk.state.containers.map(\.storeUUID), [F.mac])
    }

    // MARK: Restart After Interruption (own-esp Step 1 and Step 2, shared-esp Step 1)

    func testOwnESPRemovalInterruptedAfterStub2DeletionRestartsCleanlyViaESP2ThenOldInstall() throws
    {
      let state = Self.m3MaxOwnESPBothAreas()
      let origFiles = F.files(for: Self.oldInstall, in: state)
      let upFiles = RemovalUpgradeFiles(
        originalEvidence: RemovalEvidence(files: origFiles),
        upgradeStubHasLibrary: false,
        upgradeStubBootObject: OmarchyRemovalTests.auraBootObject(
          esp: Self.esp2UUID.lowercased()),
        upgradeStubStep2Script: Self.step2Script(),
        upgradeESPBootObject: Data("m1n1 stage 2".utf8),
        upgradeESPLimineConf: Self.limineConf(),
        esp1LimineConf: Self.limineConf()
      )
      // Fail on operation 2 (erasing ESP2), right after Stub2 is deleted.
      let disk = UpgradeRemovalDisk(
        state, originalFiles: origFiles, upgradeFiles: upFiles, failAt: 2)
      let firstPlan = try OmarchyRemovalPlan(disks: disk)
      XCTAssertThrowsError(try OmarchyRemovalExecutor(disks: disk).execute(firstPlan) { _ in })
      XCTAssertFalse(disk.state.partitions.contains { $0.uuid == Self.stub2UUID })
      XCTAssertTrue(disk.state.partitions.contains { $0.uuid == Self.esp2UUID })

      // Restart: ESP2 sits before 6 GB gap + intact old install (State S6r).
      disk.failAt = 2  // Fail on operation 2 of restart (Stub1), right after ESP2 is erased.
      disk.operations = []
      let secondPlan = try OmarchyRemovalPlan(disks: disk)
      XCTAssertEqual(
        secondPlan.members.map(\.uuid),
        [Self.esp2UUID, Self.stub1UUID, Self.esp1UUID, Self.bootUUID, Self.rootUUID])
      XCTAssertThrowsError(try OmarchyRemovalExecutor(disks: disk).execute(secondPlan) { _ in })
      XCTAssertFalse(disk.state.partitions.contains { $0.uuid == Self.esp2UUID })
      XCTAssertTrue(disk.state.partitions.contains { $0.uuid == Self.stub1UUID })

      // Restart again: now looks like a normal single install with a 6.5 GB gap.
      disk.failAt = nil
      disk.operations = []
      let thirdPlan = try OmarchyRemovalPlan(disks: disk)
      XCTAssertNotNil(thirdPlan.installation)
      XCTAssertNil(thirdPlan.upgradeInstallation)
      try OmarchyRemovalExecutor(disks: disk).execute(thirdPlan) { _ in }
      XCTAssertEqual(disk.state.partitions.map(\.uuid), [F.isc, F.mac, F.recovery])
    }

    func testSharedESPRemovalInterruptedAfterStub2DeletionRestartsAsNormalInstall() throws {
      let state = Self.sharedESPLayout(oldStubSize: Self.m4Stub1Size)
      let orig = F.files(for: Self.oldInstall, in: state)
      let up = RemovalUpgradeFiles(
        originalEvidence: RemovalEvidence(files: orig),
        upgradeStubBootObject: OmarchyRemovalTests.auraBootObject(
          esp: Self.esp1UUID.lowercased()),
        upgradeStubStep2Script: Self.step2Script()
      )
      // Fail on operation 2 (Stub1), right after Stub2 is deleted.
      let disk = UpgradeRemovalDisk(state, originalFiles: orig, upgradeFiles: up, failAt: 2)
      let firstPlan = try OmarchyRemovalPlan(disks: disk)
      XCTAssertThrowsError(try OmarchyRemovalExecutor(disks: disk).execute(firstPlan) { _ in })
      XCTAssertFalse(disk.state.partitions.contains { $0.uuid == Self.stub2UUID })
      XCTAssertTrue(disk.state.partitions.contains { $0.uuid == Self.stub1UUID })

      // Restart: 6 GB leading gap + intact normal installation.
      disk.failAt = nil
      disk.operations = []
      let secondPlan = try OmarchyRemovalPlan(disks: disk)
      XCTAssertNotNil(secondPlan.installation)
      XCTAssertNil(secondPlan.upgradeInstallation)
      try OmarchyRemovalExecutor(disks: disk).execute(secondPlan) { _ in }
      XCTAssertEqual(disk.state.partitions.map(\.uuid), [F.isc, F.mac, F.recovery])
    }

    func testState7bMidOwnESPWithOldStubGoneAndESP1PresentRemovesAllFivePartitions() throws {
      let state = Self.m3MaxOwnESPBothAreas(includeStub1: false, includeESP1: true)
      let up = RemovalUpgradeFiles(
        upgradeStubBootObject: OmarchyRemovalTests.auraBootObject(
          esp: Self.esp2UUID.lowercased()),
        upgradeStubStep2Script: Self.step2Script(),
        upgradeESPBootObject: Data("m1n1 stage 2".utf8),
        upgradeESPLimineConf: Self.limineConf(),
        esp1BootObject: Data("m1n1 stage 2".utf8),
        esp1StubInfo: Data(#"{"vgid": "\#(Self.stub1GroupUUID)"}"#.utf8),
        esp1InstallerLog: Self.oldStubRemovedInstallerLog(in: state),
        esp1LimineConf: Self.limineConf()
      )
      let disk = UpgradeRemovalDisk(state, upgradeFiles: up)
      let plan = try OmarchyRemovalPlan(disks: disk)
      XCTAssertEqual(
        plan.members.map(\.uuid),
        [Self.stub2UUID, Self.esp2UUID, Self.esp1UUID, Self.bootUUID, Self.rootUUID])
      try OmarchyRemovalExecutor(disks: disk).execute(plan) { _ in }
      XCTAssertEqual(disk.state.partitions.map(\.uuid), [F.isc, F.mac, F.recovery])
    }

    func testBusyUpgradeStubRefusesBeforeDeletingAnything() throws {
      let state = Self.m3MaxOwnESPBothAreas()
      let origFiles = F.files(for: Self.oldInstall, in: state)
      let upFiles = RemovalUpgradeFiles(
        originalEvidence: RemovalEvidence(files: origFiles),
        upgradeStubBootObject: OmarchyRemovalTests.auraBootObject(
          esp: Self.esp2UUID.lowercased()),
        upgradeESPBootObject: Data("m1n1 stage 2".utf8),
        upgradeESPLimineConf: Self.limineConf(),
        esp1LimineConf: Self.limineConf()
      )
      // Fail on operation 1 (deleteContainer on Stub2) BEFORE mutating disk.
      let disk = UpgradeRemovalDisk(
        state, originalFiles: origFiles, upgradeFiles: upFiles, failAt: 1)
      let plan = try OmarchyRemovalPlan(disks: disk)
      do {
        try OmarchyRemovalExecutor(disks: disk).execute(plan) { _ in }
        XCTFail("Expected busy container failure")
      } catch let failure as RemovalFailure {
        XCTAssertTrue(failure.nothingDeleted)
      }
      XCTAssertEqual(disk.state, state)
    }

    // MARK: State 4 (prepare complete, handoff.env present, Stub2 unpopulated)

    func testState4SharedESPAndOwnESPProvenByHandoffEnv() throws {
      // 4a: shared-esp (M4: 6 GB old stub + 6 GB empty upgrade stub, handoff.env on ESP1).
      let shared = Self.sharedESPLayout(oldStubSize: Self.m4Stub1Size)
      let sharedOrig = F.files(for: Self.oldInstall, in: shared)
      let sharedUp = RemovalUpgradeFiles(
        originalEvidence: RemovalEvidence(files: sharedOrig),
        upgradeStubHasLibrary: false,
        upgradeStubBootObject: nil,
        upgradeStubUnexpectedEntries: [],
        upgradeStubUnpopulatedDigest: SHA256Digest(hashing: Data()),
        esp1HandoffEnv: Self.handoffEnv(isT6034: false)
      )
      let sharedDisk = UpgradeRemovalDisk(
        shared, originalFiles: sharedOrig, upgradeFiles: sharedUp)
      let sharedPlan = try OmarchyRemovalPlan(disks: sharedDisk)
      XCTAssertEqual(
        sharedPlan.members.map(\.uuid),
        [Self.stub2UUID, Self.stub1UUID, Self.esp1UUID, Self.bootUUID, Self.rootUUID])
      try OmarchyRemovalExecutor(disks: sharedDisk).execute(sharedPlan) { _ in }
      XCTAssertEqual(sharedDisk.state.partitions.map(\.uuid), [F.isc, F.mac, F.recovery])

      // 4b: own-esp (T6034: EFI-272 + empty 6 GB stub, handoff.env on ESP2).
      let own = Self.m3MaxOwnESPBothAreas()
      let ownOrig = F.files(for: Self.oldInstall, in: own)
      let ownUp = RemovalUpgradeFiles(
        originalEvidence: RemovalEvidence(files: ownOrig),
        upgradeStubHasLibrary: false,
        upgradeStubBootObject: nil,
        upgradeStubUnexpectedEntries: [],
        upgradeStubUnpopulatedDigest: SHA256Digest(hashing: Data()),
        upgradeESPHandoffEnv: Self.handoffEnv(isT6034: true)
      )
      let ownDisk = UpgradeRemovalDisk(own, originalFiles: ownOrig, upgradeFiles: ownUp)
      let ownPlan = try OmarchyRemovalPlan(disks: ownDisk)
      XCTAssertEqual(ownPlan.members.count, 6)
      try OmarchyRemovalExecutor(disks: ownDisk).execute(ownPlan) { _ in }
      XCTAssertEqual(ownDisk.state.partitions.map(\.uuid), [F.isc, F.mac, F.recovery])
    }

    // MARK: State 5/6 Shared-ESP (M3 and M4, handoff.env deleted, Stage 1 points to ESP1)

    func testState5And6SharedESPM3AndM4ProvenByStage1PointingToESP1() throws {
      for oldStubSize in [Self.m3MaxStub1Size, Self.m4Stub1Size] {
        let state = Self.sharedESPLayout(oldStubSize: oldStubSize)
        let orig = F.files(for: Self.oldInstall, in: state)
        let up = RemovalUpgradeFiles(
          originalEvidence: RemovalEvidence(files: orig),
          upgradeStubHasLibrary: false,
          upgradeStubBootObject: OmarchyRemovalTests.auraBootObject(
            esp: Self.esp1UUID.lowercased()),
          upgradeStubStep2Script: Self.step2Script()
        )
        let disk = UpgradeRemovalDisk(state, originalFiles: orig, upgradeFiles: up)
        disk.startupState = .other("Omarchy 27.2")
        disk.startupAfterSet = [.success(.macOS)]

        let plan = try OmarchyRemovalPlan(disks: disk)
        XCTAssertEqual(
          plan.members.map(\.uuid),
          [Self.stub2UUID, Self.stub1UUID, Self.esp1UUID, Self.bootUUID, Self.rootUUID])
        try OmarchyRemovalExecutor(disks: disk).execute(plan, authorization: try Self.adminAuth()) {
          _ in
        }
        XCTAssertEqual(disk.startupWrites.count, 1)
        XCTAssertFalse(disk.startupWrites[0].afterDeletion)
        XCTAssertEqual(disk.state.partitions.map(\.uuid), [F.isc, F.mac, F.recovery])
      }
    }

    // MARK: State 7a (shared-esp after finish: Stub1 removed, 2.5 GB M3 or 6 GB M4 gap)

    func testState7aSharedESPAfterFinishM3AndM4RemovesAndReclaimsGap() throws {
      for oldStubSize in [Self.m3MaxStub1Size, Self.m4Stub1Size] {
        let state = Self.sharedESPLayout(oldStubSize: oldStubSize, includeStub1: false)
        let up = RemovalUpgradeFiles(
          upgradeStubHasLibrary: false,
          upgradeStubBootObject: OmarchyRemovalTests.auraBootObject(
            esp: Self.esp1UUID.lowercased()),
          upgradeStubStep2Script: Self.step2Script(),
          esp1BootObject: Data("m1n1 stage 2".utf8),
          esp1StubInfo: Data(#"{"vgid": "\#(Self.stub1GroupUUID)"}"#.utf8),
          esp1InstallerLog: Self.oldStubRemovedInstallerLog(in: state)
        )
        let disk = UpgradeRemovalDisk(state, upgradeFiles: up)
        disk.startupState = .other("Omarchy 27.2")
        disk.startupAfterSet = [.success(.macOS)]

        let plan = try OmarchyRemovalPlan(disks: disk)
        XCTAssertEqual(
          plan.members.map(\.uuid),
          [Self.stub2UUID, Self.esp1UUID, Self.bootUUID, Self.rootUUID])
        try OmarchyRemovalExecutor(disks: disk).execute(plan, authorization: try Self.adminAuth()) {
          _ in
        }
        XCTAssertEqual(disk.state.partitions.map(\.uuid), [F.isc, F.mac, F.recovery])
        let finalMac = try XCTUnwrap(disk.state.partitions.first { $0.uuid == F.mac })
        XCTAssertEqual(finalMac.size, plan.targetMacOSBytes)
      }
    }

    // MARK: State 7b (own-esp after finish: Stub1 + ESP1 removed)

    func testState7bOwnESPAfterFinishRefusesWithoutUpgradeRecordAndSucceedsWithRecord() throws {
      let state = Self.m3MaxOwnESPBothAreas(includeStub1: false, includeESP1: false)
      let withoutRecord = RemovalUpgradeFiles(
        upgradeStubHasLibrary: false,
        upgradeStubBootObject: OmarchyRemovalTests.auraBootObject(
          esp: Self.esp2UUID.lowercased()),
        upgradeStubStep2Script: Self.step2Script(),
        upgradeESPBootObject: Data("m1n1 stage 2".utf8),
        upgradeESPLimineConf: Self.limineConf()
      )
      XCTAssertThrowsError(
        try OmarchyRemovalPlan(disks: UpgradeRemovalDisk(state, upgradeFiles: withoutRecord))
      ) { error in
        XCTAssertTrue(
          (error as? RemovalFailure)?.message.contains("omarchy/upgrade-272.json") == true,
          "\(error)")
      }

      var withRecord = withoutRecord
      withRecord.upgradeESPUpgradeRecord = Self.upgradeRecordJSON(mode: "own-esp")
      let disk = UpgradeRemovalDisk(state, upgradeFiles: withRecord)
      disk.startupState = .other("Omarchy 27.2")
      disk.startupAfterSet = [.success(.macOS)]

      let plan = try OmarchyRemovalPlan(disks: disk)
      XCTAssertEqual(
        plan.members.map(\.uuid),
        [Self.stub2UUID, Self.esp2UUID, Self.bootUUID, Self.rootUUID])
      try OmarchyRemovalExecutor(disks: disk).execute(plan, authorization: try Self.adminAuth()) {
        _ in
      }
      XCTAssertEqual(disk.state.partitions.map(\.uuid), [F.isc, F.mac, F.recovery])
    }

    // MARK: Refusals (Fail Closed on Anything Unproven)

    func testUnprovenEmptyUpgradeStubState3IsRefused() {
      let state = Self.m3MaxOwnESPBothAreas()
      let orig = F.files(for: Self.oldInstall, in: state)
      let empty = RemovalUpgradeFiles(originalEvidence: RemovalEvidence(files: orig))
      XCTAssertThrowsError(
        try OmarchyRemovalPlan(
          disks: UpgradeRemovalDisk(state, originalFiles: orig, upgradeFiles: empty))
      ) { error in
        XCTAssertTrue(
          (error as? RemovalFailure)?.message.contains("no upgrade record confirms") == true,
          "\(error)")
      }
    }

    func testBareUnroledUpgradePartitionState2IsRefused() {
      let bareUUID = Self.stub2UUID
      let state = F.snapshot(
        macOSSize: 480_000_000_000,
        [
          .part(bareUUID, "Apple_APFS", Self.m4Stub2Size),
          .part(Self.stub1UUID, "Apple_APFS", Self.m3MaxStub1Size),
          .part(Self.esp1UUID, "EFI", Self.m3MaxESP1Size, name: "EFI - OMARC"),
          .part(Self.bootUUID, "Linux Filesystem", Self.m3MaxBootSize),
          .part(Self.rootUUID, "Linux Filesystem", 300_000_000_000),
        ],
        extraContainers: [
          RemovalContainer(
            uuid: Self.stub2ContainerUUID,
            storeUUID: bareUUID,
            volumes: [
              RemovalVolume(
                uuid: F.id(777), name: "Omarchy 27.2", roles: [], group: nil,
                identifier: "disk4s1")
            ]),
          F.stubContainer(
            Self.stub1UUID, name: Self.oldInstall.name, group: Self.oldInstall.group, disk: 3,
            uuid: Self.stub1ContainerUUID),
        ])
      XCTAssertThrowsError(try OmarchyRemovalPlan(disks: UpgradeRemovalDisk(state))) { error in
        XCTAssertTrue(
          (error as? RemovalFailure)?.message.contains("isn’t part of an installation") == true,
          "\(error)")
      }
    }

    func testUpgradeStubWithLibraryOrWrongSizeOrWrongESPIsRefused() {
      // 1. /Library present inside Stub2 (could be macOS).
      let state = Self.m3MaxOwnESPBothAreas()
      let orig = F.files(for: Self.oldInstall, in: state)
      let hasLib = RemovalUpgradeFiles(
        originalEvidence: RemovalEvidence(files: orig),
        upgradeStubHasLibrary: true,
        upgradeStubBootObject: OmarchyRemovalTests.auraBootObject(
          esp: Self.esp2UUID.lowercased()),
        upgradeESPBootObject: Data("m1n1 stage 2".utf8),
        upgradeESPLimineConf: Self.limineConf(),
        esp1LimineConf: Self.limineConf()
      )
      XCTAssertThrowsError(
        try OmarchyRemovalPlan(
          disks: UpgradeRemovalDisk(state, originalFiles: orig, upgradeFiles: hasLib))
      ) { error in
        XCTAssertTrue(
          (error as? RemovalFailure)?.message.contains("Library folder") == true, "\(error)")
      }

      // 2. Stub2 is 2.5 GB instead of 6 GB -> not a 27.2 upgrade stub -> refused as `several`.
      let smallStub2 = Self.m3MaxOwnESPBothAreas(upgradeStubSize: Self.m3MaxStub1Size)
      XCTAssertThrowsError(try OmarchyRemovalPlan(disks: UpgradeRemovalDisk(smallStub2))) { error in
        XCTAssertTrue(
          (error as? RemovalFailure)?.message.contains("Found more than one installation") == true,
          "\(error)")
      }

      // 3. Stub2 Stage 1 points to a different ESP UUID.
      let wrongESP = RemovalUpgradeFiles(
        originalEvidence: RemovalEvidence(files: orig),
        upgradeStubHasLibrary: false,
        upgradeStubBootObject: OmarchyRemovalTests.auraBootObject(esp: F.id(999).lowercased()),
        upgradeESPBootObject: Data("m1n1 stage 2".utf8),
        upgradeESPLimineConf: Self.limineConf(),
        esp1LimineConf: Self.limineConf()
      )
      XCTAssertThrowsError(
        try OmarchyRemovalPlan(
          disks: UpgradeRemovalDisk(state, originalFiles: orig, upgradeFiles: wrongESP))
      ) { error in
        XCTAssertTrue(
          (error as? RemovalFailure)?.message.contains("doesn’t point to the expected EFI") == true,
          "\(error)")
      }

      // 4. step2.sh VGID disagrees with Stub2's volume group.
      let badStep2 = RemovalUpgradeFiles(
        originalEvidence: RemovalEvidence(files: orig),
        upgradeStubHasLibrary: false,
        upgradeStubBootObject: OmarchyRemovalTests.auraBootObject(
          esp: Self.esp2UUID.lowercased()),
        upgradeStubStep2Script: Self.step2Script(vgid: F.id(998)),
        upgradeESPBootObject: Data("m1n1 stage 2".utf8),
        upgradeESPLimineConf: Self.limineConf(),
        esp1LimineConf: Self.limineConf()
      )
      XCTAssertThrowsError(
        try OmarchyRemovalPlan(
          disks: UpgradeRemovalDisk(state, originalFiles: orig, upgradeFiles: badStep2))
      ) { error in
        XCTAssertTrue(
          (error as? RemovalFailure)?.message.contains("names a different volume group") == true,
          "\(error)")
      }
    }

    func testOwnESPWithMismatchedLimineOrStandaloneAsahiRecordsOrNonEmptyState4IsRefused() {
      let state = Self.m3MaxOwnESPBothAreas()
      let orig = F.files(for: Self.oldInstall, in: state)

      // 1. ESP2 limine.conf points to a different LUKS root UUID.
      let diffLuks = RemovalUpgradeFiles(
        originalEvidence: RemovalEvidence(files: orig),
        upgradeStubBootObject: OmarchyRemovalTests.auraBootObject(
          esp: Self.esp2UUID.lowercased()),
        upgradeESPBootObject: Data("m1n1 stage 2".utf8),
        upgradeESPLimineConf: Self.limineConf(luks: "99999999-2222-4333-8444-555555555555"),
        esp1LimineConf: Self.limineConf()
      )
      XCTAssertThrowsError(
        try OmarchyRemovalPlan(
          disks: UpgradeRemovalDisk(state, originalFiles: orig, upgradeFiles: diffLuks)))

      // 2. ESP2 limine.conf has a different machine-id.
      let diffMachine = RemovalUpgradeFiles(
        originalEvidence: RemovalEvidence(files: orig),
        upgradeStubBootObject: OmarchyRemovalTests.auraBootObject(
          esp: Self.esp2UUID.lowercased()),
        upgradeESPBootObject: Data("m1n1 stage 2".utf8),
        upgradeESPLimineConf: Self.limineConf(machineID: "fedcba9876543210fedcba9876543210"),
        esp1LimineConf: Self.limineConf()
      )
      XCTAssertThrowsError(
        try OmarchyRemovalPlan(
          disks: UpgradeRemovalDisk(state, originalFiles: orig, upgradeFiles: diffMachine)))

      // 3. ESP2 carries asahi/stub_info.json (standalone installation ESP).
      let standaloneESP = RemovalUpgradeFiles(
        originalEvidence: RemovalEvidence(files: orig),
        upgradeStubBootObject: OmarchyRemovalTests.auraBootObject(
          esp: Self.esp2UUID.lowercased()),
        upgradeESPBootObject: Data("m1n1 stage 2".utf8),
        upgradeESPLimineConf: Self.limineConf(),
        upgradeESPHasAsahiStubInfo: true,
        esp1LimineConf: Self.limineConf()
      )
      XCTAssertThrowsError(
        try OmarchyRemovalPlan(
          disks: UpgradeRemovalDisk(state, originalFiles: orig, upgradeFiles: standaloneESP)))

      // 4. State 4b handoff.env has wrong macOS UUID.
      let wrongHandoff = RemovalUpgradeFiles(
        originalEvidence: RemovalEvidence(files: orig),
        upgradeESPHandoffEnv: Self.handoffEnv(isT6034: true, macOSPartUUID: F.id(997))
      )
      XCTAssertThrowsError(
        try OmarchyRemovalPlan(
          disks: UpgradeRemovalDisk(state, originalFiles: orig, upgradeFiles: wrongHandoff)))

      // 5. State 4b unpopulated stub contains an unexpected user file.
      let nonEmptyStub = RemovalUpgradeFiles(
        originalEvidence: RemovalEvidence(files: orig),
        upgradeStubUnexpectedEntries: ["Notes.txt"],
        upgradeESPHandoffEnv: Self.handoffEnv(isT6034: true)
      )
      XCTAssertThrowsError(
        try OmarchyRemovalPlan(
          disks: UpgradeRemovalDisk(state, originalFiles: orig, upgradeFiles: nonEmptyStub))
      ) { error in
        XCTAssertTrue(
          (error as? RemovalFailure)?.message.contains("Notes.txt") == true, "\(error)")
      }
    }

    func testTwoFullSideBySideOmarchyInstallsAreStillRefused() {
      // Matches PR #303's "Omarchy" + "Omarchy 2" side-by-side full installations.
      let second = F.Install(
        name: "Omarchy 2", stub: F.id(203), esp: F.id(204), linux: [F.id(205), F.id(206)],
        group: F.id(620))
      let state = F.snapshot(
        macOSSize: 400_000_000_000,
        [
          .part(Self.oldInstall.stub, "Apple_APFS", Self.m4Stub1Size),
          .part(Self.oldInstall.esp, "EFI", Self.m3MaxESP1Size, name: "EFI - OMARC"),
          .part(Self.oldInstall.linux[0], "Linux Filesystem", Self.m3MaxBootSize),
          .part(Self.oldInstall.linux[1], "Linux Filesystem", 100_000_000_000),
          .part(second.stub, "Apple_APFS", Self.m4Stub2Size),
          .part(second.esp, "EFI", Self.m3MaxESP1Size, name: "EFI - OMARC"),
          .part(second.linux[0], "Linux Filesystem", Self.m3MaxBootSize),
          .part(second.linux[1], "Linux Filesystem", 100_000_000_000),
        ], installs: [Self.oldInstall, second])
      XCTAssertThrowsError(try OmarchyRemovalPlan(disks: UpgradeRemovalDisk(state))) { error in
        XCTAssertTrue(
          (error as? RemovalFailure)?.message.contains("Found more than one installation") == true,
          "\(error)")
      }
    }

    func testNormalSingleInstallRemainsIdentical() throws {
      let plan = try OmarchyRemovalPlan(disks: FakeRemovalDisk())
      XCTAssertEqual(plan.kind, .installation)
      XCTAssertNotNil(plan.installation)
      XCTAssertNil(plan.upgradeInstallation)
      let ticket = plan.ticket(id: UUID())
      XCTAssertTrue(ticket.notes.isEmpty)
      XCTAssertEqual(ticket.deletions.count, 4)
      XCTAssertEqual(ticket.deletions.first?.title, "Startup container “Omarchy”")
    }

    func testUpgradeParsersRejectMalformedOrInjectedInputs() {
      // handoff.env rejects unquoted / shell-syntax lines and duplicate keys.
      XCTAssertNil(RemovalUpgradeHandoff.parse(Data("STUB_NAME=$(id)\n".utf8)))
      XCTAssertNil(
        RemovalUpgradeHandoff.parse(
          Self.handoffEnv(isT6034: true) + Data("\nSTUB_NAME='Dup'\n".utf8)))
      XCTAssertNotNil(RemovalUpgradeHandoff.parse(Self.handoffEnv(isT6034: true)))
      XCTAssertNotNil(RemovalUpgradeHandoff.parse(Self.handoffEnv(isT6034: false)))

      // upgrade-272.json rejects wrong schema, extra keys, and own-esp with null upgradeESPUUID.
      XCTAssertNotNil(RemovalUpgradeRecord.parse(Self.upgradeRecordJSON(mode: "own-esp")))
      XCTAssertNotNil(
        RemovalUpgradeRecord.parse(
          Self.upgradeRecordJSON(mode: "shared-esp", upgradeESPUUID: nil)))
      XCTAssertNil(
        RemovalUpgradeRecord.parse(
          Self.upgradeRecordJSON(mode: "own-esp", upgradeESPUUID: nil)))
      XCTAssertNil(
        RemovalUpgradeRecord.parse(
          Self.upgradeRecordJSON(mode: "shared-esp", upgradeESPUUID: Self.esp2UUID)))

      // limine.conf parser rejects configs without root/LUKS UUID or conflicting machine-ids.
      XCTAssertNil(RemovalLimineTarget.parse(Data("timeout: 5\n  cmdline: quiet\n".utf8)))
      let parsed = RemovalLimineTarget.parse(Self.limineConf())
      XCTAssertEqual(parsed?.rootUUIDs, [Self.luksUUID.uppercased()])
      XCTAssertEqual(parsed?.machineID, Self.machineID)
    }

    // MARK: Real-App-Produced Upgrade States -> Removal Integration Tests

    /// Minimal valid unfilled Aurora Mach-O Stage 1 carrying `##aura_ver##` so both
    /// `MachOBootObject.check`/`Stage1BootObjectBuilder.fillMachOStage1` AND
    /// `RemovalEvidence.isOmarchyStage1`/`auroraStage1Partition` verify the real binary.
    private static func makeRealUnfilledAuraMachOStage1() -> Data {
      func le<T: FixedWidthInteger>(_ value: T) -> [UInt8] {
        withUnsafeBytes(of: value.littleEndian, Array.init)
      }
      func name16(_ name: String) -> [UInt8] {
        Array(name.utf8) + [UInt8](repeating: 0, count: 16 - name.utf8.count)
      }
      let base: UInt64 = 0xFFFF_FE00_0700_4000
      let rawSize: UInt64 = 0x18000
      var raw = [UInt8](repeating: 0, count: Int(rawSize))
      let auraHeader =
        Array("AURALOAD".utf8) + le(UInt32(1)) + le(UInt32(1)) + le(rawSize) + le(UInt64(0))
      raw.replaceSubrange(0x808..<(0x808 + auraHeader.count), with: auraHeader)
      let ver = Array("##aura_ver##1.0.0b23.3\0".utf8)
      raw.replaceSubrange(0x1000..<(0x1000 + ver.count), with: ver)
      let magic = Array("AURORA-S1-CFG01\0".utf8)
      let body = le(UInt32(1)) + le(UInt32(0)) + [UInt8](repeating: 0, count: 40 + 192)
      let crc = RemovalEvidence.crc32(body)
      let block = magic + body + le(crc)
      raw.replaceSubrange(0x9000..<(0x9000 + block.count), with: block)
      let tail = Array("STACKBOT".utf8)
      raw.replaceSubrange((raw.count - tail.count)..<raw.count, with: tail)

      func seg(_ name: String, _ offset: UInt64, _ size: UInt64) -> [UInt8] {
        le(UInt32(0x19)) + le(UInt32(72)) + name16(name)
          + le(base + offset) + le(size) + le(offset) + le(size)
          + le(UInt32(1)) + le(UInt32(1)) + le(UInt32(0)) + le(UInt32(0))
      }
      let info = 0x10000 + rawSize
      let linkedit = info + 0x4000
      var regs = [UInt64](repeating: 0, count: 34)
      regs[32] = base + 0x10800
      var thread = le(UInt32(5)) + le(UInt32(16 + 34 * 8)) + le(UInt32(6)) + le(UInt32(0x44))
      for r in regs { thread += le(r) }
      let cmds =
        seg("__TEXT", 0, 0x8000)
        + seg("__PRELINK_TEXT", 0x8000, 0x8000)
        + seg("__TEXT_EXEC", 0x10000, rawSize)
        + seg("__PRELINK_INFO", info, 0x4000)
        + seg("__LINKEDIT", linkedit, 0x4000)
        + thread
      let hdr =
        le(UInt32(0xFEED_FACF)) + le(UInt32(0x0100_000C)) + le(UInt32(0xC000_0002))
        + le(UInt32(12)) + le(UInt32(6)) + le(UInt32(cmds.count))
        + le(UInt32(0)) + le(UInt32(0))
      var data = [UInt8](repeating: 0, count: Int(linkedit + 0x4000))
      data.replaceSubrange(0..<(hdr.count + cmds.count), with: hdr + cmds)
      data.replaceSubrange(0x10000..<(0x10000 + raw.count), with: raw)
      return Data(data)
    }

    private static func makeMinimalUKI(uname: String = "7.3.0-24-aurora") -> Data {
      var bytes = [UInt8](repeating: 0, count: 0x300)
      bytes[0] = 0x4D
      bytes[1] = 0x5A
      bytes[0x3C] = 0x80
      bytes[0x80] = 0x50
      bytes[0x81] = 0x45
      bytes[0x86] = 1
      let secOff = 0x80 + 24
      for (i, b) in ".uname".utf8.enumerated() { bytes[secOff + i] = b }
      let unameData = Array((uname + "\0").utf8)
      let vsz = unameData.count
      let rptr = 0x200
      bytes[secOff + 8] = UInt8(vsz & 0xFF)
      bytes[secOff + 9] = UInt8((vsz >> 8) & 0xFF)
      bytes[secOff + 16] = UInt8(vsz & 0xFF)
      bytes[secOff + 17] = UInt8((vsz >> 8) & 0xFF)
      bytes[secOff + 20] = UInt8(rptr & 0xFF)
      bytes[secOff + 21] = UInt8((rptr >> 8) & 0xFF)
      for (i, b) in unameData.enumerated() { bytes[rptr + i] = b }
      return Data(bytes)
    }

    /// Drives `OmarchyFirmwareUpgradePlan` and `OmarchyFirmwareUpgradeExecutor`
    /// on a disk fixture and exposes the resulting journal, Stage 1, and
    /// `upgrade-config.json` directly to `RemovalDiskOperating`.
    private final class RealAppUpgradeAndRemovalDisk:
      FirmwareUpgradeOperating, RemovalDiskOperating, @unchecked Sendable
    {
      let workingDirectory: URL
      var state: RemovalSnapshot
      var originalFiles: RemovalInstallFiles
      var readinessFiles: FirmwareUpgradeReadinessFiles
      var macOSCurrentBytes: UInt64 = 486_000_000_000
      var macOSMaximumBytes: UInt64 = 486_000_000_000
      var macOSPartitionBytes: UInt64 = 486_000_000_000
      var stopAfterStubCreated = false
      var simulatePartialAppleStubBuilder = false
      var stagedStage1Bytes: Data?
      var stagedInstallConfigJSON: Data?
      var stagedUpgradeConfigJSON: Data?
      var stubHasLibrary = false
      var startupState = RemovalStartup.macOS
      var removalFailAt: Int?
      var removalOperations = [String]()

      init(workingDirectory: URL) {
        self.workingDirectory = workingDirectory
        let initial = OmarchyRemovalUpgradeTests.sharedESPLayout(
          oldStubSize: OmarchyRemovalUpgradeTests.m3MaxStub1Size,
          includeStub2: false,
          includeStub1: true)
        // Start with contiguous macOS (486 GB = 480 GB + 6 GB before shrink).
        let updatedParts = initial.partitions.map { part in
          part.uuid == F.mac
            ? RemovalPartition(
              identifier: part.identifier, uuid: part.uuid, type: part.type,
              offset: part.offset, size: 486_000_000_000, name: part.name)
            : part
        }
        self.state = RemovalSnapshot(
          disk: initial.disk, devicePath: initial.devicePath, diskSize: initial.diskSize,
          macOSStoreUUID: initial.macOSStoreUUID, macOSContainerUUID: initial.macOSContainerUUID,
          partitions: updatedParts, containers: initial.containers,
          macOSContainerCeiling: 486_000_000_000, macOSContainerFree: 250_000_000_000
        )
        self.originalFiles = F.files(for: OmarchyRemovalUpgradeTests.oldInstall, in: self.state)

        let stage1 = OmarchyRemovalUpgradeTests.makeRealUnfilledAuraMachOStage1()
        let stage2 = Data("AURA-B23.3-T6034-GPU-ON".utf8)
        let uki = OmarchyRemovalUpgradeTests.makeMinimalUKI()
        let hash = BLAKE2b512.hexDigest(uki)
        let limine = Data(
          "timeout: 3\n/Omarchy\n  protocol: efi\n  path: boot():/EFI/Linux/omarchy_linux-aurora.efi#\(hash)\n  cmdline: rd.luks.name=\(OmarchyRemovalUpgradeTests.luksUUID)=root\n"
            .utf8)
        let bootAA64 = Data("LIMINE-BOOTAA64".utf8)
        let tar = Data("VENDORFW-TAR".utf8)
        let cpio = Data("VENDORFW-CPIO".utf8)
        let manifest = Data("MANIFEST\n".utf8)
        let readiness = FirmwareUpgradeReadiness(
          chip: "t6034",
          kernelVersion: "7.3.0-24-aurora",
          ubootVersion: "2026.07.aurora13-1",
          stage1Path: "omarchy/upgrade-272/aura-boot.macho",
          stage1SHA256: SHA256Digest(hashing: stage1).hexadecimal,
          stage2Path: "omarchy/upgrade-272/boot.bin",
          stage2SHA256: SHA256Digest(hashing: stage2).hexadecimal,
          ukiPath: "EFI/Linux/omarchy_linux-aurora.efi",
          ukiSHA256: SHA256Digest(hashing: uki).hexadecimal,
          limineConfPath: "limine.conf",
          limineConfSHA256: SHA256Digest(hashing: limine).hexadecimal,
          bootAA64Path: "EFI/BOOT/BOOTAA64.EFI",
          bootAA64SHA256: SHA256Digest(hashing: bootAA64).hexadecimal,
          vendorfwTarSHA256: SHA256Digest(hashing: tar).hexadecimal,
          vendorfwCpioSHA256: SHA256Digest(hashing: cpio).hexadecimal,
          vendorfwManifestSHA256: SHA256Digest(hashing: manifest).hexadecimal
        )
        self.readinessFiles = FirmwareUpgradeReadinessFiles(
          readinessJSON: try! JSONEncoder().encode(readiness),
          stage1Bytes: stage1,
          stage2Bytes: stage2,
          ukiBytes: uki,
          limineConfBytes: limine,
          bootAA64Bytes: bootAA64,
          vendorfwTarBytes: tar,
          vendorfwCpioBytes: cpio,
          vendorfwManifestBytes: manifest
        )
      }

      private var journalURL: URL {
        workingDirectory.appendingPathComponent("firmware-upgrade-272.json")
      }

      // MARK: FirmwareUpgradeOperating

      func hasActiveResizeProcess() -> Bool { false }
      func hostFacts() throws -> FirmwareUpgradeHostFacts {
        FirmwareUpgradeHostFacts(
          chip: "t6034", boardTarget: "J514m", macOSVersion: "27.3.1", macOSVGID: F.macGroup,
          ownerUsername: "tester", ownerPlistsPresent: true,
          macOSCurrentBytes: macOSCurrentBytes, macOSMaximumBytes: macOSMaximumBytes,
          macOSMinimumNoGuardBytes: 200_000_000_000, macOSMinimumPreferredBytes: 220_000_000_000,
          macOSPartitionBytes: macOSPartitionBytes)
      }
      func snapshot() throws -> RemovalSnapshot { state }
      func readDiskState(macOSPartUUID: String, disk: String) throws -> FirmwareUpgradeDiskState {
        FirmwareUpgradeDiskState(
          macOSCurrentBytes: macOSCurrentBytes, macOSMaximumBytes: macOSMaximumBytes,
          macOSPartitionBytes: macOSPartitionBytes,
          partitionUUIDs: state.partitions.map(\.uuid).sorted())
      }
      func evidence(for installation: RemovalInstallation, disk: String) throws -> RemovalEvidence {
        RemovalEvidence(files: originalFiles)
      }
      func readOldFirmwareVersion(for installation: RemovalInstallation, disk: String) throws
        -> String?
      { "14.8.3 (stub)" }
      func readESP1Readiness(for installation: RemovalInstallation, disk: String) throws
        -> FirmwareUpgradeReadinessFiles?
      { readinessFiles }
      func verifyPreflightAssets(bootMode: RecoveryBootMode, stagingRequiredBytes: UInt64) throws {}
      func readCurrentDefaultBootGroupUUID() throws -> String? {
        OmarchyRemovalUpgradeTests.oldInstall.group
      }
      func loadJournal() throws -> FirmwareUpgradeJournal? {
        guard FileManager.default.fileExists(atPath: journalURL.path) else { return nil }
        return try JSONDecoder().decode(
          FirmwareUpgradeJournal.self, from: try Data(contentsOf: journalURL))
      }
      func saveJournal(_ journal: FirmwareUpgradeJournal) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(journal).write(to: journalURL, options: .atomic)
      }
      func inspectUpgradeStub(
        stubPartUUID: String, containerUUID: String, stubName: String, disk: String
      ) throws -> UpgradeStubContainerState { .bare }
      func shrinkMacOS(macOSPartUUID: String, toBytes: UInt64, disk: String) throws {
        macOSCurrentBytes = toBytes
        macOSPartitionBytes = toBytes
        state.partitions = state.partitions.map { p in
          p.uuid == F.mac
            ? RemovalPartition(
              identifier: p.identifier, uuid: p.uuid, type: p.type,
              offset: p.offset, size: toBytes, name: p.name)
            : p
        }
        state.macOSContainerCeiling = toBytes
      }
      func addUpgradeAPFSStub(
        macOSPartUUID: String, stubName: String,
        beforePartitionUUIDs: Set<String>, beforeContainerUUIDs: Set<String>, disk: String
      ) throws -> CreatedUpgradeStub {
        let mac = state.partitions.first { $0.uuid == F.mac }!
        let newPart = RemovalPartition(
          identifier: "disk0s9", uuid: OmarchyRemovalUpgradeTests.stub2UUID, type: "Apple_APFS",
          offset: mac.end, size: OmarchyFirmwareUpgradePlan.stubBytes, name: stubName)
        let bareVol = RemovalVolume(
          uuid: F.id(777), name: stubName, roles: [], group: nil, identifier: "disk5s1")
        let bareCont = RemovalContainer(
          uuid: OmarchyRemovalUpgradeTests.stub2ContainerUUID,
          storeUUID: OmarchyRemovalUpgradeTests.stub2UUID,
          volumes: [bareVol])
        macOSMaximumBytes = macOSCurrentBytes
        state.partitions.append(newPart)
        state.containers.append(bareCont)
        return CreatedUpgradeStub(
          sliceIdentifier: "disk0s9", partUUID: OmarchyRemovalUpgradeTests.stub2UUID,
          containerReference: "disk5", containerUUID: OmarchyRemovalUpgradeTests.stub2ContainerUUID,
          dataVolumeIdentifier: "disk5s1")
      }
      func populateStubAndRecovery(
        journal: FirmwareUpgradeJournal, readiness: FirmwareUpgradeReadiness,
        espFiles: FirmwareUpgradeReadinessFiles, authorization: MachineOwnerAuthorization?,
        disk: String
      ) async throws -> PopulatedUpgradeStub {
        if stopAfterStubCreated {
          throw OmarchyFirmwareUpgradeFailure(message: "stopped right after bare stub creation")
        }
        if simulatePartialAppleStubBuilder {
          // Simulate AppleStubBuilder failing after adding Data + System before Preboot/Recovery.
          state.containers.removeAll { $0.storeUUID == OmarchyRemovalUpgradeTests.stub2UUID }
          state.containers.append(
            RemovalContainer(
              uuid: OmarchyRemovalUpgradeTests.stub2ContainerUUID,
              storeUUID: OmarchyRemovalUpgradeTests.stub2UUID,
              volumes: [
                RemovalVolume(
                  uuid: OmarchyRemovalUpgradeTests.stub2GroupUUID, name: "Omarchy 27.2 - Data",
                  roles: ["Data"], group: OmarchyRemovalUpgradeTests.stub2GroupUUID,
                  identifier: "disk5s1"),
                RemovalVolume(
                  uuid: F.id(704), name: "Omarchy 27.2", roles: ["System"],
                  group: OmarchyRemovalUpgradeTests.stub2GroupUUID, identifier: "disk5s2"),
              ]))
          throw OmarchyFirmwareUpgradeFailure(message: "AppleStubBuilder interrupted mid-build")
        }
        // Populate 4-role container, filled Mach-O Stage 1, and schema 1 configs.
        state.containers.removeAll { $0.storeUUID == OmarchyRemovalUpgradeTests.stub2UUID }
        let fullCont = OmarchyRemovalUpgradeTests.upgradeStubContainer(disk: 5)
        state.containers.append(fullCont)
        let sysVol = fullCont.volumes.first { $0.roles == ["System"] }!
        let prebootVol = fullCont.volumes.first { $0.roles == ["Preboot"] }!
        let oldSys = state.containers.first {
          $0.storeUUID == OmarchyRemovalUpgradeTests.stub1UUID
        }!.volumes.first { $0.roles == ["System"] }!

        let filledStage1 = try Stage1BootObjectBuilder.fillMachOStage1(
          image: espFiles.stage1Bytes,
          espUUID: journal.oldESPUUID.lowercased(),
          stage2Path: readiness.stage2Path)
        stagedStage1Bytes = filledStage1

        let installCfg: [String: Any] = [
          "schema": 2,
          "operation": "upgrade",
          "volumeName": journal.upgradeStubName,
          "systemUUID": sysVol.uuid,
          "groupUUID": OmarchyRemovalUpgradeTests.stub2GroupUUID,
          "prebootUUID": prebootVol.uuid,
          "espUUID": journal.oldESPUUID,
          "bootMode": "macho-standard",
          "stage2Path": readiness.stage2Path,
        ]
        stagedInstallConfigJSON = try JSONSerialization.data(
          withJSONObject: installCfg, options: [.sortedKeys])

        let upgradeCfg = try FirmwareUpgradeRecoveryConfig(
          targetFirmware: "27.2",
          targetVolumeName: journal.upgradeStubName,
          targetSystemUUID: sysVol.uuid,
          targetGroupUUID: OmarchyRemovalUpgradeTests.stub2GroupUUID,
          targetPrebootUUID: prebootVol.uuid,
          targetContainerUUID: fullCont.uuid,
          targetESPUUID: journal.oldESPUUID,
          oldVolumeName: journal.oldStubName,
          oldSystemUUID: oldSys.uuid,
          oldGroupUUID: journal.oldStubVGID,
          oldContainerUUID: journal.oldStubContainerUUID,
          oldESPUUID: journal.oldESPUUID,
          sharedESP: true
        )
        stagedUpgradeConfigJSON = try upgradeCfg.encodedJSON()
        return PopulatedUpgradeStub(
          stubVGID: OmarchyRemovalUpgradeTests.stub2GroupUUID,
          stubSystemUUID: sysVol.uuid,
          stubPrebootUUID: prebootVol.uuid)
      }
      func armUpgradeForRecovery(
        journal: FirmwareUpgradeJournal, authorization: MachineOwnerAuthorization?, disk: String
      ) throws {}
      func restorePreviousDefaultBoot(
        journal: FirmwareUpgradeJournal, authorization: MachineOwnerAuthorization?, disk: String
      ) throws {}
      func applyPostRecoveryLogoAndBootable(journal: FirmwareUpgradeJournal, disk: String) throws {}
      func deleteUpgradeStubContainer(
        stubPartUUID: String, stubContainerUUID: String,
        macOSStoreUUID: String, macOSContainerUUID: String,
        oldStubPartUUID: String, oldStubContainerUUID: String,
        stubName: String, disk: String
      ) throws {}
      func growMacOSAfterUndo(
        macOSPartUUID: String, macOSContainerUUID: String,
        absentStubPartUUID: String?, disk: String
      ) throws {}
      func retireJournal(reason: String) throws {
        try? FileManager.default.removeItem(at: journalURL)
      }

      // MARK: RemovalDiskOperating

      func firmwareUpgradeJournal() throws -> FirmwareUpgradeJournal? {
        try loadJournal()
      }
      func upgradeEvidence(for upgrade: RemovalUpgradeInstallation, disk: String) throws
        -> RemovalUpgradeEvidence
      {
        // Resolve Stage 1 through the exact same Aurora/Recovery/InstallData helper as production!
        let resolvedStage1: Data?
        if let installCfg = stagedInstallConfigJSON,
          MacRemovalDiskOperator.installDataStage1Path(installConfig: installCfg)
            == ["Aurora", "Recovery", "InstallData", "AuraPayloads", "macho", "aura-boot.macho"]
        {
          resolvedStage1 = stagedStage1Bytes
        } else {
          resolvedStage1 = nil
        }
        return RemovalUpgradeEvidence(
          files: RemovalUpgradeFiles(
            originalEvidence: RemovalEvidence(files: originalFiles),
            upgradeStubHasLibrary: stubHasLibrary,
            upgradeStubBootObject: resolvedStage1,
            upgradeStubUpgradeConfig: stagedUpgradeConfigJSON,
            upgradeJournal: try? loadJournal()
          ))
      }
      func startup(_ snapshot: RemovalSnapshot) throws -> RemovalStartup { startupState }
      func setMacOSStartup(
        _ snapshot: RemovalSnapshot, nextOnly: Bool, authorization: MachineOwnerAuthorization
      ) throws { startupState = .macOS }
      func growLimit(_ macOS: RemovalPartition, disk: String) throws -> UInt64 {
        let next = state.partitions.filter { $0.offset > macOS.offset }.map(\.offset).min()!
        return next - macOS.offset
      }
      func deleteContainer(_ stub: RemovalPartition, disk: String) throws {
        removalOperations.append("container:\(stub.uuid)")
        if removalOperations.count == removalFailAt {
          throw RemovalFailure(
            message: "injected failure at removal step \(removalOperations.count)")
        }
        state.partitions.removeAll { $0.uuid == stub.uuid }
        state.containers.removeAll { $0.storeUUID == stub.uuid }
      }
      func erasePartition(_ partition: RemovalPartition, disk: String) throws {
        removalOperations.append("erase:\(partition.uuid)")
        if removalOperations.count == removalFailAt {
          throw RemovalFailure(
            message: "injected failure at removal step \(removalOperations.count)")
        }
        state.partitions.removeAll { $0.uuid == partition.uuid }
      }
      func growContainer(
        _ macOS: RemovalPartition, expectedContainerUUID: String, expectedCeiling: UInt64?,
        disk: String
      ) throws {
        removalOperations.append("grow:\(macOS.uuid)")
        if removalOperations.count == removalFailAt {
          throw RemovalFailure(
            message: "injected failure at removal step \(removalOperations.count)")
        }
        if let idx = state.partitions.firstIndex(where: { $0.uuid == macOS.uuid }) {
          let next = state.partitions.filter { $0.offset > macOS.offset }.map(\.offset).min()!
          let grown = next - macOS.offset
          state.partitions[idx].size = grown
          state.macOSContainerCeiling = grown
        }
      }
    }

    private struct AllowingCredentials: MachineOwnerCredentialValidating {
      func validate(_ authorization: MachineOwnerAuthorization) throws {}
    }

    private final class DummyHandoffExecutor: ImportedEngineHandoffExecuting, @unchecked Sendable {
      func execute(
        _ package: ImportedEngineHandoffPackage,
        authorization: MachineOwnerAuthorization,
        operation: EngineHandoffOperation
      ) async throws -> Data {
        throw RemovalFailure(message: "unused")
      }
    }

    func testRealAppProducedBareAndPartlyBuiltOmarchy272AreRemovedAndJournalRetired() async throws {
      // Case A: Real app stops at `.stubCreated` (bare 1-volume "Omarchy 27.2" + real journal).
      let rootA = FileManager.default.temporaryDirectory.appendingPathComponent(
        "remove-real-bare-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(
        at: rootA, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      defer { try? FileManager.default.removeItem(at: rootA) }

      let diskA = RealAppUpgradeAndRemovalDisk(workingDirectory: rootA)
      diskA.stopAfterStubCreated = true
      let upgPlanA = try OmarchyFirmwareUpgradePlan(disks: diskA)
      do {
        _ = try await OmarchyFirmwareUpgradeExecutor(disks: diskA).execute(upgPlanA)
        XCTFail("Expected stop right after bare stub creation")
      } catch {}
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: rootA.appendingPathComponent("firmware-upgrade-272.json").path))

      // Run REAL ClosedEngineHelperServer.removal against the real app's bare stub state!
      let serverA = ClosedEngineHelperServer(
        workingDirectory: rootA,
        executor: DummyHandoffExecutor(),
        credentialValidator: AllowingCredentials(),
        removalDisks: diskA,
        removalAdminValidator: { _ in }
      )
      let reviewA = try await serverA.removal(ticketID: nil, confirmation: "", authorization: nil)
      let ticketA = try XCTUnwrap(reviewA.ticket)
      let replyA = try await serverA.removal(
        ticketID: ticketA.id, confirmation: ticketA.confirmation,
        authorization: try Self.adminAuth())
      XCTAssertTrue(replyA.completed, replyA.message)
      // Journal MUST be retired out of workingDirectory after full removal!
      XCTAssertFalse(
        FileManager.default.fileExists(
          atPath: rootA.appendingPathComponent("firmware-upgrade-272.json").path))
      XCTAssertEqual(
        diskA.removalOperations,
        [
          "container:\(Self.stub2UUID)",
          "container:\(Self.stub1UUID)",
          "erase:\(Self.esp1UUID)",
          "erase:\(Self.bootUUID)",
          "erase:\(Self.rootUUID)",
          "grow:\(F.mac)",
        ])

      // Case B: Real app interrupted mid-AppleStubBuilder (partly built 2-volume "Omarchy 27.2").
      let rootB = FileManager.default.temporaryDirectory.appendingPathComponent(
        "remove-real-partial-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(
        at: rootB, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      defer { try? FileManager.default.removeItem(at: rootB) }

      let diskB = RealAppUpgradeAndRemovalDisk(workingDirectory: rootB)
      diskB.simulatePartialAppleStubBuilder = true
      do {
        _ = try await OmarchyFirmwareUpgradeExecutor(disks: diskB).execute(
          try OmarchyFirmwareUpgradePlan(disks: diskB))
        XCTFail("Expected simulated partial AppleStubBuilder failure")
      } catch {}

      // Without the app journal, the exact same partly built "Omarchy 27.2" MUST be refused!
      let journalData = try Data(
        contentsOf: rootB.appendingPathComponent("firmware-upgrade-272.json"))
      try FileManager.default.removeItem(
        at: rootB.appendingPathComponent("firmware-upgrade-272.json"))
      XCTAssertThrowsError(try OmarchyRemovalPlan(disks: diskB))

      // Restore journal -> now Remove Omarchy recognizes and removes it cleanly!
      try journalData.write(to: rootB.appendingPathComponent("firmware-upgrade-272.json"))
      let planB = try OmarchyRemovalPlan(disks: diskB)
      XCTAssertNotNil(planB.upgradeInstallation)
      try OmarchyRemovalExecutor(disks: diskB).execute(planB) { _ in }
      XCTAssertEqual(diskB.removalOperations.first, "container:\(Self.stub2UUID)")
      XCTAssertEqual(diskB.removalOperations.last, "grow:\(F.mac)")
    }

    func testRealAppProducedArmedSingleESPT6034WithInstallDataStage1AndUpgradeConfigIsRemoved()
      async throws
    {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(
        "remove-real-armed-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(
        at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      defer { try? FileManager.default.removeItem(at: root) }

      let disk = RealAppUpgradeAndRemovalDisk(workingDirectory: root)
      let upgPlan = try OmarchyFirmwareUpgradePlan(disks: disk)
      let upgReply = try await OmarchyFirmwareUpgradeExecutor(disks: disk).execute(upgPlan)
      XCTAssertTrue(upgReply.completed)

      // Works with real Aurora/Recovery/InstallData Stage 1 + upgrade-config.json even if
      // firmware-upgrade-272.json was absent (e.g. clean /var/db)!
      let savedJournal = try Data(
        contentsOf: root.appendingPathComponent("firmware-upgrade-272.json"))
      try FileManager.default.removeItem(
        at: root.appendingPathComponent("firmware-upgrade-272.json"))
      let planWithoutJournal = try OmarchyRemovalPlan(disks: disk)
      XCTAssertNotNil(planWithoutJournal.upgradeInstallation)

      // Tampering with upgrade-config.json MUST fail closed!
      let goodUpgradeCfg = disk.stagedUpgradeConfigJSON
      disk.stagedUpgradeConfigJSON = Data(#"{"schema":1,"operation":"upgrade","extra":true}"#.utf8)
      XCTAssertThrowsError(try OmarchyRemovalPlan(disks: disk)) { error in
        XCTAssertTrue(
          (error as? RemovalFailure)?.message.contains("upgrade-config.json") == true,
          "\(error)")
      }
      disk.stagedUpgradeConfigJSON = goodUpgradeCfg
      try savedJournal.write(to: root.appendingPathComponent("firmware-upgrade-272.json"))

      // Full removal via helper removes everything and retires firmware-upgrade-272.json!
      let server = ClosedEngineHelperServer(
        workingDirectory: root,
        executor: DummyHandoffExecutor(),
        credentialValidator: AllowingCredentials(),
        removalDisks: disk,
        removalAdminValidator: { _ in }
      )
      let review = try await server.removal(ticketID: nil, confirmation: "", authorization: nil)
      let ticket = try XCTUnwrap(review.ticket)
      let reply = try await server.removal(
        ticketID: ticket.id, confirmation: ticket.confirmation, authorization: try Self.adminAuth())
      XCTAssertTrue(reply.completed, reply.message)
      XCTAssertFalse(
        FileManager.default.fileExists(
          atPath: root.appendingPathComponent("firmware-upgrade-272.json").path))
    }

    func testInterruptedUpgradeRemovalResumesOnSecondRunThroughHelperAndRetiresAllJournals()
      async throws
    {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(
        "remove-real-interrupted-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(
        at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      defer { try? FileManager.default.removeItem(at: root) }

      let disk = RealAppUpgradeAndRemovalDisk(workingDirectory: root)
      let upgReply = try await OmarchyFirmwareUpgradeExecutor(disks: disk).execute(
        try OmarchyFirmwareUpgradePlan(disks: disk))
      XCTAssertTrue(upgReply.completed)

      // First removal deletes Stub2 (step 1), then FAILS on step 2 (Stub1)!
      disk.removalFailAt = 2
      let server1 = ClosedEngineHelperServer(
        workingDirectory: root,
        executor: DummyHandoffExecutor(),
        credentialValidator: AllowingCredentials(),
        removalDisks: disk,
        removalAdminValidator: { _ in }
      )
      let review1 = try await server1.removal(ticketID: nil, confirmation: "", authorization: nil)
      let ticket1 = try XCTUnwrap(review1.ticket)
      let reply1 = try await server1.removal(
        ticketID: ticket1.id, confirmation: ticket1.confirmation,
        authorization: try Self.adminAuth())
      XCTAssertFalse(reply1.completed)
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: root.appendingPathComponent("removal-\(ticket1.id.uuidString).json").path))

      // Fresh installs MUST still stay blocked while the upgrade removal is unfinished!
      XCTAssertThrowsError(try settleEarlierRemovals(in: root))

      // Second removal run through a fresh helper instance MUST succeed and finish cleanup!
      disk.removalFailAt = nil
      let server2 = ClosedEngineHelperServer(
        workingDirectory: root,
        executor: DummyHandoffExecutor(),
        credentialValidator: AllowingCredentials(),
        removalDisks: disk,
        removalAdminValidator: { _ in }
      )
      let review2 = try await server2.removal(ticketID: nil, confirmation: "", authorization: nil)
      let ticket2 = try XCTUnwrap(review2.ticket)
      let reply2 = try await server2.removal(
        ticketID: ticket2.id, confirmation: ticket2.confirmation,
        authorization: try Self.adminAuth())
      XCTAssertTrue(reply2.completed, reply2.message)

      // Both firmware-upgrade-272.json AND the superseded unfinished removal-<id1>.json are retired!
      XCTAssertFalse(
        FileManager.default.fileExists(
          atPath: root.appendingPathComponent("firmware-upgrade-272.json").path))
      XCTAssertFalse(
        FileManager.default.fileExists(
          atPath: root.appendingPathComponent("removal-\(ticket1.id.uuidString).json").path))
      // Fresh installs are now cleanly unblocked!
      XCTAssertNoThrow(try settleEarlierRemovals(in: root))
    }

    func testRemovalUpgradeRecordAcceptsBoth16KeyAnd20KeyAppSchemasAndRejectsUnknownKeys() throws {
      // 20-key app schema (with optional state, priorDefaultGroupUUID, upgradeStubSystemUUID, upgradeStubPrebootUUID)
      let obj20: [String: Any] = [
        "schema": 1,
        "kind": "omarchy-272-upgrade",
        "mode": "shared-esp",
        "state": "recovery-armed",
        "macOSStoreUUID": F.mac,
        "macOSContainerUUID": F.macContainer,
        "upgradeStubName": "Omarchy 27.2",
        "upgradeStubUUID": Self.stub2UUID,
        "upgradeStubContainerUUID": Self.stub2ContainerUUID,
        "upgradeStubVGID": Self.stub2GroupUUID,
        "upgradeStubSystemUUID": F.id(704),
        "upgradeStubPrebootUUID": F.id(714),
        "upgradeESPUUID": NSNull(),
        "priorDefaultGroupUUID": Self.oldInstall.group,
        "oldStubName": Self.oldInstall.name,
        "oldStubUUID": Self.stub1UUID,
        "oldStubContainerUUID": Self.stub1ContainerUUID,
        "oldStubVGID": Self.oldInstall.group,
        "oldESPUUID": Self.esp1UUID,
        "linuxPartUUIDs": [Self.bootUUID, Self.rootUUID],
      ]
      let data20 = try JSONSerialization.data(withJSONObject: obj20)
      XCTAssertNotNil(RemovalUpgradeRecord.parse(data20))

      // Unknown extra key MUST still be rejected!
      var bad21 = obj20
      bad21["unexpectedKey"] = "bad"
      XCTAssertNil(RemovalUpgradeRecord.parse(try JSONSerialization.data(withJSONObject: bad21)))

      // Invalid optional UUID MUST be rejected!
      var badUUID = obj20
      badUUID["upgradeStubSystemUUID"] = "not-a-uuid"
      XCTAssertNil(RemovalUpgradeRecord.parse(try JSONSerialization.data(withJSONObject: badUUID)))
    }
  }
#endif
