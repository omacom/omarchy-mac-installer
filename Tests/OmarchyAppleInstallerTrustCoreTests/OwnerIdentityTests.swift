#if os(macOS)
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class OwnerIdentityTests: XCTestCase {
    private static let sourceSystemUUID = "11111111-1111-1111-1111-111111111111"
    private static let sourceGroupUUID = "22222222-2222-2222-2222-222222222222"
    private static let sourcePrebootUUID = "33333333-3333-3333-3333-333333333333"
    private static let targetGroupUUID = "44444444-4444-4444-4444-444444444444"
    private static let ownerUID = "55555555-5555-5555-5555-555555555555"
    private static let nonOwnerUID = "66666666-6666-6666-6666-666666666666"

    func testOperationPoliciesPreserveAdminVsAPFSVolumeOwnerDistinction() throws {
      let context = Self.makeContext()
      let ownerAuth = try MachineOwnerAuthorization(
        username: "owner-user",
        password: Data("secret-pass".utf8)
      )
      let adminOnlyAuth = try MachineOwnerAuthorization(
        username: "admin-only",
        password: Data("secret-pass".utf8)
      )
      let prebootPlist = try Self.makeAdminPlist([
        "owner-user": Self.ownerUID,
        "admin-only": Self.nonOwnerUID,
      ])
      let listUsersPlist = try Self.makeListUsersPlist([
        (Self.ownerUID, true),
        (Self.nonOwnerUID, false),
      ])

      let authorizer = OwnerIdentityAuthorizer(
        credentialValidator: StubCredentialValidator(accepted: ["owner-user", "admin-only"]),
        administratorChecker: StubAdminChecker(admins: ["admin-only"]),
        bootstrapReader: StubBootstrapReader(
          liveContext: context,
          listUsers: listUsersPlist,
          prebootAdmins: prebootPlist
        )
      )

      // 1. Helper installation & removal require local `admin`, NOT APFS VolumeOwner.
      let helperReceipt = try authorizer.authorize(adminOnlyAuth, for: .helperInstallation)
      XCTAssertEqual(helperReceipt.scope, .helperInstallation)
      XCTAssertTrue(helperReceipt.verifiedLocalAdministrator)
      XCTAssertFalse(helperReceipt.verifiedAPFSVolumeOwner)

      let removalReceipt = try authorizer.authorize(adminOnlyAuth, for: .removal)
      XCTAssertEqual(removalReceipt.scope, .removal)
      XCTAssertTrue(removalReceipt.verifiedLocalAdministrator)

      XCTAssertThrowsError(try authorizer.authorize(ownerAuth, for: .helperInstallation)) {
        XCTAssertEqual($0 as? OwnerIdentityError, .notLocalAdministrator)
      }
      XCTAssertThrowsError(try authorizer.authorize(ownerAuth, for: .removal)) {
        XCTAssertEqual($0 as? OwnerIdentityError, .notLocalAdministrator)
      }

      // 2. Install execution & Recovery bootstrap require APFS VolumeOwner + Preboot,
      //    NOT local `admin` membership: `owner-user` succeeds even though not in `admin`,
      //    while `admin-only` is rejected even though in `admin` and in Preboot plist!
      let installReceipt = try authorizer.authorize(ownerAuth, for: .installExecution(context))
      XCTAssertEqual(installReceipt.scope, .installExecution)
      XCTAssertFalse(installReceipt.verifiedLocalAdministrator)
      XCTAssertTrue(installReceipt.verifiedAPFSVolumeOwner)
      XCTAssertEqual(
        installReceipt.bootstrapRecord,
        SourceBootstrapOwnerRecord(
          mode: "source-volume-owner",
          sourceSystemUUID: Self.sourceSystemUUID,
          sourceGroupUUID: Self.sourceGroupUUID,
          ownerUUIDs: [Self.ownerUID]
        )
      )

      let recoveryReceipt = try authorizer.authorize(ownerAuth, for: .recoveryBootstrap(context))
      XCTAssertEqual(recoveryReceipt.scope, .recoveryBootstrap)
      XCTAssertTrue(recoveryReceipt.verifiedAPFSVolumeOwner)

      XCTAssertThrowsError(
        try authorizer.authorize(adminOnlyAuth, for: .installExecution(context))
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .notAPFSVolumeOwner)
      }

      // 3. `install.conf` write requires OpenDirectory credentials only.
      let confReceipt = try authorizer.authorize(ownerAuth, for: .installConfWrite)
      XCTAssertEqual(confReceipt.scope, .installConfWrite)
      XCTAssertFalse(confReceipt.verifiedLocalAdministrator)
      XCTAssertFalse(confReceipt.verifiedAPFSVolumeOwner)

      // 4. Invalid OpenDirectory credentials always fail first.
      let badAuth = try MachineOwnerAuthorization(
        username: "stranger",
        password: Data("wrong".utf8)
      )
      XCTAssertThrowsError(try authorizer.authorize(badAuth, for: .installConfWrite)) {
        XCTAssertEqual($0 as? OwnerIdentityError, .credentialsRejected)
      }
    }

    func testBootstrapValidationRejectsIdentityDriftAndNonBooleanVolumeOwner() throws {
      let prebootPlist = try Self.makeAdminPlist(["owner-user": Self.ownerUID])
      let validListUsers = try Self.makeListUsersPlist([(Self.ownerUID, true)])

      // Source group mismatch or collision with target group fails closed.
      let wrongGroup = SourceOwnerBootstrapContext(
        sourceSystemUUID: Self.sourceSystemUUID,
        sourceGroupUUID: Self.sourceGroupUUID,
        expectedSourceGroupUUID: Self.targetGroupUUID,
        targetGroupUUID: Self.targetGroupUUID,
        sourcePrebootUUID: Self.sourcePrebootUUID,
        expectedSourcePrebootUUID: Self.sourcePrebootUUID
      )
      XCTAssertThrowsError(
        try APFSVolumeOwnershipResolver.resolveAuthorizedBootstrapOwner(
          username: "owner-user",
          context: wrongGroup,
          prebootAdminPlist: prebootPlist,
          listUsersPlist: validListUsers
        )
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .sourceGroupIdentityChanged)
      }

      let sameAsTarget = SourceOwnerBootstrapContext(
        sourceSystemUUID: Self.sourceSystemUUID,
        sourceGroupUUID: Self.sourceGroupUUID,
        expectedSourceGroupUUID: Self.sourceGroupUUID,
        targetGroupUUID: Self.sourceGroupUUID,
        sourcePrebootUUID: Self.sourcePrebootUUID,
        expectedSourcePrebootUUID: Self.sourcePrebootUUID
      )
      XCTAssertThrowsError(
        try APFSVolumeOwnershipResolver.resolveAuthorizedBootstrapOwner(
          username: "owner-user",
          context: sameAsTarget,
          prebootAdminPlist: prebootPlist,
          listUsersPlist: validListUsers
        )
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .sourceGroupIdentityChanged)
      }

      // Preboot UUID mismatch fails closed.
      let wrongPreboot = SourceOwnerBootstrapContext(
        sourceSystemUUID: Self.sourceSystemUUID,
        sourceGroupUUID: Self.sourceGroupUUID,
        expectedSourceGroupUUID: Self.sourceGroupUUID,
        targetGroupUUID: Self.targetGroupUUID,
        sourcePrebootUUID: Self.sourcePrebootUUID,
        expectedSourcePrebootUUID: "99999999-9999-9999-9999-999999999999"
      )
      XCTAssertThrowsError(
        try APFSVolumeOwnershipResolver.resolveAuthorizedBootstrapOwner(
          username: "owner-user",
          context: wrongPreboot,
          prebootAdminPlist: prebootPlist,
          listUsersPlist: validListUsers
        )
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .sourcePrebootIdentityChanged)
      }

      // Integer `1` (not real CFBoolean `true`) for VolumeOwner must be rejected.
      let intListUsers = try PropertyListSerialization.data(
        fromPropertyList: [
          "Users": [
            [
              "APFSCryptoUserUUID": Self.ownerUID,
              "VolumeOwner": 1,
            ]
          ]
        ],
        format: .xml,
        options: 0
      )
      XCTAssertThrowsError(
        try APFSVolumeOwnershipResolver.resolveAuthorizedBootstrapOwner(
          username: "owner-user",
          context: Self.makeContext(),
          prebootAdminPlist: prebootPlist,
          listUsersPlist: intListUsers
        )
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .notAPFSVolumeOwner)
      }

      // Absent from Preboot AdminUserRecoveryInfo.plist fails closed even if VolumeOwner.
      XCTAssertThrowsError(
        try APFSVolumeOwnershipResolver.resolveAuthorizedBootstrapOwner(
          username: "ghost",
          context: Self.makeContext(),
          prebootAdminPlist: prebootPlist,
          listUsersPlist: validListUsers
        )
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .absentFromPrebootAdminMetadata)
      }

      // Malformed or all-zero APFSCryptoUserUUID marked `VolumeOwner = true` MUST throw
      // (matching `omarchy_recovery.py:48-54,225-226`) instead of silently skipping.
      for badUUID in ["not-a-uuid", SourceBootstrapOwnerRecord.zeroUUID] {
        let badListUsers = try PropertyListSerialization.data(
          fromPropertyList: [
            "Users": [
              ["APFSCryptoUserUUID": Self.ownerUID, "VolumeOwner": true],
              ["APFSCryptoUserUUID": badUUID, "VolumeOwner": true],
            ]
          ],
          format: .xml,
          options: 0
        )
        XCTAssertThrowsError(
          try APFSVolumeOwnershipResolver.parseVolumeOwnerUUIDs(listUsersPlist: badListUsers)
        ) {
          XCTAssertEqual($0 as? OwnerIdentityError, .invalidUUID("APFSCryptoUserUUID"))
        }
      }
    }

    func testResolveUniqueAndTargetOrBootstrapOwnerMatchesRecoveryOwnerSemantics() throws {
      let uid1 = try XCTUnwrap(UUID(uuidString: Self.ownerUID))
      let uid2 = try XCTUnwrap(UUID(uuidString: Self.nonOwnerUID))
      let admins = ["alice": uid1, "bob": uid2]

      let single = try APFSVolumeOwnershipResolver.resolveUniqueVolumeOwner(
        prebootAdmins: admins,
        apfsVolumeOwners: [uid1]
      )
      XCTAssertEqual(single.username, "alice")
      XCTAssertEqual(single.generatedUID, uid1)

      XCTAssertThrowsError(
        try APFSVolumeOwnershipResolver.resolveUniqueVolumeOwner(
          prebootAdmins: admins,
          apfsVolumeOwners: []
        )
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .noEligibleVolumeOwner)
      }

      XCTAssertThrowsError(
        try APFSVolumeOwnershipResolver.resolveUniqueVolumeOwner(
          prebootAdmins: admins,
          apfsVolumeOwners: [uid1, uid2]
        )
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .ambiguousVolumeOwner)
      }

      // Pending owner without target ownership must NOT silently adopt another
      // target owner — it falls back only to the explicitly bound source bootstrap.
      let pending = ResolvedOwnerIdentity(
        username: "bob", generatedUID: uid2, isAPFSVolumeOwner: false
      )
      let bootstrap = SourceBootstrapOwnerRecord(
        sourceSystemUUID: Self.sourceSystemUUID,
        sourceGroupUUID: Self.sourceGroupUUID,
        ownerUUIDs: [Self.ownerUID]
      )
      let resolved = try APFSVolumeOwnershipResolver.resolveTargetOrBootstrapOwner(
        prebootAdmins: admins,
        targetVolumeOwners: [uid1],
        bootstrap: bootstrap,
        pendingOwner: pending,
        sourceSystemUUID: Self.sourceSystemUUID,
        sourceGroupUUID: Self.sourceGroupUUID,
        sourceVolumeOwners: [uid1]
      )
      XCTAssertEqual(resolved.username, "alice")
      XCTAssertEqual(resolved.generatedUID, uid1)

      XCTAssertThrowsError(
        try APFSVolumeOwnershipResolver.verifyOwnerUnchanged(expected: resolved, current: pending)
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .ownerChanged)
      }
    }

    func testLivePrebootReaderEnforcesRootOwnershipAncestorSymlinksAndPermissions() throws {
      let rawTemp = FileManager.default.temporaryDirectory
        .appendingPathComponent("owner-identity-test-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: rawTemp, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: rawTemp) }
      guard let cPath = Darwin.realpath(rawTemp.path, nil) else {
        return XCTFail("realpath failed for \(rawTemp.path)")
      }
      defer { free(cPath) }
      let tempRoot = URL(fileURLWithPath: String(cString: cPath), isDirectory: true)

      let groupUUID = try XCTUnwrap(UUID(uuidString: Self.sourceGroupUUID))
      let realTarget = tempRoot.appendingPathComponent("real-admin.plist")
      try Self.makeAdminPlist(["owner-user": Self.ownerUID]).write(to: realTarget)

      let prebootDir = tempRoot.appendingPathComponent("Preboot", isDirectory: true)
      let vgDir = prebootDir.appendingPathComponent(groupUUID.uuidString, isDirectory: true)
      let varDir = vgDir.appendingPathComponent("var", isDirectory: true)
      let dbDir = varDir.appendingPathComponent("db", isDirectory: true)
      try FileManager.default.createDirectory(at: dbDir, withIntermediateDirectories: true)
      let plistURL = dbDir.appendingPathComponent("AdminUserRecoveryInfo.plist")
      try FileManager.default.copyItem(at: realTarget, to: plistURL)
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o755], ofItemAtPath: prebootDir.path)
      // Stock Apple Silicon macOS creates `<VG>` with 0777 mode owned by root.
      try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: vgDir.path)
      try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: varDir.path)
      try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dbDir.path)
      try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: plistURL.path)

      // 1. Default production reader requires root UID (0) and rejects non-root files/dirs.
      if geteuid() != 0 {
        let strictRootReader = LiveSourceOwnerBootstrapReader()
        XCTAssertThrowsError(
          try strictRootReader.readPrebootAdminRecoveryInfoPlist(
            prebootMountPath: prebootDir.path,
            sourceGroupUUID: groupUUID
          )
        ) {
          XCTAssertEqual($0 as? OwnerIdentityError, .prebootAdminMetadataUnavailable)
        }
      }

      // 2. Test reader accepting `[0, geteuid()]` succeeds on clean canonical hierarchy
      //    (including stock macOS 0777 on `<VG>`).
      let testReader = LiveSourceOwnerBootstrapReader(
        querier: DiskutilSourceOwnerSystemQuerier(timeout: 5),
        allowedOwnerUIDs: [0, geteuid()]
      )
      let loaded = try testReader.readPrebootAdminRecoveryInfoPlist(
        prebootMountPath: prebootDir.path,
        sourceGroupUUID: groupUUID
      )
      let parsed = try APFSVolumeOwnershipResolver.parsePrebootAdmins(
        adminUserRecoveryInfoPlist: loaded
      )
      XCTAssertEqual(parsed["owner-user"]?.uuidString, Self.ownerUID)

      // 3. Symlink in an ANCESTOR directory of `prebootMountPath` is rejected!
      let symlinkedPreboot = tempRoot.appendingPathComponent("PrebootLink", isDirectory: true)
      try FileManager.default.createSymbolicLink(
        at: symlinkedPreboot,
        withDestinationURL: prebootDir
      )
      XCTAssertThrowsError(
        try testReader.readPrebootAdminRecoveryInfoPlist(
          prebootMountPath: symlinkedPreboot.path,
          sourceGroupUUID: groupUUID
        )
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .prebootAdminMetadataUnavailable)
      }

      // 4. Group-writable `db` directory is rejected!
      try FileManager.default.setAttributes([.posixPermissions: 0o775], ofItemAtPath: dbDir.path)
      XCTAssertThrowsError(
        try testReader.readPrebootAdminRecoveryInfoPlist(
          prebootMountPath: prebootDir.path,
          sourceGroupUUID: groupUUID
        )
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .prebootAdminMetadataUnavailable)
      }
      try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dbDir.path)

      // 4a. Unprotected `0777` on `var` and `db` (e.g. temp dir or SIP disabled) is rejected!
      try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: varDir.path)
      try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: dbDir.path)
      XCTAssertThrowsError(
        try testReader.readPrebootAdminRecoveryInfoPlist(
          prebootMountPath: prebootDir.path,
          sourceGroupUUID: groupUUID
        )
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .prebootAdminMetadataUnavailable)
      }

      // 4b. Exact `0777` on `<VG>/var` and `<VG>/var/db` succeeds only when SIP Preboot
      //     mount write-protection is verified, while `0775` on `db`, `0775` on `Preboot`,
      //     and symlinked `db` are still rejected even under SIP Preboot protection.
      var prebootStat = stat()
      XCTAssertEqual(Darwin.lstat(prebootDir.path, &prebootStat), 0)
      let expectedPrebootDev = prebootStat.st_dev
      let sipProtectedReader = LiveSourceOwnerBootstrapReader(
        querier: DiskutilSourceOwnerSystemQuerier(timeout: 5),
        allowedOwnerUIDs: [0, geteuid()],
        isPrebootSIPWriteProtected: { path, dev in
          path == prebootDir.path && dev == expectedPrebootDev
        }
      )
      let loaded2675 = try sipProtectedReader.readPrebootAdminRecoveryInfoPlist(
        prebootMountPath: prebootDir.path,
        sourceGroupUUID: groupUUID
      )
      let parsed2675 = try APFSVolumeOwnershipResolver.parsePrebootAdmins(
        adminUserRecoveryInfoPlist: loaded2675
      )
      XCTAssertEqual(parsed2675["owner-user"]?.uuidString, Self.ownerUID)

      try FileManager.default.setAttributes([.posixPermissions: 0o775], ofItemAtPath: dbDir.path)
      XCTAssertThrowsError(
        try sipProtectedReader.readPrebootAdminRecoveryInfoPlist(
          prebootMountPath: prebootDir.path,
          sourceGroupUUID: groupUUID
        )
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .prebootAdminMetadataUnavailable)
      }
      try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: dbDir.path)

      try FileManager.default.setAttributes(
        [.posixPermissions: 0o775], ofItemAtPath: prebootDir.path)
      XCTAssertThrowsError(
        try sipProtectedReader.readPrebootAdminRecoveryInfoPlist(
          prebootMountPath: prebootDir.path,
          sourceGroupUUID: groupUUID
        )
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .prebootAdminMetadataUnavailable)
      }
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o755], ofItemAtPath: prebootDir.path)

      let movedDB = tempRoot.appendingPathComponent("moved-db", isDirectory: true)
      try FileManager.default.moveItem(at: dbDir, to: movedDB)
      try FileManager.default.createSymbolicLink(at: dbDir, withDestinationURL: movedDB)
      XCTAssertThrowsError(
        try sipProtectedReader.readPrebootAdminRecoveryInfoPlist(
          prebootMountPath: prebootDir.path,
          sourceGroupUUID: groupUUID
        )
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .prebootAdminMetadataUnavailable)
      }
      try FileManager.default.removeItem(at: dbDir)
      try FileManager.default.moveItem(at: movedDB, to: dbDir)
      try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: varDir.path)
      try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dbDir.path)

      // 5. Group-writable `AdminUserRecoveryInfo.plist` is rejected!
      try FileManager.default.setAttributes([.posixPermissions: 0o664], ofItemAtPath: plistURL.path)
      XCTAssertThrowsError(
        try testReader.readPrebootAdminRecoveryInfoPlist(
          prebootMountPath: prebootDir.path,
          sourceGroupUUID: groupUUID
        )
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .prebootAdminMetadataUnavailable)
      }
      try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: plistURL.path)

      // 6. Symlinked `AdminUserRecoveryInfo.plist` is rejected!
      try FileManager.default.removeItem(at: plistURL)
      try FileManager.default.createSymbolicLink(at: plistURL, withDestinationURL: realTarget)
      XCTAssertThrowsError(
        try testReader.readPrebootAdminRecoveryInfoPlist(
          prebootMountPath: prebootDir.path,
          sourceGroupUUID: groupUUID
        )
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .prebootAdminMetadataUnavailable)
      }
    }

    func testLiveSourceContextResolvesRealSystemVolumeBehindBootSnapshotAndRejectsTampering()
      throws
    {
      let snapshotUUID = "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"
      let realSystemUUID = Self.sourceSystemUUID
      let prebootMount = "/System/Volumes/Preboot"

      let querier = StubSystemQuerier(
        infoByTarget: [
          "/": [
            "DeviceIdentifier": "disk4s1s1",
            "VolumeUUID": snapshotUUID,
            "APFSVolumeGroupID": Self.sourceGroupUUID,
            "BooterDeviceIdentifier": "disk4s2",
            "APFSContainerReference": "disk4",
          ],
          realSystemUUID: [
            "DeviceIdentifier": "disk4s1",
            "VolumeUUID": realSystemUUID,
            "APFSVolumeGroupID": Self.sourceGroupUUID,
            "APFSContainerReference": "disk4",
          ],
          "disk4s2": [
            "DeviceIdentifier": "disk4s2",
            "VolumeUUID": Self.sourcePrebootUUID,
            "APFSContainerReference": "disk4",
            "MountPoint": prebootMount,
          ],
          prebootMount: [
            "DeviceIdentifier": "disk4s2",
            "VolumeUUID": Self.sourcePrebootUUID,
            "APFSContainerReference": "disk4",
          ],
        ],
        apfsList: [
          "Containers": [
            [
              "ContainerReference": "disk4",
              "Volumes": [
                [
                  "DeviceIdentifier": "disk4s1",
                  "APFSVolumeUUID": realSystemUUID,
                  "Roles": ["System"],
                ],
                [
                  "DeviceIdentifier": "disk4s2",
                  "APFSVolumeUUID": Self.sourcePrebootUUID,
                  "Roles": ["Preboot"],
                ],
                [
                  "DeviceIdentifier": "disk4s5",
                  "APFSVolumeUUID": Self.sourceGroupUUID,
                  "Roles": ["Data"],
                ],
              ],
            ]
          ]
        ],
        listUsersByVolume: [:]
      )

      let reader = LiveSourceOwnerBootstrapReader(querier: querier)
      let resolved = try reader.resolveLiveSourceContext(
        expectedSourceGroupUUID: Self.sourceGroupUUID,
        targetGroupUUID: Self.targetGroupUUID
      )
      // Resolved UUID MUST be the real System volume, never the boot snapshot UUID!
      XCTAssertEqual(resolved.sourceSystemUUID, realSystemUUID)
      XCTAssertNotEqual(resolved.sourceSystemUUID, snapshotUUID)
      XCTAssertEqual(resolved.sourceGroupUUID, Self.sourceGroupUUID)
      XCTAssertEqual(resolved.sourcePrebootUUID, Self.sourcePrebootUUID)
      XCTAssertEqual(resolved.sourcePrebootMountPath, prebootMount)

      // Missing container Preboot volume fails closed.
      let missingPrebootQuerier = StubSystemQuerier(
        infoByTarget: querier.infoByTarget,
        apfsList: [
          "Containers": [
            [
              "ContainerReference": "disk4",
              "Volumes": [
                [
                  "DeviceIdentifier": "disk4s1",
                  "APFSVolumeUUID": realSystemUUID,
                  "Roles": ["System"],
                ],
                [
                  "DeviceIdentifier": "disk4s5",
                  "APFSVolumeUUID": Self.sourceGroupUUID,
                  "Roles": ["Data"],
                ],
              ],
            ]
          ]
        ],
        listUsersByVolume: [:]
      )
      XCTAssertThrowsError(
        try LiveSourceOwnerBootstrapReader(querier: missingPrebootQuerier)
          .resolveLiveSourceContext()
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .sourcePrebootIdentityChanged)
      }

      // Duplicate Preboot volumes inside source container fail closed.
      let duplicatePrebootQuerier = StubSystemQuerier(
        infoByTarget: querier.infoByTarget,
        apfsList: [
          "Containers": [
            [
              "ContainerReference": "disk4",
              "Volumes": [
                [
                  "DeviceIdentifier": "disk4s1",
                  "APFSVolumeUUID": realSystemUUID,
                  "Roles": ["System"],
                ],
                [
                  "DeviceIdentifier": "disk4s2",
                  "APFSVolumeUUID": Self.sourcePrebootUUID,
                  "Roles": ["Preboot"],
                ],
                [
                  "DeviceIdentifier": "disk4s9",
                  "APFSVolumeUUID": "99999999-9999-9999-9999-999999999991",
                  "Roles": ["Preboot"],
                ],
              ],
            ]
          ]
        ],
        listUsersByVolume: [:]
      )
      XCTAssertThrowsError(
        try LiveSourceOwnerBootstrapReader(querier: duplicatePrebootQuerier)
          .resolveLiveSourceContext()
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .sourcePrebootIdentityChanged)
      }

      // Container Preboot UUID mismatching `BooterDeviceIdentifier` fails closed.
      let mismatchedPrebootQuerier = StubSystemQuerier(
        infoByTarget: querier.infoByTarget,
        apfsList: [
          "Containers": [
            [
              "ContainerReference": "disk4",
              "Volumes": [
                [
                  "DeviceIdentifier": "disk4s1",
                  "APFSVolumeUUID": realSystemUUID,
                  "Roles": ["System"],
                ],
                [
                  "DeviceIdentifier": "disk4s2",
                  "APFSVolumeUUID": "77777777-7777-7777-7777-777777777777",
                  "Roles": ["Preboot"],
                ],
              ],
            ]
          ]
        ],
        listUsersByVolume: [:]
      )
      XCTAssertThrowsError(
        try LiveSourceOwnerBootstrapReader(querier: mismatchedPrebootQuerier)
          .resolveLiveSourceContext()
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .sourcePrebootIdentityChanged)
      }

      // Ambiguous duplicate System volume in the same group fails closed.
      let ambiguousQuerier = StubSystemQuerier(
        infoByTarget: querier.infoByTarget.merging([
          "99999999-9999-9999-9999-999999999999": [
            "VolumeUUID": "99999999-9999-9999-9999-999999999999",
            "APFSVolumeGroupID": Self.sourceGroupUUID,
          ]
        ]) { _, new in new },
        apfsList: [
          "Containers": [
            [
              "ContainerReference": "disk4",
              "Volumes": [
                ["APFSVolumeUUID": realSystemUUID, "Roles": ["System"]],
                ["APFSVolumeUUID": "99999999-9999-9999-9999-999999999999", "Roles": ["System"]],
              ],
            ]
          ]
        ],
        listUsersByVolume: [:]
      )
      XCTAssertThrowsError(
        try LiveSourceOwnerBootstrapReader(querier: ambiguousQuerier).resolveLiveSourceContext()
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .sourceSystemVolumeUnavailable)
      }

      // Preboot mount UUID drift fails closed.
      var driftedInfo = querier.infoByTarget
      driftedInfo[prebootMount] = [
        "DeviceIdentifier": "disk4s2",
        "VolumeUUID": "88888888-8888-8888-8888-888888888888",
        "APFSContainerReference": "disk4",
      ]
      let driftedPrebootQuerier = StubSystemQuerier(
        infoByTarget: driftedInfo,
        apfsList: querier.apfsList,
        listUsersByVolume: [:]
      )
      XCTAssertThrowsError(
        try LiveSourceOwnerBootstrapReader(querier: driftedPrebootQuerier)
          .resolveLiveSourceContext()
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .sourcePrebootIdentityChanged)
      }

      // Missing or contradictory container references & mounted-Preboot bindings fail closed.
      let bindingTamperCases: [(String, [String: Any], OwnerIdentityError)] = [
        (
          "/",
          [
            "DeviceIdentifier": "disk4s1s1",
            "VolumeUUID": snapshotUUID,
            "APFSVolumeGroupID": Self.sourceGroupUUID,
            "BooterDeviceIdentifier": "disk4s2",
          ],
          .sourceGroupIdentityChanged
        ),
        (
          realSystemUUID,
          [
            "DeviceIdentifier": "disk4s1",
            "VolumeUUID": realSystemUUID,
            "APFSVolumeGroupID": Self.sourceGroupUUID,
          ],
          .sourceGroupIdentityChanged
        ),
        (
          realSystemUUID,
          [
            "DeviceIdentifier": "disk4s1",
            "VolumeUUID": realSystemUUID,
            "APFSVolumeGroupID": Self.sourceGroupUUID,
            "APFSContainerReference": "disk9",
          ],
          .sourceGroupIdentityChanged
        ),
        (
          "disk4s2",
          [
            "DeviceIdentifier": "disk4s2",
            "VolumeUUID": Self.sourcePrebootUUID,
            "MountPoint": prebootMount,
          ],
          .sourcePrebootIdentityChanged
        ),
        (
          "disk4s2",
          [
            "DeviceIdentifier": "disk9s2",
            "VolumeUUID": Self.sourcePrebootUUID,
            "APFSContainerReference": "disk4",
            "MountPoint": prebootMount,
          ],
          .sourcePrebootIdentityChanged
        ),
        (
          prebootMount,
          [
            "VolumeUUID": Self.sourcePrebootUUID,
            "APFSContainerReference": "disk4",
          ],
          .sourcePrebootIdentityChanged
        ),
        (
          prebootMount,
          [
            "DeviceIdentifier": "disk9s2",
            "VolumeUUID": Self.sourcePrebootUUID,
            "APFSContainerReference": "disk4",
          ],
          .sourcePrebootIdentityChanged
        ),
        (
          prebootMount,
          [
            "DeviceIdentifier": "disk4s2",
            "VolumeUUID": Self.sourcePrebootUUID,
            "APFSContainerReference": "disk9",
          ],
          .sourcePrebootIdentityChanged
        ),
      ]
      for (target, replacement, expectedError) in bindingTamperCases {
        var tamperedInfo = querier.infoByTarget
        tamperedInfo[target] = replacement
        let tamperedQuerier = StubSystemQuerier(
          infoByTarget: tamperedInfo,
          apfsList: querier.apfsList,
          listUsersByVolume: [:]
        )
        XCTAssertThrowsError(
          try LiveSourceOwnerBootstrapReader(querier: tamperedQuerier).resolveLiveSourceContext()
        ) {
          XCTAssertEqual($0 as? OwnerIdentityError, expectedError, "target=\(target)")
        }
      }

      // `verifySourceVolumeOwner` rejects caller-supplied context if live resolution disagrees!
      let prebootPlist = try Self.makeAdminPlist(["owner-user": Self.ownerUID])
      let listUsersPlist = try Self.makeListUsersPlist([(Self.ownerUID, true)])
      let authorizer = OwnerIdentityAuthorizer(
        credentialValidator: StubCredentialValidator(accepted: ["owner-user"]),
        administratorChecker: StubAdminChecker(admins: []),
        bootstrapReader: StubBootstrapReader(
          liveContext: resolved,
          listUsers: listUsersPlist,
          prebootAdmins: prebootPlist
        )
      )
      let spoofedMountContext = SourceOwnerBootstrapContext(
        sourceSystemUUID: realSystemUUID,
        sourceGroupUUID: Self.sourceGroupUUID,
        expectedSourceGroupUUID: Self.sourceGroupUUID,
        targetGroupUUID: Self.targetGroupUUID,
        sourcePrebootUUID: Self.sourcePrebootUUID,
        expectedSourcePrebootUUID: Self.sourcePrebootUUID,
        sourcePrebootMountPath: "/tmp/attacker-preboot"
      )
      XCTAssertThrowsError(
        try authorizer.verifySourceVolumeOwner(username: "owner-user", context: spoofedMountContext)
      ) {
        XCTAssertEqual($0 as? OwnerIdentityError, .sourcePrebootIdentityChanged)
      }

      // `.liveInstallExecution()` authorizes purely from independently resolved live context.
      let ownerAuth = try MachineOwnerAuthorization(
        username: "owner-user",
        password: Data("secret-pass".utf8)
      )
      let liveReceipt = try authorizer.authorize(
        ownerAuth,
        for: .liveInstallExecution(targetGroupUUID: Self.targetGroupUUID)
      )
      XCTAssertTrue(liveReceipt.verifiedAPFSVolumeOwner)
      XCTAssertEqual(liveReceipt.bootstrapRecord?.sourceSystemUUID, realSystemUUID)
    }

    func testLiveHostReadOnlySourceContextAndPrebootAdminPlistReadSucceedOnRealMacOS() throws {
      try XCTSkipUnless(
        ProcessInfo.processInfo.environment["OMARCHY_RUN_LIVE_HARDWARE_TESTS"] == "1",
        "Set OMARCHY_RUN_LIVE_HARDWARE_TESTS=1 on physical Apple Silicon hardware to run live host checks."
      )
      let model = try SysctlHardwarePropertyReader().string(named: "hw.model")
      try XCTSkipIf(
        model.hasPrefix("VirtualMac"),
        "Physical Mac identity and internal-storage checks require real Apple Silicon hardware."
      )
      let reader = LiveSourceOwnerBootstrapReader()
      let liveContext = try reader.resolveLiveSourceContext()
      XCTAssertFalse(liveContext.sourceSystemUUID.isEmpty)
      XCTAssertFalse(liveContext.sourceGroupUUID.isEmpty)
      XCTAssertEqual(liveContext.sourcePrebootMountPath, "/System/Volumes/Preboot")

      let groupUUID = try XCTUnwrap(UUID(uuidString: liveContext.sourceGroupUUID))
      let systemUUID = try XCTUnwrap(UUID(uuidString: liveContext.sourceSystemUUID))
      let plistData = try reader.readPrebootAdminRecoveryInfoPlist(
        prebootMountPath: liveContext.sourcePrebootMountPath,
        sourceGroupUUID: groupUUID
      )
      let admins = try APFSVolumeOwnershipResolver.parsePrebootAdmins(
        adminUserRecoveryInfoPlist: plistData
      )
      XCTAssertFalse(admins.isEmpty)

      let listUsersData = try reader.readListUsersPlist(volumeUUID: systemUUID)
      let owners = try APFSVolumeOwnershipResolver.parseVolumeOwnerUUIDs(
        listUsersPlist: listUsersData
      )
      XCTAssertFalse(owners.isEmpty)
    }

    func testDifferentialParityWithPythonOmarchyRecoverySourceBootstrap() throws {
      let tempRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("owner-py-parity-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempRoot) }

      let prebootDir = tempRoot.appendingPathComponent("Preboot", isDirectory: true)
      let dbDir =
        prebootDir
        .appendingPathComponent(Self.sourceGroupUUID, isDirectory: true)
        .appendingPathComponent("var/db", isDirectory: true)
      try FileManager.default.createDirectory(at: dbDir, withIntermediateDirectories: true)
      let prebootPlist = try Self.makeAdminPlist(["owner-user": Self.ownerUID])
      try prebootPlist.write(to: dbDir.appendingPathComponent("AdminUserRecoveryInfo.plist"))
      let listUsersPlist = try Self.makeListUsersPlist([(Self.ownerUID, true)])

      let swiftRecord = try APFSVolumeOwnershipResolver.resolveAuthorizedBootstrapOwner(
        username: "owner-user",
        context: Self.makeContext(prebootMountPath: prebootDir.path),
        prebootAdminPlist: prebootPlist,
        listUsersPlist: listUsersPlist
      )

      let overlaySrc = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("Engine/overlay/src").path
      let script = """
        import json, plistlib, sys
        from types import SimpleNamespace
        sys.path.insert(0, sys.argv[1])
        import omarchy_recovery

        preboot_mount, source_sys, source_grp, source_preboot, target_grp, owner_uid = sys.argv[2:8]
        class FakeDutil:
            def get(self, *args):
                if args == ("info", "-plist", "disk3s1"):
                    return {"VolumeUUID": source_sys, "APFSVolumeGroupID": source_grp}
                if args == ("apfs", "list", "-plist"):
                    return {"Containers": [{"Volumes": [{"APFSVolumeUUID": source_sys, "Roles": ["System"]}]}]}
                if args == ("info", "-plist", source_sys):
                    return {"VolumeUUID": source_sys, "APFSVolumeGroupID": source_grp}
                if args == ("apfs", "listUsers", source_sys, "-plist"):
                    return {"Users": [{"APFSCryptoUserUUID": owner_uid, "VolumeOwner": True}]}
                if args == ("info", "-plist", preboot_mount):
                    return {"VolumeUUID": source_preboot}
                raise AssertionError(args)

        source_os = SimpleNamespace(
            system="/", sys_volume="disk3s1", vgid=source_grp,
            preboot=preboot_mount, preboot_vgid=source_preboot
        )
        result = omarchy_recovery.source_bootstrap(
            FakeDutil(), source_os, authorized_owner="owner-user", target_group=target_grp
        )
        print(json.dumps(result, sort_keys=True))
        """
      let data = try NativeInstallPlannerTests.runPython310(
        script: script,
        arguments: [
          overlaySrc, prebootDir.path,
          Self.sourceSystemUUID, Self.sourceGroupUUID, Self.sourcePrebootUUID,
          Self.targetGroupUUID, Self.ownerUID,
        ]
      )
      let pythonRecord = try JSONDecoder().decode(SourceBootstrapOwnerRecord.self, from: data)
      XCTAssertEqual(swiftRecord, pythonRecord)
    }

    func testRecoveryAccountCoreStaysMacOS13CompatibleWithoutForbiddenImports() throws {
      let accountDir = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("Recovery/Sources/Account", isDirectory: true)
      let files = try FileManager.default.contentsOfDirectory(
        at: accountDir,
        includingPropertiesForKeys: nil
      ).filter { $0.pathExtension == "swift" }
      XCTAssertFalse(files.isEmpty)
      let forbidden = [
        "import SwiftUI", "import Combine", "import CryptoKit", "import CryptoTokenKit",
      ]
      for file in files {
        let source = try String(contentsOf: file, encoding: .utf8)
        for item in forbidden {
          XCTAssertFalse(
            source.contains(item),
            "\(file.lastPathComponent) must stay macOS 13+ compatible without \(item)"
          )
        }
      }
    }

    // MARK: - Helpers

    private static func makeContext(
      prebootMountPath: String = "/System/Volumes/Preboot"
    ) -> SourceOwnerBootstrapContext {
      SourceOwnerBootstrapContext(
        sourceSystemUUID: sourceSystemUUID,
        sourceGroupUUID: sourceGroupUUID,
        expectedSourceGroupUUID: sourceGroupUUID,
        targetGroupUUID: targetGroupUUID,
        sourcePrebootUUID: sourcePrebootUUID,
        expectedSourcePrebootUUID: sourcePrebootUUID,
        sourcePrebootMountPath: prebootMountPath
      )
    }

    private static func makeAdminPlist(_ users: [String: String]) throws -> Data {
      var dict = [String: Any]()
      for (name, uid) in users {
        dict[name] = ["GeneratedUID": uid]
      }
      return try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
    }

    private static func makeListUsersPlist(_ users: [(String, Bool)]) throws -> Data {
      let items: [[String: Any]] = users.map { uid, isOwner in
        [
          "APFSCryptoUserUUID": uid,
          "VolumeOwner": isOwner,
        ]
      }
      return try PropertyListSerialization.data(
        fromPropertyList: ["Users": items], format: .xml, options: 0
      )
    }
  }

  private struct StubCredentialValidator: MachineOwnerCredentialValidating {
    let accepted: Set<String>
    func validate(_ authorization: MachineOwnerAuthorization) throws {
      guard accepted.contains(authorization.username) else {
        throw MachineOwnerCredentialValidationError.rejected
      }
    }
  }

  private struct StubAdminChecker: HelperAdministratorChecking {
    let admins: Set<String>
    func isAdministrator(_ username: String) -> Bool {
      admins.contains(username)
    }
  }

  private struct StubBootstrapReader: SourceOwnerBootstrapReading {
    let liveContext: SourceOwnerBootstrapContext
    let listUsers: Data
    let prebootAdmins: Data

    func resolveLiveSourceContext(
      expectedSourceGroupUUID: String?,
      targetGroupUUID: String?
    ) throws -> SourceOwnerBootstrapContext {
      if let expectedSourceGroupUUID,
        expectedSourceGroupUUID.uppercased() != liveContext.sourceGroupUUID.uppercased()
      {
        throw OwnerIdentityError.sourceGroupIdentityChanged
      }
      if let targetGroupUUID,
        targetGroupUUID.uppercased() == liveContext.sourceGroupUUID.uppercased()
      {
        throw OwnerIdentityError.sourceGroupIdentityChanged
      }
      return SourceOwnerBootstrapContext(
        sourceSystemUUID: liveContext.sourceSystemUUID,
        sourceGroupUUID: liveContext.sourceGroupUUID,
        expectedSourceGroupUUID: expectedSourceGroupUUID ?? liveContext.expectedSourceGroupUUID,
        targetGroupUUID: targetGroupUUID ?? liveContext.targetGroupUUID,
        sourcePrebootUUID: liveContext.sourcePrebootUUID,
        expectedSourcePrebootUUID: liveContext.expectedSourcePrebootUUID,
        sourcePrebootMountPath: liveContext.sourcePrebootMountPath
      )
    }

    func readListUsersPlist(volumeUUID: UUID) throws -> Data { listUsers }
    func readPrebootAdminRecoveryInfoPlist(
      prebootMountPath: String,
      sourceGroupUUID: UUID
    ) throws -> Data { prebootAdmins }
  }

  private struct StubSystemQuerier: SourceOwnerSystemQuerying, @unchecked Sendable {
    let infoByTarget: [String: [String: Any]]
    let apfsList: [String: Any]
    let listUsersByVolume: [String: [String: Any]]

    func diskutilInfoPlist(target: String) throws -> Data {
      guard let dict = infoByTarget[target] else {
        throw OwnerIdentityError.ownershipProbeFailed("missing-info-\(target)")
      }
      return try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
    }

    func apfsListPlist() throws -> Data {
      try PropertyListSerialization.data(fromPropertyList: apfsList, format: .xml, options: 0)
    }

    func apfsListUsersPlist(volumeUUID: UUID) throws -> Data {
      guard let dict = listUsersByVolume[volumeUUID.uuidString] else {
        throw OwnerIdentityError.ownershipProbeFailed("missing-listUsers")
      }
      return try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
    }
  }
#endif
