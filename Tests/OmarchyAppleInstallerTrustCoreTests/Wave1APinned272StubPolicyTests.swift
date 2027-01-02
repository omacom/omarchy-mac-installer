#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class Wave1APinned272StubPolicyTests: XCTestCase {
    private let edgeSupportedFW = ["13.5", "14.8.3", "26.5.1", "26.6.2", "27.2"]
    private let stableSupportedFW = ["13.5", "14.8.3", "26.5.1", "26.6.2"]
    private let expected26B123SHA =
      "sha256:0fbfae04175cde81ef36d273aa280d39ffe5a54eacba8494b45a59daca462510"
    private let expected26B7124SHA =
      "sha256:dae2da742c988127b02cd5273c0ac070d89779bb738fb7331dfef5a9874fc6e3"
    private let expected26B8125SHA =
      "sha256:9316576826c0fc69beb12b45fffa5657f003b63b4a9d44248634fc042cecd5a2"

    private let deviceChipIDs: [String: UInt32] = [
      // M1 family
      "j274ap": 0x8103, "j293ap": 0x8103, "j313ap": 0x8103, "j456ap": 0x8103, "j457ap": 0x8103,
      "j314sap": 0x6000, "j316sap": 0x6000,
      "j314cap": 0x6001, "j316cap": 0x6001, "j375cap": 0x6001,
      "j375dap": 0x6002,
      // M2 family
      "j413ap": 0x8112, "j415ap": 0x8112, "j473ap": 0x8112, "j493ap": 0x8112,
      "j414sap": 0x6020, "j416sap": 0x6020, "j474sap": 0x6020,
      "j414cap": 0x6021, "j416cap": 0x6021, "j475cap": 0x6021,
      "j475dap": 0x6022, "j180dap": 0x6022,
      // M3 family
      "j433ap": 0x8122, "j434ap": 0x8122, "j504ap": 0x8122, "j613ap": 0x8122, "j615ap": 0x8122,
      "j514sap": 0x6030, "j516sap": 0x6030,
      "j514cap": 0x6031, "j516cap": 0x6031,
      "j514map": 0x6034, "j516map": 0x6034,
      "j575dap": 0x6032,
      // M4 family
      "j604ap": 0x8132, "j623ap": 0x8132, "j624ap": 0x8132, "j713ap": 0x8132, "j715ap": 0x8132,
      "j773gap": 0x8132,
      "j614sap": 0x6040, "j616sap": 0x6040, "j773sap": 0x6040,
      "j614cap": 0x6041, "j616cap": 0x6041, "j575cap": 0x6041,
      // M5 / A18 Pro / M6
      "j700ap": 0x8140,
      "j704ap": 0x8142, "j813ap": 0x8142, "j815ap": 0x8142,
      "j714sap": 0x6050, "j716sap": 0x6050,
      "j714cap": 0x6050, "j716cap": 0x6050,
      "j775cap": 0x6050, "j775dap": 0x6050, "j873sap": 0x6050,
      "j804ap": 0x8152, "j833ctap": 0x8152, "j873gap": 0x8152,
      "k114cap": 0x6050, "k114sap": 0x6050, "k116cap": 0x6050, "k116sap": 0x6050,
    ]

    private func hostProfile(
      deviceClass: String,
      macOS: String,
      boot: String,
      sfr: String,
      mainFirmware: String? = nil
    ) -> HostFirmwareProfile {
      HostFirmwareProfile(
        deviceClass: deviceClass,
        chipID: deviceChipIDs[deviceClass]!,
        systemFirmwareVersion: boot,
        macOSVersion: macOS,
        sfrRestoreVersion: sfr,
        boardID: 0x08,
        mainFirmwareVersion: mainFirmware
      )
    }

    func testPerModel272DefaultPolicyCoversAll65Models() throws {
      let catalog = FirmwareCatalog.current
      XCTAssertEqual(catalog.devices.count, 65)
      XCTAssertEqual(deviceChipIDs.count, 65)
      XCTAssertEqual(
        FirmwareCatalog.default272DeviceClasses,
        [
          "j604ap", "j614cap", "j616cap",
          "j613ap", "j615ap", "j504ap", "j514sap", "j516sap",
          "j815ap",
        ]
      )
      XCTAssertEqual(FirmwareCatalog.forbidden272DeviceClasses, ["j514map", "j516map"])

      let expected272OnlyBoards: Set<String> = [
        "j575dap", "j704ap", "j813ap", "j714sap", "j714cap", "j716sap", "j716cap",
        "j775cap", "j775dap", "j804ap", "j833ctap", "j873gap", "j873sap",
        "k114cap", "k114sap", "k116cap", "k116sap",
      ]
      let expected272Boards = expected272OnlyBoards.union(FirmwareCatalog.default272DeviceClasses)
      XCTAssertEqual(expected272Boards.count, 26)

      let separate26B7124: Set<String> = ["j804ap", "j833ctap"]
      let separate26B8125: Set<String> = ["k114cap", "k114sap", "k116cap", "k116sap"]

      for deviceClass in catalog.devices.keys.sorted() {
        let host = hostProfile(
          deviceClass: deviceClass,
          macOS: "27.2",
          boot: "mBoot-20457.41.3",
          sfr: "26.2.125.8.0,0"
        )
        let expected272 = expected272Boards.contains(deviceClass)
        XCTAssertEqual(
          catalog.allowsDefault272(for: host),
          expected272,
          "allowsDefault272 \(deviceClass)"
        )
        let selected = try catalog.defaultIPSW(host: host, supportedFirmware: edgeSupportedFW)
        XCTAssertNotNil(selected, "expected IPSW for \(deviceClass)")

        if expected272 {
          XCTAssertEqual(selected?.version, "27.2", "device \(deviceClass)")
          XCTAssertEqual(
            catalog.stubSizeBytes(host: host, supportedFirmware: edgeSupportedFW),
            FirmwareCatalog.macOS26StubSizeBytes,
            "expected 6 GB stub for \(deviceClass) on edge 27.2"
          )

          if separate26B7124.contains(deviceClass) {
            XCTAssertTrue(selected!.url.hasSuffix("UniversalMac_27.2_26B7124_Restore.ipsw"))
            XCTAssertEqual(selected?.pin?.build, "26B7124", "device \(deviceClass)")
            XCTAssertEqual(selected?.pin?.sourceBytes, 20_867_518_362, "device \(deviceClass)")
            XCTAssertEqual(
              selected?.pin?.manifestSHA256, expected26B7124SHA, "device \(deviceClass)")
          } else if separate26B8125.contains(deviceClass) {
            XCTAssertTrue(selected!.url.hasSuffix("UniversalMac_27.2_26B8125_Restore.ipsw"))
            XCTAssertEqual(selected?.pin?.build, "26B8125", "device \(deviceClass)")
            XCTAssertEqual(selected?.pin?.sourceBytes, 20_928_022_286, "device \(deviceClass)")
            XCTAssertEqual(
              selected?.pin?.manifestSHA256, expected26B8125SHA, "device \(deviceClass)")
          } else {
            XCTAssertEqual(selected?.pin?.build, "26B123", "device \(deviceClass)")
            XCTAssertEqual(selected?.pin?.sourceBytes, 25_595_669_503, "device \(deviceClass)")
            XCTAssertEqual(
              selected?.pin?.manifestSHA256, expected26B123SHA, "device \(deviceClass)")
          }
        } else {
          XCTAssertNotEqual(
            selected?.version, "27.2", "unlisted \(deviceClass) must stay off 27.2")
          let without272 = try catalog.defaultIPSW(
            host: host, supportedFirmware: stableSupportedFW)
          XCTAssertEqual(selected?.version, without272?.version, "legacy match \(deviceClass)")
        }
      }
    }

    func testStableAndRCPayloadsWithout272RemainOnLegacyStubs() throws {
      let catalog = FirmwareCatalog.current
      let matrix: [(String, String, UInt64)] = [
        ("j314sap", "13.5", FirmwareCatalog.defaultStubSizeBytes),
        ("j413ap", "13.5", FirmwareCatalog.defaultStubSizeBytes),
        ("j433ap", "14.8.3", FirmwareCatalog.defaultStubSizeBytes),
        ("j514sap", "14.8.3", FirmwareCatalog.defaultStubSizeBytes),
        ("j516sap", "14.8.3", FirmwareCatalog.defaultStubSizeBytes),
        ("j504ap", "14.8.3", FirmwareCatalog.defaultStubSizeBytes),
        ("j613ap", "14.8.3", FirmwareCatalog.defaultStubSizeBytes),
        ("j615ap", "14.8.3", FirmwareCatalog.defaultStubSizeBytes),
        ("j700ap", "26.6.2", FirmwareCatalog.macOS26StubSizeBytes),
        ("j616sap", "26.6.2", FirmwareCatalog.macOS26StubSizeBytes),
        ("j815ap", "26.6.2", FirmwareCatalog.macOS26StubSizeBytes),
      ]
      for (deviceClass, expectedVersion, expectedStub) in matrix {
        let host = hostProfile(
          deviceClass: deviceClass,
          macOS: "27.3",
          boot: "mBoot-20457.99.0",
          sfr: "26.3.10.0.0,0"
        )
        let selected = try catalog.defaultIPSW(host: host, supportedFirmware: stableSupportedFW)
        XCTAssertEqual(selected?.version, expectedVersion, "stable \(deviceClass)")
        XCTAssertEqual(
          catalog.stubSizeBytes(host: host, supportedFirmware: stableSupportedFW),
          expectedStub,
          "stable stub \(deviceClass)"
        )
      }
    }

    func testRCAndStableFirmwareIsUnchangedForEveryModel() throws {
      let expectedByChip: [UInt32: String] = [
        0x8103: "13.5", 0x6000: "13.5", 0x6001: "13.5", 0x6002: "13.5",
        0x8112: "13.5", 0x6020: "13.5", 0x6021: "13.5", 0x6022: "13.5",
        0x8122: "14.8.3", 0x6030: "14.8.3", 0x6031: "14.8.3", 0x6034: "14.8.3",
        0x8132: "26.6.2", 0x6040: "26.6.2", 0x6041: "26.6.2",
        0x8140: "26.6.2", 0x8142: "26.6.2",
      ]
      // These need 27.2, which RC and Stable images don't list.
      let chipsNeeding272: Set<UInt32> = [0x6032, 0x6050, 0x8152]
      let modelsNeeding272: Set<String> = ["j704ap", "j813ap"]
      let catalog = FirmwareCatalog.current
      XCTAssertEqual(deviceChipIDs.count, 65)
      for (deviceClass, chipID) in deviceChipIDs {
        let needs272 = chipsNeeding272.contains(chipID) || modelsNeeding272.contains(deviceClass)
        let expected = needs272 ? nil : expectedByChip[chipID]
        XCTAssertEqual(expected == nil, needs272, "\(deviceClass)")
        for (macOS, boot, sfr) in [
          ("27.2", "mBoot-20457.41.3", "26.2.123.0.0,0"),
          ("27.3.1", "mBoot-20457.61.4", "26.3.91.0.0,0"),
        ] {
          let host = hostProfile(deviceClass: deviceClass, macOS: macOS, boot: boot, sfr: sfr)
          XCTAssertEqual(
            try catalog.defaultIPSW(host: host, supportedFirmware: stableSupportedFW)?.version,
            expected, "\(deviceClass) on \(macOS)")
        }
      }
    }

    func testNilSupportedFirmwareNeverOptsInto272() throws {
      let catalog = FirmwareCatalog.current
      let host = hostProfile(
        deviceClass: "j514sap",
        macOS: "27.2",
        boot: "mBoot-20457.41.3",
        sfr: "26.2.123.0.0,0"
      )
      let selected = try catalog.defaultIPSW(host: host, supportedFirmware: nil)
      XCTAssertEqual(selected?.version, "14.8.3")
      XCTAssertEqual(
        catalog.stubSizeBytes(host: host, supportedFirmware: nil),
        FirmwareCatalog.defaultStubSizeBytes
      )
    }

    func testCapPreventsAutoSelecting2721Build() throws {
      var ipsws = FirmwareCatalog.current.ipswVersions
      ipsws.append(
        FirmwareIPSWEntry(
          version: "27.2.1",
          minimumMacOS: "27.2",
          minimumIBoot: "mBoot-20457.41.3",
          minimumSFR: "26.2.131.0.0,0",
          devices: ["j815ap"],
          url:
            "https://updates.cdn-apple.com/2026FallFCS/example/UniversalMac_27.2.1_26B131_Restore.ipsw"
        )
      )
      let catalog = FirmwareCatalog(
        chipMinimumVersions: FirmwareCatalog.current.chipMinimumVersions,
        devices: FirmwareCatalog.current.devices,
        ipswVersions: ipsws
      )
      let host = hostProfile(
        deviceClass: "j815ap",
        macOS: "27.2.1",
        boot: "mBoot-20457.41.3",
        sfr: "26.2.131.0.0,0"
      )
      let selected = try catalog.defaultIPSW(
        host: host,
        supportedFirmware: edgeSupportedFW + ["27.2.1"]
      )
      XCTAssertEqual(selected?.version, "27.2")
      XCTAssertEqual(selected?.pin?.build, "26B123")

      // Even relaxed preserved-install fallback keeps the 27.2 cap.
      let relaxed = try catalog.availableIPSWs(
        host: host,
        supportedFirmware: edgeSupportedFW + ["27.2.1"],
        expert: false,
        enforceDefaultPolicy: false
      ).available
      XCTAssertFalse(relaxed.contains { $0.version == "27.2.1" })
    }

    func testDualBootMainFirmwareVersionSatisfiesMacOSFloor() throws {
      let catalog = FirmwareCatalog.current
      let host = hostProfile(
        deviceClass: "j815ap",
        macOS: "15.7",
        boot: "mBoot-20457.41.3",
        sfr: "26.3.50.0.0,0",
        mainFirmware: "27.3"
      )
      XCTAssertEqual(host.effectiveFirmwareMacOSVersion, "27.3")
      let selected = try catalog.defaultIPSW(host: host, supportedFirmware: edgeSupportedFW)
      XCTAssertEqual(selected?.version, "27.2")
      XCTAssertEqual(selected?.pin?.build, "26B123")
    }

    func testFirmwareBelowReleaseDistinctFromMacOSUpdateRequired() throws {
      let catalog = FirmwareCatalog.current

      let oldMacOSHost = hostProfile(
        deviceClass: "j815ap",
        macOS: "26.6.2",
        boot: "mBoot-18000.161.10",
        sfr: "25.7.83.0.0,0"
      )
      let oldResult = try catalog.availableIPSWs(
        host: oldMacOSHost,
        supportedFirmware: edgeSupportedFW
      )
      XCTAssertThrowsError(
        try catalog.requireAvailable(
          host: oldMacOSHost, minver: oldResult.minver, available: oldResult.available)
      ) { error in
        XCTAssertEqual(error as? FirmwareEligibilityError, .systemFirmwareOlderThanMacOS("27.2"))
      }

      let shortBootHost = hostProfile(
        deviceClass: "j815ap",
        macOS: "27.2",
        boot: "mBoot-18000.161.10",
        sfr: "26.2.123.0.0,0"
      )
      let shortBootResult = try catalog.availableIPSWs(
        host: shortBootHost,
        supportedFirmware: edgeSupportedFW
      )
      XCTAssertThrowsError(
        try catalog.requireAvailable(
          host: shortBootHost, minver: shortBootResult.minver, available: shortBootResult.available)
      ) { error in
        XCTAssertEqual(
          error as? FirmwareEligibilityError,
          .firmwareBelowRelease(
            FirmwareShortfall(
              version: "27.2",
              check: .boot,
              detected: "mBoot-18000.161.10",
              required: "mBoot-20457.41.3"
            )
          )
        )
      }

      // Preserved-install Reset relaxes back to the board's 26.5.1 hardware minimum.
      let resetChoice = try catalog.defaultIPSWForPreservedInstall(
        host: oldMacOSHost,
        supportedFirmware: edgeSupportedFW
      )
      XCTAssertEqual(resetChoice?.version, "26.6.2")
    }

    func testJ815Uses272With272ImageAnd2662Without() throws {
      let catalog = FirmwareCatalog.current
      let host272 = hostProfile(
        deviceClass: "j815ap",
        macOS: "27.2",
        boot: "mBoot-20457.41.3",
        sfr: "26.2.123.0.0,0"
      )
      XCTAssertTrue(catalog.allowsDefault272(for: host272))
      let edgePick = try catalog.defaultIPSW(host: host272, supportedFirmware: edgeSupportedFW)
      XCTAssertEqual(edgePick?.version, "27.2")
      XCTAssertEqual(edgePick?.pin?.build, "26B123")

      let stablePick = try catalog.defaultIPSW(host: host272, supportedFirmware: stableSupportedFW)
      XCTAssertEqual(stablePick?.version, "26.6.2")

      let host2651 = hostProfile(
        deviceClass: "j815ap",
        macOS: "26.5.1",
        boot: "mBoot-18000.120.36",
        sfr: "25.6.80.0.0,0"
      )
      XCTAssertEqual(
        try catalog.defaultIPSW(host: host2651, supportedFirmware: stableSupportedFW)?.version,
        "26.5.1"
      )
    }

    func testM4MacBookProsUse272On272And2731And2662Without272Image() throws {
      let catalog = FirmwareCatalog.current
      let m4MacBookPros = ["j604ap", "j614cap", "j616cap"]
      for deviceClass in m4MacBookPros {
        let hosts = [
          hostProfile(
            deviceClass: deviceClass,
            macOS: "27.2",
            boot: "mBoot-20457.41.3",
            sfr: "26.2.123.0.0,0",
            mainFirmware: "27.2"
          ),
          hostProfile(
            deviceClass: deviceClass,
            macOS: "27.3.1",
            boot: "mBoot-20457.61.4",
            sfr: "26.3.91.0.0,0",
            mainFirmware: "27.3.1"
          ),
        ]
        for host in hosts {
          XCTAssertTrue(catalog.allowsDefault272(for: host), "\(deviceClass) \(host.macOSVersion)")
          let edgePick = try catalog.defaultIPSW(host: host, supportedFirmware: edgeSupportedFW)
          XCTAssertEqual(edgePick?.version, "27.2", "\(deviceClass) \(host.macOSVersion)")
          XCTAssertEqual(edgePick?.pin?.build, "26B123", "\(deviceClass) \(host.macOSVersion)")
          XCTAssertEqual(
            catalog.stubSizeBytes(host: host, supportedFirmware: edgeSupportedFW),
            FirmwareCatalog.macOS26StubSizeBytes,
            "\(deviceClass) \(host.macOSVersion)"
          )

          let stablePick = try catalog.defaultIPSW(
            host: host, supportedFirmware: stableSupportedFW)
          XCTAssertEqual(stablePick?.version, "26.6.2", "\(deviceClass) \(host.macOSVersion)")
          XCTAssertEqual(
            catalog.stubSizeBytes(host: host, supportedFirmware: stableSupportedFW),
            FirmwareCatalog.macOS26StubSizeBytes,
            "\(deviceClass) \(host.macOSVersion)"
          )
        }

        for oldHost in [
          hostProfile(
            deviceClass: deviceClass,
            macOS: "27.0",
            boot: "mBoot-20457.1.29",
            sfr: "26.0.0.0.0,0"
          ),
          hostProfile(
            deviceClass: deviceClass,
            macOS: "26.6.2",
            boot: "mBoot-18000.161.10",
            sfr: "25.7.83.0.0,0"
          ),
        ] {
          let result = try catalog.availableIPSWs(host: oldHost, supportedFirmware: edgeSupportedFW)
          XCTAssertTrue(result.available.isEmpty, "\(deviceClass) \(oldHost.macOSVersion)")
          XCTAssertThrowsError(
            try catalog.requireAvailable(
              host: oldHost, minver: result.minver, available: result.available),
            "\(deviceClass) \(oldHost.macOSVersion)"
          ) { error in
            XCTAssertEqual(
              error as? FirmwareEligibilityError,
              .systemFirmwareOlderThanMacOS("27.2")
            )
          }
          XCTAssertEqual(
            try catalog.defaultIPSW(host: oldHost, supportedFirmware: stableSupportedFW)?.version,
            "26.6.2",
            "\(deviceClass) \(oldHost.macOSVersion)"
          )
        }
      }

      // Remaining M4 boards stay on 26.6.2 even when the image lists 27.2.
      let excludedM4 = [
        "j614sap", "j616sap", "j713ap", "j715ap", "j773gap", "j773sap", "j623ap", "j624ap",
        "j575cap",
      ]
      for deviceClass in excludedM4 {
        let host272 = hostProfile(
          deviceClass: deviceClass,
          macOS: "27.2",
          boot: "mBoot-20457.41.3",
          sfr: "26.2.123.0.0,0"
        )
        XCTAssertFalse(catalog.allowsDefault272(for: host272), "excluded M4 \(deviceClass)")
        XCTAssertEqual(
          try catalog.defaultIPSW(host: host272, supportedFirmware: edgeSupportedFW)?.version,
          "26.6.2",
          "excluded M4 \(deviceClass)"
        )
      }
    }

    func testM3EdgeModelsUse272OnEdgeAnd1483OnRCAndStableAndRefuseOlderSystemFirmware() throws {
      let catalog = FirmwareCatalog.current
      for deviceClass in ["j613ap", "j615ap", "j504ap", "j514sap", "j516sap"] {
        for host in [
          hostProfile(
            deviceClass: deviceClass,
            macOS: "27.2",
            boot: "mBoot-20457.41.3",
            sfr: "26.2.123.0.0,0",
            mainFirmware: "27.2"
          ),
          hostProfile(
            deviceClass: deviceClass,
            macOS: "27.3.1",
            boot: "mBoot-20457.61.4",
            sfr: "26.3.91.0.0,0",
            mainFirmware: "27.3.1"
          ),
        ] {
          XCTAssertTrue(catalog.allowsDefault272(for: host), "\(deviceClass) \(host.macOSVersion)")
          let edgePick = try catalog.defaultIPSW(host: host, supportedFirmware: edgeSupportedFW)
          XCTAssertEqual(edgePick?.version, "27.2", "\(deviceClass) \(host.macOSVersion)")
          XCTAssertEqual(edgePick?.pin?.build, "26B123", "\(deviceClass) \(host.macOSVersion)")
          XCTAssertEqual(
            catalog.stubSizeBytes(host: host, supportedFirmware: edgeSupportedFW),
            FirmwareCatalog.macOS26StubSizeBytes,
            "\(deviceClass) \(host.macOSVersion)"
          )

          let stablePick = try catalog.defaultIPSW(
            host: host, supportedFirmware: stableSupportedFW)
          XCTAssertEqual(stablePick?.version, "14.8.3", "\(deviceClass) \(host.macOSVersion)")
          XCTAssertEqual(
            catalog.stubSizeBytes(host: host, supportedFirmware: stableSupportedFW),
            FirmwareCatalog.defaultStubSizeBytes,
            "\(deviceClass) \(host.macOSVersion)"
          )
        }

        for oldHost in [
          hostProfile(
            deviceClass: deviceClass,
            macOS: "27.0",
            boot: "mBoot-20457.1.29",
            sfr: "26.0.0.0.0,0"
          ),
          hostProfile(
            deviceClass: deviceClass,
            macOS: "26.6.2",
            boot: "mBoot-18000.161.10",
            sfr: "25.7.83.0.0,0"
          ),
        ] {
          let result = try catalog.availableIPSWs(host: oldHost, supportedFirmware: edgeSupportedFW)
          XCTAssertTrue(result.available.isEmpty, "\(deviceClass) \(oldHost.macOSVersion)")
          XCTAssertThrowsError(
            try catalog.requireAvailable(
              host: oldHost, minver: result.minver, available: result.available),
            "\(deviceClass) \(oldHost.macOSVersion)"
          ) { error in
            XCTAssertEqual(
              error as? FirmwareEligibilityError,
              .systemFirmwareOlderThanMacOS("27.2")
            )
          }
          XCTAssertEqual(
            try catalog.defaultIPSW(host: oldHost, supportedFirmware: stableSupportedFW)?.version,
            "14.8.3",
            "\(deviceClass) \(oldHost.macOSVersion)"
          )
        }

        let shortBootHost = hostProfile(
          deviceClass: deviceClass,
          macOS: "27.2",
          boot: "mBoot-18000.161.10",
          sfr: "26.2.123.0.0,0"
        )
        let shortBootResult = try catalog.availableIPSWs(
          host: shortBootHost, supportedFirmware: edgeSupportedFW)
        XCTAssertTrue(shortBootResult.available.isEmpty, "shortBoot \(deviceClass)")
        XCTAssertThrowsError(
          try catalog.requireAvailable(
            host: shortBootHost,
            minver: shortBootResult.minver,
            available: shortBootResult.available
          ),
          "shortBoot \(deviceClass)"
        ) { error in
          XCTAssertEqual(
            error as? FirmwareEligibilityError,
            .firmwareBelowRelease(
              FirmwareShortfall(
                version: "27.2",
                check: .boot,
                detected: "mBoot-18000.161.10",
                required: "mBoot-20457.41.3"
              )
            )
          )
        }
      }
    }

    func testUnlistedFamiliesStayOff272InNormalAndRelaxedModes() throws {
      let catalog = FirmwareCatalog.current
      let families: [(String, String)] = [
        ("j293ap", "13.5"),  // M1
        ("j415ap", "13.5"),  // M2
        ("j433ap", "14.8.3"),  // M3 iMac
        ("j434ap", "14.8.3"),  // M3 iMac
        ("j514cap", "14.8.3"),  // M3 Max (16-core)
        ("j516cap", "14.8.3"),  // M3 Max (16-core)
        ("j614sap", "26.6.2"),  // M4 Pro 14-inch
        ("j713ap", "26.6.2"),  // M4 Air
        ("j773gap", "26.6.2"),  // M4 desktop
        ("j700ap", "26.6.2"),  // A18 Pro (Neo)
      ]
      for (deviceClass, expectedVersion) in families {
        let host = hostProfile(
          deviceClass: deviceClass,
          macOS: "27.2",
          boot: "mBoot-20457.41.3",
          sfr: "26.2.123.0.0,0"
        )
        XCTAssertFalse(catalog.allowsDefault272(for: host), "unlisted \(deviceClass)")

        let normal = try catalog.availableIPSWs(
          host: host,
          supportedFirmware: edgeSupportedFW,
          expert: false,
          enforceDefaultPolicy: true
        ).available
        XCTAssertFalse(normal.contains { $0.version == "27.2" }, "normal \(deviceClass)")
        XCTAssertEqual(normal.last?.version, expectedVersion, "normal \(deviceClass)")

        let relaxed = try catalog.availableIPSWs(
          host: host,
          supportedFirmware: edgeSupportedFW,
          expert: false,
          enforceDefaultPolicy: false
        ).available
        XCTAssertFalse(relaxed.contains { $0.version == "27.2" }, "relaxed \(deviceClass)")
        XCTAssertEqual(relaxed.last?.version, expectedVersion, "relaxed \(deviceClass)")
      }
    }

    func testForbiddenJ514mAndJ516mNeverSelect272InAnyMode() throws {
      let catalog = FirmwareCatalog.current
      let entry26B123 = try XCTUnwrap(
        catalog.ipswVersions.first { $0.pin?.build == "26B123" }
      )
      for deviceClass in ["j514map", "j516map"] {
        XCTAssertFalse(
          entry26B123.devices?.contains(deviceClass) ?? false,
          "\(deviceClass) must be excluded from 26B123.devices"
        )
        XCTAssertNil(
          catalog.devices[deviceClass]?.requiredDefaultBuild,
          "\(deviceClass) must not require 26B123"
        )

        let host = hostProfile(
          deviceClass: deviceClass,
          macOS: "27.2",
          boot: "mBoot-20457.41.3",
          sfr: "26.2.123.0.0,0"
        )
        XCTAssertFalse(catalog.allowsDefault272(for: host), deviceClass)

        for (expert, enforce) in [(false, true), (false, false), (true, true), (true, false)] {
          let avail = try catalog.availableIPSWs(
            host: host,
            supportedFirmware: edgeSupportedFW,
            expert: expert,
            enforceDefaultPolicy: enforce
          ).available
          XCTAssertFalse(
            avail.contains { $0.version == "27.2" },
            "\(deviceClass) expert=\(expert) enforce=\(enforce)"
          )
          XCTAssertEqual(
            avail.last?.version,
            "14.8.3",
            "\(deviceClass) expert=\(expert) enforce=\(enforce)"
          )
        }
      }
    }

    func test272OnlyBoardSelects272OnEdgeAndNilWithout272() throws {
      let catalog = FirmwareCatalog.current
      let host = hostProfile(
        deviceClass: "j714sap",
        macOS: "27.2",
        boot: "mBoot-20457.41.3",
        sfr: "26.2.123.0.0,0"
      )
      XCTAssertTrue(catalog.allowsDefault272(for: host))
      let edgePick = try catalog.defaultIPSW(host: host, supportedFirmware: edgeSupportedFW)
      XCTAssertEqual(edgePick?.version, "27.2")
      XCTAssertEqual(edgePick?.pin?.build, "26B123")
      XCTAssertNil(try catalog.defaultIPSW(host: host, supportedFirmware: stableSupportedFW))
    }

    func testSFRSystemVersionReaderRefusesSymlink() throws {
      let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(
        "sfr-test-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }

      let plistURL = tempDir.appendingPathComponent("SystemVersion.plist")
      let plistData = try PropertyListSerialization.data(
        fromPropertyList: ["ProductVersion": "27.3"], format: .xml, options: 0)
      try plistData.write(to: plistURL)
      XCTAssertEqual(
        IOKitHostFirmwareReader.readPlistStringNoFollow(at: plistURL.path, key: "ProductVersion"),
        "27.3"
      )

      let linkURL = tempDir.appendingPathComponent("link.plist")
      try FileManager.default.createSymbolicLink(at: linkURL, withDestinationURL: plistURL)
      XCTAssertNil(
        IOKitHostFirmwareReader.readPlistStringNoFollow(at: linkURL.path, key: "ProductVersion")
      )
    }

    func testSelectBuildIdentityRejectsManifestAndBuildMismatches() throws {
      let manifest = try PropertyListSerialization.data(
        fromPropertyList: [
          "BuildIdentities": [
            [
              "ApBoardID": "0x08",
              "ApChipID": "0x6030",
              "Info": [
                "DeviceClass": "j514sap",
                "RestoreBehavior": "Erase",
                "Variant": "macOS Customer",
                "BuildNumber": "26B131",
              ],
              "Manifest": [
                "BaseSystem": ["Info": ["Path": "043-12345-001.dmg"]]
              ],
            ]
          ]
        ],
        format: .xml,
        options: 0
      )
      let bootcaches = try PropertyListSerialization.data(
        fromPropertyList: ["bless2": ["RestoreBundlePath": "Restore"]],
        format: .xml,
        options: 0
      )
      let archive = FakeStubArchive(entries: [
        "BuildManifest.plist": manifest,
        "usr/standalone/bootcaches.plist": bootcaches,
        "043-12345-001.dmg": Data("dmg".utf8),
      ])
      let host = StubHostIdentity(
        deviceIdentifier: "apple,j514s",
        deviceClass: "j514sap",
        boardID: 0x08,
        chipID: 0x6030
      )
      let manifestSHA =
        "sha256:" + SHA256.hash(data: manifest).map { String(format: "%02x", $0) }.joined()

      // Wrong manifest SHA-256
      let wrongDigestPin = FirmwarePin(
        build: "26B123",
        sourceBytes: 25_595_669_503,
        manifestSHA256: expected26B123SHA
      )
      XCTAssertThrowsError(
        try AppleStubBuilder.selectBuildIdentity(
          from: archive, host: host, expectedPin: wrongDigestPin)
      ) { error in
        if case AppleStubBuilderError.pinnedSourceMismatch(let build, let detail) = error {
          XCTAssertEqual(build, "26B123")
          XCTAssertTrue(detail.contains("SHA-256"))
        } else {
          XCTFail("unexpected error: \(error)")
        }
      }

      // Matching SHA-256, wrong BuildNumber (26B131 vs 26B123)
      let wrongBuildPin = FirmwarePin(
        build: "26B123",
        sourceBytes: 25_595_669_503,
        manifestSHA256: manifestSHA
      )
      XCTAssertThrowsError(
        try AppleStubBuilder.selectBuildIdentity(
          from: archive, host: host, expectedPin: wrongBuildPin)
      ) { error in
        if case AppleStubBuilderError.pinnedSourceMismatch(let build, let detail) = error {
          XCTAssertEqual(build, "26B123")
          XCTAssertTrue(detail.contains("BuildNumber"))
        } else {
          XCTFail("unexpected error: \(error)")
        }
      }
    }

    func testStubStagingSpaceShortfallAndBoundary() throws {
      let requirement = NativeStubStagingRequirement.conservative(forStubVersion: "27.2")
      XCTAssertEqual(requirement.requiredFreeBytes, 11 << 30)

      let fakeDir = URL(fileURLWithPath: "/nonexistent/staging")
      XCTAssertNoThrow(
        try requirement.verify(at: fakeDir, freeBytesProvider: { _ in 11 << 30 })
      )
      XCTAssertThrowsError(
        try requirement.verify(at: fakeDir, freeBytesProvider: { _ in (11 << 30) - 1 })
      ) { error in
        let shortfall = error as? MacOSFreeSpaceShortfall
        XCTAssertNotNil(shortfall)
        XCTAssertTrue(MacOSFreeSpaceShortfall.isSummary(shortfall!.summary))
      }

      let legacy = NativeStubStagingRequirement.conservative(forStubVersion: "14.8.3")
      XCTAssertEqual(legacy.requiredFreeBytes, (4 << 30) + (8 << 20))

      let shortfall = MacOSFreeSpaceShortfall(
        requiredBytes: 11 << 30,
        availableBytes: 5 << 30
      )
      let notice = NativeInstallPlanner.engineFailureNotice(for: shortfall)
      XCTAssertNotNil(notice)
      XCTAssertEqual(notice?.diskUnchanged, true)
      XCTAssertEqual(notice?.summary, shortfall.summary)
      XCTAssertEqual(notice?.exitStatus, 1)
    }

    func testFirmwareCatalogApplyingRefusesToWeakenCompiledPin() {
      let url = URL(
        string:
          "https://updates.cdn-apple.com/2026FallFCS/c9671975-52db-4fb5-9af2-00217169ba8d/UniversalMac_27.2_26B123_Restore.ipsw"
      )!
      let badProfile = ResolvedBoardHardwareProfile(
        deviceIdentifier: "apple,j514s",
        profile: BoardHardwareProfile(
          deviceIdentifier: "apple,j514s",
          displayName: "MacBook Pro",
          chipIdentifier: "0x6030",
          minMacOSVersion: "14.8.3"
        ),
        chip: ChipHardwareProfile(chipIdentifier: "0x6030", minMacOSVersion: "14.8.3"),
        ipsws: [
          IPSWDescriptor(
            version: "27.2",
            minMacOSVersion: "27.2",
            minIBootVersion: "mBoot-20457.41.3",
            minSFRVersion: "26.2.123.0.0,0",
            expertOnly: false,
            deviceIdentifiers: ["apple,j514s"],
            url: url,
            pin: FirmwarePin(
              build: "26B123",
              sourceBytes: 999,
              manifestSHA256: expected26B123SHA
            )
          )
        ],
        allowsCustomBootArguments: false
      )
      let tightened = FirmwareCatalog.current.applying(badProfile)
      XCTAssertTrue(tightened.ipswVersions.isEmpty)
    }

    func testNewEdgeBoardsRequire272AndValidate26B7124And26B8125Pins() throws {
      let catalog = FirmwareCatalog.current
      // All 17 remaining new edge/developer boards have no legacy (< 27.2) IPSW
      // entry; j815ap intentionally retains its 26.6.2 legacy fallback (tested
      // in testStableAndRCPayloadsWithout272RemainOnLegacyStubs).
      let j815Host = hostProfile(
        deviceClass: "j815ap",
        macOS: "27.2",
        boot: "mBoot-20457.41.3",
        sfr: "26.2.125.8.0,0"
      )
      XCTAssertEqual(
        try catalog.defaultIPSW(host: j815Host, supportedFirmware: stableSupportedFW)?.version,
        "26.6.2"
      )
      for deviceClass in [
        "j575dap", "j704ap", "j813ap", "j714sap", "j714cap", "j716sap", "j716cap",
        "k114sap", "k114cap", "k116sap", "k116cap", "j873sap", "j775cap", "j775dap",
        "j873gap", "j804ap", "j833ctap",
      ] {
        let host = hostProfile(
          deviceClass: deviceClass,
          macOS: "27.2",
          boot: "mBoot-20457.41.3",
          sfr: "26.2.125.8.0,0"
        )
        let without272 = try catalog.defaultIPSW(host: host, supportedFirmware: stableSupportedFW)
        XCTAssertNil(without272, "\(deviceClass) must not match without 27.2 in supported_fw")
      }

      for (deviceClass, expectedBuild, expectedBytes, expectedSHA) in [
        ("j804ap", "26B7124", UInt64(20_867_518_362), expected26B7124SHA),
        ("k116cap", "26B8125", UInt64(20_928_022_286), expected26B8125SHA),
      ] {
        let entry = try XCTUnwrap(
          catalog.ipswVersions.first { $0.pin?.build == expectedBuild }
        )
        let pin = try XCTUnwrap(entry.pin)
        XCTAssertTrue(pin.isValid(for: try XCTUnwrap(URL(string: entry.url))))
        XCTAssertEqual(pin.sourceBytes, expectedBytes)
        XCTAssertEqual(pin.manifestSHA256, expectedSHA)

        let chipID = deviceChipIDs[deviceClass]!
        let manifest = try PropertyListSerialization.data(
          fromPropertyList: [
            "BuildIdentities": [
              [
                "ApBoardID": "0x08",
                "ApChipID": String(format: "0x%x", chipID),
                "Info": [
                  "DeviceClass": deviceClass,
                  "RestoreBehavior": "Erase",
                  "Variant": "macOS Customer",
                  "BuildNumber": "26B9999",
                ],
                "Manifest": [
                  "BaseSystem": ["Info": ["Path": "043-12345-001.dmg"]]
                ],
              ]
            ]
          ],
          format: .xml,
          options: 0
        )
        let bootcaches = try PropertyListSerialization.data(
          fromPropertyList: ["bless2": ["RestoreBundlePath": "Restore"]],
          format: .xml,
          options: 0
        )
        let archive = FakeStubArchive(
          entries: [
            "BuildManifest.plist": manifest,
            "usr/standalone/bootcaches.plist": bootcaches,
            "043-12345-001.dmg": Data("dmg".utf8),
          ],
          sizeBytes: expectedBytes
        )
        let host = StubHostIdentity(
          deviceIdentifier: "apple,\(deviceClass.dropLast(2))",
          deviceClass: deviceClass,
          boardID: 0x08,
          chipID: chipID
        )
        // 1. Wrong BuildManifest.plist SHA-256 fails closed.
        XCTAssertThrowsError(
          try AppleStubBuilder.selectBuildIdentity(from: archive, host: host, expectedPin: pin)
        ) { error in
          if case AppleStubBuilderError.pinnedSourceMismatch(let build, let detail) = error {
            XCTAssertEqual(build, expectedBuild)
            XCTAssertTrue(detail.contains("SHA-256"))
          } else {
            XCTFail("unexpected error for \(deviceClass): \(error)")
          }
        }
        // 2. Matching SHA-256 with wrong BuildNumber also fails closed.
        let matchingDigestPin = FirmwarePin(
          build: expectedBuild,
          sourceBytes: expectedBytes,
          manifestSHA256:
            "sha256:" + SHA256.hash(data: manifest).map { String(format: "%02x", $0) }.joined()
        )
        XCTAssertThrowsError(
          try AppleStubBuilder.selectBuildIdentity(
            from: archive, host: host, expectedPin: matchingDigestPin)
        ) { error in
          if case AppleStubBuilderError.pinnedSourceMismatch(let build, let detail) = error {
            XCTAssertEqual(build, expectedBuild)
            XCTAssertTrue(detail.contains("BuildNumber"))
          } else {
            XCTFail("unexpected error for \(deviceClass): \(error)")
          }
        }
      }
    }
  }

  private struct FakeStubArchive: StubIPSWArchive {
    let isOTA = false
    let entries: [String: Data]
    let sizeBytes: UInt64
    var archiveSizeBytes: UInt64? { sizeBytes }

    init(entries: [String: Data], sizeBytes: UInt64 = 25_595_669_503) {
      self.entries = entries
      self.sizeBytes = sizeBytes
    }

    func listEntryPaths() throws -> [String] { Array(entries.keys).sorted() }

    func entryInfo(at path: String) throws -> StubIPSWEntryInfo? {
      guard let data = entries[path] else { return nil }
      return StubIPSWEntryInfo(
        path: path, uncompressedSize: UInt64(data.count), crc32: 0, isDirectory: false)
    }

    func readEntry(at path: String) throws -> Data {
      guard let data = entries[path] else {
        throw AppleStubBuilderError.ipswArchiveError("missing \(path)")
      }
      return data
    }

    func streamEntry(at path: String, chunkSize: Int, consumer: (Data) throws -> Void) throws {
      try consumer(try readEntry(at: path))
    }
  }
#endif
