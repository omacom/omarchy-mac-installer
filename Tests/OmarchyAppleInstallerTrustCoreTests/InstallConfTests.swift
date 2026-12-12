#if os(macOS)
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class InstallConfTests: XCTestCase {
    func testSerializesFormatEncryptAndLane() throws {
      let conf = try InstallConf(encrypt: true, lane: "rc")
      XCTAssertEqual(conf.serialized, "format=1\nencrypt=1\nlane=rc\n")
      XCTAssertEqual(try InstallConf.parse(conf.serialized), conf)
      XCTAssertEqual(try InstallConf.parse(conf.serializedData), conf)
    }

    func testSerializesOptOutAndEveryAppChannel() throws {
      XCTAssertEqual(InstallConf.allowedLanes, Set(ReleaseChannel.allCases.map(\.rawValue)))
      for lane in ["stable", "rc", "edge"] {
        let conf = try InstallConf(encrypt: false, lane: lane)
        XCTAssertEqual(conf.serialized, "format=1\nencrypt=0\nlane=\(lane)\n")
        XCTAssertEqual(try InstallConf.parse(conf.serialized).lane, lane)
        XCTAssertFalse(try InstallConf.parse(conf.serialized).encrypt)
      }
    }

    func testRejectsUnknownLanesAndMalformedDocuments() {
      for lane in ["dev", "rc-aurora", ""] {
        XCTAssertThrowsError(try InstallConf(encrypt: true, lane: lane)) {
          XCTAssertEqual($0 as? InstallConfError, .invalidLane)
        }
      }
      XCTAssertThrowsError(try InstallConf.parse("format=1\nencrypt=1\n")) {
        XCTAssertEqual($0 as? InstallConfError, .invalidDocument)
      }
      XCTAssertThrowsError(try InstallConf.parse("format=2\nencrypt=1\nlane=rc\n")) {
        XCTAssertEqual($0 as? InstallConfError, .invalidDocument)
      }
      XCTAssertThrowsError(try InstallConf.parse("format=1\nencrypt=yes\nlane=rc\n")) {
        XCTAssertEqual($0 as? InstallConfError, .invalidDocument)
      }
      XCTAssertThrowsError(try InstallConf.parse("format=1\nencrypt=1\nlane=rc\nmacos_vm=0\n")) {
        XCTAssertEqual($0 as? InstallConfError, .invalidDocument)
      }
      XCTAssertThrowsError(
        try InstallConf.parse("format=1\nencrypt=1\nlane=rc\nmacos_vm=1\nmacos_vm=1\n")
      ) {
        XCTAssertEqual($0 as? InstallConfError, .invalidDocument)
      }
    }

    func testSerializesAndParsesOptionalMacOSVMHandoffLine() throws {
      let off = try InstallConf(encrypt: true, lane: "edge", macOSVM: false)
      XCTAssertEqual(off.serialized, "format=1\nencrypt=1\nlane=edge\n")
      XCTAssertFalse(try InstallConf.parse(off.serialized).macOSVM)

      let on = try InstallConf(encrypt: true, lane: "edge", macOSVM: true)
      XCTAssertEqual(on.serialized, "format=1\nencrypt=1\nlane=edge\nmacos_vm=1\n")
      XCTAssertTrue(try InstallConf.parse(on.serialized).macOSVM)
      XCTAssertEqual(try InstallConf.parse(on.serializedData), on)
    }

    func testRejectsMisplacedMacOSVMLine() {
      for document in [
        "format=1\nmacos_vm=1\nlane=rc\n",
        "format=1\nencrypt=1\nmacos_vm=1\n",
        "format=1\nmacos_vm=1\nlane=rc\nmacos_vm=1\n",
        "format=1\nencrypt=1\nmacos_vm=1\nmacos_vm=1\n",
        "macos_vm=1\nformat=1\nencrypt=1\nlane=rc\n",
        "format=1\nmacos_vm=1\nencrypt=1\nlane=rc\n",
        "format=1\nencrypt=1\nmacos_vm=1\nlane=rc\n",
      ] {
        XCTAssertThrowsError(try InstallConf.parse(document), document) {
          XCTAssertEqual($0 as? InstallConfError, .invalidDocument, document)
        }
        XCTAssertThrowsError(try InstallConf.parseTransport(Data(document.utf8)), document) {
          XCTAssertEqual($0 as? InstallConfError, .invalidDocument, document)
        }
      }
    }

    func testRejectsNonCanonicalMacOSVMValues() {
      for line in ["macos_vm=yes", "macos_vm=", "macos_vm=true", "macos_vm=1 ", "MACOS_VM=1"] {
        let document = "format=1\nencrypt=1\nlane=rc\n\(line)\n"
        XCTAssertThrowsError(try InstallConf.parse(document), document) {
          XCTAssertEqual($0 as? InstallConfError, .invalidDocument, document)
        }
        XCTAssertThrowsError(try InstallConf.parseTransport(Data(document.utf8)), document) {
          XCTAssertEqual($0 as? InstallConfError, .invalidDocument, document)
        }
      }
    }

    func testAcceptsInstallConfWithoutTrailingNewline() throws {
      let off = try InstallConf.parse("format=1\nencrypt=1\nlane=rc")
      XCTAssertTrue(off.encrypt)
      XCTAssertEqual(off.lane, "rc")
      XCTAssertFalse(off.macOSVM)
      XCTAssertNil(off.macOSVMAccount)
      XCTAssertEqual(off.serialized, "format=1\nencrypt=1\nlane=rc\n")

      let on = try InstallConf.parse(Data("format=1\nencrypt=0\nlane=edge\nmacos_vm=1".utf8))
      XCTAssertFalse(on.encrypt)
      XCTAssertEqual(on.lane, "edge")
      XCTAssertTrue(on.macOSVM)
      XCTAssertNil(on.macOSVMAccount)
      XCTAssertEqual(on.serialized, "format=1\nencrypt=0\nlane=edge\nmacos_vm=1\n")

      XCTAssertEqual(try InstallConf.parseTransport(Data("format=1\nencrypt=1\nlane=rc".utf8)), off)
      XCTAssertEqual(
        try InstallConf.parseTransport(Data("format=1\nencrypt=0\nlane=edge\nmacos_vm=1".utf8)), on)

      XCTAssertThrowsError(
        try InstallConf.parseTransport(
          Data(
            "format=1\nencrypt=1\nlane=rc\nmacos_vm=1\nmacos_vm_user=tester\nmacos_vm_password=pw"
              .utf8))
      ) {
        XCTAssertEqual($0 as? InstallConfError, .invalidMacOSVMAccount)
      }
    }
  }
#endif
