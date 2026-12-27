#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class Wave2ASpeakerGuardTests: XCTestCase {
    // MARK: - SpeakerTuningRestoreImages

    func testEmbeddedSpeakerTuningIndexCoversAll65BoardsAndValidatesRecipes() throws {
      XCTAssertEqual(try SpeakerTuningRestoreImages.release, "27.2")
      let indexData = try SpeakerTuningRestoreImages.embeddedIndexData()
      let index = try SpeakerTuningRestoreImages.decodeIndex(indexData)
      XCTAssertEqual(index.images.count, 3)

      var totalBoards = 0
      for image in index.images {
        for (deviceClass, aid) in image.boards {
          XCTAssertTrue(deviceClass.hasSuffix("ap"))
          let board = String(deviceClass.dropLast(2))
          let resolved = try SpeakerTuningRestoreImages.source(board: board, acousticID: aid)
          XCTAssertEqual(resolved.release, "27.2")
          XCTAssertEqual(resolved.build, image.build)
          XCTAssertEqual(resolved.acousticID, aid)
          XCTAssertEqual(resolved.sourceSizeBytes, image.sizeBytes)
          XCTAssertEqual(resolved.sourceSHA256, image.sha256)
          totalBoards += 1
        }
      }
      XCTAssertEqual(totalBoards, 65)

      // Mismatched acoustic-id fails closed.
      XCTAssertThrowsError(
        try SpeakerTuningRestoreImages.source(board: "j616s", acousticID: 99)
      ) { error in
        guard case SpeakerTuningRestoreImageError.acousticIDMismatch = error else {
          return XCTFail("expected acousticIDMismatch, got \(error)")
        }
      }

      // Unknown board fails closed.
      XCTAssertThrowsError(
        try SpeakerTuningRestoreImages.source(board: "z999", acousticID: 1)
      ) { error in
        guard case SpeakerTuningRestoreImageError.boardNotCovered = error else {
          return XCTFail("expected boardNotCovered, got \(error)")
        }
      }

      // Tampered recipe digest fails closed.
      let valid = try SpeakerTuningRestoreImages.source(board: "j616s", acousticID: 35)
      let name = SpeakerTuningRestoreImages.recipeName(build: valid.build, acousticID: 35)
      XCTAssertThrowsError(
        try SpeakerTuningRestoreImages.source(
          board: "j616s",
          acousticID: 35,
          index: indexData,
          recipes: [name: Data("{}".utf8)]
        )
      ) { error in
        guard case SpeakerTuningRestoreImageError.recipeDigestMismatch = error else {
          return XCTFail("expected recipeDigestMismatch, got \(error)")
        }
      }
    }

    // MARK: - NativeLSM2Lattice

    private func makeValidLattice() -> Data {
      var ends = [UInt64]()
      for i in 1...64 { ends.append(UInt64(i)) }
      for i in 1...35 { ends.append(UInt64(64 + i * 7)) }
      ends.append(321)
      var data = Data()
      for value in ends {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
      }
      return data
    }

    private func makeThinMachO(constBytes: Data, constAddress: UInt64 = 0x1000) -> Data {
      func appendLE<T: FixedWidthInteger>(_ target: inout Data, _ value: T) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { target.append(contentsOf: $0) }
      }
      func padded16(_ name: String) -> Data {
        var bytes = Array(name.utf8.prefix(16))
        bytes.append(contentsOf: repeatElement(0, count: 16 - bytes.count))
        return Data(bytes)
      }

      let cmdSize = 72 + 80
      let constOffset = 32 + cmdSize
      var image = Data()
      appendLE(&image, UInt32(0xFEED_FACF))
      appendLE(&image, UInt32(0x0100_000C))
      appendLE(&image, UInt32(0))
      appendLE(&image, UInt32(6))
      appendLE(&image, UInt32(1))
      appendLE(&image, UInt32(cmdSize))
      appendLE(&image, UInt32(0))
      appendLE(&image, UInt32(0))

      appendLE(&image, UInt32(0x19))
      appendLE(&image, UInt32(cmdSize))
      image.append(padded16("__TEXT"))
      appendLE(&image, UInt64(0x1000))
      appendLE(&image, UInt64(constBytes.count))
      appendLE(&image, UInt64(constOffset))
      appendLE(&image, UInt64(constBytes.count))
      appendLE(&image, UInt32(5))
      appendLE(&image, UInt32(5))
      appendLE(&image, UInt32(1))
      appendLE(&image, UInt32(0))

      image.append(padded16("__const"))
      image.append(padded16("__TEXT"))
      appendLE(&image, constAddress)
      appendLE(&image, UInt64(constBytes.count))
      appendLE(&image, UInt32(constOffset))
      appendLE(&image, UInt32(3))
      appendLE(&image, UInt32(0))
      appendLE(&image, UInt32(0))
      appendLE(&image, UInt32(0))
      appendLE(&image, UInt32(0))
      appendLE(&image, UInt32(0))
      appendLE(&image, UInt32(0))

      image.append(constBytes)
      return image
    }

    private func makeFatMachO(slices: [Data]) -> Data {
      func appendBE<T: FixedWidthInteger>(_ target: inout Data, _ value: T) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { target.append(contentsOf: $0) }
      }
      var data = Data()
      appendBE(&data, UInt32(0xCAFE_BABE))
      appendBE(&data, UInt32(slices.count))
      var offset = 8 + slices.count * 20
      for slice in slices {
        appendBE(&data, UInt32(0x0100_000C))
        appendBE(&data, UInt32(0))
        appendBE(&data, UInt32(offset))
        appendBE(&data, UInt32(slice.count))
        appendBE(&data, UInt32(0))
        offset += slice.count
      }
      for slice in slices { data.append(slice) }
      return data
    }

    func testLSM2LatticeExtractionThinFatAndFailureModes() throws {
      let lattice = makeValidLattice()
      XCTAssertEqual(lattice.count, 800)
      XCTAssertTrue(NativeLSM2Lattice.valid(lattice))

      // Thin Mach-O extraction (including non-8-byte-aligned section start).
      let unaligned = Data([0xAA, 0xBB, 0xCC, 0xDD]) + lattice
      let thin = makeThinMachO(constBytes: unaligned, constAddress: 0x1004)
      XCTAssertEqual(try NativeLSM2Lattice.extract(thin), lattice)

      // Zero candidates rejected.
      let emptyThin = makeThinMachO(constBytes: Data(repeating: 0, count: 1024))
      XCTAssertThrowsError(try NativeLSM2Lattice.extract(emptyThin)) { error in
        XCTAssertEqual(error as? NativeLSM2Lattice.Failure, .candidates(slice: 0, found: 0))
      }

      // Two candidates rejected.
      let dupThin = makeThinMachO(constBytes: lattice + lattice)
      XCTAssertThrowsError(try NativeLSM2Lattice.extract(dupThin)) { error in
        XCTAssertEqual(error as? NativeLSM2Lattice.Failure, .candidates(slice: 0, found: 2))
      }

      // Agreeing fat slices pass; disagreeing fat slices fail.
      let fatOK = makeFatMachO(slices: [makeThinMachO(constBytes: lattice), thin])
      XCTAssertEqual(try NativeLSM2Lattice.extract(fatOK), lattice)

      var alt = lattice
      var badEnd = UInt64(319).littleEndian
      withUnsafeBytes(of: &badEnd) { alt.replaceSubrange((98 * 8)..<(99 * 8), with: $0) }
      XCTAssertTrue(NativeLSM2Lattice.valid(alt))
      let fatDiff = makeFatMachO(slices: [
        makeThinMachO(constBytes: lattice), makeThinMachO(constBytes: alt),
      ])
      XCTAssertThrowsError(try NativeLSM2Lattice.extract(fatDiff)) { error in
        XCTAssertEqual(error as? NativeLSM2Lattice.Failure, .slicesDisagree)
      }
    }

    // MARK: - NativePythonEncoding

    func testPythonEncodingJSONAndXMLPlist() throws {
      let jsonBytes = NativePythonEncoding.json(
        .object([
          "b": .array([.int(1), .bool(false), .null]),
          "a": .string("hi\n\"é\""),
        ]),
        pretty: false
      )
      XCTAssertEqual(
        String(decoding: jsonBytes, as: UTF8.self),
        "{\"a\":\"hi\\n\\\"\\u00e9\\\"\",\"b\":[1,false,null]}"
      )

      // Byte-exact match with Python:
      // json.dumps({'z': 1, 'a': [True, None, 'caf\u00e9'], 'B': {'k': 2}},
      //            indent=2, sort_keys=True, ensure_ascii=True)
      let prettyJSON = NativePythonEncoding.json(
        .object([
          "z": .int(1),
          "a": .array([.bool(true), .null, .string("caf\u{00e9}")]),
          "B": .object(["k": .int(2)]),
        ]),
        pretty: true
      )
      XCTAssertEqual(
        String(decoding: prettyJSON, as: UTF8.self),
        "{\n  \"B\": {\n    \"k\": 2\n  },\n  \"a\": [\n    true,\n    null,\n    \"caf\\u00e9\"\n  ],\n  \"z\": 1\n}"
      )

      // Byte-exact match with Python:
      // plistlib.dumps({'z': [1, True, 'a<b&c>'], 'a': {'raw': bytes(range(24)), 'empty': []}, 'B': False},
      //                fmt=plistlib.FMT_XML, sort_keys=True)
      let xmlBytes = try NativePythonEncoding.xml(
        .dictionary([
          .init(key: "z", value: .array([.integer(1), .bool(true), .string("a<b&c>")])),
          .init(
            key: "a",
            value: .dictionary([
              .init(key: "raw", value: .data(Data(0..<24))),
              .init(key: "empty", value: .array([])),
            ])
          ),
          .init(key: "B", value: .bool(false)),
        ])
      )
      XCTAssertEqual(
        String(decoding: xmlBytes, as: UTF8.self),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
          + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
          + "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
          + "<plist version=\"1.0\">\n"
          + "<dict>\n"
          + "\t<key>B</key>\n"
          + "\t<false/>\n"
          + "\t<key>a</key>\n"
          + "\t<dict>\n"
          + "\t\t<key>empty</key>\n"
          + "\t\t<array/>\n"
          + "\t\t<key>raw</key>\n"
          + "\t\t<data>\n"
          + "\t\tAAECAwQFBgcICQoLDA0ODxAREhMUFRYX\n"
          + "\t\t</data>\n"
          + "\t</dict>\n"
          + "\t<key>z</key>\n"
          + "\t<array>\n"
          + "\t\t<integer>1</integer>\n"
          + "\t\t<true/>\n"
          + "\t\t<string>a&lt;b&amp;c&gt;</string>\n"
          + "\t</array>\n"
          + "</dict>\n"
          + "</plist>\n"
      )
      XCTAssertThrowsError(try NativePythonEncoding.escaped("bad\u{07}ctrl"))
    }

    // MARK: - NativeAudioTuningInputs

    func testUnitIDBoardAcousticIDAndSpeakerIDValidation() {
      let serial = Data("C02TEST12345\0\0".utf8)
      let uid = NativeAudioTuningInputs.unitID(serial)
      XCTAssertNotNil(uid)
      XCTAssertEqual(uid?.count, 64)
      XCTAssertFalse(uid!.contains("C02TEST12345"))
      XCTAssertEqual(NativeAudioTuningInputs.board(Data("J616sAP\0".utf8)), "j616s")
      XCTAssertNil(NativeAudioTuningInputs.board(Data("bad-board!".utf8)))

      var aidLE = UInt32(35).littleEndian
      let aidData = withUnsafeBytes(of: &aidLE) { Data($0) }
      XCTAssertEqual(NativeAudioTuningInputs.acousticID(aidData), 35)
      XCTAssertNil(NativeAudioTuningInputs.acousticID(Data([0, 0, 0, 0])))

      // Strict CFNumber speakerID checks.
      XCTAssertEqual(
        NativeAudioTuningInputs.speakerID([
          ["device UID": "Speaker", "speakerID": NSNumber(value: 2)]
        ]),
        2
      )
      XCTAssertNil(
        NativeAudioTuningInputs.speakerID([
          ["device UID": "Speaker", "speakerID": NSNumber(value: true)]
        ])
      )
      XCTAssertNil(
        NativeAudioTuningInputs.speakerID([
          ["device UID": "Speaker", "speakerID": NSNumber(value: 1.5)]
        ])
      )
      XCTAssertNil(
        NativeAudioTuningInputs.speakerID([
          ["device UID": "Speaker", "speakerID": NSNumber(value: 1)],
          ["device UID": "Speaker", "speakerID": NSNumber(value: 2)],
        ])
      )
    }

    func testSnapshotFilesAndCollectNonBlockingWarning() throws {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("wave2a-snap-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(
        at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      defer { try? FileManager.default.removeItem(at: root) }

      let tunings = root.appendingPathComponent(SpeakerTuningSource.tuningsPath, isDirectory: true)
      let aidDir = tunings.appendingPathComponent("AID35/DSP", isDirectory: true)
      let configDir = tunings.appendingPathComponent("Config", isDirectory: true)
      let commonDir = tunings.appendingPathComponent("Common", isDirectory: true)
      let drcDir = tunings.appendingPathComponent("DRC", isDirectory: true)
      let componentDir = root.appendingPathComponent(
        "System/Library/Components/AudioDSP.component/Contents/MacOS", isDirectory: true)
      for dir in [aidDir, configDir, commonDir, drcDir, componentDir] {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
      }

      let dbPlist: [String: Any] = [
        "AID35": [
          "Built-in Speaker": [
            ["Path": "AID35/DSP/filter.dspg"],
            ["Path": "Common/shared.bin"],
          ]
        ]
      ]
      try PropertyListSerialization.data(fromPropertyList: dbPlist, format: .xml, options: 0)
        .write(to: aidDir.appendingPathComponent("DSPDatabase.plist"))
      try Data("DSPG".utf8).write(to: aidDir.appendingPathComponent("filter.dspg"))
      try Data("COMMON".utf8).write(to: commonDir.appendingPathComponent("shared.bin"))
      try Data("CONFIG".utf8).write(to: configDir.appendingPathComponent("AID35.plist"))
      let loudnessPlist: [String: Any] = ["Supported_Hardware": ["AID35"]]
      try PropertyListSerialization.data(
        fromPropertyList: loudnessPlist, format: .xml, options: 0
      ).write(to: drcDir.appendingPathComponent("loudness-manager.plist"))
      let lattice = makeValidLattice()
      try makeThinMachO(constBytes: lattice).write(
        to: componentDir.appendingPathComponent("AudioDSP"))

      let device = NativeAudioTuningInputs.Device(
        acousticID: 35,
        thieleSmall: Data("SPTS".utf8),
        build: "26B123",
        speakerID: 3,
        board: "j616s",
        unitID: NativeAudioTuningInputs.unitID(Data("UNIT01".utf8))
      )
      let snap = try NativeAudioTuningInputs.snapshot(root: root, device: device)
      let packaged = try NativeAudioTuningInputs.files(snap, prefix: "apple/audio-tuning/")
      XCTAssertNotNil(packaged["apple/audio-tuning/manifest.json"])
      XCTAssertEqual(packaged["apple/audio-tuning/lsm2-mask-lattice.bin"], lattice)
      XCTAssertEqual(packaged["apple/audio-tuning/speaker-thiele-small.bin"], Data("SPTS".utf8))
      XCTAssertEqual(packaged["apple/audio-tuning/Common/shared.bin"], Data("COMMON".utf8))
      XCTAssertNotNil(packaged["apple/audio-tuning/DRC/loudness-manager.plist"])
      XCTAssertNil(packaged["apple/audio-tuning/AudioDSP"])

      let manifestObj = try XCTUnwrap(
        try JSONSerialization.jsonObject(
          with: XCTUnwrap(packaged["apple/audio-tuning/manifest.json"])) as? [String: Any]
      )
      XCTAssertEqual(manifestObj["schema"] as? Int, 2)
      XCTAssertEqual(manifestObj["complete"] as? Bool, true)
      XCTAssertEqual(manifestObj["macos_build"] as? String, "26B123")
      XCTAssertEqual(manifestObj["speaker_id"] as? Int, 3)

      // Disallowed speaker reference outside AID<n>/ and Common/ fails closed.
      let badRef: [String: Any] = [
        "AID35": ["Built-in Speaker": [["Path": "AID99/evil.bin"]]]
      ]
      let badData = try PropertyListSerialization.data(
        fromPropertyList: badRef, format: .xml, options: 0)
      XCTAssertThrowsError(try NativeAudioTuningInputs.speakerReferences(badData, acousticID: 35))

      // Non-blocking warning vs CancellationError propagation.
      let skipped = try NativeAudioTuningInputs.collect {
        throw NativeAudioTuningInputs.CollectionError.noAudioNode
      }
      XCTAssertTrue(skipped.package.isEmpty)
      XCTAssertNotNil(skipped.skippedReason)
      XCTAssertThrowsError(
        try NativeAudioTuningInputs.collect { throw CancellationError() }
      )
    }

    // MARK: - Firmware Seam End-to-End Integration

    func testIPSWInputsOmitsEmptyAudioTuningAndRoundTripsPopulatedAudioTuning() throws {
      let emptySection = IPSWInputsCaptureSection()
      let encoded = try JSONEncoder().encode(emptySection)
      let raw = String(decoding: encoded, as: UTF8.self)
      XCTAssertFalse(raw.contains("audio_tuning_files"))

      // Acquire + validate + offline parse with audioTuningFiles.
      let tempRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("wave2a-seam-\(UUID().uuidString)", isDirectory: true)
      let stagingParent = tempRoot.appendingPathComponent("staging", isDirectory: true)
      let outputDir = tempRoot.appendingPathComponent("output", isDirectory: true)
      try FileManager.default.createDirectory(
        at: stagingParent, withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700])
      try FileManager.default.createDirectory(
        at: outputDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      defer { try? FileManager.default.removeItem(at: tempRoot) }

      struct StubReader: LiveFirmwareInputReading {
        let audioFiles: [LiveCapturedFileSource]
        func readISCPartitionImage(maxBytes: UInt64) throws -> Data? { nil }
        func listFactoryDataEntries() throws -> [LiveFactoryEntryDescriptor] { [] }
        func readFactoryDataEntry(named name: String, maxBytes: UInt64) throws -> Data {
          throw POSIXError(.ENOENT)
        }
        func readIORegSnapshot(_ kind: IORegSnapshotKind, maxBytes: UInt64) throws -> Data? {
          if kind == .wlan {
            return try PropertyListSerialization.data(
              fromPropertyList: [:], format: .xml, options: 0)
          }
          return nil
        }
        func readRecoveryInputs(maxBytes: UInt64) throws -> LiveRecoveryInputTree {
          LiveRecoveryInputTree()
        }
        func readIPSWInputs(maxBytes: UInt64) throws -> LiveIPSWInputTree {
          LiveIPSWInputTree(audioTuningFiles: audioFiles)
        }
        func readInstalledSystemWiFi(maxBytes: UInt64) throws -> LiveInstalledSystemWiFiTree? {
          nil
        }
      }

      let lattice = makeValidLattice()
      let dbData = try PropertyListSerialization.data(
        fromPropertyList: ["AID35": ["Built-in Speaker": [["Path": "AID35/DSP/filter.dspg"]]]],
        format: .xml,
        options: 0
      )
      let configData = Data("CONFIG".utf8)
      let filterData = Data("FILTER".utf8)
      let snap = NativeAudioTuningInputs.Snapshot(
        acousticID: 35,
        thieleSmall: Data("SPTS".utf8),
        files: ["DSP/filter.dspg": filterData],
        build: "26B123",
        selection: [
          NativeAudioTuningInputs.databaseName: dbData,
          NativeAudioTuningInputs.configName(35): configData,
        ],
        sourceFileCount: 1,
        speakerID: 3,
        databaseSource: NativeAudioTuningInputs.databaseName,
        sharedFiles: [:],
        loudnessManager: nil,
        maskLattice: lattice,
        board: "j616s",
        unitID: NativeAudioTuningInputs.unitID(Data("UNIT01".utf8))
      )
      let completeBundle = try NativeAudioTuningInputs.files(snap, prefix: "")
      let audioFiles = completeBundle.keys.sorted(by: NativePythonEncoding.precedes).map { key in
        LiveCapturedFileSource(relativePath: key, data: completeBundle[key]!)
      }
      let host = FirmwareHostMetadata(
        deviceClass: "j616sap",
        deviceIdentifier: "apple,j616s",
        chipID: "0x6040",
        macOSVersion: "27.2",
        sfrVersion: "26.2.123.0.0,0",
        requiredPeripherals: []
      )
      let acquired = try PrivilegedFirmwareAcquisition(expectedOwner: geteuid()).acquire(
        request: FirmwareAcquisitionRequest(
          host: host,
          collectHmCARecords: false,
          requestedIORegSnapshots: [.wlan],
          collectInstalledSystemWiFi: false
        ),
        reader: StubReader(audioFiles: audioFiles),
        stagingParentDirectory: stagingParent
      )
      XCTAssertEqual(acquired.manifest.ipswInputs.audioTuningFiles.count, completeBundle.count)

      let parsed = try SwiftOfflineFirmwareParserAdapter(expectedOwner: geteuid()).parse(
        bundle: acquired,
        outputDirectory: outputDir
      )
      let manifestKeys = parsed.paritySnapshot.manifestEntries.keys
      XCTAssertTrue(manifestKeys.contains("apple/audio-tuning/manifest.json"))
      XCTAssertTrue(manifestKeys.contains("apple/audio-tuning/lsm2-mask-lattice.bin"))
      XCTAssertTrue(manifestKeys.contains("apple/audio-tuning/AID35/DSP/filter.dspg"))
      XCTAssertTrue(
        parsed.paritySnapshot.fallbackArchiveEntries.keys.contains(
          "audio-tuning/AID35/DSP/filter.dspg")
      )

      // Negative bundle validation rejections.
      XCTAssertThrowsError(
        try NativeAudioTuningInputs.validateBundle([
          "manifest.json": Data("{\"schema\":2}".utf8),
          "lsm2-mask-lattice.bin": lattice,
        ])
      )
      var missingConfig = completeBundle
      missingConfig.removeValue(forKey: "Config/AID35.plist")
      XCTAssertThrowsError(try NativeAudioTuningInputs.validateBundle(missingConfig))
      var missingDB = completeBundle
      missingDB.removeValue(forKey: "DeviceDSPDatabase.plist")
      XCTAssertThrowsError(try NativeAudioTuningInputs.validateBundle(missingDB))
      var badLattice = completeBundle
      badLattice["lsm2-mask-lattice.bin"] = Data(repeating: 0x00, count: NativeLSM2Lattice.size)
      XCTAssertThrowsError(try NativeAudioTuningInputs.validateBundle(badLattice))
      var hashMismatch = completeBundle
      hashMismatch["AID35/DSP/filter.dspg"] = Data("TAMPER".utf8)
      XCTAssertThrowsError(try NativeAudioTuningInputs.validateBundle(hashMismatch))
      var extraFile = completeBundle
      extraFile["AID35/extra.bin"] = Data("EXTRA".utf8)
      XCTAssertThrowsError(try NativeAudioTuningInputs.validateBundle(extraFile))
      XCTAssertFalse(NativeAudioTuningInputs.admitted("AID35/caf\u{00e9}.dspg"))
      XCTAssertFalse(NativeAudioTuningInputs.admitted("AID35/.hidden"))
      XCTAssertFalse(NativeAudioTuningInputs.admittedBundlePath("stray/file.bin"))
      var hiddenBundle = completeBundle
      hiddenBundle["AID35/.hidden"] = Data("HIDDEN".utf8)
      XCTAssertThrowsError(try NativeAudioTuningInputs.validateBundle(hiddenBundle))

      // Mutate manifest.json: missing db source, unknown keys, non-boolean complete.
      let baseManifest = try XCTUnwrap(
        try JSONSerialization.jsonObject(with: XCTUnwrap(completeBundle["manifest.json"]))
          as? [String: Any]
      )
      func withManifest(_ mutate: (inout [String: Any]) -> Void) throws -> [String: Data] {
        var m = baseManifest
        mutate(&m)
        var copy = completeBundle
        copy["manifest.json"] = try JSONSerialization.data(withJSONObject: m)
        return copy
      }
      XCTAssertThrowsError(
        try NativeAudioTuningInputs.validateBundle(
          try withManifest { $0["device_dsp_database_source"] = "AID35/DSP/DSPDatabase.plist" }
        )
      )
      XCTAssertThrowsError(
        try NativeAudioTuningInputs.validateBundle(try withManifest { $0["extra"] = 1 })
      )
      XCTAssertThrowsError(
        try NativeAudioTuningInputs.validateBundle(
          try withManifest {
            var lat = $0["lsm2_mask_lattice"] as! [String: Any]
            lat["extra"] = 1
            $0["lsm2_mask_lattice"] = lat
          }
        )
      )
      XCTAssertThrowsError(
        try NativeAudioTuningInputs.validateBundle(
          try withManifest {
            var files = $0["files"] as! [[String: Any]]
            files[0]["extra"] = 1
            $0["files"] = files
          }
        )
      )
      XCTAssertThrowsError(
        try NativeAudioTuningInputs.validateBundle(try withManifest { $0["complete"] = 1 })
      )
    }

    func testPrepareLiveCancellationTimeoutAndErrorHandling() async throws {
      let tempRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("wave2a-live-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(
        at: tempRoot, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      defer { try? FileManager.default.removeItem(at: tempRoot) }

      struct ScriptedDecryptor: StubImageDecrypting {
        let mode: Mode
        enum Mode: Sendable {
          case throwCancellation
          case waitForCancel
          case timeout
          case failure
        }
        func decryptAEAImage(input: URL, expectedSHA256: String, output: URL) async throws {}
        func verifyStage1(input: URL, expectedSHA256: String, expectedSizeBytes: Int) throws {}
        func extractFirmwareRanges(
          recipePath: URL, expectedSHA256: String, outputDirectory: URL
        ) async throws {
          switch mode {
          case .throwCancellation:
            throw CancellationError()
          case .waitForCancel:
            try await Task.sleep(nanoseconds: 5_000_000_000)
          case .timeout:
            throw AppleStubBuilderError.aeaDecryptionFailed(
              "restore-image range extraction timed out after 120s"
            )
          case .failure:
            throw AppleStubBuilderError.aeaDecryptionFailed("network reset")
          }
        }
      }

      let device = NativeAudioTuningInputs.Device(
        acousticID: 35,
        thieleSmall: nil,
        build: "",
        speakerID: 3,
        board: "j616s",
        unitID: NativeAudioTuningInputs.unitID(Data("UNIT01".utf8))
      )

      // 1. Independently thrown CancellationError propagates from prepareLive.
      do {
        _ = try await NativeAudioTuningInputs.prepareLive(
          scratchParent: tempRoot,
          decryptor: ScriptedDecryptor(mode: .throwCancellation),
          readDevice: { device }
        )
        XCTFail("expected CancellationError to propagate")
      } catch is CancellationError {
        // Expected.
      }

      // 2. Genuine caller task cancellation propagates CancellationError.
      let task = Task {
        try await NativeAudioTuningInputs.prepareLive(
          scratchParent: tempRoot,
          decryptor: ScriptedDecryptor(mode: .waitForCancel),
          readDevice: { device }
        )
      }
      task.cancel()
      do {
        _ = try await task.value
        XCTFail("expected cancelled task to propagate CancellationError")
      } catch is CancellationError {
        // Expected.
      }

      // 3. Timeout error becomes a non-blocking skippedReason.
      let timedOut = try await NativeAudioTuningInputs.prepareLive(
        scratchParent: tempRoot,
        decryptor: ScriptedDecryptor(mode: .timeout),
        readDevice: { device }
      )
      XCTAssertTrue(timedOut.files.isEmpty)
      XCTAssertTrue(timedOut.skippedReason?.contains("timed out") == true)

      // 4. Ordinary extraction error becomes a non-blocking skippedReason.
      let failed = try await NativeAudioTuningInputs.prepareLive(
        scratchParent: tempRoot,
        decryptor: ScriptedDecryptor(mode: .failure),
        readDevice: { device }
      )
      XCTAssertTrue(failed.files.isEmpty)
      XCTAssertTrue(failed.skippedReason?.contains("network reset") == true)
    }
  }
#endif
