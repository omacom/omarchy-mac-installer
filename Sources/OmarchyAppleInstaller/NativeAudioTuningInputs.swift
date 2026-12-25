// Based on aurora-audio-dsp by saku (MIT) and ported from
// aurora-silicon/aurora-installer NativeAudioTuningInputs.swift / NativeMachineUnitInputs.swift.
//
// Copyright (c) 2026 saku
// Copyright (c) 2026 The Aurora Silicon Contributors
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import IOKit

  /// Collects this Mac's SpeakerGuard speaker tuning strictly from Apple's
  /// pinned `27.2` restore image via sealed range recipes (never from running
  /// macOS) combined with per-unit identity/calibration from IOKit.
  /// Raw `serial-number` is immediately reduced to a SHA-256 `unit_id` and
  /// never stored or logged.
  public enum NativeAudioTuningInputs {
    public static let tuningsPrefix = SpeakerTuningSource.tuningsPath
    public static let packagePrefix = "apple/audio-tuning/"
    public static let fallbackPrefix = "audio-tuning/"
    public static let manifestName = "manifest.json"
    public static let thieleSmallName = "speaker-thiele-small.bin"
    public static let databaseName = "DeviceDSPDatabase.plist"
    public static let folderDatabaseName = "DSP/DSPDatabase.plist"
    public static let loudnessName = "DRC/loudness-manager.plist"
    public static let speakerDevice = "Built-in Speaker"
    public static let speakerServiceClass = "AppleEmbeddedAudioDevice"
    public static let sharedRoots: Set<String> = ["Common"]
    public static let maximumFiles = 1024
    public static let maximumBytes = 64 << 20
    public static let maximumConfigBytes = 1 << 20
    public static let schema = 2
    public static let unitIDDomain = Data("aurora-speaker-unit-v1".utf8) + Data([0])

    public struct PreparedAudioTuning: Equatable, Sendable {
      public let build: String?
      public let files: [LiveCapturedFileSource]
      public let skippedReason: String?

      public var provenance: String? { build.map { "ipsw:\($0)" } }

      public init(build: String?, files: [LiveCapturedFileSource], skippedReason: String?) {
        self.build = build
        self.files = files
        self.skippedReason = skippedReason
      }
    }

    public struct Device: Sendable, Equatable {
      public var acousticID: UInt32
      public var thieleSmall: Data?
      public var build: String
      public var speakerID: UInt32?
      public var board: String?
      public var unitID: String?

      public init(
        acousticID: UInt32,
        thieleSmall: Data? = nil,
        build: String = "",
        speakerID: UInt32? = nil,
        board: String? = nil,
        unitID: String? = nil
      ) {
        self.acousticID = acousticID
        self.thieleSmall = thieleSmall
        self.build = build
        self.speakerID = speakerID
        self.board = board
        self.unitID = unitID
      }
    }

    struct Snapshot: Sendable, Equatable {
      var acousticID: UInt32
      var thieleSmall: Data?
      var files: [String: Data]
      var build: String
      var selection: [String: Data] = [:]
      var sourceFileCount: Int?
      var speakerID: UInt32?
      var databaseSource: String = NativeAudioTuningInputs.databaseName
      var sharedFiles: [String: Data] = [:]
      var loudnessManager: Data?
      var maskLattice: Data?
      var board: String?
      var unitID: String?
    }

    struct Selection: Equatable {
      var selection: [String: Data] = [:]
      var databaseSource: String = NativeAudioTuningInputs.databaseName
      var sharedFiles: [String: Data] = [:]
      var loudnessManager: Data?
    }

    struct CollectionResult: Equatable, Sendable {
      let package: [String: Data]
      let fallback: [String: Data]
      let skippedReason: String?
    }

    public enum CollectionError: Error, Equatable, CustomStringConvertible, Sendable {
      case noAudioNode
      case ambiguousAudioNode
      case missingBoard
      case missingTuningFolder(String)
      case invalidInput(String)
      case unsafeTreeEntry(String)

      public var description: String {
        switch self {
        case .noAudioNode:
          return "this Mac's device tree reported no audio acoustic-id"
        case .ambiguousAudioNode:
          return "this Mac's device tree reported multiple audio nodes with acoustic-id"
        case .missingBoard:
          return "this Mac's device tree reported no target-type board"
        case .missingTuningFolder(let aid):
          return "the restore image did not contain \(aid)"
        case .invalidInput(let detail):
          return "invalid speaker tuning input: \(detail)"
        case .unsafeTreeEntry(let path):
          return "unsafe entry in speaker tuning tree: \(path)"
        }
      }
    }

    static func sha256Hex(_ data: Data) -> String {
      SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func folder(_ acousticID: UInt32) -> String { "AID\(acousticID)" }

    static func configName(_ acousticID: UInt32) -> String {
      "Config/" + folder(acousticID) + ".plist"
    }

    static func folderDatabase(_ acousticID: UInt32) -> String {
      folder(acousticID) + "/" + folderDatabaseName
    }

    static func unitID(_ raw: Data) -> String? {
      var serial = raw
      while serial.last == 0 { serial.removeLast() }
      guard !serial.isEmpty,
        serial.count <= 64,
        serial.allSatisfy({ (0x21...0x7e).contains($0) })
      else {
        return nil
      }
      return sha256Hex(unitIDDomain + serial)
    }

    static func board(_ raw: Data) -> String? {
      var bytes = raw
      while bytes.last == 0 { bytes.removeLast() }
      guard var name = String(data: bytes, encoding: .ascii) else { return nil }
      if name.hasSuffix("AP") { name.removeLast(2) }
      let lowered = name.lowercased()
      return lowered.range(of: #"\A[a-z0-9]{1,8}\z"#, options: .regularExpression) == nil
        ? nil : lowered
    }

    static func validUnitID(_ value: String) -> Bool {
      value.range(of: #"\A[0-9a-f]{64}\z"#, options: .regularExpression) != nil
    }

    static func acousticID(_ bytes: Data) -> UInt32? {
      guard bytes.count == 4 else { return nil }
      let value = bytes.enumerated().reduce(UInt32(0)) {
        $0 | UInt32($1.element) << (8 * $1.offset)
      }
      guard value > 0, value < 100_000 else { return nil }
      return value
    }

    static func admitted(_ relative: String) -> Bool {
      guard !relative.isEmpty,
        !relative.hasPrefix("/"),
        !relative.hasSuffix("/"),
        !relative.contains("\\"),
        !relative.contains("//"),
        relative.utf8.allSatisfy({ $0 >= 0x21 && $0 < 0x7F })
      else {
        return false
      }
      let parts = relative.split(separator: "/", omittingEmptySubsequences: false)
      return !parts.contains {
        $0.isEmpty || $0 == "." || $0 == ".." || $0.hasPrefix(".")
      }
    }

    private static func isValidAIDFolder(_ component: Substring) -> UInt32? {
      guard component.hasPrefix("AID") else { return nil }
      let digits = component.dropFirst(3)
      guard !digits.isEmpty,
        digits.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
        !digits.hasPrefix("0"),
        let value = UInt32(digits),
        value > 0,
        value < 100_000
      else {
        return nil
      }
      return value
    }

    static func admittedBundlePath(_ relative: String) -> Bool {
      guard admitted(relative) else { return false }
      switch relative {
      case manifestName, NativeLSM2Lattice.bundleName, thieleSmallName, databaseName, loudnessName:
        return true
      default:
        break
      }
      let parts = relative.split(separator: "/", omittingEmptySubsequences: false)
      guard parts.count >= 2 else { return false }
      if parts[0] == "Config" {
        guard parts.count == 2, parts[1].hasSuffix(".plist") else { return false }
        let stem = parts[1].dropLast(".plist".count)
        return isValidAIDFolder(stem) != nil
      }
      if isValidAIDFolder(parts[0]) != nil {
        return true
      }
      if sharedRoots.contains(String(parts[0])) {
        return true
      }
      return false
    }

    static func validateBundle(_ bundle: [String: Data]) throws {
      guard !bundle.isEmpty, bundle.count <= maximumFiles else {
        throw CollectionError.invalidInput("empty or oversized speaker tuning bundle")
      }
      var totalBytes: UInt64 = 0
      for (path, data) in bundle {
        guard
          FirmwareAcquisitionManifest.isAllowlistedAudioTuningRelativePath(
            "ipsw_inputs/audio_tuning/\(path)"
          ),
          !data.isEmpty
        else {
          throw CollectionError.invalidInput("disallowed or empty speaker tuning file \(path)")
        }
        let (sum, overflow) = totalBytes.addingReportingOverflow(UInt64(data.count))
        guard !overflow, sum <= UInt64(maximumBytes) else {
          throw CollectionError.invalidInput("speaker tuning bundle exceeds byte limit")
        }
        totalBytes = sum
      }
      guard let manifestData = bundle[manifestName],
        let manifest = (try? JSONSerialization.jsonObject(with: manifestData)) as? [String: Any]
      else {
        throw CollectionError.invalidInput("missing or invalid speaker tuning manifest.json")
      }
      let allowedManifestKeys: Set<String> = [
        "schema", "kind", "complete", "acoustic_id", "aid", "config",
        "device_dsp_database", "device_dsp_database_source", "macos_build",
        "source_file_count", "files", "shared_files", "loudness_manager",
        "speaker_thiele_small", "lsm2_mask_lattice", "board", "unit_id",
        "speaker_id", "based_on",
      ]
      guard Set(manifest.keys).isSubset(of: allowedManifestKeys) else {
        let unknown = Set(manifest.keys).subtracting(allowedManifestKeys).sorted().first ?? "?"
        throw CollectionError.invalidInput("unsupported speaker tuning manifest key \(unknown)")
      }
      func exactInt64(_ raw: Any?) -> Int64? {
        guard let num = raw as? NSNumber,
          CFGetTypeID(num) != CFBooleanGetTypeID(),
          !CFNumberIsFloatType(num)
        else {
          return nil
        }
        return num.int64Value
      }
      func isExactBoolTrue(_ raw: Any?) -> Bool {
        guard let raw else { return false }
        let obj = raw as AnyObject
        return CFGetTypeID(obj) == CFBooleanGetTypeID() && (raw as? Bool) == true
      }
      if let basedOn = manifest["based_on"], !(basedOn is String) {
        throw CollectionError.invalidInput("invalid speaker tuning manifest based_on")
      }
      guard exactInt64(manifest["schema"]) == Int64(schema),
        (manifest["kind"] as? String) == "aurora-audio-tuning",
        isExactBoolTrue(manifest["complete"]),
        let aidInt = exactInt64(manifest["acoustic_id"]),
        aidInt > 0,
        aidInt < 100_000,
        let aid = manifest["aid"] as? String,
        let configPath = manifest["config"] as? String,
        let dbPath = manifest["device_dsp_database"] as? String,
        let dbSource = manifest["device_dsp_database_source"] as? String,
        let build = manifest["macos_build"] as? String,
        !build.isEmpty
      else {
        throw CollectionError.invalidInput("invalid speaker tuning manifest metadata")
      }
      let acousticIDValue = UInt32(aidInt)
      let expectedAID = folder(acousticIDValue)
      let expectedConfig = configName(acousticIDValue)
      guard aid == expectedAID,
        configPath == expectedConfig,
        dbPath == databaseName,
        dbSource == databaseName || dbSource == folderDatabase(acousticIDValue)
      else {
        throw CollectionError.invalidInput(
          "speaker tuning manifest paths do not match \(expectedAID)")
      }
      if let boardValue = manifest["board"], !(boardValue is NSNull) {
        guard let boardString = boardValue as? String,
          board(Data(boardString.utf8)) == boardString
        else {
          throw CollectionError.invalidInput("invalid speaker tuning manifest board")
        }
      }
      if let unitValue = manifest["unit_id"], !(unitValue is NSNull) {
        guard let unitString = unitValue as? String, validUnitID(unitString) else {
          throw CollectionError.invalidInput("invalid speaker tuning manifest unit_id")
        }
      }
      if let speakerValue = manifest["speaker_id"], !(speakerValue is NSNull) {
        guard let speakerInt = exactInt64(speakerValue),
          speakerInt >= 0,
          speakerInt <= Int64(UInt32.max)
        else {
          throw CollectionError.invalidInput("invalid speaker tuning manifest speaker_id")
        }
      }
      guard let sourceCountInt = exactInt64(manifest["source_file_count"]),
        sourceCountInt > 0
      else {
        throw CollectionError.invalidInput("invalid speaker tuning source_file_count")
      }

      var expectedPaths: Set<String> = [manifestName, NativeLSM2Lattice.bundleName]
      let allowedRecordKeys: Set<String> = ["path", "bytes", "sha256"]
      let allowedLatticeKeys: Set<String> = [
        "path", "bytes", "sha256", "version", "format", "entries",
      ]

      func verifyRecord(
        _ raw: Any,
        expectedPath: String? = nil,
        allowedKeys: Set<String> = allowedRecordKeys
      ) throws -> String {
        guard let dict = raw as? [String: Any],
          Set(dict.keys).isSubset(of: allowedKeys),
          let path = dict["path"] as? String,
          let bytesInt = exactInt64(dict["bytes"]),
          let digest = dict["sha256"] as? String,
          digest.count == 64,
          digest.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }),
          FirmwareAcquisitionManifest.isAllowlistedAudioTuningRelativePath(
            "ipsw_inputs/audio_tuning/\(path)"
          ),
          expectedPath == nil || path == expectedPath,
          let data = bundle[path],
          bytesInt == Int64(data.count),
          sha256Hex(data) == digest
        else {
          throw CollectionError.invalidInput("speaker tuning record mismatch or missing file")
        }
        return path
      }

      guard let latticeRecord = manifest["lsm2_mask_lattice"] as? [String: Any],
        Set(latticeRecord.keys).isSubset(of: allowedLatticeKeys),
        exactInt64(latticeRecord["version"]) == Int64(NativeLSM2Lattice.version),
        (latticeRecord["format"] as? String) == NativeLSM2Lattice.format,
        exactInt64(latticeRecord["entries"]) == Int64(NativeLSM2Lattice.entries),
        let latticeData = bundle[NativeLSM2Lattice.bundleName],
        NativeLSM2Lattice.valid(latticeData)
      else {
        throw NativeLSM2Lattice.Failure.malformed("invalid or missing lsm2 masker lattice")
      }
      _ = try verifyRecord(
        latticeRecord,
        expectedPath: NativeLSM2Lattice.bundleName,
        allowedKeys: allowedLatticeKeys
      )

      guard let fileRecords = manifest["files"] as? [Any], !fileRecords.isEmpty else {
        throw CollectionError.invalidInput("speaker tuning manifest files list is missing or empty")
      }
      var seenFiles = Set<String>()
      var aidFileCount = 0
      for raw in fileRecords {
        let path = try verifyRecord(raw)
        guard seenFiles.insert(path).inserted, expectedPaths.insert(path).inserted else {
          throw CollectionError.invalidInput("duplicate speaker tuning file record \(path)")
        }
        if path == expectedConfig || path == databaseName {
          continue
        }
        guard path.hasPrefix(expectedAID + "/") else {
          throw CollectionError.invalidInput("unexpected speaker tuning file path \(path)")
        }
        aidFileCount += 1
      }
      guard seenFiles.contains(expectedConfig),
        seenFiles.contains(databaseName),
        seenFiles.contains(dbSource),
        Int64(aidFileCount) == sourceCountInt
      else {
        throw CollectionError.invalidInput(
          "speaker tuning manifest is missing config, database, or matching source_file_count"
        )
      }

      guard let sharedRecords = manifest["shared_files"] as? [Any] else {
        throw CollectionError.invalidInput("speaker tuning manifest shared_files must be an array")
      }
      for raw in sharedRecords {
        let path = try verifyRecord(raw)
        guard isShared(path), expectedPaths.insert(path).inserted else {
          throw CollectionError.invalidInput(
            "invalid or duplicate shared speaker tuning file \(path)")
        }
      }

      if let loudnessValue = manifest["loudness_manager"], !(loudnessValue is NSNull) {
        let path = try verifyRecord(loudnessValue, expectedPath: loudnessName)
        guard bundle[path]!.count <= maximumConfigBytes, expectedPaths.insert(path).inserted else {
          throw CollectionError.invalidInput("invalid loudness-manager.plist record")
        }
      }
      if let sptsValue = manifest["speaker_thiele_small"], !(sptsValue is NSNull) {
        let path = try verifyRecord(sptsValue, expectedPath: thieleSmallName)
        guard bundle[path]!.count <= 4096, expectedPaths.insert(path).inserted else {
          throw CollectionError.invalidInput("invalid speaker-thiele-small.bin record")
        }
      }
      guard Set(bundle.keys) == expectedPaths else {
        let extra = Set(bundle.keys).subtracting(expectedPaths).sorted().first ?? "unknown"
        throw CollectionError.invalidInput("unexpected unlisted speaker tuning file \(extra)")
      }
    }

    static func speakerID(_ services: [[String: Any]]) -> UInt32? {
      let speakers = services.filter {
        $0["speakerID"] != nil && ($0["device UID"] as? String) == "Speaker"
      }
      guard speakers.count == 1, let value = speakers[0]["speakerID"] else { return nil }
      let object = value as AnyObject
      guard CFGetTypeID(object) == CFNumberGetTypeID() else { return nil }
      let number = unsafeBitCast(object, to: CFNumber.self)
      var wide: Int64 = 0
      guard !CFNumberIsFloatType(number),
        CFNumberGetValue(number, .sInt64Type, &wide),
        wide >= 0,
        wide <= Int64(UInt32.max)
      else {
        return nil
      }
      return UInt32(wide)
    }

    static func databaseEntry(_ database: Data, acousticID: UInt32) throws -> Data? {
      guard
        let root = try PropertyListSerialization.propertyList(from: database, format: nil)
          as? NSDictionary
      else {
        throw CollectionError.invalidInput("DSP database is not a dictionary")
      }
      let key = folder(acousticID)
      guard let entry = root[key] else { return nil }
      return try NativePythonEncoding.xml(
        .dictionary([
          NativePythonEncoding.PlistMember(key: key, value: try NativePythonEncoding.plist(entry))
        ])
      )
    }

    static func onlyEntry(_ database: Data, acousticID: UInt32) throws -> Bool {
      guard
        let root = try PropertyListSerialization.propertyList(from: database, format: nil)
          as? [String: Any]
      else {
        throw CollectionError.invalidInput("per-folder DSP database is not a dictionary")
      }
      return root.count == 1 && root[folder(acousticID)] is [String: Any]
    }

    private static func collectPaths(_ node: Any, into out: inout [String]) {
      if let dictionary = node as? [String: Any] {
        for (key, value) in dictionary {
          if key == "Path", let path = value as? String {
            out.append(path)
          } else {
            collectPaths(value, into: &out)
          }
        }
      } else if let array = node as? [Any] {
        for value in array { collectPaths(value, into: &out) }
      }
    }

    private static func isShared(_ path: String) -> Bool {
      guard let first = path.split(separator: "/", omittingEmptySubsequences: false).first,
        sharedRoots.contains(String(first))
      else {
        return false
      }
      return path.utf8.contains(UInt8(ascii: "/"))
    }

    static func speakerReferences(_ entry: Data, acousticID: UInt32) throws
      -> (own: Set<String>, shared: Set<String>)
    {
      let root = try PropertyListSerialization.propertyList(from: entry, format: nil)
      let aid = folder(acousticID)
      var found = [String]()
      if let entries = root as? [String: Any],
        let machine = entries[aid] as? [String: Any],
        let speaker = machine[speakerDevice]
      {
        collectPaths(speaker, into: &found)
      }
      var own = Set<String>()
      var shared = Set<String>()
      for path in found {
        guard admitted(path) else {
          throw CollectionError.invalidInput("disallowed speaker reference \(path)")
        }
        if path.hasPrefix(aid + "/") {
          own.insert(String(path.dropFirst(aid.count + 1)))
        } else if isShared(path) {
          shared.insert(path)
        } else {
          throw CollectionError.invalidInput(
            "speaker reference outside \(aid)/ and Common/: \(path)")
        }
      }
      return (own, shared)
    }

    static func loudnessLists(_ data: Data, acousticID: UInt32) throws -> Bool {
      guard
        let root = try PropertyListSerialization.propertyList(from: data, format: nil)
          as? [String: Any],
        let listed = root["Supported_Hardware"] as? [Any]
      else {
        throw CollectionError.invalidInput("loudness-manager.plist missing Supported_Hardware")
      }
      let names = listed.compactMap { $0 as? String }
      guard names.count == listed.count else {
        throw CollectionError.invalidInput("loudness-manager.plist has non-string entry")
      }
      return names.contains(folder(acousticID))
    }

    // MARK: - Live IOKit Read-Only Unit Inspection

    public static func readLiveAudioDevice() throws -> Device? {
      guard let (acousticBytes, thieleSmall) = try readAudioNode(),
        let aid = acousticID(acousticBytes)
      else {
        return nil
      }
      let (boardName, unit) = readMachineIdentity()
      return Device(
        acousticID: aid,
        thieleSmall: thieleSmall,
        build: "",
        speakerID: speakerID(readSpeakerServices()),
        board: boardName,
        unitID: unit
      )
    }

    private static func readMachineIdentity() -> (String?, String?) {
      let root = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/")
      guard root != 0 else { return (nil, nil) }
      defer { IOObjectRelease(root) }
      func data(_ key: String) -> Data? {
        IORegistryEntryCreateCFProperty(root, key as CFString, kCFAllocatorDefault, 0)?
          .takeRetainedValue() as? Data
      }
      return (
        data("target-type").flatMap(board),
        data("serial-number").flatMap(unitID)
      )
    }

    private static func readSpeakerServices() -> [[String: Any]] {
      guard let matching = IOServiceMatching(speakerServiceClass) else { return [] }
      var iterator: io_iterator_t = 0
      guard IOServiceGetMatchingServices(kIOMainPortDefault, matching, &iterator) == KERN_SUCCESS
      else {
        return []
      }
      defer { IOObjectRelease(iterator) }
      var services = [[String: Any]]()
      while true {
        let entry = IOIteratorNext(iterator)
        if entry == 0 { break }
        defer { IOObjectRelease(entry) }
        guard services.count < 256 else { return [] }
        var properties = [String: Any]()
        for key in ["device UID", "speakerID"] {
          if let value = IORegistryEntryCreateCFProperty(
            entry, key as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue()
          {
            properties[key] = value
          }
        }
        services.append(properties)
      }
      return services
    }

    private static func readAudioNode() throws -> (Data, Data?)? {
      func read(_ entry: io_registry_entry_t) -> (Data, Data?)? {
        guard
          let acoustic = IORegistryEntryCreateCFProperty(
            entry, "acoustic-id" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue()
            as? Data
        else {
          return nil
        }
        let spts =
          IORegistryEntryCreateCFProperty(
            entry, "speaker-thiele-small" as CFString, kCFAllocatorDefault, 0)?
          .takeRetainedValue() as? Data
        return (acoustic, spts)
      }
      var iterator: io_iterator_t = 0
      guard
        IORegistryCreateIterator(
          kIOMainPortDefault,
          kIODeviceTreePlane,
          IOOptionBits(kIORegistryIterateRecursively),
          &iterator
        ) == KERN_SUCCESS
      else {
        return nil
      }
      defer { IOObjectRelease(iterator) }
      var found: (Data, Data?)?
      var count = 0
      while true {
        try Task.checkCancellation()
        let entry = IOIteratorNext(iterator)
        if entry == 0 { break }
        defer { IOObjectRelease(entry) }
        count += 1
        guard count <= 65_536 else { return nil }
        var name = [CChar](repeating: 0, count: 128)
        guard IORegistryEntryGetNameInPlane(entry, kIODeviceTreePlane, &name) == KERN_SUCCESS,
          String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            == "audio",
          let properties = read(entry)
        else {
          continue
        }
        guard found == nil else {
          throw CollectionError.ambiguousAudioNode
        }
        found = properties
      }
      return found
    }

    // MARK: - Safe Extracted-Tree Reading & Snapshot Assembly

    struct SafeTree {
      let rootURL: URL
      let rootFD: Int32
      let rootDevice: dev_t

      init(rootURL: URL) throws {
        let fd = Darwin.open(rootURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else {
          throw CollectionError.unsafeTreeEntry(rootURL.path)
        }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else {
          Darwin.close(fd)
          throw CollectionError.unsafeTreeEntry(rootURL.path)
        }
        self.rootURL = rootURL
        self.rootFD = fd
        self.rootDevice = st.st_dev
      }

      func close() {
        Darwin.close(rootFD)
      }

      private func validatedParts(_ relative: String) throws -> [String] {
        guard !relative.isEmpty,
          !relative.hasPrefix("/"),
          !relative.hasSuffix("/"),
          !relative.contains("\\"),
          !relative.contains("//")
        else {
          throw CollectionError.unsafeTreeEntry(relative)
        }
        let parts = relative.split(separator: "/", omittingEmptySubsequences: false).map(
          String.init)
        guard parts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." && !$0.contains("\0") })
        else {
          throw CollectionError.unsafeTreeEntry(relative)
        }
        return parts
      }

      func isAbsent(_ relative: String) throws -> Bool {
        let parts = try validatedParts(relative)
        var currentFD = dup(rootFD)
        guard currentFD >= 0 else {
          throw CollectionError.unsafeTreeEntry(relative)
        }
        defer { Darwin.close(currentFD) }
        for (idx, part) in parts.enumerated() {
          var st = stat()
          if fstatat(currentFD, part, &st, AT_SYMLINK_NOFOLLOW) != 0 {
            if errno == ENOENT { return true }
            throw CollectionError.unsafeTreeEntry(relative)
          }
          guard st.st_dev == rootDevice else {
            throw CollectionError.unsafeTreeEntry(relative)
          }
          let type = st.st_mode & S_IFMT
          if idx == parts.count - 1 {
            return false
          }
          guard type == S_IFDIR else {
            throw CollectionError.unsafeTreeEntry(relative)
          }
          let nextFD = openat(currentFD, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
          guard nextFD >= 0 else {
            throw CollectionError.unsafeTreeEntry(relative)
          }
          Darwin.close(currentFD)
          currentFD = nextFD
        }
        return false
      }

      func readFile(_ relative: String, maximum: Int) throws -> Data {
        let parts = try validatedParts(relative)
        var currentFD = dup(rootFD)
        guard currentFD >= 0 else {
          throw CollectionError.unsafeTreeEntry(relative)
        }
        defer { Darwin.close(currentFD) }
        for part in parts.dropLast() {
          var st = stat()
          guard fstatat(currentFD, part, &st, AT_SYMLINK_NOFOLLOW) == 0,
            st.st_dev == rootDevice,
            (st.st_mode & S_IFMT) == S_IFDIR
          else {
            throw CollectionError.unsafeTreeEntry(relative)
          }
          let nextFD = openat(currentFD, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
          guard nextFD >= 0 else {
            throw CollectionError.unsafeTreeEntry(relative)
          }
          Darwin.close(currentFD)
          currentFD = nextFD
        }
        let leaf = parts.last!
        var st = stat()
        guard fstatat(currentFD, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0,
          st.st_dev == rootDevice,
          (st.st_mode & S_IFMT) == S_IFREG,
          st.st_nlink == 1,
          st.st_size > 0,
          st.st_size <= Int64(maximum)
        else {
          throw CollectionError.unsafeTreeEntry(relative)
        }
        let fileFD = openat(currentFD, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fileFD >= 0 else {
          throw CollectionError.unsafeTreeEntry(relative)
        }
        defer { Darwin.close(fileFD) }
        var opened = stat()
        guard fstat(fileFD, &opened) == 0,
          opened.st_dev == st.st_dev,
          opened.st_ino == st.st_ino,
          (opened.st_mode & S_IFMT) == S_IFREG,
          opened.st_size > 0,
          opened.st_size <= Int64(maximum)
        else {
          throw CollectionError.unsafeTreeEntry(relative)
        }
        var data = Data()
        data.reserveCapacity(Int(opened.st_size))
        var buffer = [UInt8](repeating: 0, count: 65_536)
        while true {
          let n = Darwin.read(fileFD, &buffer, buffer.count)
          if n < 0 {
            if errno == EINTR { continue }
            throw CollectionError.unsafeTreeEntry(relative)
          }
          if n == 0 { break }
          if data.count + n > maximum {
            throw CollectionError.unsafeTreeEntry(relative)
          }
          data.append(contentsOf: buffer[0..<n])
        }
        guard !data.isEmpty else {
          throw CollectionError.unsafeTreeEntry(relative)
        }
        return data
      }

      func collectFolderFiles(under relativeFolder: String, maximumBytes: Int) throws
        -> [String: Data]
      {
        let parts = try validatedParts(relativeFolder)
        var currentFD = dup(rootFD)
        guard currentFD >= 0 else {
          throw CollectionError.unsafeTreeEntry(relativeFolder)
        }
        for part in parts {
          let nextFD = openat(currentFD, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
          Darwin.close(currentFD)
          guard nextFD >= 0 else {
            throw CollectionError.unsafeTreeEntry(relativeFolder)
          }
          currentFD = nextFD
        }
        var collected = [String: Data]()
        var total = 0
        try walk(
          dirFD: currentFD,
          relativePrefix: "",
          maximumBytes: maximumBytes,
          totalBytes: &total,
          into: &collected
        )
        return collected
      }

      private func walk(
        dirFD: Int32,
        relativePrefix: String,
        maximumBytes: Int,
        totalBytes: inout Int,
        into out: inout [String: Data]
      ) throws {
        guard let dir = fdopendir(dirFD) else {
          Darwin.close(dirFD)
          throw CollectionError.unsafeTreeEntry(relativePrefix)
        }
        defer { closedir(dir) }
        var names = [String]()
        while true {
          errno = 0
          guard let entry = readdir(dir) else {
            if errno != 0 {
              throw CollectionError.unsafeTreeEntry(relativePrefix)
            }
            break
          }
          let name = withUnsafePointer(to: entry.pointee.d_name) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(entry.pointee.d_namlen) + 1) {
              String(cString: $0)
            }
          }
          if name == "." || name == ".." { continue }
          names.append(name)
        }
        names.sort(by: NativePythonEncoding.precedes)
        for name in names {
          let rel = relativePrefix.isEmpty ? name : "\(relativePrefix)/\(name)"
          if name.hasPrefix("._") || name == ".DS_Store" { continue }
          var st = stat()
          guard fstatat(dirFD, name, &st, AT_SYMLINK_NOFOLLOW) == 0,
            st.st_dev == rootDevice
          else {
            throw CollectionError.unsafeTreeEntry(rel)
          }
          let type = st.st_mode & S_IFMT
          if type == S_IFDIR {
            let childFD = openat(dirFD, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard childFD >= 0 else {
              throw CollectionError.unsafeTreeEntry(rel)
            }
            try walk(
              dirFD: childFD,
              relativePrefix: rel,
              maximumBytes: maximumBytes,
              totalBytes: &totalBytes,
              into: &out
            )
          } else if type == S_IFREG {
            guard admitted(rel),
              st.st_nlink == 1,
              st.st_size > 0,
              st.st_size <= Int64(maximumBytes - totalBytes),
              out.count < maximumFiles
            else {
              throw CollectionError.unsafeTreeEntry(rel)
            }
            let fileFD = openat(dirFD, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard fileFD >= 0 else {
              throw CollectionError.unsafeTreeEntry(rel)
            }
            defer { Darwin.close(fileFD) }
            var opened = stat()
            guard fstat(fileFD, &opened) == 0,
              opened.st_dev == st.st_dev,
              opened.st_ino == st.st_ino,
              (opened.st_mode & S_IFMT) == S_IFREG,
              opened.st_nlink == 1,
              opened.st_size > 0,
              opened.st_size <= Int64(maximumBytes - totalBytes)
            else {
              throw CollectionError.unsafeTreeEntry(rel)
            }
            var data = Data()
            data.reserveCapacity(Int(opened.st_size))
            var buffer = [UInt8](repeating: 0, count: 65_536)
            while true {
              let n = Darwin.read(fileFD, &buffer, buffer.count)
              if n < 0 {
                if errno == EINTR { continue }
                throw CollectionError.unsafeTreeEntry(rel)
              }
              if n == 0 { break }
              if data.count + n > maximumBytes - totalBytes {
                throw CollectionError.unsafeTreeEntry(rel)
              }
              data.append(contentsOf: buffer[0..<n])
            }
            guard !data.isEmpty else {
              throw CollectionError.unsafeTreeEntry(rel)
            }
            totalBytes += data.count
            out[rel] = data
          } else {
            throw CollectionError.unsafeTreeEntry(rel)
          }
        }
      }
    }

    static func selection(
      tree: SafeTree,
      prefix: String,
      acousticID: UInt32,
      files: [String: Data]
    ) throws -> Selection {
      var result = Selection()
      var database = prefix + "/" + databaseName
      if try !tree.isAbsent(prefix + "/" + folderDatabase(acousticID)) {
        result.databaseSource = folderDatabase(acousticID)
        database = prefix + "/" + result.databaseSource
      }
      if try !tree.isAbsent(database) {
        let data = try tree.readFile(database, maximum: maximumBytes)
        if result.databaseSource != databaseName, try onlyEntry(data, acousticID: acousticID) {
          result.selection[databaseName] = data
        } else if let entry = try databaseEntry(data, acousticID: acousticID) {
          result.selection[databaseName] = entry
        }
      }
      let config = prefix + "/" + configName(acousticID)
      if try !tree.isAbsent(config) {
        result.selection[configName(acousticID)] = try tree.readFile(
          config,
          maximum: maximumConfigBytes
        )
      }
      if let entry = result.selection[databaseName] {
        let (own, shared) = try speakerReferences(entry, acousticID: acousticID)
        guard own.allSatisfy({ files[$0] != nil }) else {
          throw CollectionError.invalidInput(
            "speaker DSP reference missing from AID\(acousticID)/")
        }
        for path in shared.sorted(by: NativePythonEncoding.precedes) {
          result.sharedFiles[path] = try tree.readFile(
            prefix + "/" + path,
            maximum: maximumBytes
          )
        }
      }
      let loudness = prefix + "/" + loudnessName
      if try !tree.isAbsent(loudness) {
        let data = try tree.readFile(loudness, maximum: maximumConfigBytes)
        if try loudnessLists(data, acousticID: acousticID) {
          result.loudnessManager = data
        }
      }
      return result
    }

    static func snapshot(root: URL, device: Device) throws -> Snapshot {
      let tree = try SafeTree(rootURL: root)
      defer { tree.close() }
      let aid = folder(device.acousticID)
      let prefix = tuningsPrefix + "/" + aid
      guard try !tree.isAbsent(prefix) else {
        throw CollectionError.missingTuningFolder(aid)
      }
      let files = try tree.collectFolderFiles(under: prefix, maximumBytes: maximumBytes)
      guard !files.isEmpty else {
        throw CollectionError.missingTuningFolder(aid)
      }
      let selected = try selection(
        tree: tree,
        prefix: tuningsPrefix,
        acousticID: device.acousticID,
        files: files
      )
      let component = try tree.readFile(
        NativeLSM2Lattice.componentPath,
        maximum: NativeLSM2Lattice.maximumComponentBytes
      )
      let lattice = try NativeLSM2Lattice.extract(component)
      return Snapshot(
        acousticID: device.acousticID,
        thieleSmall: device.thieleSmall,
        files: files,
        build: device.build,
        selection: selected.selection,
        sourceFileCount: files.count,
        speakerID: device.speakerID,
        databaseSource: selected.databaseSource,
        sharedFiles: selected.sharedFiles,
        loudnessManager: selected.loudnessManager,
        maskLattice: lattice,
        board: device.board,
        unitID: device.unitID
      )
    }

    static func files(_ snapshot: Snapshot?, prefix: String) throws -> [String: Data] {
      guard let snapshot else { return [:] }
      guard !snapshot.files.isEmpty,
        snapshot.files.count + snapshot.sharedFiles.count <= maximumFiles,
        (snapshot.sourceFileCount ?? snapshot.files.count) == snapshot.files.count
      else {
        throw CollectionError.invalidInput("empty or oversized speaker tuning file set")
      }
      guard snapshot.selection[databaseName] != nil,
        snapshot.selection[configName(snapshot.acousticID)] != nil
      else {
        throw CollectionError.invalidInput("missing DeviceDSPDatabase.plist or Config/AID plist")
      }
      let aid = folder(snapshot.acousticID)
      typealias JSON = NativePythonEncoding.JSON
      func record(_ path: String, _ data: Data) -> JSON {
        .object([
          "path": .string(path),
          "bytes": .int(data.count),
          "sha256": .string(sha256Hex(data)),
        ])
      }
      var unprefixed = [String: Data]()
      var records = [JSON]()
      var total = 0
      for name in snapshot.files.keys.sorted(by: NativePythonEncoding.precedes) {
        let data = snapshot.files[name]!
        guard admitted(name), !data.isEmpty, data.count <= maximumBytes - total else {
          throw CollectionError.invalidInput("disallowed or oversized tuning file \(name)")
        }
        total += data.count
        unprefixed[aid + "/" + name] = data
        records.append(record(aid + "/" + name, data))
      }
      for name in snapshot.selection.keys.sorted(by: NativePythonEncoding.precedes) {
        let data = snapshot.selection[name]!
        guard name == databaseName || name == configName(snapshot.acousticID),
          !data.isEmpty,
          data.count <= maximumBytes - total
        else {
          throw CollectionError.invalidInput("invalid selection file \(name)")
        }
        total += data.count
        unprefixed[name] = data
        records.append(record(name, data))
      }
      guard
        snapshot.databaseSource == databaseName
          || snapshot.databaseSource == folderDatabase(snapshot.acousticID)
      else {
        throw CollectionError.invalidInput("invalid databaseSource \(snapshot.databaseSource)")
      }
      var shared = [JSON]()
      for name in snapshot.sharedFiles.keys.sorted(by: NativePythonEncoding.precedes) {
        let data = snapshot.sharedFiles[name]!
        guard admitted(name), isShared(name), !data.isEmpty, data.count <= maximumBytes - total
        else {
          throw CollectionError.invalidInput("invalid shared file \(name)")
        }
        total += data.count
        unprefixed[name] = data
        shared.append(record(name, data))
      }
      var loudness = JSON.null
      if let data = snapshot.loudnessManager {
        guard !data.isEmpty,
          data.count <= maximumConfigBytes,
          data.count <= maximumBytes - total
        else {
          throw CollectionError.invalidInput("invalid loudness-manager.plist")
        }
        total += data.count
        unprefixed[loudnessName] = data
        loudness = record(loudnessName, data)
      }
      guard let lattice = snapshot.maskLattice, NativeLSM2Lattice.valid(lattice) else {
        throw NativeLSM2Lattice.Failure.malformed("no valid lsm2 masker lattice")
      }
      unprefixed[NativeLSM2Lattice.bundleName] = lattice
      guard case .object(var latticeRecord) = record(NativeLSM2Lattice.bundleName, lattice) else {
        throw CollectionError.invalidInput("failed to encode lattice record")
      }
      latticeRecord["version"] = .int(NativeLSM2Lattice.version)
      latticeRecord["format"] = .string(NativeLSM2Lattice.format)
      latticeRecord["entries"] = .int(NativeLSM2Lattice.entries)
      if let boardName = snapshot.board, board(Data(boardName.utf8)) != boardName {
        throw CollectionError.invalidInput("invalid board \(boardName)")
      }
      if let unit = snapshot.unitID, !validUnitID(unit) {
        throw CollectionError.invalidInput("invalid unit_id")
      }
      var thieleSmall = JSON.null
      if let spts = snapshot.thieleSmall {
        guard !spts.isEmpty, spts.count <= 4096 else {
          throw CollectionError.invalidInput("invalid speaker-thiele-small")
        }
        unprefixed[thieleSmallName] = spts
        thieleSmall = record(thieleSmallName, spts)
      }
      let manifest: [String: JSON] = [
        "board": .optional(snapshot.board),
        "unit_id": .optional(snapshot.unitID),
        "speaker_id": snapshot.speakerID.map { JSON.int($0) } ?? .null,
        "schema": .int(schema),
        "kind": .string("aurora-audio-tuning"),
        "source_file_count": .int(snapshot.files.count),
        "complete": .bool(true),
        "acoustic_id": .int(snapshot.acousticID),
        "aid": .string(aid),
        "macos_build": .string(snapshot.build),
        "speaker_thiele_small": thieleSmall,
        "device_dsp_database": .string(databaseName),
        "device_dsp_database_source": .string(snapshot.databaseSource),
        "shared_files": .array(shared),
        "loudness_manager": loudness,
        "lsm2_mask_lattice": .object(latticeRecord),
        "config": .string(configName(snapshot.acousticID)),
        "files": .array(records),
        "based_on": .string("aurora-audio-dsp by saku (MIT)"),
      ]
      unprefixed[manifestName] = NativePythonEncoding.json(.object(manifest), pretty: true)
      try validateBundle(unprefixed)
      var result = [String: Data]()
      result.reserveCapacity(unprefixed.count)
      for (key, value) in unprefixed {
        result[prefix + key] = value
      }
      return result
    }

    static func collect(
      _ source: @Sendable () throws -> Snapshot?
    ) throws -> CollectionResult {
      do {
        guard let snapshot = try source() else {
          return CollectionResult(
            package: [:],
            fallback: [:],
            skippedReason: "no speaker tuning found for this Mac"
          )
        }
        let package = try files(snapshot, prefix: packagePrefix)
        let fallback = try files(snapshot, prefix: fallbackPrefix)
        guard !package.isEmpty else {
          return CollectionResult(
            package: [:],
            fallback: [:],
            skippedReason: "no speaker tuning files were packaged"
          )
        }
        return CollectionResult(package: package, fallback: fallback, skippedReason: nil)
      } catch is CancellationError {
        throw CancellationError()
      } catch {
        return CollectionResult(package: [:], fallback: [:], skippedReason: failureReason(error))
      }
    }

    public static func failureReason(_ error: any Error) -> String {
      if let localized = error as? LocalizedError, let desc = localized.errorDescription {
        return desc
      }
      if let collection = error as? CollectionError { return collection.description }
      if let lattice = error as? NativeLSM2Lattice.Failure {
        return "the lsm2 masker lattice: \(lattice)"
      }
      if let posix = error as? POSIXError {
        let message = strerror(posix.code.rawValue).map { String(cString: $0) } ?? "POSIX error"
        return "\(message) (errno \(posix.code.rawValue))"
      }
      return String(describing: error)
    }

    public static func summaryWarning(reason: String) -> String {
      "Speaker tuning was not collected (\(reason)). Linux will keep the built-in speakers "
        + "muted until speaker tuning is installed. Check the Installer Log for details, or "
        + "run `sudo aurora-speaker-upgrade` after booting Linux to populate "
        + "/lib/firmware/vendor/apple/audio-tuning/."
    }

    /// Non-blocking live SpeakerGuard extraction from Apple's pinned `27.2`
    /// restore image. Rethrows genuine caller cancellation; returns a typed
    /// `skippedReason` for any other failure so installation continues with
    /// speakers muted.
    public static func prepareLive(
      scratchParent: URL,
      decryptor: any StubImageDecrypting = InProcessRestoreImageDecryptor(),
      readDevice: @Sendable () throws -> Device? = { try readLiveAudioDevice() }
    ) async throws -> PreparedAudioTuning {
      do {
        guard var device = try readDevice() else {
          return PreparedAudioTuning(
            build: nil,
            files: [],
            skippedReason: CollectionError.noAudioNode.description
          )
        }
        guard let boardName = device.board, !boardName.isEmpty else {
          return PreparedAudioTuning(
            build: nil,
            files: [],
            skippedReason: CollectionError.missingBoard.description
          )
        }
        let source = try SpeakerTuningRestoreImages.source(
          board: boardName,
          acousticID: device.acousticID
        )
        device.build = source.build

        let workDir = scratchParent.appendingPathComponent(
          "audio-tuning-\(source.build)-AID\(source.acousticID)-\(UUID().uuidString.lowercased())",
          isDirectory: true
        )
        guard Darwin.mkdir(workDir.path, 0o700) == 0 else {
          throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        defer { try? FileManager.default.removeItem(at: workDir) }

        let recipeURL = workDir.appendingPathComponent(
          SpeakerTuningRestoreImages.recipeName(build: source.build, acousticID: source.acousticID),
          isDirectory: false
        )
        let fd = Darwin.open(
          recipeURL.path,
          O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
          0o600
        )
        guard fd >= 0 else {
          throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        do {
          _ = fchmod(fd, 0o600)
          try PayloadZIPArchive.writeAll(fd: fd, data: source.recipeData)
          _ = fsync(fd)
          Darwin.close(fd)
        } catch {
          Darwin.close(fd)
          throw error
        }

        let fetchedDir = workDir.appendingPathComponent("fetched", isDirectory: true)
        try await decryptor.extractFirmwareRanges(
          recipePath: recipeURL,
          expectedSHA256: source.recipeSHA256,
          outputDirectory: fetchedDir
        )
        let snap = try snapshot(root: fetchedDir, device: device)
        let packaged = try files(snap, prefix: "")
        let captured = packaged.keys.sorted(by: NativePythonEncoding.precedes).map { key in
          LiveCapturedFileSource(relativePath: key, data: packaged[key]!)
        }
        guard !captured.isEmpty else {
          return PreparedAudioTuning(
            build: source.build,
            files: [],
            skippedReason: "no speaker tuning files were packaged"
          )
        }
        return PreparedAudioTuning(build: source.build, files: captured, skippedReason: nil)
      } catch is CancellationError {
        throw CancellationError()
      } catch {
        return PreparedAudioTuning(
          build: nil,
          files: [],
          skippedReason: failureReason(error)
        )
      }
    }
  }
#endif
