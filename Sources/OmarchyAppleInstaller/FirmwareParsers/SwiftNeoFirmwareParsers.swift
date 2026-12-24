#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation

  // MARK: - Neo Firmware Errors

  public enum SwiftMesaError: Error, Equatable, Sendable {
    case invalidCalibration(String)
    case invalidFactoryRecord(String)
    case invalidHardwareQuery(String)
    case containerError(String)
  }

  public enum SwiftMT7932Error: Error, Equatable, Sendable {
    case invalidBWC2(String)
    case invalidOCA2(String)
    case invalidBluetoothFirmware(String)
    case invalidPTX(String)
    case invalidJ7CF(String)
    case invalidBluetoothAddress(String)
    case missingInput(String)
    case policyError(String)
  }

  public enum SwiftMT7932PolicyError: Error, Equatable, Sendable {
    case schema(String)
    case policy(String)
  }

  // MARK: - Mesa FSC2 / FSCl Touch ID Calibration Parser (exact port of omarchy_mesa.py, zero MSRk)

  /// Pure-Swift port of `omarchy_mesa.py` extracting and resealing `FSC2`/`FSCl` Touch ID
  /// calibration blobs (`apple/mesacal-j700.bin`) from pre-acquired ISC container bytes and
  /// allowlisted `seal-*` + `trustobject-*` factory records.
  ///
  /// Security invariant: strictly ZERO device-private root keys (`MSRk-*`) are ever read,
  /// constructed, or emitted.
  public enum SwiftMesaFirmwareParser {
    public static let firmwareName = "apple/mesacal-j700.bin"
    public static let maxRecordBytes = 16 << 20
    public static let containerMaximumBytes = 1 << 30

    private static let img4Marker = Data([0x16, 0x04]) + Data("IMG4".utf8)
    private static let combMarker = Data([0x16, 0x04]) + Data("comb".utf8)
    private static let calbMarker = Data("CALB".utf8)
    private static let im4mMarker = Data("IM4M".utf8)
    private static let fsclMarker = Data("FSCl".utf8)

    /// Checks a combined `comb { fdrd: IMG4 { IM4P(FSC2), [0] IM4M }, secb: trust }` envelope
    /// and returns it unchanged. Rejects `MSRk` or any other payload type.
    public static func validateSealedCalibration(_ rawData: Data) throws -> Data {
      let data = rawData.startIndex == 0 ? rawData : Data(rawData)
      do {
        guard !data.isEmpty, data.count <= maxRecordBytes else {
          throw SwiftMesaError.invalidCalibration("invalid calibration size")
        }
        let outer = try ASN1DERDecoder.decodeElement(
          in: data, at: 0, allowHighTagNumbers: false, strictDERLength: true)
        guard outer.tag.firstByte == 0x30, outer.end == data.count else {
          throw SwiftMesaError.invalidCalibration("invalid combined envelope")
        }
        let fields = try ASN1DERDecoder.decodeChildren(
          in: data, of: outer, maxChildren: 1024, allowHighTagNumbers: false, strictDERLength: true)
        guard fields.count == 3,
          ASN1DERDecoder.ia5Bytes(in: data, element: fields[0]) == Data("comb".utf8),
          fields[1].tag.firstByte == 0x30,
          fields[2].tag.firstByte == 0x30
        else {
          throw SwiftMesaError.invalidCalibration(
            "calibration requires its complete combined envelope"
          )
        }
        let record = try ASN1DERDecoder.decodeChildren(
          in: data, of: fields[1], maxChildren: 1024, allowHighTagNumbers: false,
          strictDERLength: true)
        let security = try ASN1DERDecoder.decodeChildren(
          in: data, of: fields[2], maxChildren: 1024, allowHighTagNumbers: false,
          strictDERLength: true)
        guard record.count == 2,
          ASN1DERDecoder.ia5Bytes(in: data, element: record[0]) == Data("fdrd".utf8),
          record[1].tag.firstByte == 0x04,
          security.count == 2,
          ASN1DERDecoder.ia5Bytes(in: data, element: security[0]) == Data("secb".utf8),
          security[1].tag.firstByte == 0x04,
          security[1].contentStart != security[1].end
        else {
          throw SwiftMesaError.invalidCalibration("missing calibration record or trust bundle")
        }

        let image = try ASN1DERDecoder.decodeElement(
          in: data,
          at: record[1].contentStart,
          limit: record[1].end,
          allowHighTagNumbers: false,
          strictDERLength: true
        )
        guard image.tag.firstByte == 0x30, image.end == record[1].end else {
          throw SwiftMesaError.invalidCalibration("invalid embedded calibration image")
        }
        let parts = try ASN1DERDecoder.decodeChildren(
          in: data, of: image, maxChildren: 1024, allowHighTagNumbers: false, strictDERLength: true)
        guard parts.count == 3,
          ASN1DERDecoder.ia5Bytes(in: data, element: parts[0]) == Data("IMG4".utf8),
          parts[1].tag.firstByte == 0x30,
          parts[2].tag.firstByte == 0xA0
        else {
          throw SwiftMesaError.invalidCalibration("missing signed calibration envelope")
        }
        let payload = try ASN1DERDecoder.decodeChildren(
          in: data, of: parts[1], maxChildren: 1024, allowHighTagNumbers: false,
          strictDERLength: true)
        guard payload.count == 4,
          ASN1DERDecoder.ia5Bytes(in: data, element: payload[0]) == Data("IM4P".utf8),
          ASN1DERDecoder.ia5Bytes(in: data, element: payload[1]) == Data("FSC2".utf8),
          payload[2].tag.firstByte == 0x16,
          payload[2].contentStart != payload[2].end,
          payload[3].tag.firstByte == 0x04,
          payload[3].contentStart != payload[3].end
        else {
          throw SwiftMesaError.invalidCalibration("invalid calibration payload")
        }
        let wrapper = try ASN1DERDecoder.decodeChildren(
          in: data, of: parts[2], maxChildren: 1024, allowHighTagNumbers: false,
          strictDERLength: true)
        guard wrapper.count == 1, wrapper[0].tag.firstByte == 0x30 else {
          throw SwiftMesaError.invalidCalibration("invalid calibration manifest wrapper")
        }
        let manifest = try ASN1DERDecoder.decodeChildren(
          in: data, of: wrapper[0], maxChildren: 1024, allowHighTagNumbers: false,
          strictDERLength: true)
        guard manifest.count >= 2,
          ASN1DERDecoder.ia5Bytes(in: data, element: manifest[0]) == Data("IM4M".utf8)
        else {
          throw SwiftMesaError.invalidCalibration("missing calibration manifest")
        }
      } catch let error as SwiftMesaError {
        throw error
      } catch {
        throw SwiftMesaError.invalidCalibration("invalid signed sensor calibration: \(error)")
      }
      return data
    }

    /// Rebuilds a standalone signed FSC2 IMG4 into `comb { fdrd: IMG4 { IM4P, [0] seal }, secb: trust }`
    /// and validates the resulting sealed calibration.
    public static func resealFSC2(
      _ rawImage: Data,
      seal rawSeal: Data,
      trust rawTrust: Data
    ) throws -> Data {
      let image = rawImage.startIndex == 0 ? rawImage : Data(rawImage)
      let seal = rawSeal.startIndex == 0 ? rawSeal : Data(rawSeal)
      let trust = rawTrust.startIndex == 0 ? rawTrust : Data(rawTrust)
      let im4p: Data
      do {
        let outer = try ASN1DERDecoder.decodeElement(
          in: image, at: 0, allowHighTagNumbers: false, strictDERLength: true)
        let parts = try ASN1DERDecoder.decodeChildren(
          in: image, of: outer, maxChildren: 1024, allowHighTagNumbers: false, strictDERLength: true
        )
        guard outer.tag.firstByte == 0x30,
          outer.end == image.count,
          parts.count == 3,
          ASN1DERDecoder.ia5Bytes(in: image, element: parts[0]) == Data("IMG4".utf8),
          parts[1].tag.firstByte == 0x30
        else {
          throw SwiftMesaError.invalidCalibration("FSC2 record is not an IMG4")
        }
        im4p = image.subdata(in: parts[0].end..<parts[1].end)

        let sealManifest = try ASN1DERDecoder.decodeElement(
          in: seal, at: 0, allowHighTagNumbers: false, strictDERLength: true)
        guard sealManifest.tag.firstByte == 0x30, sealManifest.end == seal.count else {
          throw SwiftMesaError.invalidFactoryRecord("seal record is not one DER manifest")
        }
      } catch let error as SwiftMesaError {
        throw error
      } catch {
        throw SwiftMesaError.invalidCalibration("cannot rebuild the sensor calibration: \(error)")
      }

      let img4 = ASN1DEREncoder.encodeSequence([
        ASN1DEREncoder.encode(tag: 0x16, content: Data("IMG4".utf8)),
        im4p,
        ASN1DEREncoder.encode(tag: 0xA0, content: seal),
      ])
      let fdrd = ASN1DEREncoder.encodeSequence([
        ASN1DEREncoder.encode(tag: 0x16, content: Data("fdrd".utf8)),
        ASN1DEREncoder.encodeOctetString(img4),
      ])
      let secb = ASN1DEREncoder.encodeSequence([
        ASN1DEREncoder.encode(tag: 0x16, content: Data("secb".utf8)),
        ASN1DEREncoder.encodeOctetString(trust),
      ])
      let combined = ASN1DEREncoder.encodeSequence([
        ASN1DEREncoder.encode(tag: 0x16, content: Data("comb".utf8)),
        fdrd,
        secb,
      ])
      return try validateSealedCalibration(combined)
    }

    /// Carves every distinct standalone signed `FSC2` IMG4 holding `CALB` + `IM4M`.
    public static func extractFSC2Calibrations(from rawData: Data) -> Set<Data> {
      let data = rawData.startIndex == 0 ? rawData : Data(rawData)
      var found = Set<Data>()
      var searchStart = 0
      while searchStart < data.count,
        let markerRange = data.range(of: img4Marker, in: searchStart..<data.count)
      {
        let at = markerRange.lowerBound
        for header in 2...6 {
          let start = at - header
          guard start >= 0, data[start] == 0x30 else { continue }
          guard
            let outer = try? ASN1DERDecoder.decodeElement(
              in: data, at: start, allowHighTagNumbers: false, strictDERLength: true),
            outer.contentStart == at,
            let parts = try? ASN1DERDecoder.decodeChildren(
              in: data, of: outer, maxChildren: 1024, allowHighTagNumbers: false,
              strictDERLength: true),
            parts.count >= 3,
            ASN1DERDecoder.ia5Bytes(in: data, element: parts[0]) == Data("IMG4".utf8),
            parts[1].tag.firstByte == 0x30,
            parts[2].tag.firstByte == 0xA0,
            let im4p = try? ASN1DERDecoder.decodeChildren(
              in: data, of: parts[1], maxChildren: 1024, allowHighTagNumbers: false,
              strictDERLength: true),
            im4p.count >= 4,
            ASN1DERDecoder.ia5Bytes(in: data, element: im4p[0]) == Data("IM4P".utf8),
            ASN1DERDecoder.ia5Bytes(in: data, element: im4p[1]) == Data("FSC2".utf8),
            im4p[3].tag.firstByte == 0x04
          else { continue }

          let calbSearchEnd = min(im4p[3].end, im4p[3].contentStart + 256)
          guard
            data.range(of: calbMarker, in: im4p[3].contentStart..<calbSearchEnd) != nil,
            data.range(of: im4mMarker, in: parts[2].contentStart..<parts[2].end) != nil
          else { continue }

          found.insert(data.subdata(in: start..<outer.end))
        }
        searchStart = at + 1
      }
      return found
    }

    /// Carves every distinct complete `FSCl` combined `comb/fdrd/secb` calibration record.
    public static func extractFSClCalibrations(from rawData: Data) -> Set<Data> {
      let data = rawData.startIndex == 0 ? rawData : Data(rawData)
      var found = Set<Data>()
      var searchStart = 0
      while searchStart < data.count,
        let markerRange = data.range(of: combMarker, in: searchStart..<data.count)
      {
        let marker = markerRange.lowerBound
        for header in 2...6 {
          let start = marker - header
          guard start >= 0, data[start] == 0x30 else { continue }
          guard
            let outerEl = try? ASN1DERDecoder.decodeElement(
              in: data, at: start, allowHighTagNumbers: false, strictDERLength: true),
            outerEl.contentStart == marker,
            let outer = try? ASN1DERDecoder.decodeChildren(
              in: data, of: outerEl, maxChildren: 1024, allowHighTagNumbers: false,
              strictDERLength: true),
            outer.count == 3,
            ASN1DERDecoder.ia5Bytes(in: data, element: outer[0]) == Data("comb".utf8),
            outer[1].tag.firstByte == 0x30,
            outer[2].tag.firstByte == 0x30,
            let fdrd = try? ASN1DERDecoder.decodeChildren(
              in: data, of: outer[1], maxChildren: 1024, allowHighTagNumbers: false,
              strictDERLength: true),
            let secb = try? ASN1DERDecoder.decodeChildren(
              in: data, of: outer[2], maxChildren: 1024, allowHighTagNumbers: false,
              strictDERLength: true),
            fdrd.count == 2,
            ASN1DERDecoder.ia5Bytes(in: data, element: fdrd[0]) == Data("fdrd".utf8),
            fdrd[1].tag.firstByte == 0x04,
            !secb.isEmpty,
            ASN1DERDecoder.ia5Bytes(in: data, element: secb[0]) == Data("secb".utf8),
            let image = try? ASN1DERDecoder.decodeElement(
              in: data, at: fdrd[1].contentStart, limit: fdrd[1].end,
              allowHighTagNumbers: false, strictDERLength: true),
            image.tag.firstByte == 0x30,
            image.end == fdrd[1].end,
            let parts = try? ASN1DERDecoder.decodeChildren(
              in: data, of: image, maxChildren: 1024, allowHighTagNumbers: false,
              strictDERLength: true),
            parts.count >= 2,
            ASN1DERDecoder.ia5Bytes(in: data, element: parts[0]) == Data("IMG4".utf8),
            parts[1].tag.firstByte == 0x30,
            let im4p = try? ASN1DERDecoder.decodeChildren(
              in: data, of: parts[1], maxChildren: 1024, allowHighTagNumbers: false,
              strictDERLength: true),
            im4p.count >= 4,
            ASN1DERDecoder.ia5Bytes(in: data, element: im4p[0]) == Data("IM4P".utf8),
            ASN1DERDecoder.ia5Bytes(in: data, element: im4p[1]) == Data("FSCl".utf8),
            im4p[2].tag.firstByte == 0x16,
            im4p[3].tag.firstByte == 0x04
          else { continue }

          let calbSearchEnd = min(im4p[3].end, im4p[3].contentStart + 64)
          guard
            data.range(of: calbMarker, in: im4p[3].contentStart..<calbSearchEnd) != nil,
            data.range(of: im4mMarker, in: parts[1].end..<image.end) != nil,
            data.range(of: fsclMarker, in: parts[1].end..<image.end) != nil
          else { continue }

          found.insert(data.subdata(in: start..<outerEl.end))
        }
        searchStart = marker + 1
      }
      return found
    }

    public static func extractSingleCalibration(from container: Data) throws -> Data {
      let found = extractFSC2Calibrations(from: container)
        .union(extractFSClCalibrations(from: container))
      guard found.count == 1, let only = found.first else {
        throw SwiftMesaError.invalidCalibration(
          "expected one signed FSCl/FSC2 calibration, found \(found.count)"
        )
      }
      return only
    }

    /// Selects and verifies `trustobject-*` (preferring `trustobject-current` matched against
    /// its content-addressed `trustobject-<sha256>` companion) via FD-confined `openat`/`O_NOFOLLOW`.
    /// Strictly ignores and never opens any `MSRk-*` files.
    public static func selectTrustBundle(
      in factoryDirectory: URL,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) throws -> Data {
      let dirFD = try openFactoryDirectory(factoryDirectory)
      defer { close(dirFD) }
      let entries = try listFactoryDirectory(dirFD: dirFD, path: factoryDirectory.path)

      var currentStat = stat()
      if fstatat(dirFD, "trustobject-current", &currentStat, AT_SYMLINK_NOFOLLOW) != 0 {
        let candidates = entries.filter {
          $0.hasPrefix("trustobject-") && !$0.hasSuffix("-current")
        }
        guard candidates.count == 1, let name = candidates.first else {
          throw SwiftMesaError.invalidFactoryRecord(
            "expected one trustobject-* factory record, found \(candidates.count)"
          )
        }
        let trust = try readFactoryFileAt(
          dirFD: dirFD,
          name: name,
          logicalPath: factoryDirectory.appendingPathComponent(name).path,
          reader: reader
        )
        let expectedSuffix = String(name.dropFirst("trustobject-".count)).lowercased()
        let actualDigest = sha256Hex(trust)
        guard actualDigest == expectedSuffix else {
          throw SwiftMesaError.invalidFactoryRecord("trust bundle does not match its name")
        }
        return trust
      }

      let trust = try readFactoryFileAt(
        dirFD: dirFD,
        name: "trustobject-current",
        logicalPath: factoryDirectory.appendingPathComponent("trustobject-current").path,
        reader: reader
      )
      let digest = sha256Hex(trust)
      let matching = entries.filter { name in
        name.hasPrefix("trustobject-")
          && String(name.dropFirst("trustobject-".count)).lowercased() == digest
      }
      guard let named = matching.first else {
        throw SwiftMesaError.invalidFactoryRecord(
          "no named trust bundle matches trustobject-current"
        )
      }
      let namedBytes = try readFactoryFileAt(
        dirFD: dirFD,
        name: named,
        logicalPath: factoryDirectory.appendingPathComponent(named).path,
        reader: reader
      )
      guard namedBytes == trust else {
        throw SwiftMesaError.invalidFactoryRecord(
          "trustobject-current differs from the named trust bundle"
        )
      }
      return trust
    }

    public static func selectSealManifest(
      in factoryDirectory: URL,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) throws -> Data {
      let dirFD = try openFactoryDirectory(factoryDirectory)
      defer { close(dirFD) }
      let entries = try listFactoryDirectory(dirFD: dirFD, path: factoryDirectory.path)
      let candidates = entries.filter { $0.hasPrefix("seal-") && !$0.hasSuffix("-current") }
      guard candidates.count == 1, let name = candidates.first else {
        throw SwiftMesaError.invalidFactoryRecord(
          "expected one seal-* factory record, found \(candidates.count)"
        )
      }
      return try readFactoryFileAt(
        dirFD: dirFD,
        name: name,
        logicalPath: factoryDirectory.appendingPathComponent(name).path,
        reader: reader
      )
    }

    /// Returns a loadable sealed calibration. Complete combined `FSCl` records are returned
    /// unchanged even when `factoryDirectory` is `nil`; standalone `FSC2` IMG4 records require
    /// `factoryDirectory` for `seal-*` and `trustobject-*` resealing.
    public static func loadableCalibration(
      found rawFound: Data,
      factoryDirectory: URL? = nil,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) throws -> Data {
      let found = rawFound.startIndex == 0 ? rawFound : Data(rawFound)
      let isStandalone: Bool
      do {
        let outer = try ASN1DERDecoder.decodeElement(
          in: found, at: 0, allowHighTagNumbers: false, strictDERLength: true)
        let first = try ASN1DERDecoder.decodeElement(
          in: found, at: outer.contentStart, limit: outer.end,
          allowHighTagNumbers: false, strictDERLength: true)
        isStandalone = ASN1DERDecoder.ia5Bytes(in: found, element: first) == Data("IMG4".utf8)
      } catch {
        throw SwiftMesaError.invalidCalibration("invalid calibration record: \(error)")
      }
      if isStandalone {
        guard let factoryDirectory else {
          throw SwiftMesaError.invalidFactoryRecord(
            "missing factory directory for standalone FSC2 resealing"
          )
        }
        let seal = try selectSealManifest(in: factoryDirectory, reader: reader)
        let trust = try selectTrustBundle(in: factoryDirectory, reader: reader)
        return try resealFSC2(found, seal: seal, trust: trust)
      }
      return found
    }

    /// Exact port of `omarchy_mesa.has_builtin_sensor` on pre-acquired `arm-io` IOReg plist data.
    public static func hasBuiltinSensor(fromArmIOIORegPlist data: Data) throws -> Bool {
      let plistObject: Any
      do {
        plistObject = try PropertyListSerialization.propertyList(
          from: data, options: [], format: nil)
      } catch {
        throw SwiftMesaError.invalidHardwareQuery(
          "cannot determine built-in Touch ID hardware: \(error)"
        )
      }
      guard let roots = plistObject as? [[String: Any]], roots.count == 1 else {
        throw SwiftMesaError.invalidHardwareQuery(
          "cannot determine built-in Touch ID hardware: expected one arm-io node"
        )
      }
      let root = roots[0]
      guard let rootName = root["IORegistryEntryName"] as? String,
        rootName.split(separator: "@", maxSplits: 1).first == "arm-io"
      else {
        throw SwiftMesaError.invalidHardwareQuery(
          "cannot determine built-in Touch ID hardware: not the arm-io node"
        )
      }
      guard let children = root["IORegistryEntryChildren"] as? [[String: Any]], !children.isEmpty
      else {
        throw SwiftMesaError.invalidHardwareQuery(
          "cannot determine built-in Touch ID hardware: arm-io children are missing"
        )
      }
      var names: [String] = []
      for child in children {
        guard let childName = child["IORegistryEntryName"] as? String else {
          throw SwiftMesaError.invalidHardwareQuery(
            "cannot determine built-in Touch ID hardware: child missing IORegistryEntryName"
          )
        }
        names.append(String(childName.split(separator: "@", maxSplits: 1).first ?? ""))
      }
      return names.contains("spi2")
    }

    /// Offline collection from pre-acquired ISC container bytes + optional allowlisted factory directory.
    /// Emits ONLY `apple/mesacal-j700.bin`; never opens, reads, or emits `MSRk-*`.
    public static func collect(
      iscContainerData: Data,
      factoryDirectory: URL? = nil,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) throws -> [(String, SwiftFirmwareFile)] {
      guard !iscContainerData.isEmpty, iscContainerData.count <= containerMaximumBytes else {
        throw SwiftMesaError.containerError(
          "container is \(iscContainerData.count) bytes, not an iBoot System Container"
        )
      }
      let carved = try extractSingleCalibration(from: iscContainerData)
      let loadable = try loadableCalibration(
        found: carved,
        factoryDirectory: factoryDirectory,
        reader: reader
      )
      return [(firmwareName, SwiftFirmwareFile(name: firmwareName, data: loadable))]
    }

    public static func collect(
      iscContainerFile: URL,
      factoryDirectory: URL? = nil,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) throws -> [(String, SwiftFirmwareFile)] {
      let data: Data
      do {
        data = try SwiftBoundedFileReader.readRegularFile(
          at: iscContainerFile,
          maxBytes: containerMaximumBytes,
          reader: reader
        )
      } catch {
        throw SwiftMesaError.containerError("cannot read ISC container file: \(error)")
      }
      return try collect(
        iscContainerData: data,
        factoryDirectory: factoryDirectory,
        reader: reader
      )
    }

    private static func openFactoryDirectory(_ url: URL) throws -> Int32 {
      do {
        return try SwiftBoundedFileReader.openConfinedDirectory(at: url)
      } catch {
        throw SwiftMesaError.invalidFactoryRecord("cannot open factory directory: \(error)")
      }
    }

    private static func listFactoryDirectory(dirFD: Int32, path: String) throws -> [String] {
      do {
        return try SwiftBoundedFileReader.listDirectoryEntries(dirFD: dirFD, label: path)
      } catch {
        throw SwiftMesaError.invalidFactoryRecord("cannot list factory directory: \(error)")
      }
    }

    private static func readFactoryFileAt(
      dirFD: Int32,
      name: String,
      logicalPath: String,
      reader: any SwiftFirmwareFileReading
    ) throws -> Data {
      do {
        return try SwiftBoundedFileReader.readRegularFileAt(
          dirFD: dirFD,
          name: name,
          logicalPath: logicalPath,
          maxBytes: maxRecordBytes,
          reader: reader
        )
      } catch {
        throw SwiftMesaError.invalidFactoryRecord("cannot read factory file \(name): \(error)")
      }
    }

    private static func sha256Hex(_ data: Data) -> String {
      SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
  }

  // MARK: - MT7932 Radio Packager & BWC2/OCA2/PTX/J7CF Parser (exact port of omarchy_mt7932.py)

  public struct SwiftMT7932PolicyPinConfiguration: Equatable, Sendable {
    public let inputPins: [String: String]?
    public let outputPins: [String: String]?
    public let inventoryPin: String?

    public init(
      inputPins: [String: String]?,
      outputPins: [String: String]?,
      inventoryPin: String?
    ) {
      self.inputPins = inputPins
      self.outputPins = outputPins
      self.inventoryPin = inventoryPin
    }

    public static let pinned25G83 = SwiftMT7932PolicyPinConfiguration(
      inputPins: SwiftMT7932PolicyCompiler.pinnedInput,
      outputPins: SwiftMT7932PolicyCompiler.pinnedOutput,
      inventoryPin: SwiftMT7932PolicyCompiler.pinnedInventory
    )

    public static let unpinnedSynthetic = SwiftMT7932PolicyPinConfiguration(
      inputPins: nil,
      outputPins: nil,
      inventoryPin: nil
    )
  }

  public enum SwiftMT7932FirmwareParser {
    public static let izubaSubpath =
      "System/Library/DriverExtensions/com.apple.AppleSunriseWLAN.dext/IZUBA"
    public static let factoryDataSubpath =
      "System/Volumes/Hardware/FactoryData/System/Library/Caches/com.apple.factorydata"
    public static let bluetoothSubpath = "usr/share/firmware/bluetooth"

    public static let wifiPatch = "IZUBA_WIFI_MT7932_patch_mcu_1_2_hdr.bin"
    public static let wifiRAM = "IZUBA_W7932_2.bin"
    public static let btFirmware = [
      "MT7932B0_OS_TypeB_0.1.44.0_241001003711.bin",
      "MT7932B1_OS_TypeB_0.1.133.0_260128190103.bin",
    ]
    public static let btFirmware26B123 = [
      "MT7932B0_OS_TypeB_0.1.44.0_241001003711.bin",
      "MT7932B1_OS_TypeB_2.0.177.0_260706180356.bin",
    ]
    public static let btTrailer = Data("ALPS".utf8) + Data([0x8A, 0x10, 0x8A, 0x10])
    public static let btPTX = "MT7932_PTB_IzubaA_0.1.0.0_20251021141303.ptx"

    public static let pprBytes = 412
    public static let wcalMaximum = 1024
    public static let btcalMaximum = 0xFFFF

    public static func requiredBaseFirmwareNames(btFirmwareNames: [String]) -> Set<String> {
      Set(
        [
          "mediatek/mt7932/\(wifiPatch)",
          "mediatek/mt7932/\(wifiRAM)",
          "mediatek/mt7932/ppr.bin",
          "mediatek/mt7932/oca2.bin",
          "mediatek/mt7932/wcal.bin",
          "mediatek/mt7932/config-original.bin",
          "mediatek/\(btPTX)",
          "mediatek/j700-mt7932-btcal.bin",
          "mediatek/j700-mt7932-bdaddr.bin",
        ] + btFirmwareNames.map { "mediatek/\($0)" }
      )
    }

    public static let requiredBaseFirmwareNames: Set<String> = requiredBaseFirmwareNames(
      btFirmwareNames: btFirmware)

    /// Exact port of `omarchy_mt7932.bwc2_fields`: extracts tagged fields (e.g. OCA2, WCAL, BCAL)
    /// from a factory BWC2 IMG4 record containing high-tag-number DER elements.
    public static func parseBWC2Fields(from rawImage: Data) throws -> [String: Data] {
      let image = rawImage.startIndex == 0 ? rawImage : Data(rawImage)
      let outer: ASN1Element
      let parts: [ASN1Element]
      let im4p: [ASN1Element]
      do {
        outer = try ASN1DERDecoder.decodeElement(
          in: image, at: 0, allowHighTagNumbers: true, strictDERLength: false)
        parts = try ASN1DERDecoder.decodeChildren(
          in: image, of: outer, allowHighTagNumbers: true, strictDERLength: false)
        guard !parts.isEmpty, parts[0].contentSlice(in: image) == Data("IMG4".utf8) else {
          throw SwiftMT7932Error.invalidBWC2("BWC2 is not an IMG4")
        }
        guard parts.count >= 2 else {
          throw SwiftMT7932Error.invalidBWC2("BWC2 missing IM4P")
        }
        im4p = try ASN1DERDecoder.decodeChildren(
          in: image, of: parts[1], allowHighTagNumbers: true, strictDERLength: false)
        guard im4p.count >= 4,
          im4p[0].contentSlice(in: image) == Data("IM4P".utf8),
          im4p[1].contentSlice(in: image) == Data("BWC2".utf8)
        else {
          throw SwiftMT7932Error.invalidBWC2("BWC2's IM4P is not of type BWC2")
        }
        guard im4p[3].tag.firstByte == 0x04 else {
          throw SwiftMT7932Error.invalidBWC2("BWC2 has no payload")
        }
      } catch let error as SwiftMT7932Error {
        throw error
      } catch {
        throw SwiftMT7932Error.invalidBWC2("malformed BWC2 DER: \(error)")
      }

      var fields: [String: Data] = [:]

      func walk(start: Int, end: Int, depth: Int) throws {
        guard depth <= ASN1DERDecoder.defaultMaxDepth else {
          throw SwiftMT7932Error.invalidBWC2("BWC2 DER nesting depth exceeded")
        }
        var cursor = start
        while cursor < end {
          let child: ASN1Element
          do {
            child = try ASN1DERDecoder.decodeElement(
              in: image, at: cursor, limit: end, allowHighTagNumbers: true, strictDERLength: false)
          } catch {
            throw SwiftMT7932Error.invalidBWC2("malformed BWC2 inner DER: \(error)")
          }
          cursor = child.end
          guard child.tag.isConstructed else { continue }

          let inner: [ASN1Element]
          do {
            inner = try ASN1DERDecoder.decodeChildren(
              in: image, of: child, depth: depth, allowHighTagNumbers: true, strictDERLength: false)
          } catch {
            throw SwiftMT7932Error.invalidBWC2("malformed BWC2 children: \(error)")
          }

          if child.tag.firstByte == 0x30
            && inner.count == 3
            && inner[0].tag.firstByte == 0x02
            && inner[0].contentLength == 4
            && inner[1].tag.firstByte == 0x16
            && inner[2].tag.firstByte == 0x04
          {
            let tagBytes = Array(inner[0].contentSlice(in: image).reversed())
            let name =
              String(
                bytes: tagBytes.map { $0 <= 0x7F ? $0 : UInt8(ascii: "?") },
                encoding: .ascii
              ) ?? ""
            if fields[name] != nil {
              throw SwiftMT7932Error.invalidBWC2("BWC2 holds \(name) twice")
            }
            fields[name] = inner[2].contentSlice(in: image)
          } else {
            try walk(start: child.contentStart, end: child.end, depth: depth + 1)
          }
        }
      }

      try walk(start: im4p[3].contentStart, end: im4p[3].end, depth: 0)
      return fields
    }

    /// Exact port of `omarchy_mt7932.validate_oca2`.
    public static func validateOCA2(_ rawData: Data) throws {
      let data = rawData.startIndex == 0 ? rawData : Data(rawData)
      let size = data.count
      guard size >= 16, size <= (16 << 20), data.prefix(4) == Data("BLOB".utf8) else {
        throw SwiftMT7932Error.invalidOCA2("oca2 is not a BLOB")
      }
      let end = Int(readBigEndianUInt32(data, at: 4))
      let header = readBigEndianUInt16(data, at: 8)
      let count = Int(readBigEndianUInt16(data, at: 10))
      guard header == 12, count > 0, end == 16 + 20 * count, end <= size else {
        throw SwiftMT7932Error.invalidOCA2("oca2's BLOB header is inconsistent")
      }

      var spans: [(kind: UInt16, start: Int, length: Int)] = []
      for index in 0..<count {
        let entryBase = 16 + 20 * index
        let kind = readBigEndianUInt16(data, at: entryBase)
        let entryHeader = readBigEndianUInt16(data, at: entryBase + 2)
        let offset = Int(readBigEndianUInt32(data, at: entryBase + 4))
        let length = Int(readBigEndianUInt32(data, at: entryBase + 8))
        let checksum = readBigEndianUInt32(data, at: entryBase + 12)
        guard entryHeader == 12, offset >= end, offset <= size,
          length >= 12, length <= size - offset
        else {
          throw SwiftMT7932Error.invalidOCA2("oca2 entry \(index) is out of bounds")
        }
        guard data[offset..<(offset + 4)] == data[entryBase..<(entryBase + 4)],
          Int(readBigEndianUInt32(data, at: offset + 4)) == length
        else {
          throw SwiftMT7932Error.invalidOCA2("oca2 entry \(index) does not match its record")
        }
        var sum: UInt32 = 0
        for idx in offset..<(offset + length) {
          sum = sum &+ UInt32(data[idx])
        }
        guard sum == checksum else {
          throw SwiftMT7932Error.invalidOCA2("oca2 entry \(index) has a bad checksum")
        }
        for prior in spans {
          if prior.kind == kind
            || (offset < prior.start + prior.length && prior.start < offset + length)
          {
            throw SwiftMT7932Error.invalidOCA2("oca2 entry \(index) repeats or overlaps another")
          }
        }
        spans.append((kind, offset, length))
      }
    }

    public static func validateBluetoothFirmware(_ rawData: Data) throws {
      let data = rawData.startIndex == 0 ? rawData : Data(rawData)
      guard data.count > 32,
        data.subdata(in: (data.count - 16)..<(data.count - 8)) == btTrailer
      else {
        throw SwiftMT7932Error.invalidBluetoothFirmware(
          "the Bluetooth firmware has no ALPS trailer"
        )
      }
    }

    /// Exact port of `omarchy_mt7932.validate_ptx`.
    public static func validatePTX(_ rawData: Data) throws {
      let data = rawData.startIndex == 0 ? rawData : Data(rawData)
      guard data.count == 198, data.prefix(4) == Data("BLOB".utf8) else {
        throw SwiftMT7932Error.invalidPTX("the PTX is not a 198-byte BLOB")
      }
      let first = readLittleEndianUInt32(data, at: 4)
      let version = readLittleEndianUInt16(data, at: 8)
      let count = readLittleEndianUInt16(data, at: 10)
      let reserved = readLittleEndianUInt32(data, at: 12)
      guard first == 96, version == 1, count == 4, reserved == 0 else {
        throw SwiftMT7932Error.invalidPTX("the PTX header is not the expected one")
      }
      let expectedRecords: [(UInt32, Int)] = [
        (0x101, 14), (0x201, 44), (0x301, 44), (0x401, 0),
      ]
      var expectedOffset = 96
      for (index, (expectedKind, expectedLen)) in expectedRecords.enumerated() {
        let base = 16 + 20 * index
        let recordKind = readLittleEndianUInt32(data, at: base)
        let offset = Int(readLittleEndianUInt32(data, at: base + 4))
        let recordLen = Int(readLittleEndianUInt32(data, at: base + 8))
        let checksum = readLittleEndianUInt32(data, at: base + 12)
        let tail = readLittleEndianUInt32(data, at: base + 16)
        guard recordKind == expectedKind,
          offset == expectedOffset,
          recordLen == expectedLen,
          tail == 0
        else {
          throw SwiftMT7932Error.invalidPTX("PTX record \(index) is not the expected one")
        }
        var sum: UInt32 = 0
        for idx in offset..<(offset + expectedLen) {
          sum = sum &+ UInt32(data[idx])
        }
        guard sum == checksum else {
          throw SwiftMT7932Error.invalidPTX("PTX record \(index) has a bad checksum")
        }
        expectedOffset = offset + expectedLen
      }
      guard expectedOffset == data.count else {
        throw SwiftMT7932Error.invalidPTX("the PTX has trailing bytes")
      }
    }

    /// Exact port of `omarchy_mt7932.j7cf`.
    public static func compileJ7CF(configText: String) throws -> Data {
      var records = Data()
      var count: UInt32 = 0
      var keys = Set<String>()

      for rawLine in splitPythonLines(configText) {
        let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
        if line.isEmpty || line.hasPrefix("#") {
          continue
        }
        let key: String
        let value: String
        if let spaceIdx = line.firstIndex(of: " ") {
          key = String(line[..<spaceIdx]).trimmingCharacters(in: .whitespacesAndNewlines)
          value = String(line[line.index(after: spaceIdx)...]).trimmingCharacters(
            in: .whitespacesAndNewlines)
        } else {
          key = line
          value = ""
        }
        guard let keyBytes = key.data(using: .ascii),
          let valueBytes = value.data(using: .ascii),
          !keyBytes.isEmpty, keyBytes.count < 32,
          valueBytes.count < 32,
          !keyBytes.contains(0), !valueBytes.contains(0)
        else {
          throw SwiftMT7932Error.invalidJ7CF("Wi-Fi setting \(key) does not fit a J7CF record")
        }
        guard keys.insert(key).inserted else {
          throw SwiftMT7932Error.invalidJ7CF("Wi-Fi setting \(key) appears twice")
        }
        var record = Data(count: 68)
        record[0] = 3
        record[1] = UInt8(keyBytes.count)
        record[2] = UInt8(valueBytes.count)
        record[3] = 0
        record.replaceSubrange(4..<(4 + keyBytes.count), with: keyBytes)
        record.replaceSubrange(36..<(36 + valueBytes.count), with: valueBytes)
        records.append(record)
        count += 1
      }

      guard count == 64 || count == 65 else {
        throw SwiftMT7932Error.invalidJ7CF("IZUBA_wifi.cfg has \(count) settings, not 64 or 65")
      }
      for required in ["Sta5gBw", "DisRoaming"] where !keys.contains(required) {
        throw SwiftMT7932Error.invalidJ7CF("IZUBA_wifi.cfg has no \(required)")
      }
      var out = Data("J7CF".utf8)
      appendLittleEndianUInt32(count, to: &out)
      out.append(records)
      return out
    }

    public static func validateBluetoothAddress(_ address: Data) throws -> Data {
      guard address.count == 6,
        address != Data(repeating: 0x00, count: 6),
        address != Data(repeating: 0xFF, count: 6)
      else {
        throw SwiftMT7932Error.invalidBluetoothAddress(
          "the device tree has no usable Bluetooth address"
        )
      }
      return address
    }

    public static func parseBluetoothAddress(fromChosenPlist data: Data) throws -> Data {
      let plistObject: Any
      do {
        plistObject = try PropertyListSerialization.propertyList(
          from: data, options: [], format: nil)
      } catch {
        throw SwiftMT7932Error.invalidBluetoothAddress("invalid /chosen plist: \(error)")
      }
      let chosenDict: [String: Any]
      if let list = plistObject as? [[String: Any]] {
        chosenDict = list.first ?? [:]
      } else if let dict = plistObject as? [String: Any] {
        chosenDict = dict
      } else {
        chosenDict = [:]
      }
      guard let rawAddress = chosenDict["mac-address-bluetooth0"] as? Data else {
        throw SwiftMT7932Error.invalidBluetoothAddress(
          "the device tree has no usable Bluetooth address"
        )
      }
      return try validateBluetoothAddress(rawAddress)
    }

    public static func deriveCountryPolicy(
      fromRoot root: URL,
      pins: SwiftMT7932PolicyPinConfiguration = .pinned25G83,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) throws -> [String: Data] {
      do {
        let izubaFD = try openConfinedSubpath(root: root, relativeSubpath: izubaSubpath)
        defer { close(izubaFD) }
        let izubaLabel = root.appendingPathComponent(izubaSubpath, isDirectory: true).path
        let tables = try SwiftMT7932PolicyCompiler.readTables(
          dirFD: izubaFD,
          directoryLabel: izubaLabel,
          reader: reader
        )
        return try SwiftMT7932PolicyCompiler.derive(
          tables: tables,
          pins: pins.outputPins,
          inputPins: pins.inputPins,
          inventoryPin: pins.inventoryPin
        )
      } catch {
        throw SwiftMT7932Error.policyError("the Wi-Fi country policy cannot be derived: \(error)")
      }
    }

    /// Collects all validated MT7932 Wi-Fi & Bluetooth firmware files from a pre-acquired root
    /// (and optional separate `factoryDataDirectory` if BWC2 lives outside `root`) using
    /// FD-confined `openat`/`O_NOFOLLOW` reads. Never opens `MSRk-*`.
    public static func collect(
      fromRoot root: URL,
      factoryDataDirectory: URL? = nil,
      chosenPlistData: Data,
      includePolicy: Bool = true,
      policyPins: SwiftMT7932PolicyPinConfiguration = .pinned25G83,
      btFirmwareNames: [String] = btFirmware,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) throws -> [String: Data] {
      let izubaLabel = root.appendingPathComponent(izubaSubpath, isDirectory: true).path
      let btLabel = root.appendingPathComponent(bluetoothSubpath, isDirectory: true).path
      let izubaFD = try openConfinedSubpath(root: root, relativeSubpath: izubaSubpath)
      defer { close(izubaFD) }
      let btFD = try openConfinedSubpath(root: root, relativeSubpath: bluetoothSubpath)
      defer { close(btFD) }

      let factoryFD: Int32
      let factoryLabel: String
      if let factoryDataDirectory {
        factoryLabel = factoryDataDirectory.path
        do {
          factoryFD = try SwiftBoundedFileReader.openConfinedDirectory(at: factoryDataDirectory)
        } catch {
          throw SwiftMT7932Error.missingInput("cannot open factory data directory: \(error)")
        }
      } else {
        factoryLabel = root.appendingPathComponent(factoryDataSubpath, isDirectory: true).path
        factoryFD = try openConfinedSubpath(root: root, relativeSubpath: factoryDataSubpath)
      }
      defer { close(factoryFD) }

      var files: [String: Data] = [:]
      let wifiPrefix = "mediatek/mt7932/"
      files[wifiPrefix + wifiPatch] = try readInputAt(
        dirFD: izubaFD, name: wifiPatch, dirLabel: izubaLabel, reader: reader)
      files[wifiPrefix + wifiRAM] = try readInputAt(
        dirFD: izubaFD, name: wifiRAM, dirLabel: izubaLabel, reader: reader)

      let ppr = try readInputAt(
        dirFD: izubaFD, name: "IZUBA_PPR_MT7932.bin", dirLabel: izubaLabel, reader: reader)
      guard ppr.count == pprBytes, ppr.prefix(4) == Data("BLOB".utf8) else {
        throw SwiftMT7932Error.missingInput(
          "IZUBA_PPR_MT7932.bin is not the 412-byte BLOB ppr.bin needs"
        )
      }
      files[wifiPrefix + "ppr.bin"] = ppr

      let factoryEntries: [String]
      do {
        factoryEntries = try SwiftBoundedFileReader.listDirectoryEntries(
          dirFD: factoryFD,
          label: factoryLabel
        )
      } catch {
        throw SwiftMT7932Error.missingInput("cannot list factory data directory: \(error)")
      }
      let bwc2Candidates = factoryEntries.filter { $0.hasPrefix("BWC2-") }
      guard bwc2Candidates.count == 1, let bwc2Name = bwc2Candidates.first else {
        throw SwiftMT7932Error.missingInput(
          "expected one factory BWC2 record, found \(bwc2Candidates.count)"
        )
      }
      let bwc2Bytes = try readInputAt(
        dirFD: factoryFD, name: bwc2Name, dirLabel: factoryLabel, reader: reader)
      let fields = try parseBWC2Fields(from: bwc2Bytes)
      for requiredField in ["OCA2", "WCAL", "BCAL"] {
        guard fields[requiredField] != nil else {
          throw SwiftMT7932Error.invalidBWC2("the factory BWC2 record has no \(requiredField)")
        }
      }
      let oca2 = fields["OCA2"]!
      try validateOCA2(oca2)
      files[wifiPrefix + "oca2.bin"] = oca2

      let wcal = fields["WCAL"]!
      guard !wcal.isEmpty, wcal.count <= wcalMaximum, wcal.prefix(4) == Data("BLOB".utf8) else {
        throw SwiftMT7932Error.invalidBWC2(
          "the factory WCAL field is not a BLOB of at most 1024 bytes"
        )
      }
      files[wifiPrefix + "wcal.bin"] = wcal

      let cfgBytes = try readInputAt(
        dirFD: izubaFD, name: "IZUBA_wifi.cfg", dirLabel: izubaLabel, reader: reader)
      guard cfgBytes.allSatisfy({ $0 <= 0x7F }),
        let cfgText = String(data: cfgBytes, encoding: .ascii)
      else {
        throw SwiftMT7932Error.invalidJ7CF("IZUBA_wifi.cfg is not ASCII")
      }
      files[wifiPrefix + "config-original.bin"] = try compileJ7CF(configText: cfgText)

      if includePolicy {
        let policyFiles = try deriveCountryPolicy(fromRoot: root, pins: policyPins, reader: reader)
        for (path, blob) in policyFiles {
          files[path] = blob
        }
      }

      for name in btFirmwareNames {
        let fw = try readInputAt(dirFD: btFD, name: name, dirLabel: btLabel, reader: reader)
        try validateBluetoothFirmware(fw)
        files["mediatek/\(name)"] = fw
      }
      let ptx = try readInputAt(dirFD: btFD, name: btPTX, dirLabel: btLabel, reader: reader)
      try validatePTX(ptx)
      files["mediatek/\(btPTX)"] = ptx

      let bcal = fields["BCAL"]!
      guard !bcal.isEmpty, bcal.count <= btcalMaximum else {
        throw SwiftMT7932Error.invalidBWC2(
          "the factory BCAL field is not a usable Bluetooth calibration"
        )
      }
      files["mediatek/j700-mt7932-btcal.bin"] = bcal
      files["mediatek/j700-mt7932-bdaddr.bin"] = try parseBluetoothAddress(
        fromChosenPlist: chosenPlistData
      )
      return files
    }

    private static func openConfinedSubpath(root: URL, relativeSubpath: String) throws -> Int32 {
      var currentFD: Int32
      do {
        currentFD = try SwiftBoundedFileReader.openConfinedDirectory(at: root)
      } catch {
        throw SwiftMT7932Error.missingInput("cannot open Neo radio root \(root.path): \(error)")
      }
      var currentLabel = root.path
      for component in relativeSubpath.split(separator: "/").map(String.init) {
        currentLabel += "/\(component)"
        do {
          let nextFD = try SwiftBoundedFileReader.openConfinedSubdir(
            dirFD: currentFD,
            name: component,
            label: currentLabel
          )
          close(currentFD)
          currentFD = nextFD
        } catch {
          close(currentFD)
          throw SwiftMT7932Error.missingInput("cannot open \(currentLabel): \(error)")
        }
      }
      return currentFD
    }

    private static func readInputAt(
      dirFD: Int32,
      name: String,
      dirLabel: String,
      reader: any SwiftFirmwareFileReading
    ) throws -> Data {
      do {
        return try SwiftBoundedFileReader.readRegularFileAt(
          dirFD: dirFD,
          name: name,
          logicalPath: "\(dirLabel)/\(name)",
          reader: reader
        )
      } catch {
        throw SwiftMT7932Error.missingInput("cannot read \(name): \(error)")
      }
    }
  }

  // MARK: - MT7932 J7RP Regulatory Policy Compiler (exact port of omarchy_mt7932_policy.py)

  /// Exact byte-for-byte pure-Swift port of `Engine/overlay/src/omarchy_mt7932_policy.py`
  /// (originally ported from Chris Kearney's MIT MT7932 policy extractor and Ace/Ryan Murray's
  /// MIT `mt7932_policy_parse`). Contains zero Apple firmware or power-table data.
  public enum SwiftMT7932PolicyCompiler {
    public static let einval: Int32 = 22
    public static let policyMax = 16384

    public static let powerName = "IZUBA_TxPwrLimit_MT79x1.dat"
    public static let sarName = "IZUBA_TxPwrLimit_SAR.dat"
    public static let commonName = "IZUBA_TxPwrLimit_2gCommonPath.dat"
    public static let dbName = "IZUBA_db.dat"
    public static let sdbName = "IZUBA_TxPwrLimit_SDB.dat"
    public static let tableNames = [powerName, sarName, commonName, dbName, sdbName]

    public static let pinnedInput: [String: String] = [
      powerName: "03ee51df5231d131c1976f1d2ea7f81a1396988e63a132a318a9893e8ef5ec38",
      sarName: "d8dc9dfff2ad2d1ddf301d892e60c93f476603992f71de9e742194a395ca850d",
      commonName: "43185e334cb074b9c89b71aa6440d5d22cc45e9d8dc1fdc66c8a4933f2376b6c",
      dbName: "a61e0b70cbc9a381fc41ff9afa8f036cbd032cadad66209134d4a5adfa18c8b2",
      sdbName: "042906f4b23f05d82f211549b22f195a57d3437b137009fda0a0e40935abbfd0",
    ]

    public static let pinnedVersion: [String: String] = [
      powerName: "{Ver:Izuba_WLAN_Final_dedicated_v8 Date:2025-12-18 06:17:25}",
      sarName: "{Ver:J700_Izuba_WLAN_EVT_SAR_Cap_Input_v3.00 Date:2025-10-30 03:06:21}",
      commonName: "{Ver:Izuba_WLAN_Final_PT_common_path_v1 Date:2025-10-30 02:30:10}",
      dbName:
        "{Ver:2026 Spring_WiFi Channel Matrix_2.4GHz_5GHz_6GHz_Snrs_V2.0 Date:2025-12-11 11:03:09}",
      sdbName: "{Ver:Izuba_SDB_WLAN_P2_PT_v1 Date:2025-08-09 05:19:31}",
    ]

    public static let pinnedFormat: [String: String?] = [
      powerName: "<Ver:03>",
      sarName: "<Ver:01>",
      commonName: nil,
      dbName: nil,
      sdbName: nil,
    ]

    public static let requiredBaselinePolicies: [(path: String, country: String)] = [
      ("mediatek/mt7932/policy/world-XZ.bin", "XZ"),
      ("mediatek/mt7932/policy/US.bin", "US"),
    ]

    public static let pinnedOutput: [String: String] = [
      "mediatek/mt7932/policy/world-XZ.bin":
        "cbc887013ca6cc31ea1a326cba485a2c89c70ad6d3f85bbf4bbda65f60ebb97b",
      "mediatek/mt7932/policy/US.bin":
        "9e519590d4a66972cfd7909132f3567c7b47a5252f89d345c1e7083a7d5bb9fe",
      "mediatek/mt7932/policy/CA.bin":
        "cf6f05261985ae48efa4c2802d645c26e6fb13d7eed3a5a64888ef372497f0da",
    ]

    public static let pinnedInventory =
      "37419c03c0ba222d60eb78fdbdf9fed9ef1d005ef76a8bae0255d4a978defd5d"

    public static let templateSections: Set<String> = ["MH"]
    public static let notLinuxCountry: Set<String> = ["X0", "X2", "X3"]
    public static let sarOnly: Set<String> = ["A1", "A3", "A6", "AQ", "CU", "IR", "KP"]

    public static let chans2G = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]
    public static let chans5G = [
      36, 38, 40, 42, 44, 46, 48, 50, 52, 54, 56, 58, 60, 62, 64,
      100, 102, 104, 106, 108, 110, 112, 114, 116, 118, 120, 122, 124,
      126, 128, 132, 134, 136, 138, 140, 142, 144, 149, 151, 153, 155,
      157, 159, 161, 163, 165, 167, 169, 171, 173, 175, 177, 181,
    ]
    private static let batchSize = 8

    public static let groups = [
      "cck", "ofdm", "ht20", "ht40", "vht20", "vht40", "vht80", "vht160",
      "ru26", "ru52", "ru106", "ru242", "ru484", "ru996", "ru996X2",
    ]
    public static let groupWidth: [String: Int] = [
      "cck": 4, "ofdm": 8, "ht20": 24, "ht40": 24,
      "vht20": 30, "vht40": 30, "vht80": 30, "vht160": 30,
      "ru26": 36, "ru52": 36, "ru106": 36, "ru242": 36,
      "ru484": 36, "ru996": 36, "ru996X2": 36,
    ]
    private static let groupIndex: [String: Int] = Dictionary(
      uniqueKeysWithValues: groups.enumerated().map { ($0.element, $0.offset) }
    )

    private static let descriptors: [(src: Int, kind: Int, stride: Int)] = [
      (0x00, 0, 4), (0x04, 1, 8), (0x0D, 1, 8), (0x25, 1, 8),
      (0x3C, 2, 10), (0x5A, 2, 10), (0x78, 2, 10), (0x96, 2, 10),
      (0xB4, 2, 12), (0xD8, 2, 12), (0xFC, 2, 12), (0x120, 2, 12),
      (0x144, 2, 12), (0x168, 2, 12), (0x18C, 2, 12),
    ]

    public static let sarColumns = ["siso_wf0", "siso_wf1", "mimo_wf0", "mimo_wf1"]
    public static let sdbColumns = [
      "cck_siso_wf0", "cck_siso_wf1", "ofdm_siso_wf0", "ofdm_siso_wf1",
      "ofdma_siso_wf0", "ofdma_siso_wf1", "cck_mimo_wf0", "cck_mimo_wf1",
      "ofdm_mimo_wf0", "ofdm_mimo_wf1", "ofdma_mimo_wf0", "ofdma_mimo_wf1",
    ]
    public static let sarTextColumns: [String: [String]] = ["tab": sarColumns]

    private static func makeRateColumns(rates: Int) -> [String] {
      var cols: [String] = []
      for prefix in ["s", "c", "m"] {
        for idx in 0..<rates {
          cols.append("\(prefix)_m\(idx)")
        }
      }
      return cols
    }

    public static let powerColumns: [String: [String]] = [
      "cck": ["c1", "c2", "c5", "c11"],
      "ofdm": ["o6", "o9", "o12", "o18", "o24", "o36", "o48", "o54"],
      "ht20": makeRateColumns(rates: 8),
      "ht40": makeRateColumns(rates: 8),
      "vht20": makeRateColumns(rates: 10),
      "vht40": makeRateColumns(rates: 10),
      "vht80": makeRateColumns(rates: 10),
      "vht160": makeRateColumns(rates: 10),
      "ru26": makeRateColumns(rates: 12),
      "ru52": makeRateColumns(rates: 12),
      "ru106": makeRateColumns(rates: 12),
      "ru242": makeRateColumns(rates: 12),
      "ru484": makeRateColumns(rates: 12),
      "ru996": makeRateColumns(rates: 12),
      "ru996X2": makeRateColumns(rates: 12),
    ]

    private static let windowClassMap: [String: Int] = {
      var map: [String: Int] = [:]
      let groups: [(Int, String)] = [
        (1, "US,CA,MX,SV,CO,PR,CR,EC,AR,VI,GT,BR,UM"),
        (
          2,
          "AT,BE,BG,CY,CZ,DK,EE,FR,FI,DE,GR,HU,IS,IT,IE,LV,LI,LT,LU,MT,NL,NO,PL,PT,RO,SK,SI,ES,SE,CH,GB,ZA,TR,AE,SA,HR,RS,XK"
        ),
        (3, "JP"),
        (4, "KR"),
        (5, "AU,HK,NZ,SG,MY,VN,BN,TH,KH,LA,MM,CN"),
        (6, "TW,PK,NP,BD,CL,PA,VE,UY,LK,MV,AF,MN,BT,MO,PH,PE,DO,GU,FJ,NC,PG,WS,VU"),
        (7, "IN"),
      ]
      for (word, list) in groups {
        for name in list.split(separator: ",") {
          map[String(name)] = word
        }
      }
      return map
    }()

    private static let centerRows: [(primary: Int, bw40: Int, bw80: Int, bw160: Int)] =
      (1...14).map { ($0, 0, 0, 0) } + [
        (36, 38, 42, 50), (40, 38, 42, 50), (44, 46, 42, 50), (48, 46, 42, 50),
        (52, 54, 58, 50), (56, 54, 58, 50), (60, 62, 58, 50), (64, 62, 58, 50),
        (100, 102, 106, 114), (104, 102, 106, 114), (108, 110, 106, 114), (112, 110, 106, 114),
        (116, 118, 122, 114), (120, 118, 122, 114), (124, 126, 122, 114), (128, 126, 122, 114),
        (132, 134, 138, 0), (136, 134, 138, 0), (140, 142, 138, 0), (144, 142, 138, 0),
        (149, 151, 155, 163), (153, 151, 155, 163), (157, 159, 155, 163), (161, 159, 155, 163),
        (165, 167, 171, 163), (169, 167, 171, 163), (173, 175, 171, 163), (177, 175, 171, 163),
        (181, 0, 0, 0),
      ]

    private static let padGroups = [4, 5, 6, 7]
    private static let padColumns = [10, 10, 10, 10]
    private static let pass2Rates = [1, 2, 3, 4, 11, 12, 13, 14]
    private static let pass2Sizes = [8, 8, 8, 8, 12, 12, 12, 12]
    private static let subDeltas = [0, 2, 6, 14]

    public struct OrderedSectionGroup: Equatable, Sendable {
      public let group: String
      public let entries: [(label: String, cells: [String])]

      public static func == (lhs: OrderedSectionGroup, rhs: OrderedSectionGroup) -> Bool {
        lhs.group == rhs.group
          && lhs.entries.count == rhs.entries.count
          && zip(lhs.entries, rhs.entries).allSatisfy {
            $0.label == $1.label && $0.cells == $1.cells
          }
      }
    }

    // MARK: Cell Encoders

    /// Digit-by-digit low-byte decimal conversion matching Python `(sign * int(body)) & 0xFF`
    /// without 64-bit integer overflow on arbitrarily long digit strings.
    private static func parseDecimalLowByte(_ token: String, allowLeadingPlus: Bool = false)
      -> UInt8?
    {
      var negative = false
      var slice = token[...]
      if slice.hasPrefix("-") {
        negative = true
        slice = slice.dropFirst()
      } else if allowLeadingPlus && slice.hasPrefix("+") {
        slice = slice.dropFirst()
      }
      guard !slice.isEmpty else { return nil }
      var acc: UInt16 = 0
      for byte in slice.utf8 {
        guard byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9") else {
          return nil
        }
        acc = (acc * 10 + UInt16(byte - UInt8(ascii: "0"))) & 0xFF
      }
      let low = UInt8(acc & 0xFF)
      return negative ? (0 &- low) : low
    }

    public static func powerByte(_ token: String) -> UInt8 {
      if token == "Y" { return 0x7F }
      if token == "X" || token == "x" { return 0xC4 }
      return parseDecimalLowByte(token) ?? 0xC4
    }

    public static func sarByte(_ token: String) -> UInt8 {
      if token == "x" { return 0x7F }
      return parseDecimalLowByte(token) ?? 0
    }

    public static func sdbByte(_ token: String) -> UInt8 {
      if token == "X" || token == "x" { return 0x7F }
      return parseDecimalLowByte(token) ?? 0
    }

    // MARK: Row Images & Descriptors

    public static func valueImage(_ row: [String: [String]]) throws -> [UInt8] {
      var image = [UInt8](repeating: 0x7F, count: 432)
      var offset = 0
      for name in groups {
        let width = groupWidth[name]!
        if let cells = row[name] {
          guard cells.count == width else {
            throw SwiftMT7932PolicyError.policy("invalid group width for \(name)")
          }
          for (idx, cell) in cells.enumerated() {
            image[offset + idx] = powerByte(cell)
          }
        }
        offset += width
      }
      return image
    }

    public static func parsedImage(_ row: [String: [String]]) throws -> [UInt8] {
      var image = [UInt8](repeating: 0x7F, count: 15 * 36)
      for (index, name) in groups.enumerated() {
        guard let cells = row[name] else { continue }
        let width = groupWidth[name]!
        guard cells.count == width else {
          throw SwiftMT7932PolicyError.policy("invalid group width for \(name)")
        }
        let base = index * 36
        for (column, token) in cells.enumerated() {
          image[base + column] = powerByte(token)
        }
      }
      return image
    }

    public static func expandRecord(_ values: [UInt8]) throws -> [UInt8] {
      guard values.count == 432 else {
        throw SwiftMT7932PolicyError.policy("expected 432 value bytes")
      }
      var out = [UInt8]()
      out.reserveCapacity(121)
      for (src, kind, stride) in descriptors {
        if kind == 0 {
          out.append(values[src])
        } else if kind == 1 && src == 4 {
          out.append(values[src])
          out.append(values[src + 4])
          out.append(values[src + 6])
        } else if kind == 1 && (src == 0x0D || src == 0x25) {
          for step in 0..<3 {
            let base = src + step * stride
            out.append(values[base])
            out.append(values[base + 4])
            out.append(values[base + 6])
          }
        } else if kind == 2 {
          for step in 0..<3 {
            let base = src + step * stride
            out.append(values[base])
            out.append(values[base + 3])
            out.append(values[base + 5])
          }
        }
      }
      guard out.count == 121 else {
        throw SwiftMT7932PolicyError.policy("descriptor produced \(out.count) bytes")
      }
      return out
    }

    public static func channelWidthClass(band: Int, channel: Int) -> Int {
      if channel == 0 { return 0xFF }
      let base: Int
      if band == 1 || band == 2 {
        if channel < 15 { return 0 }
        base = channel < 149 ? 36 : 149
      } else if band == 3 {
        base = channel == 2 ? 2 : 1
      } else {
        return 0xFF
      }
      if base > channel { return 0xFF }
      let delta = (channel - base) & 0xFF
      if (delta & 3) == 0 { return 0 }
      var result = 0xFF
      if (delta & 0x1F) == 0x0E { result = 3 }
      if (delta & 0x0F) == 6 { result = 2 }
      if (delta & 7) == 2 { result = 1 }
      return result
    }

    public static func centerChannel(band: Int, width: Int, channel: Int) -> Int {
      if width == 0 { return channel & 0xFF }
      let base: Int
      if band == 2 {
        base = channel < 149 ? 36 : 149
      } else if band == 3 {
        if channel == 2 { return 2 }
        base = 1
      } else {
        return 0
      }
      if base > channel { return 0 }
      let delta = channel - base
      let adjusted: Int
      if width == 1 {
        adjusted = (delta & 7) == 0 ? (channel + 2) : (channel - 2)
      } else if width == 2 {
        adjusted = base + (delta & ~0xF) + 6
      } else if width == 3 {
        adjusted = base + (delta & ~0x1F) + 14
      } else {
        return 0
      }
      return adjusted & 0xFF
    }

    public static func centerBandwidth(_ channel: Int) -> Int {
      for row in centerRows {
        if channel == row.bw40 { return 1 }
        if channel == row.bw80 { return 2 }
        if channel == row.bw160 { return 3 }
      }
      return 0xFF
    }

    private static func signedByte(_ byte: UInt8) -> Int {
      Int(Int8(bitPattern: byte))
    }

    public static func oneSSPad(_ rows: [(channel: Int, values: [UInt8])]) -> [UInt8] {
      var pad = [UInt8](repeating: 0, count: 32)
      for (channel, values) in rows {
        let bandwidth = channelWidthClass(band: 2, channel: channel)
        if bandwidth > 3 || channel > 181 { continue }
        var ok = true
        for step in 0...bandwidth {
          let group = padGroups[step]
          let col = padColumns[step]
          if signedByte(values[group * 36]) - signedByte(values[group * 36 + col]) < 10 {
            ok = false
            break
          }
        }
        if ok {
          pad[channel >> 3] |= UInt8(1 << (channel & 7))
        }
      }
      return pad
    }

    private static func rateMask(rate: Int, bandwidth: Int) -> UInt32? {
      if rate == 8 { return 0x3000_0000 }
      if rate == bandwidth + 10 && rate > 10 { return 0x5000_0000 }
      if (9...14).contains(rate) { return 0x1000_0000 }
      return nil
    }

    private static func pass1(values: [UInt8], bandwidth: Int) -> UInt32 {
      var word: UInt32 = 0
      var stop = false
      for rate in 8..<(bandwidth + 12) {
        if stop { break }
        for group in 0..<3 {
          if stop { break }
          var marked = false
          for column in 0..<12 {
            let byte = values[rate * 36 + group * 12 + column]
            if byte == 0x7F {
              stop = true
              marked = false
              break
            }
            if byte == 0xC4 {
              marked = true
              break
            }
          }
          if marked, let mask = rateMask(rate: rate, bandwidth: bandwidth) {
            word |= mask
          }
        }
      }
      return word
    }

    private static func pass2Bit(rate: Int, group: Int) -> UInt32? {
      if group > 2 { return nil }
      if (1...4).contains(rate) {
        if group == 2 { return nil }
        return UInt32(1) << (rate * 3 + group - 3)
      }
      if (11...14).contains(rate) {
        return UInt32(1) << (rate * 3 + group - 21)
      }
      return nil
    }

    private static func paint(
      _ image: inout [UInt8],
      rate: Int,
      offset: Int,
      from values: [UInt8],
      srcRate: Int,
      srcOffset: Int,
      count: Int
    ) {
      let dstStart = rate * 36 + offset
      let srcStart = srcRate * 36 + srcOffset
      for idx in 0..<count {
        image[dstStart + idx] = values[srcStart + idx]
      }
    }

    private static func subst(
      _ image: inout [UInt8],
      rate: Int,
      offset: Int,
      from values: [UInt8],
      srcRate: Int,
      srcOffset: Int
    ) {
      if image[rate * 36 + offset] == 0x7F {
        paint(
          &image, rate: rate, offset: offset, from: values, srcRate: srcRate, srcOffset: srcOffset,
          count: 8)
      }
    }

    private static func fillPass2(
      bandwidth: Int,
      current: [UInt8],
      sub: [UInt8],
      center40: [UInt8]?,
      center80: [UInt8]?
    ) -> [UInt8] {
      var image = [UInt8](repeating: 0, count: 15 * 36)
      if bandwidth == 0 {
        paint(&image, rate: 1, offset: 0, from: current, srcRate: 1, srcOffset: 0, count: 8)
        paint(&image, rate: 1, offset: 8, from: current, srcRate: 4, srcOffset: 10, count: 8)
        paint(&image, rate: 11, offset: 0, from: current, srcRate: 11, srcOffset: 0, count: 36)
        return image
      }
      paint(
        &image, rate: 1, offset: 0, from: sub, srcRate: 2, srcOffset: 8 * (bandwidth - 1), count: 8)
      paint(&image, rate: 1, offset: 8, from: sub, srcRate: bandwidth + 4, srcOffset: 10, count: 8)
      if bandwidth == 1 {
        paint(&image, rate: 2, offset: 0, from: current, srcRate: 2, srcOffset: 0, count: 16)
        subst(&image, rate: 2, offset: 0, from: current, srcRate: 5, srcOffset: 0)
        subst(&image, rate: 2, offset: 8, from: current, srcRate: 5, srcOffset: 10)
        paint(&image, rate: 11, offset: 0, from: current, srcRate: 11, srcOffset: 0, count: 36)
        paint(&image, rate: 12, offset: 0, from: current, srcRate: 12, srcOffset: 0, count: 36)
        return image
      }
      paint(
        &image, rate: 11, offset: 0, from: sub, srcRate: bandwidth + 11, srcOffset: 0, count: 36)
      let c40 = center40!
      if bandwidth == 2 {
        paint(&image, rate: 2, offset: 0, from: c40, srcRate: 2, srcOffset: 16, count: 8)
        paint(&image, rate: 2, offset: 8, from: c40, srcRate: 3, srcOffset: 0, count: 8)
      } else {
        let c80 = center80!
        paint(&image, rate: 2, offset: 0, from: c40, srcRate: 3, srcOffset: 8, count: 8)
        paint(&image, rate: 2, offset: 8, from: c40, srcRate: 3, srcOffset: 16, count: 8)
        paint(&image, rate: 12, offset: 0, from: c40, srcRate: 14, srcOffset: 0, count: 36)
        paint(&image, rate: 3, offset: 0, from: c80, srcRate: 2, srcOffset: 16, count: 8)
        paint(&image, rate: 3, offset: 8, from: c80, srcRate: 3, srcOffset: 0, count: 8)
        subst(&image, rate: 3, offset: 0, from: c80, srcRate: 7, srcOffset: 0)
        subst(&image, rate: 3, offset: 8, from: c80, srcRate: 7, srcOffset: 10)
      }
      subst(&image, rate: 2, offset: 0, from: c40, srcRate: bandwidth + 4, srcOffset: 0)
      subst(&image, rate: 2, offset: 8, from: c40, srcRate: bandwidth + 4, srcOffset: 10)
      paint(
        &image, rate: bandwidth + 1, offset: 0, from: current, srcRate: 2, srcOffset: 0, count: 16)
      subst(
        &image, rate: bandwidth + 1, offset: 0, from: current, srcRate: bandwidth + 4, srcOffset: 0)
      subst(
        &image, rate: bandwidth + 1, offset: 8, from: current, srcRate: bandwidth + 4, srcOffset: 10
      )
      paint(
        &image, rate: bandwidth + 10, offset: 0, from: current, srcRate: bandwidth + 10,
        srcOffset: 0, count: 36)
      paint(
        &image, rate: bandwidth + 11, offset: 0, from: current, srcRate: bandwidth + 11,
        srcOffset: 0, count: 36)
      return image
    }

    private static func scanPass2(_ image: [UInt8]) -> (word: UInt32, abort: Bool) {
      var word: UInt32 = 0
      for (rate, size) in zip(pass2Rates, pass2Sizes) {
        for group in 0..<3 {
          var marked = false
          var abort = false
          for column in 0..<size {
            let byte = image[rate * 36 + group * size + column]
            if byte == 0x7F {
              abort = true
              break
            }
            if byte == 0xC4 {
              marked = true
              break
            }
          }
          if marked, let bit = pass2Bit(rate: rate, group: group) {
            word |= bit
          }
          if abort {
            return (word, true)
          }
        }
      }
      return (word, false)
    }

    private static func applyBit31(_ word: UInt32, bandwidth: Int) -> UInt32 {
      let selected =
        Array(pass2Rates[0..<(bandwidth + 1)]) + Array(pass2Rates[4..<(4 + bandwidth + 1)])
      for rate in selected {
        let shift = rate <= 4 ? (rate * 3 - 2) : (rate * 3 - 20)
        if ((word >> shift) & 1) != 0 {
          return word | 0x8000_0000
        }
      }
      return word
    }

    private static func findRow(_ parsed: [(channel: Int, values: [UInt8])], channel: Int)
      -> [UInt8]?
    {
      for entry in parsed where entry.channel == channel {
        return entry.values
      }
      return nil
    }

    public static func unsupportedBitmap(_ parsed: [(channel: Int, values: [UInt8])]) -> Data {
      var words = [UInt32](repeating: 0, count: 90)
      for (index, entry) in parsed.enumerated() {
        let channel = entry.channel
        let values = entry.values
        if index > 66 || channel == 0 || channel > 181 { continue }
        let band = channel < 15 ? 1 : 2
        let bandwidth = channelWidthClass(band: band, channel: channel)
        if bandwidth > 3 { continue }
        let limit = band == 1 ? 14 : 181
        if channel > limit { continue }
        let slot = channel <= 14 ? channel : (channel >> 1) - 1
        var word = words[slot] | pass1(values: values, bandwidth: bandwidth)
        var abort = false
        for subIndex in 0..<(1 << bandwidth) {
          if abort { break }
          let subChannel = (channel &- subDeltas[bandwidth] &+ 4 &* subIndex) & 0xFF
          guard let sub = findRow(parsed, channel: subChannel) else { continue }
          var center40: [UInt8]?
          var center80: [UInt8]?
          if bandwidth >= 2 {
            guard
              let found40 = findRow(
                parsed, channel: centerChannel(band: band, width: 1, channel: subChannel))
            else { break }
            center40 = found40
          }
          if bandwidth == 3 {
            guard
              let found80 = findRow(
                parsed, channel: centerChannel(band: band, width: 2, channel: subChannel))
            else { break }
            center80 = found80
          }
          let image = fillPass2(
            bandwidth: bandwidth,
            current: values,
            sub: sub,
            center40: center40,
            center80: center80
          )
          let scanned = scanPass2(image)
          word |= scanned.word
          abort = scanned.abort
        }
        words[slot] = applyBit31(word, bandwidth: bandwidth)
      }
      var body = Data()
      body.reserveCapacity(360)
      for word in words {
        appendLittleEndianUInt32(word, to: &body)
      }
      return body
    }

    // MARK: Tables 0–12 & Mode Records

    public static func table0(_ parsedRows: [(channel: Int, values: [UInt8])]) -> Data {
      let body = unsupportedBitmap(parsedRows)
      var cmd = Data(count: 532)
      cmd[1] = 2
      cmd[2] = UInt8(532 & 0xFF)
      cmd[3] = UInt8((532 >> 8) & 0xFF)
      cmd[4] = 4
      cmd[5] = 2
      cmd[7] = 5
      cmd.replaceSubrange(0x2C..<(0x2C + 360), with: body)
      return cmd
    }

    public static func perRateMessages(
      alpha2: Data,
      rows2G: [Int: [UInt8]],
      rows5G: [Int: [UInt8]],
      parsedRows: [(channel: Int, values: [UInt8])]
    ) throws -> [Data] {
      let pad = oneSSPad(parsedRows)
      let defaultValues = [UInt8](repeating: 0x7F, count: 432)
      var messages: [Data] = []
      let bands: [(UInt8, [Int], [Int: [UInt8]])] = [
        (1, chans2G, rows2G),
        (2, chans5G, rows5G),
      ]
      for (band, channels, rows) in bands {
        var counts: [Int] = []
        var left = channels.count
        while left > 0 {
          let take = min(batchSize, left)
          counts.append(take)
          left -= take
        }
        var cursor = 0
        for (index, count) in counts.enumerated() {
          let totalLen = 44 + count * 122
          var body = Data(count: totalLen)
          body[0] = 3
          body[1] = 0x0A
          body[2] = UInt8(totalLen & 0xFF)
          body[3] = UInt8((totalLen >> 8) & 0xFF)
          body[4] = UInt8(count)
          body[5] = band
          body[6] = index == counts.count - 1 ? 1 : 0
          body.replaceSubrange(8..<10, with: alpha2)
          body.replaceSubrange(12..<44, with: pad)
          for slot in 0..<count {
            let channel = channels[cursor + slot]
            let at = 44 + slot * 122
            body[at] = UInt8(channel)
            let vals = rows[channel] ?? defaultValues
            let expanded = try expandRecord(vals)
            body.replaceSubrange((at + 1)..<(at + 122), with: expanded)
          }
          messages.append(body)
          cursor += count
        }
      }
      return messages
    }

    public static func table10(alpha2: Data, subbands: [[String]]) throws -> Data {
      guard subbands.count == 20 else {
        throw SwiftMT7932PolicyError.policy("sar")
      }
      var cmd = Data(count: 144)
      cmd[1] = 2
      cmd[2] = 144
      cmd[3] = 0
      cmd[4] = 20
      cmd[5] = 1
      cmd[6] = 1
      cmd[7] = 1
      cmd.replaceSubrange(8..<10, with: alpha2)
      for (index, cells) in subbands.enumerated() {
        guard cells.count == 4 else {
          throw SwiftMT7932PolicyError.policy("sar")
        }
        let slot = 0x2C + index * 5
        cmd[slot] = UInt8(index)
        for (col, token) in cells.enumerated() {
          cmd[slot + 1 + col] = sarByte(token)
        }
      }
      return cmd
    }

    public static func table11(backoffs: [Int: String]) throws -> Data {
      var cmd = Data(count: 58)
      cmd[1] = 2
      cmd[2] = 58
      cmd[3] = 0
      cmd[4] = 13
      cmd[5] = 1
      cmd[6] = 1
      cmd[7] = 4
      for (channel, token) in backoffs {
        guard (1...13).contains(channel),
          let value = parseDecimalLowByte(
            token.trimmingCharacters(in: .whitespacesAndNewlines),
            allowLeadingPlus: true
          )
        else {
          throw SwiftMT7932PolicyError.policy("common")
        }
        cmd[0x2C + channel - 1] = value
      }
      return cmd
    }

    public static func table12(subbands: [[String]]) throws -> Data {
      guard subbands.count == 17 else {
        throw SwiftMT7932PolicyError.policy("sdb")
      }
      var cmd = Data(count: 265)
      cmd[1] = 2
      cmd[2] = UInt8(265 & 0xFF)
      cmd[3] = UInt8((265 >> 8) & 0xFF)
      cmd[4] = 17
      cmd[5] = 1
      cmd[6] = 1
      cmd[7] = 2
      for (index, cells) in subbands.enumerated() {
        guard cells.count == 12 else {
          throw SwiftMT7932PolicyError.policy("sdb")
        }
        let slot = 0x2C + index * 13
        cmd[slot] = UInt8(index)
        for (col, token) in cells.enumerated() {
          cmd[slot + 1 + col] = sdbByte(token)
        }
      }
      return cmd
    }

    public static func chipConfigRecord(_ payload: String) throws -> Data {
      guard let raw = payload.data(using: .ascii), (1...320).contains(raw.count) else {
        throw SwiftMT7932PolicyError.policy("mode")
      }
      var record = Data(count: 328)
      record[4] = UInt8(raw.count & 0xFF)
      record[5] = UInt8((raw.count >> 8) & 0xFF)
      record.replaceSubrange(8..<(8 + raw.count), with: raw)
      return record
    }

    public static func windowArg(alpha2: String) -> Int? {
      guard let word = windowClassMap[alpha2] else { return nil }
      if word == 1 { return alpha2 == "CA" ? 1 : 0 }
      if word == 4 { return 3 }
      if word == 2 { return 2 }
      return 0
    }

    public static func countryModes(alpha2: String, dsa: UInt8) throws -> [Data] {
      guard alpha2.utf8.count == 2 else {
        throw SwiftMT7932PolicyError.policy("alpha2")
      }
      if dsa == 1 {
        var modes = [
          try chipConfigRecord("SarEnableConfig 0"),
          try chipConfigRecord("coex tasar_set 0 1"),
        ]
        if let arg = windowArg(alpha2: alpha2) {
          modes.append(try chipConfigRecord("coex tasar_set 13 \(arg)"))
        }
        return modes
      }
      return [
        try chipConfigRecord("SarEnableConfig 1"),
        try chipConfigRecord("coex tasar_set 0 0"),
      ]
    }

    public static func strtoulBase8(_ token: String) -> UInt8 {
      let piece = String(token.split(separator: "/", omittingEmptySubsequences: false).last ?? "")
      let bytes = Array(piece.utf8)
      var index = 0
      while index < bytes.count {
        let b = bytes[index]
        if b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D || b == 0x0B || b == 0x0C {
          index += 1
        } else {
          break
        }
      }
      var negative = false
      if index < bytes.count
        && (bytes[index] == UInt8(ascii: "+") || bytes[index] == UInt8(ascii: "-"))
      {
        negative = bytes[index] == UInt8(ascii: "-")
        index += 1
      }
      var value: UInt32 = 0
      while index < bytes.count && bytes[index] >= UInt8(ascii: "0")
        && bytes[index] <= UInt8(ascii: "7")
      {
        value = value &* 8 &+ UInt32(bytes[index] - UInt8(ascii: "0"))
        index += 1
      }
      if negative {
        value = 0 &- value
      }
      return UInt8(value & 0xFF)
    }

    public static func dsaFromSections(
      _ dbGroups: [(group: String, rows: [(label: String, fields: [String])])],
      country: String
    ) throws -> UInt8 {
      var value: UInt8 = 0
      for (_, rows) in dbGroups {
        for (label, fields) in rows {
          guard fields.count > 75, !fields[75].isEmpty else {
            throw SwiftMT7932PolicyError.policy("label")
          }
          if label == country {
            value = strtoulBase8(fields[75])
          }
        }
      }
      return value
    }

    // MARK: Power / SAR / SDB / Common Row Loaders

    private static func parsePowerSpan(_ label: String) throws -> (
      start: Int, end: Int, cdd: Bool, isPlain: Bool
    ) {
      let chars = Array(label)
      guard chars.count >= 5, chars[0] == "c", chars[1] == "h",
        chars[2].isASCII && chars[2].isNumber,
        chars[3].isASCII && chars[3].isNumber,
        chars[4].isASCII && chars[4].isNumber,
        let start = Int(String(chars[2...4]))
      else {
        throw SwiftMT7932PolicyError.policy("label")
      }
      if chars.count == 5 {
        return (start, start, false, true)
      }
      guard chars[5] == "-" else {
        throw SwiftMT7932PolicyError.policy("label")
      }
      if chars.count == 9 && String(chars[6...8]) == "cdd" {
        return (start, start, true, false)
      }
      if chars.count >= 9,
        chars[6].isASCII && chars[6].isNumber,
        chars[7].isASCII && chars[7].isNumber,
        chars[8].isASCII && chars[8].isNumber,
        let end = Int(String(chars[6...8]))
      {
        if chars.count == 9 {
          return (start, end, false, false)
        }
        if String(chars[9...]) == "-cdd" {
          return (start, end, true, false)
        }
      }
      throw SwiftMT7932PolicyError.policy("label")
    }

    private static func bondedDestination(
      groupIdx: Int,
      bwStart: Int,
      bwEnd: Int,
      cdd: Bool
    ) -> (dest: Int, offset: Int) {
      if groupIdx == 4 || groupIdx == 5 || groupIdx == 6 {
        return (bwStart + 4, 0)
      }
      if groupIdx != 1 {
        if groupIdx == 11 || groupIdx == 12 || groupIdx == 13 {
          return (bwStart + 11, 0)
        }
        return (groupIdx, 0)
      }
      if bwStart == bwEnd { return (2, 8) }
      if bwStart == 2 && bwEnd == 1 { return cdd ? (3, 0) : (2, 16) }
      if bwStart == 3 && bwEnd == 1 { return cdd ? (3, 16) : (3, 8) }
      if bwStart == 3 && bwEnd == 2 { return cdd ? (3, 0) : (2, 16) }
      return (2, (bwStart - 1) * 8)
    }

    private static func putCells(
      into row: inout [String: [String]],
      groupIdx: Int,
      offset: Int,
      cells: [String]
    ) throws {
      let name = groups[groupIdx]
      let width = groupWidth[name]!
      guard offset >= 0, offset + cells.count <= width else {
        throw SwiftMT7932PolicyError.policy("range")
      }
      var target = row[name]!
      for (idx, cell) in cells.enumerated() {
        target[offset + idx] = cell
      }
      row[name] = target
    }

    public static func loadPowerRows(
      _ records: [(group: String, label: String, cells: [String])]
    ) throws -> (spec2G: [Int: [String: [String]]], spec5G: [Int: [String: [String]]]) {
      var template: [Int: [String: [String]]] = [:]
      for channel in chans2G + chans5G {
        var channelGroups: [String: [String]] = [:]
        for name in groups {
          channelGroups[name] = [String](repeating: "X", count: groupWidth[name]!)
        }
        template[channel] = channelGroups
      }

      for (group, label, cells) in records {
        guard let gIdx = groupIndex[group] else {
          throw SwiftMT7932PolicyError.policy("label")
        }
        if cells.isEmpty { continue }
        let span = try parsePowerSpan(label)
        if span.isPlain {
          guard var row = template[span.start] else { continue }
          try putCells(into: &row, groupIdx: gIdx, offset: 0, cells: cells)
          if gIdx == 1 && (1...3).contains(centerBandwidth(span.start)) {
            guard cells.count == 8 else {
              throw SwiftMT7932PolicyError.policy("range")
            }
            try putCells(into: &row, groupIdx: 2, offset: 0, cells: cells)
          }
          template[span.start] = row
          continue
        }
        let bwStart = centerBandwidth(span.start)
        if bwStart == 0xFF {
          guard var row = template[span.start] else { continue }
          try putCells(into: &row, groupIdx: gIdx, offset: 0, cells: cells)
          template[span.start] = row
          continue
        }
        guard var endRow = template[span.end] else { continue }
        let (dest, offset) = bondedDestination(
          groupIdx: gIdx,
          bwStart: bwStart,
          bwEnd: centerBandwidth(span.end),
          cdd: span.cdd
        )
        try putCells(into: &endRow, groupIdx: dest, offset: offset, cells: cells)
        template[span.end] = endRow
      }

      var spec2G: [Int: [String: [String]]] = [:]
      for ch in chans2G { spec2G[ch] = template[ch] }
      var spec5G: [Int: [String: [String]]] = [:]
      for ch in chans5G { spec5G[ch] = template[ch] }
      return (spec2G, spec5G)
    }

    private static func subbandIndex(_ label: String, count: Int) throws -> Int {
      guard label.hasPrefix("subband") else {
        throw SwiftMT7932PolicyError.policy("label")
      }
      let digits = String(label.dropFirst(7))
      guard !digits.isEmpty,
        digits.utf8.allSatisfy({ $0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9") }),
        let index = Int(digits),
        (1...count).contains(index)
      else {
        throw SwiftMT7932PolicyError.policy("label")
      }
      return index - 1
    }

    public static func sarMatrix(_ records: [(label: String, cells: [String])]) throws -> [[String]]
    {
      var rows = [[String]](repeating: [String](repeating: "x", count: 4), count: 20)
      for (label, cells) in records {
        guard cells.count == 4 else { throw SwiftMT7932PolicyError.policy("label") }
        rows[try subbandIndex(label, count: 20)] = cells
      }
      return rows
    }

    public static func commonMap(_ records: [(label: String, cells: [String])]) throws -> [Int:
      String]
    {
      var found: [Int: String] = [:]
      for (label, cells) in records {
        let chars = Array(label)
        guard chars.count == 5, chars[0] == "c", chars[1] == "h",
          chars[2].isASCII && chars[2].isNumber,
          chars[3].isASCII && chars[3].isNumber,
          chars[4].isASCII && chars[4].isNumber,
          cells.count == 1,
          let channel = Int(String(chars[2...4])),
          (1...13).contains(channel)
        else {
          throw SwiftMT7932PolicyError.policy("label")
        }
        found[channel] = cells[0]
      }
      return found
    }

    // MARK: Assembly, Five-Record Table 2, and Kernel Policy Parser Gate

    public static func assembleJ7RP(alpha2: Data, tables: [Data], modes: [Data]) throws -> Data {
      guard alpha2.count == 2, (2...3).contains(modes.count), tables.count == 13 else {
        throw SwiftMT7932PolicyError.policy("shape")
      }
      var blob = Data("J7RP".utf8)
      appendLittleEndianUInt16(1, to: &blob)
      blob.append(alpha2)
      blob.append(UInt8(modes.count))
      blob.append(13)
      blob.append(contentsOf: [0, 0, 0, 0, 0, 0])
      for mode in modes {
        guard mode.count == 328 else { throw SwiftMT7932PolicyError.policy("mode") }
        blob.append(mode)
      }
      for table in tables {
        blob.append(table)
      }
      let total = UInt32(blob.count)
      blob[12] = UInt8(total & 0xFF)
      blob[13] = UInt8((total >> 8) & 0xFF)
      blob[14] = UInt8((total >> 16) & 0xFF)
      blob[15] = UInt8((total >> 24) & 0xFF)
      return blob
    }

    public static func buildCountryPolicy(
      alpha2: String,
      rows2G: [Int: [String: [String]]],
      rows5G: [Int: [String: [String]]],
      sar: [[String]],
      common: [Int: String],
      sdb: [[String]],
      dsa: UInt8
    ) throws -> Data {
      guard let alpha2Data = alpha2.data(using: .ascii), alpha2Data.count == 2 else {
        throw SwiftMT7932PolicyError.policy("alpha2")
      }
      var dense2G: [Int: [UInt8]] = [:]
      var parsed: [(channel: Int, values: [UInt8])] = []
      for ch in chans2G {
        if let row = rows2G[ch] {
          dense2G[ch] = try valueImage(row)
          parsed.append((ch, try parsedImage(row)))
        }
      }
      var dense5G: [Int: [UInt8]] = [:]
      for ch in chans5G {
        if let row = rows5G[ch] {
          dense5G[ch] = try valueImage(row)
          parsed.append((ch, try parsedImage(row)))
        }
      }
      let t0 = table0(parsed)
      let perRate = try perRateMessages(
        alpha2: alpha2Data, rows2G: dense2G, rows5G: dense5G, parsedRows: parsed)
      let t10 = try table10(alpha2: alpha2Data, subbands: sar)
      let t11 = try table11(backoffs: common)
      let t12 = try table12(subbands: sdb)
      let tables = [t0] + perRate + [t10, t11, t12]
      let modes = try countryModes(alpha2: alpha2, dsa: dsa)
      return try assembleJ7RP(alpha2: alpha2Data, tables: tables, modes: modes)
    }

    /// Exact port of `omarchy_mt7932_policy.five_record_table2` with complete header & table bounds checks.
    public static func fiveRecordTable2(_ rawBlob: Data) throws -> Data {
      let blob = rawBlob.startIndex == 0 ? rawBlob : Data(rawBlob)
      guard blob.count >= 16,
        blob.prefix(4) == Data("J7RP".utf8),
        blob[9] == 13,
        Int(readLittleEndianUInt32(blob, at: 12)) == blob.count
      else {
        throw SwiftMT7932PolicyError.policy("shape")
      }
      let modeCount = Int(blob[8])
      guard (2...3).contains(modeCount), 16 + 328 * modeCount <= blob.count else {
        throw SwiftMT7932PolicyError.policy("shape")
      }
      var at = 16 + 328 * modeCount
      for _ in 0..<2 {
        guard at + 44 <= blob.count else { throw SwiftMT7932PolicyError.policy("shape") }
        let tableLen = Int(readLittleEndianUInt16(blob, at: at + 2))
        guard tableLen >= 44, tableLen <= blob.count - at else {
          throw SwiftMT7932PolicyError.policy("shape")
        }
        at += tableLen
      }
      guard at + 44 <= blob.count else { throw SwiftMT7932PolicyError.policy("shape") }
      let number = Int(readLittleEndianUInt16(blob, at: at + 2))
      guard number == 44 + 6 * 122,
        number <= blob.count - at,
        blob[at + 4] == 6,
        blob[at + 44 + 5 * 122] == 14
      else {
        throw SwiftMT7932PolicyError.policy("shape")
      }
      // Verify remaining tables (tables 3..12) fit cleanly to EOF.
      var scan = at + number
      for _ in 3..<13 {
        guard scan + 44 <= blob.count else { throw SwiftMT7932PolicyError.policy("shape") }
        let nextLen = Int(readLittleEndianUInt16(blob, at: scan + 2))
        guard nextLen >= 44, nextLen <= blob.count - scan else {
          throw SwiftMT7932PolicyError.policy("shape")
        }
        scan += nextLen
      }
      guard scan == blob.count else {
        throw SwiftMT7932PolicyError.policy("shape")
      }

      var out = Data()
      out.reserveCapacity(blob.count - 122)
      out.append(blob[0..<(at + number - 122)])
      out.append(blob[(at + number)...])
      let shrunk = UInt16(number - 122)
      out[at + 2] = UInt8(shrunk & 0xFF)
      out[at + 3] = UInt8((shrunk >> 8) & 0xFF)
      out[at + 4] = 5
      let newTotal = UInt32(out.count)
      out[12] = UInt8(newTotal & 0xFF)
      out[13] = UInt8((newTotal >> 8) & 0xFF)
      out[14] = UInt8((newTotal >> 16) & 0xFF)
      out[15] = UInt8((newTotal >> 24) & 0xFF)
      return out
    }

    /// Exact port of `omarchy_mt7932_policy.policy_parse` (kernel `mt7932_policy_parse`).
    /// Returns `0` when accepted by the driver, or `-EINVAL` (`-22`).
    public static func policyParse(_ rawData: Data, alpha2: Data) -> Int32 {
      let data = rawData.startIndex == 0 ? rawData : Data(rawData)
      guard alpha2.count == 2 else { return -einval }
      let size = data.count
      guard size >= 16, size <= policyMax, data.prefix(4) == Data("J7RP".utf8) else {
        return -einval
      }
      guard readLittleEndianUInt16(data, at: 4) == 1,
        data[6..<8] == alpha2
      else { return -einval }
      let modes = Int(data[8])
      guard (2...3).contains(modes), data[9] == 13, data[10] == 0, data[11] == 0 else {
        return -einval
      }
      guard Int(readLittleEndianUInt32(data, at: 12)) == size else { return -einval }

      var at = 16
      for _ in 0..<modes {
        guard size - at >= 328 else { return -einval }
        let first = readLittleEndianUInt32(data, at: at)
        let dataSize = readLittleEndianUInt32(data, at: at + 4)
        guard first == 0, dataSize > 0, dataSize <= 320 else { return -einval }
        at += 328
      }

      var table1Pad: Data?
      let isXZ = alpha2 == Data("XZ".utf8)
      for index in 0..<13 {
        guard size - at >= 44 else { return -einval }
        let start = at
        let number = Int(readLittleEndianUInt16(data, at: start + 2))
        guard number >= 44, number <= 1020, number <= size - at else { return -einval }
        if (1...9).contains(index) {
          var count = index == 9 ? 5 : 8
          if index == 2 {
            count = isXZ ? 6 : 5
          }
          let band: UInt8 = index <= 2 ? 1 : 2
          let last: UInt8 = (index == 2 || index == 9) ? 1 : 0
          guard data[start] == 3,
            data[start + 1] == 0x0A,
            Int(data[start + 4]) == count,
            data[start + 5] == band,
            data[start + 6] == last,
            data[start + 7] == 0,
            data[(start + 8)..<(start + 10)] == alpha2,
            data[start + 10] == 0,
            data[start + 11] == 0,
            number == 44 + count * 122
          else { return -einval }
          if isXZ {
            if index <= 2 {
              for ch in 0..<count {
                let expected = (index - 1) * 8 + ch + 1
                if Int(data[start + 44 + ch * 122]) != expected {
                  return -einval
                }
              }
            }
            if index > 1, data[(start + 12)..<(start + 44)] != table1Pad {
              return -einval
            }
          }
          if index == 1 {
            table1Pad = data.subdata(in: (start + 12)..<(start + 44))
          }
        } else {
          let lengths = [532, 144, 58, 265]
          let types: [UInt8] = [5, 1, 4, 2]
          let slot = index == 0 ? 0 : index - 9
          guard number == lengths[slot],
            data[start] == 0,
            data[start + 1] == 2,
            data[start + 7] == types[slot]
          else { return -einval }
          if index == 10 {
            guard data[(start + 8)..<(start + 10)] == alpha2,
              data[start + 10] == 0,
              data[start + 11] == 0
            else { return -einval }
          }
        }
        at += number
      }
      return at == size ? 0 : -einval
    }

    // MARK: Text Table Grammar Parsers

    private static func contentLines(_ text: String) throws -> [String] {
      if text.contains("\0") {
        throw SwiftMT7932PolicyError.schema("grammar")
      }
      var lines: [String] = []
      for raw in splitPythonLines(text) {
        let stripped = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if stripped.isEmpty || stripped.hasPrefix("#") {
          continue
        }
        lines.append(stripped)
      }
      if lines.isEmpty {
        throw SwiftMT7932PolicyError.schema("grammar")
      }
      return lines
    }

    private static func splitCSV(_ line: String) -> [String] {
      line.split(separator: ",", omittingEmptySubsequences: false).map {
        $0.trimmingCharacters(in: .whitespacesAndNewlines)
      }
    }

    private static func isIntegerField(_ field: String) -> Bool {
      if field == "Y" || field.isEmpty || field.hasPrefix("+") { return false }
      let body = field.hasPrefix("-") ? field.dropFirst() : field[...]
      return !body.isEmpty
        && body.utf8.allSatisfy { $0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9") }
    }

    private static func verifyPin(name: String, version: String, formatLine: String?) throws {
      let expectedFormat = pinnedFormat[name] ?? nil
      guard version == pinnedVersion[name], formatLine == expectedFormat else {
        throw SwiftMT7932PolicyError.schema("version")
      }
    }

    private static func parseSections(
      _ lines: [String],
      pinnedColumns: [String: [String]]?,
      allowY: Bool,
      filename: String
    ) throws -> [String: [OrderedSectionGroup]] {
      let version = lines[0]
      var cursor = 1
      var formatLine: String?
      if cursor < lines.count && lines[cursor].hasPrefix("<Ver:") {
        formatLine = lines[cursor]
        cursor += 1
      }
      try verifyPin(name: filename, version: version, formatLine: formatLine)

      var sections: [String: [OrderedSectionGroup]] = [:]
      var currentSectionName: String?
      var currentGroups: [OrderedSectionGroup] = []
      var seenGroupsInSection = Set<String>()
      var activeGroup: String?
      var activeColumns: [String]?
      var activeEntries: [(label: String, cells: [String])] = []

      while cursor < lines.count {
        let line = lines[cursor]
        cursor += 1
        if line.hasPrefix("[") && line.hasSuffix("]") {
          let inner = String(line.dropFirst().dropLast())
          if activeGroup != nil || inner.contains(",") || inner.isEmpty || sections[inner] != nil {
            throw SwiftMT7932PolicyError.schema("grammar")
          }
          if let prevName = currentSectionName {
            sections[prevName] = currentGroups
          }
          currentSectionName = inner
          currentGroups = []
          seenGroupsInSection = []
          sections[inner] = []
          continue
        }
        if line.hasPrefix("</") && line.hasSuffix(">") {
          let closer = String(line.dropFirst(2).dropLast())
          guard let group = activeGroup, closer == group, currentSectionName != nil else {
            throw SwiftMT7932PolicyError.schema("grammar")
          }
          currentGroups.append(OrderedSectionGroup(group: group, entries: activeEntries))
          activeGroup = nil
          activeColumns = nil
          activeEntries = []
          continue
        }
        if line.hasPrefix("<") && line.hasSuffix(">") && !line.hasPrefix("</") {
          guard currentSectionName != nil, activeGroup == nil else {
            throw SwiftMT7932PolicyError.schema("grammar")
          }
          let fields = splitCSV(String(line.dropFirst().dropLast()))
          guard !fields.isEmpty, !fields[0].isEmpty, !fields.contains(where: \.isEmpty) else {
            throw SwiftMT7932PolicyError.schema("grammar")
          }
          let group = fields[0]
          let cols = Array(fields.dropFirst())
          guard seenGroupsInSection.insert(group).inserted else {
            throw SwiftMT7932PolicyError.schema("grammar")
          }
          if let pinnedColumns {
            guard let expected = pinnedColumns[group], cols == expected else {
              throw SwiftMT7932PolicyError.schema("columns")
            }
          } else if cols.count != 1 {
            throw SwiftMT7932PolicyError.schema("columns")
          }
          activeGroup = group
          activeColumns = cols
          activeEntries = []
          continue
        }
        guard activeGroup != nil, let cols = activeColumns, currentSectionName != nil else {
          throw SwiftMT7932PolicyError.schema("grammar")
        }
        let fields = splitCSV(line)
        guard fields.count == 1 + cols.count, !fields[0].isEmpty, !fields.contains(where: \.isEmpty)
        else {
          throw SwiftMT7932PolicyError.schema("grammar")
        }
        for cell in fields.dropFirst() {
          if allowY && cell == "Y" { continue }
          if !isIntegerField(cell) {
            throw SwiftMT7932PolicyError.schema("grammar")
          }
        }
        activeEntries.append((label: fields[0], cells: Array(fields.dropFirst())))
      }

      if let lastName = currentSectionName {
        sections[lastName] = currentGroups
      }
      guard activeGroup == nil, !sections.isEmpty else {
        throw SwiftMT7932PolicyError.schema("grammar")
      }
      if let pinnedColumns {
        let expectedKeys = Set(pinnedColumns.keys)
        for groupsList in sections.values {
          if Set(groupsList.map(\.group)) != expectedKeys {
            throw SwiftMT7932PolicyError.schema("columns")
          }
        }
      } else {
        for groupsList in sections.values {
          if Set(groupsList.map(\.group)) != ["common_path_backoff"] {
            throw SwiftMT7932PolicyError.schema("columns")
          }
        }
      }
      return sections
    }

    public static func parsePowerCells(_ text: String) throws -> [String: [OrderedSectionGroup]] {
      try parseSections(
        try contentLines(text), pinnedColumns: powerColumns, allowY: true, filename: powerName)
    }

    public static func parseSARCells(_ text: String) throws -> [String: [OrderedSectionGroup]] {
      try parseSections(
        try contentLines(text), pinnedColumns: sarTextColumns, allowY: false, filename: sarName)
    }

    public static func parseCommonCells(_ text: String) throws -> [String: [OrderedSectionGroup]] {
      try parseSections(
        try contentLines(text), pinnedColumns: nil, allowY: false, filename: commonName)
    }

    public static func parseDBCells(
      _ text: String
    ) throws -> [(group: String, rows: [(label: String, fields: [String])])] {
      let lines = try contentLines(text)
      let version = lines[0]
      if lines.count > 1 && lines[1].hasPrefix("<Ver:") {
        throw SwiftMT7932PolicyError.schema("version")
      }
      try verifyPin(name: dbName, version: version, formatLine: nil)

      var groups: [(group: String, rows: [(label: String, fields: [String])])] = []
      var seenGroupNames = Set<String>()
      var currentName: String?
      var expectedCols = 0
      var currentRows: [(label: String, fields: [String])] = []

      for line in lines.dropFirst() {
        if line.hasPrefix("[") && line.hasSuffix("]") {
          throw SwiftMT7932PolicyError.schema("grammar")
        }
        if line.hasPrefix("</") && line.hasSuffix(">") {
          let closer = String(line.dropFirst(2).dropLast())
          guard let name = currentName, closer == name || closer == "end" else {
            throw SwiftMT7932PolicyError.schema("grammar")
          }
          groups.append((group: name, rows: currentRows))
          currentName = nil
          currentRows = []
          continue
        }
        if line.hasPrefix("<") && line.hasSuffix(">") {
          guard currentName == nil else { throw SwiftMT7932PolicyError.schema("grammar") }
          let fields = splitCSV(String(line.dropFirst().dropLast()))
          guard !fields.isEmpty,
            fields[0] == "2gCC" || fields[0] == "6gCC",
            !seenGroupNames.contains(fields[0]),
            !fields.contains(where: \.isEmpty)
          else {
            throw SwiftMT7932PolicyError.schema("grammar")
          }
          let expected = fields[0] == "2gCC" ? 76 : 116
          guard fields.count - 1 == expected else {
            throw SwiftMT7932PolicyError.schema("columns")
          }
          seenGroupNames.insert(fields[0])
          currentName = fields[0]
          expectedCols = expected
          currentRows = []
          continue
        }
        guard currentName != nil else { throw SwiftMT7932PolicyError.schema("grammar") }
        let fields = splitCSV(line)
        guard fields.count == expectedCols + 2,
          fields.last == "",
          !fields[0].isEmpty,
          !fields.dropLast().contains(where: \.isEmpty)
        else {
          throw SwiftMT7932PolicyError.schema("grammar")
        }
        currentRows.append((label: fields[0], fields: Array(fields[1..<(fields.count - 1)])))
      }

      guard currentName == nil, seenGroupNames == ["2gCC", "6gCC"] else {
        throw SwiftMT7932PolicyError.schema("grammar")
      }
      for (_, rows) in groups {
        let names = rows.map(\.label)
        if names.count != Set(names).count {
          throw SwiftMT7932PolicyError.schema("grammar")
        }
      }
      return groups
    }

    public static func parseSDB(_ text: String) throws -> [[String]] {
      let lines = try contentLines(text)
      let version = lines[0]
      if lines.count > 1 && lines[1].hasPrefix("<Ver:") {
        throw SwiftMT7932PolicyError.schema("version")
      }
      try verifyPin(name: sdbName, version: version, formatLine: nil)
      guard lines.count >= 2,
        lines[1].hasPrefix("<"), lines[1].hasSuffix(">"), !lines[1].hasPrefix("</")
      else {
        throw SwiftMT7932PolicyError.schema("grammar")
      }
      let header = splitCSV(String(lines[1].dropFirst().dropLast()))
      guard !header.isEmpty, header[0] == "sdb", Array(header.dropFirst()) == sdbColumns else {
        throw SwiftMT7932PolicyError.schema("columns")
      }

      var rows = [[String]](repeating: [String](repeating: "x", count: sdbColumns.count), count: 17)
      var closed = false
      for line in lines.dropFirst(2) {
        if closed || line.hasPrefix("[") || (line.hasPrefix("<") && !line.hasPrefix("</")) {
          throw SwiftMT7932PolicyError.schema("grammar")
        }
        if line.hasPrefix("</") && line.hasSuffix(">") {
          guard String(line.dropFirst(2).dropLast()) == "sdb" else {
            throw SwiftMT7932PolicyError.schema("grammar")
          }
          closed = true
          continue
        }
        let parts = splitCSV(line)
        guard parts.count == 1 + sdbColumns.count, !parts[0].isEmpty else {
          throw SwiftMT7932PolicyError.schema("grammar")
        }
        let label = parts[0]
        guard label.hasPrefix("subband") else {
          throw SwiftMT7932PolicyError.schema("grammar")
        }
        let digits = String(label.dropFirst(7))
        guard !digits.isEmpty,
          digits.utf8.allSatisfy({ $0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9") }),
          let index = Int(digits),
          (1...17).contains(index)
        else {
          throw SwiftMT7932PolicyError.schema("grammar")
        }
        for cell in parts.dropFirst() {
          if cell == "X" || cell == "x" { continue }
          if cell == "Y" || !isIntegerField(cell) {
            throw SwiftMT7932PolicyError.schema("grammar")
          }
        }
        rows[index - 1] = Array(parts.dropFirst())
      }
      guard closed else {
        throw SwiftMT7932PolicyError.schema("grammar")
      }
      return rows
    }

    // MARK: Join, Inventory Digest & Derive

    public static func joinStatus(
      country rawCountry: String,
      power: Set<String>,
      sar: Set<String>,
      common: Set<String>,
      dbRows: Set<String>
    ) -> String {
      let country = rawCountry == "00" ? "XZ" : rawCountry
      if templateSections.contains(country) { return "template" }
      if notLinuxCountry.contains(country) { return "not-a-linux-country" }
      if sarOnly.contains(country) { return "sar-only" }
      let bytes = Array(country.utf8)
      if bytes.count != 2
        || bytes.contains(where: { $0 < UInt8(ascii: "A") || $0 > UInt8(ascii: "Z") })
      {
        return "invalid"
      }
      var missing: [String] = []
      if !power.contains(country) { missing.append("power") }
      if !sar.contains(country) { missing.append("sar") }
      if !common.contains(country) { missing.append("common-path") }
      if !dbRows.contains(country) { missing.append("2gCC") }
      if !missing.isEmpty {
        return "missing " + missing.joined(separator: ",")
      }
      return "ready"
    }

    public static func inventoryDigest(_ policies: [String: Data]) -> String {
      let records = policies.keys.sorted().map { path -> String in
        let digest = SHA256.hash(data: policies[path]!).map { String(format: "%02x", $0) }.joined()
        return "\(path)\t\(digest)\n"
      }.joined()
      return SHA256.hash(data: Data(records.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    public static func verifyOutputs(
      _ policies: [String: Data],
      pins: [String: String],
      inventoryPin: String?
    ) throws {
      for (path, expected) in pins {
        guard let blob = policies[path] else {
          let base = (path as NSString).lastPathComponent
          throw SwiftMT7932PolicyError.policy("missing pinned policy \(base)")
        }
        let digest = SHA256.hash(data: blob).map { String(format: "%02x", $0) }.joined()
        if digest != expected {
          let base = (path as NSString).lastPathComponent
          throw SwiftMT7932PolicyError.policy(
            "\(base) is not the pinned policy (sha256 \(digest))"
          )
        }
      }
      if let inventoryPin, inventoryDigest(policies) != inventoryPin {
        throw SwiftMT7932PolicyError.policy(
          "complete policy inventory does not match the pinned output"
        )
      }
    }

    public static func readTables(
      from izubaDirectory: URL,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) throws -> [String: Data] {
      let dirFD: Int32
      do {
        dirFD = try SwiftBoundedFileReader.openConfinedDirectory(at: izubaDirectory)
      } catch {
        throw SwiftMT7932PolicyError.schema("cannot open IZUBA directory")
      }
      defer { close(dirFD) }
      return try readTables(dirFD: dirFD, directoryLabel: izubaDirectory.path, reader: reader)
    }

    static func readTables(
      dirFD: Int32,
      directoryLabel: String,
      reader: any SwiftFirmwareFileReading
    ) throws -> [String: Data] {
      var tables: [String: Data] = [:]
      for name in tableNames {
        do {
          tables[name] = try SwiftBoundedFileReader.readRegularFileAt(
            dirFD: dirFD,
            name: name,
            logicalPath: "\(directoryLabel)/\(name)",
            reader: reader
          )
        } catch {
          throw SwiftMT7932PolicyError.schema("missing \(name)")
        }
      }
      return tables
    }

    /// Exact port of `omarchy_mt7932_policy.derive`.
    public static func derive(
      tables: [String: Data],
      pins: [String: String]? = pinnedOutput,
      inputPins: [String: String]? = pinnedInput,
      inventoryPin: String? = pinnedInventory
    ) throws -> [String: Data] {
      if let inputPins {
        for name in tableNames {
          guard let blob = tables[name] else {
            throw SwiftMT7932PolicyError.schema("missing \(name)")
          }
          let digest = SHA256.hash(data: blob).map { String(format: "%02x", $0) }.joined()
          if digest != inputPins[name] {
            throw SwiftMT7932PolicyError.schema("\(name) is not the pinned input")
          }
        }
      }

      func asciiText(_ name: String) throws -> String {
        guard let blob = tables[name] else {
          throw SwiftMT7932PolicyError.schema("missing \(name)")
        }
        guard blob.allSatisfy({ $0 <= 0x7F }), let text = String(data: blob, encoding: .ascii)
        else {
          throw SwiftMT7932PolicyError.schema("grammar")
        }
        return text
      }

      let power = try parsePowerCells(asciiText(powerName))
      let sar = try parseSARCells(asciiText(sarName))
      let common = try parseCommonCells(asciiText(commonName))
      let db = try parseDBCells(asciiText(dbName))
      let sdb = try parseSDB(asciiText(sdbName))

      let db2G = db.first(where: { $0.group == "2gCC" })?.rows ?? []
      let dbRowNames = Set(db2G.map(\.label))
      let powerKeys = Set(power.keys)
      let sarKeys = Set(sar.keys)
      let commonKeys = Set(common.keys)

      let candidates = powerKeys.union(sarKeys).union(commonKeys).union(dbRowNames)
        .subtracting(["00"])
      let readyCountries = candidates.filter {
        joinStatus(
          country: $0, power: powerKeys, sar: sarKeys, common: commonKeys, dbRows: dbRowNames
        ) == "ready"
      }

      for (_, requiredCountry) in requiredBaselinePolicies {
        let status = joinStatus(
          country: requiredCountry,
          power: powerKeys,
          sar: sarKeys,
          common: commonKeys,
          dbRows: dbRowNames
        )
        if status != "ready" {
          throw SwiftMT7932PolicyError.policy("join \(requiredCountry) \(status)")
        }
      }

      let orderedCountries = readyCountries.sorted { lhs, rhs in
        let lhsNotXZ = lhs != "XZ"
        let rhsNotXZ = rhs != "XZ"
        if lhsNotXZ != rhsNotXZ {
          return !lhsNotXZ
        }
        return lhs < rhs
      }

      var policies: [String: Data] = [:]
      for country in orderedCountries {
        let name = country == "XZ" ? "world-XZ" : country
        let path = "mediatek/mt7932/policy/\(name).bin"

        var powerRecords: [(group: String, label: String, cells: [String])] = []
        for groupBlock in power[country] ?? [] {
          for entry in groupBlock.entries {
            powerRecords.append((groupBlock.group, entry.label, entry.cells))
          }
        }
        let (spec2G, spec5G) = try loadPowerRows(powerRecords)
        let sarEntries = sar[country]?.first(where: { $0.group == "tab" })?.entries ?? []
        let sarRows = try sarMatrix(sarEntries)
        let commonEntries =
          common[country]?.first(where: { $0.group == "common_path_backoff" })?.entries ?? []
        let backoffs = try commonMap(commonEntries)
        let dsa = try dsaFromSections(db, country: country)

        var blob = try buildCountryPolicy(
          alpha2: country,
          rows2G: spec2G,
          rows5G: spec5G,
          sar: sarRows,
          common: backoffs,
          sdb: sdb,
          dsa: dsa
        )
        if country != "XZ" {
          blob = try fiveRecordTable2(blob)
        }
        guard policyParse(blob, alpha2: Data(country.utf8)) == 0 else {
          throw SwiftMT7932PolicyError.policy("\(country) policy does not parse")
        }
        policies[path] = blob
      }

      if let pins {
        try verifyOutputs(policies, pins: pins, inventoryPin: inventoryPin)
      }
      return policies
    }
  }

  // MARK: - Python-Compatible Line Splitting

  /// Matches Python `str.splitlines()` on `\r\n`, `\n`, and `\r`.
  func splitPythonLines(_ text: String) -> [String] {
    var lines: [String] = []
    var current = ""
    let scalars = Array(text.unicodeScalars)
    var index = 0
    while index < scalars.count {
      let scalar = scalars[index]
      if scalar == "\r" {
        lines.append(current)
        current = ""
        if index + 1 < scalars.count && scalars[index + 1] == "\n" {
          index += 2
        } else {
          index += 1
        }
      } else if scalar == "\n" {
        lines.append(current)
        current = ""
        index += 1
      } else {
        current.unicodeScalars.append(scalar)
        index += 1
      }
    }
    if !current.isEmpty {
      lines.append(current)
    }
    return lines
  }
#endif
