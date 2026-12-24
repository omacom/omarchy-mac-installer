import CryptoKit
import Foundation

public struct PinnedInstallerRecord: Equatable, Sendable {
  public let deviceIdentifier: String
  public let operation: String
  public let asahiInstallerTag: String
  public let asahiInstallerRevision: String
  public let asahiInstallerDataRevision: String
  public let downstreamRevision: String
  public let engineVersion: String?
  public let engineDigest: String
  public let metadataDigest: String
  public let payloadDigest: String
  public let repairManifestDigest: String?
  public let evidenceRevision: String
  public let delivery: PinnedInstallerDelivery?
  public let minimumInstallerVersion: InstallerVersion?
  public let previewNote: String?

  public init(
    deviceIdentifier: String,
    operation: String = "install",
    asahiInstallerTag: String,
    asahiInstallerRevision: String,
    asahiInstallerDataRevision: String,
    downstreamRevision: String,
    engineVersion: String?,
    engineDigest: String,
    metadataDigest: String,
    payloadDigest: String,
    repairManifestDigest: String? = nil,
    evidenceRevision: String,
    delivery: PinnedInstallerDelivery?,
    minimumInstallerVersion: InstallerVersion? = nil,
    previewNote: String? = nil
  ) {
    self.deviceIdentifier = deviceIdentifier
    self.operation = operation
    self.asahiInstallerTag = asahiInstallerTag
    self.asahiInstallerRevision = asahiInstallerRevision
    self.asahiInstallerDataRevision = asahiInstallerDataRevision
    self.downstreamRevision = downstreamRevision
    self.engineVersion = engineVersion
    self.engineDigest = engineDigest
    self.metadataDigest = metadataDigest
    self.payloadDigest = payloadDigest
    self.repairManifestDigest = repairManifestDigest
    self.evidenceRevision = evidenceRevision
    self.delivery = delivery
    self.minimumInstallerVersion = minimumInstallerVersion
    self.previewNote = previewNote
  }
}

public struct PinnedInstallerDelivery: Equatable, Sendable {
  public let engine: PinnedInstallerArtifact
  public let metadata: PinnedInstallerArtifact
  public let payload: PinnedInstallerArtifact
  public let repairManifest: PinnedInstallerArtifact?

  public init(
    engine: PinnedInstallerArtifact,
    metadata: PinnedInstallerArtifact,
    payload: PinnedInstallerArtifact,
    repairManifest: PinnedInstallerArtifact? = nil
  ) {
    self.engine = engine
    self.metadata = metadata
    self.payload = payload
    self.repairManifest = repairManifest
  }
}

/// Which installer versions a catalog accepts, and where to get a current one.
///
/// The block is optional and additive: a catalog without it places no
/// constraint on the installer.
public struct InstallerCompatibility: Equatable, Sendable {
  public let minimumVersion: InstallerVersion
  public let latestVersion: InstallerVersion
  public let downloadURL: URL

  public init(
    minimumVersion: InstallerVersion,
    latestVersion: InstallerVersion,
    downloadURL: URL
  ) {
    self.minimumVersion = minimumVersion
    self.latestVersion = latestVersion
    self.downloadURL = downloadURL
  }

  public func accepts(_ version: InstallerVersion) -> Bool {
    version >= minimumVersion
  }
}

struct SupportCatalog: Equatable, Sendable {
  static let empty = SupportCatalog(sequence: 0, records: [:])

  let schemaVersion: Int
  let sequence: UInt64
  let installerCompatibility: InstallerCompatibility?
  /// The channel this catalog was signed for, or nil for one published before
  /// the field existed (or a sealed developer/offline catalog).
  let channel: String?
  let hardwareProfiles: HardwareProfilesCatalog?
  private let records: [String: PinnedInstallerRecord]

  init(
    schemaVersion: Int = 4,
    sequence: UInt64,
    records: [String: PinnedInstallerRecord],
    installerCompatibility: InstallerCompatibility? = nil,
    channel: String? = nil,
    hardwareProfiles: HardwareProfilesCatalog? = nil
  ) {
    self.schemaVersion = schemaVersion
    self.sequence = sequence
    self.records = records
    self.installerCompatibility = installerCompatibility
    self.channel = channel
    self.hardwareProfiles = hardwareProfiles
  }

  func record(for deviceIdentifier: String) -> PinnedInstallerRecord? {
    records[deviceIdentifier]
  }

  var deviceIdentifiers: [String] {
    records.keys.sorted()
  }
}

public enum SupportCatalogError: Error, Equatable, Sendable {
  case invalidPublicKey
  case invalidSignature
  case invalidPayload
  case unsupportedSchema(Int)
  case installerOutdated(
    current: InstallerVersion,
    minimum: InstallerVersion,
    downloadURL: URL
  )
  case installerVersionUnavailable(
    minimum: InstallerVersion,
    downloadURL: URL
  )
  case invalidSequence
  case duplicateDeviceIdentifier(String)
  case invalidField(String)
  case notYetValid
  case expired
  case channelMismatch(expected: String, found: String)
}

struct SignedSupportCatalogVerifier: Sendable {
  static let supportedSchemas = 1...5

  /// `expectedChannel` is the channel whose URL these bytes came from. The
  /// verifier never learns which channels exist: it only refuses a catalog
  /// whose own declared channel contradicts the one asked for (and requires
  /// `channel` on non-sealed Schema-5+ fetched catalogs).
  /// Authenticates a signed catalog's Ed25519 signature and frozen
  /// `CompatibilityPreamble` channel binding WITHOUT decoding the full manifest
  /// or rejecting future `schemaVersion`s — allowing callers to select the
  /// right rollback store while letting full validation surface typed
  /// `installerOutdated` errors for future schemas or breaking manifests.
  func authenticatePreambleChannel(
    payload: Data,
    signature: Data,
    publicKey: Data,
    expectedChannel: String?,
    isSealedCatalog: Bool = false
  ) throws -> String? {
    let trustRoot: Curve25519.Signing.PublicKey
    do {
      trustRoot = try Curve25519.Signing.PublicKey(rawRepresentation: publicKey)
    } catch {
      throw SupportCatalogError.invalidPublicKey
    }
    guard trustRoot.isValidSignature(signature, for: payload) else {
      throw SupportCatalogError.invalidSignature
    }
    let preamble = try decodeAuthenticatedPreamble(
      payload: payload,
      expectedChannel: expectedChannel,
      isSealedCatalog: isSealedCatalog
    )
    return preamble.channel
  }

  private func decodeAuthenticatedPreamble(
    payload: Data,
    expectedChannel: String?,
    isSealedCatalog: Bool
  ) throws -> CompatibilityPreamble {
    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .iso8601
    let preamble: CompatibilityPreamble
    do {
      preamble = try decoder.decode(CompatibilityPreamble.self, from: payload)
    } catch {
      throw SupportCatalogError.invalidPayload
    }
    if let declared = preamble.channel {
      guard isChannelName(declared) else {
        throw SupportCatalogError.invalidField("channel")
      }
      if let expectedChannel, declared != expectedChannel {
        throw SupportCatalogError.channelMismatch(
          expected: expectedChannel,
          found: declared
        )
      }
    } else if preamble.schemaVersion >= 5, expectedChannel != nil, !isSealedCatalog {
      throw SupportCatalogError.invalidField("channel")
    }
    return preamble
  }

  func verify(
    payload: Data,
    signature: Data,
    publicKey: Data,
    now: Date,
    expectedChannel: String?,
    isSealedCatalog: Bool = false,
    currentInstallerVersion: InstallerVersion? = nil,
    installerVersionPolicy: InstallerVersionPolicy = .skipWhenUnknown
  ) throws -> SupportCatalog {
    let trustRoot: Curve25519.Signing.PublicKey

    do {
      trustRoot = try Curve25519.Signing.PublicKey(rawRepresentation: publicKey)
    } catch {
      throw SupportCatalogError.invalidPublicKey
    }

    guard trustRoot.isValidSignature(signature, for: payload) else {
      throw SupportCatalogError.invalidSignature
    }

    let preamble = try decodeAuthenticatedPreamble(
      payload: payload,
      expectedChannel: expectedChannel,
      isSealedCatalog: isSealedCatalog
    )

    guard preamble.schemaVersion >= Self.supportedSchemas.lowerBound else {
      throw SupportCatalogError.unsupportedSchema(preamble.schemaVersion)
    }
    if preamble.schemaVersion > Self.supportedSchemas.upperBound {
      if let compatibility = try? installerCompatibility(from: preamble.installer) {
        try enforcePreambleCompatibility(
          compatibility,
          currentInstallerVersion: currentInstallerVersion,
          policy: installerVersionPolicy
        )
      }
      throw SupportCatalogError.unsupportedSchema(preamble.schemaVersion)
    }

    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .iso8601
    let manifest: Manifest
    do {
      manifest = try decoder.decode(Manifest.self, from: payload)
    } catch let error as SupportCatalogError {
      throw error
    } catch {
      if let compatibility = try? installerCompatibility(from: preamble.installer) {
        try enforcePreambleCompatibility(
          compatibility,
          currentInstallerVersion: currentInstallerVersion,
          policy: installerVersionPolicy
        )
      }
      throw SupportCatalogError.invalidPayload
    }

    guard Self.supportedSchemas.contains(manifest.schemaVersion) else {
      throw SupportCatalogError.unsupportedSchema(manifest.schemaVersion)
    }
    guard manifest.sequence > 0 else {
      throw SupportCatalogError.invalidSequence
    }
    if let expiresAt = manifest.expiresAt {
      guard manifest.issuedAt < expiresAt else {
        throw SupportCatalogError.invalidField("expiresAt")
      }
      guard manifest.issuedAt <= now else {
        throw SupportCatalogError.notYetValid
      }
      guard now < expiresAt else {
        throw SupportCatalogError.expired
      }
    } else {
      // Schema 4+ catalogs never expire, so a Mac whose clock is behind — one
      // that has not reached a time server yet — must still install. The
      // monotonic sequence is the guard that matters.
      guard manifest.schemaVersion >= 4 else {
        throw SupportCatalogError.invalidField("expiresAt")
      }
    }
    let compatibility = try installerCompatibility(from: manifest.installer)
    let hardwareProfiles: HardwareProfilesCatalog?
    if manifest.schemaVersion >= 5, let profilesRecord = manifest.hardwareProfiles {
      hardwareProfiles = try validateHardwareProfiles(profilesRecord)
    } else {
      hardwareProfiles = nil
    }

    var seenDeviceIdentifiers = Set<String>()
    var records = [String: PinnedInstallerRecord]()

    for (index, model) in manifest.models.enumerated() {
      if let forbidden = model.forbiddenPrivilegeKeys.first {
        throw SupportCatalogError.invalidField("models[\(index)].\(forbidden)")
      }
      guard seenDeviceIdentifiers.insert(model.deviceIdentifier).inserted else {
        throw SupportCatalogError.duplicateDeviceIdentifier(model.deviceIdentifier)
      }
      guard isDeviceIdentifier(model.deviceIdentifier) else {
        throw SupportCatalogError.invalidField("models[\(index)].deviceIdentifier")
      }
      guard isSemanticVersionTag(model.asahiInstallerTag) else {
        throw SupportCatalogError.invalidField("models[\(index)].asahiInstallerTag")
      }
      guard SHA256Digest(rawValue: model.engineDigest) != nil else {
        throw SupportCatalogError.invalidField("models[\(index)].engineDigest")
      }
      guard SHA256Digest(rawValue: model.metadataDigest) != nil else {
        throw SupportCatalogError.invalidField("models[\(index)].metadataDigest")
      }
      guard SHA256Digest(rawValue: model.payloadDigest) != nil else {
        throw SupportCatalogError.invalidField("models[\(index)].payloadDigest")
      }
      let operation: String
      let repairManifestDigest: String?
      if manifest.schemaVersion == 3 {
        guard model.operation == "repair-installed-system" else {
          throw SupportCatalogError.invalidField(
            "models[\(index)].operation"
          )
        }
        guard let digest = model.repairManifestDigest,
          SHA256Digest(rawValue: digest) != nil
        else {
          throw SupportCatalogError.invalidField(
            "models[\(index)].repairManifestDigest"
          )
        }
        operation = "repair-installed-system"
        repairManifestDigest = digest
      } else {
        operation = "install"
        repairManifestDigest = nil
      }
      guard isGitRevision(model.asahiInstallerRevision) else {
        throw SupportCatalogError.invalidField(
          "models[\(index)].asahiInstallerRevision"
        )
      }
      guard isGitRevision(model.asahiInstallerDataRevision) else {
        throw SupportCatalogError.invalidField(
          "models[\(index)].asahiInstallerDataRevision"
        )
      }
      guard isGitRevision(model.downstreamRevision) else {
        throw SupportCatalogError.invalidField(
          "models[\(index)].downstreamRevision"
        )
      }
      guard isEvidenceRevision(model.evidenceRevision) else {
        throw SupportCatalogError.invalidField(
          "models[\(index)].evidenceRevision"
        )
      }

      let engineVersion: String?
      if manifest.schemaVersion >= 2 {
        guard let candidate = model.engineVersion,
          isEngineVersion(candidate)
        else {
          throw SupportCatalogError.invalidField(
            "models[\(index)].engineVersion"
          )
        }
        engineVersion = candidate
      } else {
        engineVersion = nil
      }

      let minimumInstallerVersion: InstallerVersion?
      if manifest.schemaVersion >= 5, let rawMinimum = model.minimumInstallerVersion {
        guard let parsed = InstallerVersion(rawMinimum) else {
          throw SupportCatalogError.invalidField(
            "models[\(index)].minimumInstallerVersion"
          )
        }
        guard let compatibility else {
          throw SupportCatalogError.invalidField("installer")
        }
        guard parsed <= compatibility.latestVersion else {
          throw SupportCatalogError.invalidField(
            "models[\(index)].minimumInstallerVersion"
          )
        }
        minimumInstallerVersion = parsed
      } else {
        minimumInstallerVersion = nil
      }

      let previewNote: String?
      if let rawNote = model.previewNote {
        guard isPreviewNote(rawNote) else {
          throw SupportCatalogError.invalidField("models[\(index)].previewNote")
        }
        previewNote = rawNote
      } else {
        previewNote = nil
      }

      guard model.status == .enabled else {
        continue
      }

      let delivery = try installerDelivery(
        for: model,
        schemaVersion: manifest.schemaVersion,
        modelIndex: index
      )

      records[model.deviceIdentifier] = PinnedInstallerRecord(
        deviceIdentifier: model.deviceIdentifier,
        operation: operation,
        asahiInstallerTag: model.asahiInstallerTag,
        asahiInstallerRevision: model.asahiInstallerRevision,
        asahiInstallerDataRevision: model.asahiInstallerDataRevision,
        downstreamRevision: model.downstreamRevision,
        engineVersion: engineVersion,
        engineDigest: model.engineDigest,
        metadataDigest: model.metadataDigest,
        payloadDigest: model.payloadDigest,
        repairManifestDigest: repairManifestDigest,
        evidenceRevision: model.evidenceRevision,
        delivery: delivery,
        minimumInstallerVersion: minimumInstallerVersion,
        previewNote: previewNote
      )
    }

    return SupportCatalog(
      schemaVersion: manifest.schemaVersion,
      sequence: manifest.sequence,
      records: records,
      installerCompatibility: compatibility,
      channel: manifest.channel,
      hardwareProfiles: hardwareProfiles
    )
  }

  private func enforcePreambleCompatibility(
    _ compatibility: InstallerCompatibility,
    currentInstallerVersion: InstallerVersion?,
    policy: InstallerVersionPolicy
  ) throws {
    if let current = currentInstallerVersion {
      if !compatibility.accepts(current) {
        throw SupportCatalogError.installerOutdated(
          current: current,
          minimum: compatibility.minimumVersion,
          downloadURL: compatibility.downloadURL
        )
      }
    } else if policy == .failClosed {
      throw SupportCatalogError.installerVersionUnavailable(
        minimum: compatibility.minimumVersion,
        downloadURL: compatibility.downloadURL
      )
    }
  }

  /// A channel name is lowercase ASCII letters, which is all three of ours.
  /// The set itself lives in `ReleaseChannel`, which this file cannot see.
  private func isChannelName(_ value: String) -> Bool {
    !value.isEmpty
      && value.count <= 32
      && value.utf8.allSatisfy { byte in byte >= 97 && byte <= 122 }
  }

  private func installerCompatibility(
    from record: InstallerCompatibilityRecord?
  ) throws -> InstallerCompatibility? {
    guard let record else {
      return nil
    }
    guard let minimum = InstallerVersion(record.minimumVersion) else {
      throw SupportCatalogError.invalidField("installer.minimumVersion")
    }
    guard let latest = InstallerVersion(record.latestVersion) else {
      throw SupportCatalogError.invalidField("installer.latestVersion")
    }
    guard minimum <= latest else {
      throw SupportCatalogError.invalidField("installer.minimumVersion")
    }
    guard let url = URL(string: record.downloadURL),
      url.scheme == "https",
      url.host?.isEmpty == false,
      url.user == nil,
      url.password == nil,
      url.fragment == nil
    else {
      throw SupportCatalogError.invalidField("installer.downloadURL")
    }
    return InstallerCompatibility(
      minimumVersion: minimum,
      latestVersion: latest,
      downloadURL: url
    )
  }

  private func installerDelivery(
    for model: ModelRecord,
    schemaVersion: Int,
    modelIndex: Int
  ) throws -> PinnedInstallerDelivery? {
    guard schemaVersion >= 2 else {
      return nil
    }
    guard let engine = model.engineArtifact,
      let metadata = model.metadataArtifact,
      let payload = model.payloadArtifact
    else {
      throw SupportCatalogError.invalidField(
        "models[\(modelIndex)].artifacts"
      )
    }

    do {
      let repairManifest: PinnedInstallerArtifact?
      if schemaVersion == 3 {
        guard let artifact = model.repairManifestArtifact,
          let digest = model.repairManifestDigest
        else {
          throw SupportCatalogError.invalidField(
            "models[\(modelIndex)].artifacts"
          )
        }
        repairManifest = try artifact.descriptor(
          role: "repair-manifest",
          digest: digest,
          field: "models[\(modelIndex)].repairManifestArtifact"
        )
      } else {
        repairManifest = nil
      }
      return PinnedInstallerDelivery(
        engine: try engine.descriptor(
          role: "engine",
          digest: model.engineDigest,
          field: "models[\(modelIndex)].engineArtifact"
        ),
        metadata: try metadata.descriptor(
          role: "metadata",
          digest: model.metadataDigest,
          field: "models[\(modelIndex)].metadataArtifact"
        ),
        payload: try payload.descriptor(
          role: "payload",
          digest: model.payloadDigest,
          field: "models[\(modelIndex)].payloadArtifact",
          allowsParts: true
        ),
        repairManifest: repairManifest
      )
    } catch let error as SupportCatalogError {
      throw error
    } catch {
      throw SupportCatalogError.invalidField(
        "models[\(modelIndex)].artifacts"
      )
    }
  }

  private func isGitRevision(_ value: String) -> Bool {
    isLowercaseHex(value, count: 40)
  }

  private func isDeviceIdentifier(_ value: String) -> Bool {
    guard value.hasPrefix("apple,") else {
      return false
    }

    let product = value.dropFirst(6)
    return !product.isEmpty
      && product.utf8.allSatisfy { byte in
        (byte >= 48 && byte <= 57) || (byte >= 97 && byte <= 122)
      }
  }

  private func isSemanticVersionTag(_ value: String) -> Bool {
    guard value.hasPrefix("v") else {
      return false
    }

    let components = value.dropFirst().split(
      separator: ".",
      omittingEmptySubsequences: false
    )
    return components.count == 3
      && components.allSatisfy { component in
        !component.isEmpty && component.allSatisfy(\.isNumber)
      }
  }

  private func isEvidenceRevision(_ value: String) -> Bool {
    (1...128).contains(value.utf8.count)
      && value.utf8.allSatisfy { byte in
        (byte >= 48 && byte <= 57)
          || (byte >= 97 && byte <= 122)
          || byte == 45
          || byte == 46
      }
  }

  private func isEngineVersion(_ value: String) -> Bool {
    value.hasPrefix("v")
      && (2...128).contains(value.utf8.count)
      && value.utf8.allSatisfy { byte in
        (byte >= 48 && byte <= 57)
          || (byte >= 65 && byte <= 90)
          || (byte >= 97 && byte <= 122)
          || byte == 43
          || byte == 45
          || byte == 46
          || byte == 95
      }
  }

  private func isPreviewNote(_ value: String) -> Bool {
    guard !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
      (1...2048).contains(value.utf8.count)
    else {
      return false
    }
    return value.utf8.allSatisfy { byte in
      (byte >= 0x20 && byte != 0x7F) || byte == 0x09 || byte == 0x0A
    }
  }

  private func validateHardwareProfiles(
    _ record: HardwareProfilesCatalogRecord
  ) throws -> HardwareProfilesCatalog {
    var chips = [String: ChipHardwareProfile]()
    for (chipID, chipRecord) in record.chips {
      guard HardwareProfileValidation.isChipIdentifier(chipID) else {
        throw SupportCatalogError.invalidField("hardwareProfiles.chips.\(chipID)")
      }
      guard HardwareProfileValidation.isDottedNumericVersion(chipRecord.minMacOSVersion) else {
        throw SupportCatalogError.invalidField(
          "hardwareProfiles.chips.\(chipID).minMacOSVersion"
        )
      }
      chips[chipID] = ChipHardwareProfile(
        chipIdentifier: chipID,
        minMacOSVersion: chipRecord.minMacOSVersion
      )
    }

    var boards = [String: BoardHardwareProfile]()
    for (deviceID, boardRecord) in record.boards {
      guard isDeviceIdentifier(deviceID) else {
        throw SupportCatalogError.invalidField("hardwareProfiles.boards.\(deviceID)")
      }
      guard HardwareProfileValidation.isDisplayName(boardRecord.displayName) else {
        throw SupportCatalogError.invalidField(
          "hardwareProfiles.boards.\(deviceID).displayName"
        )
      }
      if let chipID = boardRecord.chipIdentifier {
        guard HardwareProfileValidation.isChipIdentifier(chipID) else {
          throw SupportCatalogError.invalidField(
            "hardwareProfiles.boards.\(deviceID).chipIdentifier"
          )
        }
      }
      guard HardwareProfileValidation.isDottedNumericVersion(boardRecord.minMacOSVersion) else {
        throw SupportCatalogError.invalidField(
          "hardwareProfiles.boards.\(deviceID).minMacOSVersion"
        )
      }
      var seenDaemons = Set<String>()
      for (daemonIndex, daemon) in boardRecord.cameraDaemons.enumerated() {
        guard CompiledHardwareCapabilityCeiling.isAllowedCameraDaemon(daemon),
          seenDaemons.insert(daemon).inserted
        else {
          throw SupportCatalogError.invalidField(
            "hardwareProfiles.boards.\(deviceID).cameraDaemons[\(daemonIndex)]"
          )
        }
      }
      var setfiles = [ISPSetfileDescriptor]()
      for (setfileIndex, setfile) in boardRecord.ispSetfiles.enumerated() {
        guard setfile.sensorID > 0 else {
          throw SupportCatalogError.invalidField(
            "hardwareProfiles.boards.\(deviceID).ispSetfiles[\(setfileIndex)].sensorID"
          )
        }
        guard HardwareProfileValidation.isISPFileNameTag(setfile.fileNameTag) else {
          throw SupportCatalogError.invalidField(
            "hardwareProfiles.boards.\(deviceID).ispSetfiles[\(setfileIndex)].fileNameTag"
          )
        }
        guard setfile.sizeBytes > 0,
          setfile.sizeBytes <= CompiledHardwareCapabilityCeiling.maxISPSetfileSizeBytes
        else {
          throw SupportCatalogError.invalidField(
            "hardwareProfiles.boards.\(deviceID).ispSetfiles[\(setfileIndex)].sizeBytes"
          )
        }
        setfiles.append(
          ISPSetfileDescriptor(
            sensorID: setfile.sensorID,
            configVersion: setfile.configVersion,
            fileNameTag: setfile.fileNameTag,
            sizeBytes: setfile.sizeBytes
          )
        )
      }
      boards[deviceID] = BoardHardwareProfile(
        deviceIdentifier: deviceID,
        displayName: boardRecord.displayName,
        chipIdentifier: boardRecord.chipIdentifier,
        minMacOSVersion: boardRecord.minMacOSVersion,
        cameraDaemons: boardRecord.cameraDaemons,
        ispSetfiles: setfiles
      )
    }

    var ipsws = [IPSWDescriptor]()
    for (index, ipsw) in record.ipsws.enumerated() {
      guard HardwareProfileValidation.isDottedNumericVersion(ipsw.version) else {
        throw SupportCatalogError.invalidField("hardwareProfiles.ipsws[\(index)].version")
      }
      guard HardwareProfileValidation.isDottedNumericVersion(ipsw.minMacOSVersion) else {
        throw SupportCatalogError.invalidField(
          "hardwareProfiles.ipsws[\(index)].minMacOSVersion"
        )
      }
      guard HardwareProfileValidation.isIBootVersion(ipsw.minIBootVersion) else {
        throw SupportCatalogError.invalidField(
          "hardwareProfiles.ipsws[\(index)].minIBootVersion"
        )
      }
      guard HardwareProfileValidation.isSFRVersion(ipsw.minSFRVersion) else {
        throw SupportCatalogError.invalidField("hardwareProfiles.ipsws[\(index)].minSFRVersion")
      }
      if let devices = ipsw.deviceIdentifiers {
        var seenDevices = Set<String>()
        for device in devices {
          guard isDeviceIdentifier(device), seenDevices.insert(device).inserted else {
            throw SupportCatalogError.invalidField(
              "hardwareProfiles.ipsws[\(index)].deviceIdentifiers"
            )
          }
        }
      }
      guard let url = URL(string: ipsw.url),
        CompiledHardwareCapabilityCeiling.isAllowedIPSWURL(url)
      else {
        throw SupportCatalogError.invalidField("hardwareProfiles.ipsws[\(index)].url")
      }
      if let pin = ipsw.pin, !pin.isValid(for: url) {
        throw SupportCatalogError.invalidField("hardwareProfiles.ipsws[\(index)].pin")
      }
      ipsws.append(
        IPSWDescriptor(
          version: ipsw.version,
          minMacOSVersion: ipsw.minMacOSVersion,
          minIBootVersion: ipsw.minIBootVersion,
          minSFRVersion: ipsw.minSFRVersion,
          expertOnly: ipsw.expertOnly,
          deviceIdentifiers: ipsw.deviceIdentifiers,
          url: url,
          pin: ipsw.pin
        )
      )
    }

    return HardwareProfilesCatalog(chips: chips, boards: boards, ipsws: ipsws)
  }

  private func isLowercaseHex(_ value: String, count: Int) -> Bool {
    value.count == count
      && value.allSatisfy { character in
        character.isNumber || ("a"..."f").contains(character)
      }
  }
}

/// Permanently frozen compatibility preamble decoded before the full `Manifest`.
private struct CompatibilityPreamble: Decodable {
  let schemaVersion: Int
  let channel: String?
  let installer: InstallerCompatibilityRecord?
}

private struct Manifest: Decodable {
  let schemaVersion: Int
  let channel: String?
  let sequence: UInt64
  let issuedAt: Date
  let expiresAt: Date?
  let installer: InstallerCompatibilityRecord?
  let hardwareProfiles: HardwareProfilesCatalogRecord?
  let models: [ModelRecord]

  private enum CodingKeys: String, CodingKey {
    case schemaVersion
    case channel
    case sequence
    case issuedAt
    case expiresAt
    case installer
    case hardwareProfiles
    case models
  }

  init(from decoder: Decoder) throws {
    let dynamicContainer = try decoder.container(keyedBy: AnyCodingKey.self)
    try HardwareProfileValidation.rejectForbiddenKeys(
      in: dynamicContainer.allKeys,
      fieldPrefix: "manifest"
    )
    let container = try decoder.container(keyedBy: CodingKeys.self)
    schemaVersion = try container.decode(Int.self, forKey: .schemaVersion)
    channel = try container.decodeIfPresent(String.self, forKey: .channel)
    sequence = try container.decode(UInt64.self, forKey: .sequence)
    issuedAt = try container.decode(Date.self, forKey: .issuedAt)
    expiresAt = try container.decodeIfPresent(Date.self, forKey: .expiresAt)
    installer = try container.decodeIfPresent(
      InstallerCompatibilityRecord.self,
      forKey: .installer
    )
    if schemaVersion >= 5 {
      hardwareProfiles = try container.decodeIfPresent(
        HardwareProfilesCatalogRecord.self,
        forKey: .hardwareProfiles
      )
    } else {
      hardwareProfiles = nil
    }
    models = try container.decode([ModelRecord].self, forKey: .models)
  }
}

private struct InstallerCompatibilityRecord: Decodable {
  let minimumVersion: String
  let latestVersion: String
  let downloadURL: String
}

private struct ModelRecord: Decodable {
  let deviceIdentifier: String
  let status: ModelStatus
  let operation: String?
  let asahiInstallerTag: String
  let asahiInstallerRevision: String
  let asahiInstallerDataRevision: String
  let downstreamRevision: String
  let engineVersion: String?
  let engineDigest: String
  let metadataDigest: String
  let payloadDigest: String
  let repairManifestDigest: String?
  let evidenceRevision: String
  let engineArtifact: ModelArtifactRecord?
  let metadataArtifact: ModelArtifactRecord?
  let payloadArtifact: ModelArtifactRecord?
  let repairManifestArtifact: ModelArtifactRecord?
  let minimumInstallerVersion: String?
  let previewNote: String?
  let forbiddenPrivilegeKeys: [String]

  private enum CodingKeys: String, CodingKey {
    case deviceIdentifier
    case status
    case operation
    case asahiInstallerTag
    case asahiInstallerRevision
    case asahiInstallerDataRevision
    case downstreamRevision
    case engineVersion
    case engineDigest
    case metadataDigest
    case payloadDigest
    case repairManifestDigest
    case evidenceRevision
    case engineArtifact
    case metadataArtifact
    case payloadArtifact
    case repairManifestArtifact
    case minimumInstallerVersion
    case previewNote
  }

  init(from decoder: Decoder) throws {
    let dynamicContainer = try decoder.container(keyedBy: AnyCodingKey.self)
    forbiddenPrivilegeKeys = dynamicContainer.allKeys
      .map(\.stringValue)
      .filter { CompiledHardwareCapabilityCeiling.forbiddenPrivilegeKeys.contains($0) }
      .sorted()

    let container = try decoder.container(keyedBy: CodingKeys.self)
    deviceIdentifier = try container.decode(String.self, forKey: .deviceIdentifier)
    status = try container.decode(ModelStatus.self, forKey: .status)
    operation = try container.decodeIfPresent(String.self, forKey: .operation)
    asahiInstallerTag = try container.decode(String.self, forKey: .asahiInstallerTag)
    asahiInstallerRevision = try container.decode(String.self, forKey: .asahiInstallerRevision)
    asahiInstallerDataRevision = try container.decode(
      String.self,
      forKey: .asahiInstallerDataRevision
    )
    downstreamRevision = try container.decode(String.self, forKey: .downstreamRevision)
    engineVersion = try container.decodeIfPresent(String.self, forKey: .engineVersion)
    engineDigest = try container.decode(String.self, forKey: .engineDigest)
    metadataDigest = try container.decode(String.self, forKey: .metadataDigest)
    payloadDigest = try container.decode(String.self, forKey: .payloadDigest)
    repairManifestDigest = try container.decodeIfPresent(
      String.self,
      forKey: .repairManifestDigest
    )
    evidenceRevision = try container.decode(String.self, forKey: .evidenceRevision)
    engineArtifact = try container.decodeIfPresent(
      ModelArtifactRecord.self,
      forKey: .engineArtifact
    )
    metadataArtifact = try container.decodeIfPresent(
      ModelArtifactRecord.self,
      forKey: .metadataArtifact
    )
    payloadArtifact = try container.decodeIfPresent(
      ModelArtifactRecord.self,
      forKey: .payloadArtifact
    )
    repairManifestArtifact = try container.decodeIfPresent(
      ModelArtifactRecord.self,
      forKey: .repairManifestArtifact
    )
    minimumInstallerVersion = try container.decodeIfPresent(
      String.self,
      forKey: .minimumInstallerVersion
    )
    previewNote = try container.decodeIfPresent(String.self, forKey: .previewNote)
  }
}

private struct HardwareProfilesCatalogRecord: Decodable {
  let chips: [String: ChipHardwareProfileRecord]
  let boards: [String: BoardHardwareProfileRecord]
  let ipsws: [IPSWDescriptorRecord]

  private enum CodingKeys: String, CodingKey {
    case chips
    case boards
    case ipsws
  }

  init(from decoder: Decoder) throws {
    let dynamicContainer = try decoder.container(keyedBy: AnyCodingKey.self)
    try HardwareProfileValidation.rejectForbiddenKeys(
      in: dynamicContainer.allKeys,
      fieldPrefix: "hardwareProfiles"
    )
    let container = try decoder.container(keyedBy: CodingKeys.self)
    chips =
      try container.decodeIfPresent([String: ChipHardwareProfileRecord].self, forKey: .chips)
      ?? [:]
    boards =
      try container.decodeIfPresent([String: BoardHardwareProfileRecord].self, forKey: .boards)
      ?? [:]
    ipsws =
      try container.decodeIfPresent([IPSWDescriptorRecord].self, forKey: .ipsws) ?? []
  }
}

private struct ChipHardwareProfileRecord: Decodable {
  let minMacOSVersion: String

  private enum CodingKeys: String, CodingKey {
    case minMacOSVersion
  }

  init(from decoder: Decoder) throws {
    let dynamicContainer = try decoder.container(keyedBy: AnyCodingKey.self)
    try HardwareProfileValidation.rejectForbiddenKeys(
      in: dynamicContainer.allKeys,
      fieldPrefix: "hardwareProfiles.chips"
    )
    let container = try decoder.container(keyedBy: CodingKeys.self)
    minMacOSVersion = try container.decode(String.self, forKey: .minMacOSVersion)
  }
}

private struct BoardHardwareProfileRecord: Decodable {
  let displayName: String
  let chipIdentifier: String?
  let minMacOSVersion: String
  let cameraDaemons: [String]
  let ispSetfiles: [ISPSetfileDescriptorRecord]

  private enum CodingKeys: String, CodingKey {
    case displayName
    case chipIdentifier
    case minMacOSVersion
    case cameraDaemons
    case ispSetfiles
  }

  init(from decoder: Decoder) throws {
    let dynamicContainer = try decoder.container(keyedBy: AnyCodingKey.self)
    try HardwareProfileValidation.rejectForbiddenKeys(
      in: dynamicContainer.allKeys,
      fieldPrefix: "hardwareProfiles.boards"
    )
    let container = try decoder.container(keyedBy: CodingKeys.self)
    displayName = try container.decode(String.self, forKey: .displayName)
    chipIdentifier = try container.decodeIfPresent(String.self, forKey: .chipIdentifier)
    minMacOSVersion = try container.decode(String.self, forKey: .minMacOSVersion)
    cameraDaemons = try container.decodeIfPresent([String].self, forKey: .cameraDaemons) ?? []
    ispSetfiles =
      try container.decodeIfPresent([ISPSetfileDescriptorRecord].self, forKey: .ispSetfiles)
      ?? []
  }
}

private struct ISPSetfileDescriptorRecord: Decodable {
  let sensorID: UInt32
  let configVersion: UInt32
  let fileNameTag: String
  let sizeBytes: UInt32

  private enum CodingKeys: String, CodingKey {
    case sensorID
    case configVersion
    case fileNameTag
    case sizeBytes
  }

  init(from decoder: Decoder) throws {
    let dynamicContainer = try decoder.container(keyedBy: AnyCodingKey.self)
    try HardwareProfileValidation.rejectForbiddenKeys(
      in: dynamicContainer.allKeys,
      fieldPrefix: "hardwareProfiles.boards.ispSetfiles"
    )
    let container = try decoder.container(keyedBy: CodingKeys.self)
    sensorID = try container.decode(UInt32.self, forKey: .sensorID)
    configVersion = try container.decode(UInt32.self, forKey: .configVersion)
    fileNameTag = try container.decode(String.self, forKey: .fileNameTag)
    sizeBytes = try container.decode(UInt32.self, forKey: .sizeBytes)
  }
}

private struct IPSWDescriptorRecord: Decodable {
  let version: String
  let minMacOSVersion: String
  let minIBootVersion: String
  let minSFRVersion: String
  let expertOnly: Bool
  let deviceIdentifiers: [String]?
  let url: String
  let pin: FirmwarePin?

  private enum CodingKeys: String, CodingKey {
    case version
    case minMacOSVersion
    case minIBootVersion
    case minSFRVersion
    case expertOnly
    case deviceIdentifiers
    case url
    case pin
  }

  init(from decoder: Decoder) throws {
    let dynamicContainer = try decoder.container(keyedBy: AnyCodingKey.self)
    try HardwareProfileValidation.rejectForbiddenKeys(
      in: dynamicContainer.allKeys,
      fieldPrefix: "hardwareProfiles.ipsws"
    )
    let container = try decoder.container(keyedBy: CodingKeys.self)
    version = try container.decode(String.self, forKey: .version)
    minMacOSVersion = try container.decode(String.self, forKey: .minMacOSVersion)
    minIBootVersion = try container.decode(String.self, forKey: .minIBootVersion)
    minSFRVersion = try container.decode(String.self, forKey: .minSFRVersion)
    expertOnly = try container.decodeIfPresent(Bool.self, forKey: .expertOnly) ?? false
    deviceIdentifiers = try container.decodeIfPresent([String].self, forKey: .deviceIdentifiers)
    url = try container.decode(String.self, forKey: .url)
    pin = try container.decodeIfPresent(FirmwarePin.self, forKey: .pin)
  }
}

private struct ModelArtifactRecord: Decodable {
  let sourceURL: URL
  let fileName: String
  let sizeBytes: UInt64
  let parts: [ModelArtifactPartRecord]?

  func descriptor(
    role: String,
    digest: String,
    field: String,
    allowsParts: Bool = false
  ) throws -> PinnedInstallerArtifact {
    var pinnedParts = [PinnedArtifactPart]()
    if let parts {
      guard allowsParts else {
        throw SupportCatalogError.invalidField("\(field).parts")
      }
      guard (2...PinnedInstallerArtifact.maximumPartCount).contains(parts.count)
      else {
        throw SupportCatalogError.invalidField("\(field).parts")
      }
      pinnedParts = try parts.map { part in try part.descriptor() }
    }

    return try PinnedInstallerArtifact(
      role: role,
      sourceURL: sourceURL,
      fileName: fileName,
      expectedDigest: digest,
      expectedSizeBytes: sizeBytes,
      parts: pinnedParts
    )
  }
}

private struct ModelArtifactPartRecord: Decodable {
  let sourceURL: URL
  let fileName: String
  let sizeBytes: UInt64
  let sha256: String

  func descriptor() throws -> PinnedArtifactPart {
    try PinnedArtifactPart(
      sourceURL: sourceURL,
      fileName: fileName,
      expectedDigest: sha256,
      expectedSizeBytes: sizeBytes
    )
  }
}
private enum ModelStatus: String, Decodable {
  case enabled
  case disabled
}
