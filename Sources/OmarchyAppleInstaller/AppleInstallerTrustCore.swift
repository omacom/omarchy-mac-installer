import CryptoKit
import Foundation

public struct AppleInstallerTrustCore: Sendable {
  public init() {}

  public func validateEngineTranscript(
    _ transcript: Data
  ) throws -> ValidatedEngineTranscript {
    let envelopes = try EngineTranscriptDecoder().decode(transcript)
    var deviceIdentifier: String?
    var support: EngineSupport?
    var inventory: ValidatedEngineInventory?
    var plan: ValidatedEnginePlan?
    var checkpoints = [ValidatedEngineCheckpoint]()
    var completion: EngineCompletionOutcome?

    for (index, envelope) in envelopes.enumerated() {
      switch try EngineTranscriptStreamDecoder.validatedRecord(
        for: envelope,
        lineNumber: index + 1
      ) {
      case .inspection(let device, let supportStatus):
        deviceIdentifier = device
        support = supportStatus
      case .inventory(let validatedInventory):
        inventory = validatedInventory
      case .plan(let validatedPlan):
        plan = validatedPlan
      case .checkpoint(let validatedCheckpoint):
        checkpoints.append(validatedCheckpoint)
      case .completion(let validatedCompletion):
        completion = validatedCompletion
      case .event:
        break
      }
    }

    guard let deviceIdentifier, let support else {
      throw EngineContractError.invalidMessage(1)
    }

    return ValidatedEngineTranscript(
      deviceIdentifier: deviceIdentifier,
      support: support,
      inventory: inventory,
      plan: plan,
      checkpoints: checkpoints,
      completion: completion
    )
  }

  /// `expectedChannel` names the channel whose URL the payload was fetched
  /// from, so a catalog signed for one channel cannot be served at another's
  /// URL. Pass nil only where there is genuinely no destination to check
  /// against, such as inspecting a catalog file directly.
  public func validateSupportCatalog(
    payload: Data,
    signature: Data,
    trustRoot: AppOwnedTrustRoot,
    now: Date,
    expectedChannel: String?,
    previouslyAccepted: AcceptedCatalogIdentity? = nil,
    isSealedCatalog: Bool = false,
    currentInstallerVersion: InstallerVersion? = nil,
    installerVersionPolicy: InstallerVersionPolicy = .skipWhenUnknown
  ) throws -> ValidatedSupportCatalog {
    let catalog = try SignedSupportCatalogVerifier().verify(
      payload: payload,
      signature: signature,
      publicKey: trustRoot.rawRepresentation,
      now: now,
      expectedChannel: expectedChannel,
      isSealedCatalog: isSealedCatalog,
      currentInstallerVersion: currentInstallerVersion,
      installerVersionPolicy: installerVersionPolicy
    )
    let payloadDigest = SHA256Digest(hashing: payload).rawValue
    let candidate = try AcceptedCatalogIdentity(
      sequence: catalog.sequence,
      payloadDigest: payloadDigest
    )

    if let previouslyAccepted {
      guard candidate.sequence >= previouslyAccepted.sequence else {
        throw SupportCatalogSequenceError.rollback(
          stored: previouslyAccepted.sequence,
          candidate: candidate.sequence
        )
      }
      guard
        candidate.sequence != previouslyAccepted.sequence
          || candidate.payloadDigest == previouslyAccepted.payloadDigest
      else {
        throw SupportCatalogSequenceError.sequenceReuse(candidate.sequence)
      }
    }

    return ValidatedSupportCatalog(
      catalog: catalog,
      acceptedIdentity: candidate
    )
  }
}

public enum EngineSupport: String, Equatable, Sendable {
  case supported
  case unsupported
}

public enum EngineCompletionOutcome: String, Equatable, Sendable {
  case awaitingRecovery = "awaiting_recovery"
  case awaitingMedia = "awaiting_media"
  case installed
  case manualRecoveryRequired = "manual_recovery_required"
}

public struct ValidatedEngineTranscript: Equatable, Sendable {
  public let deviceIdentifier: String
  public let support: EngineSupport
  public let inventory: ValidatedEngineInventory?
  public let plan: ValidatedEnginePlan?
  public let checkpoints: [ValidatedEngineCheckpoint]
  public let completion: EngineCompletionOutcome?
}

public struct ValidatedEngineInventory: Equatable, Sendable {
  public let layoutDigest: String
  public let systemStoreIdentifier: String
  public let candidates: [ValidatedEngineCandidate]
}

public struct ValidatedEngineCandidate: Equatable, Sendable {
  public let kind: String
  public let sourceIdentifier: String
  public let offsetBytes: UInt64
  public let lengthBytes: UInt64
  public let minimumInstallBytes: UInt64
  public let minimumContainerBytes: UInt64
  public let identityDigest: String?
  public let recommendedInstallBytes: UInt64?
  public let recommendedContainerBytes: UInt64?

  public init(
    kind: String,
    sourceIdentifier: String,
    offsetBytes: UInt64,
    lengthBytes: UInt64,
    minimumInstallBytes: UInt64,
    minimumContainerBytes: UInt64,
    identityDigest: String? = nil,
    recommendedInstallBytes: UInt64? = nil,
    recommendedContainerBytes: UInt64? = nil
  ) {
    self.kind = kind
    self.sourceIdentifier = sourceIdentifier
    self.offsetBytes = offsetBytes
    self.lengthBytes = lengthBytes
    self.minimumInstallBytes = minimumInstallBytes
    self.minimumContainerBytes = minimumContainerBytes
    self.identityDigest = identityDigest
    self.recommendedInstallBytes = recommendedInstallBytes
    self.recommendedContainerBytes = recommendedContainerBytes
  }
}

public struct ValidatedEnginePlan: Equatable, Sendable {
  public let planDigest: String
  public let deviceIdentifier: String
  public let storeIdentifier: String
  public let layoutDigest: String
  public let candidateKind: String
  public let sourceIdentifier: String
  public let offsetBytes: UInt64
  public let lengthBytes: UInt64
  public let engineVersion: String
  public let engineDigest: String
  public let metadataDigest: String
  public let payloadDigest: String
  public let repairManifestDigest: String?
  public let requiredHumanSteps: [String]
}

public struct ValidatedEngineCheckpoint: Equatable, Sendable {
  public let identifier: String
  public let phase: String
  public let evidenceDigest: String
}

public enum ValidatedEngineRecord: Equatable, Sendable {
  case inspection(deviceIdentifier: String, support: EngineSupport)
  case inventory(ValidatedEngineInventory)
  case plan(ValidatedEnginePlan)
  case event(planDigest: String, name: String)
  case checkpoint(ValidatedEngineCheckpoint)
  case completion(EngineCompletionOutcome)
}

public struct ValidatedEngineJournalRecord: Equatable, Sendable {
  public let sequence: UInt64
  public let record: ValidatedEngineRecord
}

/// Incremental line-by-line decoder and validator sharing the exact contract
/// rules of `AppleInstallerTrustCore.validateEngineTranscript(_:)`.
///
/// Each `append(_:)` call validates only the newly arrived lines in O(new lines)
/// time on a transactional copy of the validation state so any invalid line
/// throws without mutating previously validated state.
public struct EngineTranscriptStreamDecoder: Sendable {
  private var lineCount = 0
  private var validationState = EngineTranscriptDecoder.ValidationState()
  /// Total number of transcript lines decoded and validated across `append(_:)`
  /// calls since initialization or the last `reset()`.
  public private(set) var decodedLineCount = 0

  public init() {}

  public mutating func reset() {
    lineCount = 0
    validationState = EngineTranscriptDecoder.ValidationState()
    decodedLineCount = 0
  }

  public mutating func append(_ chunk: Data) throws -> [ValidatedEngineJournalRecord] {
    guard !chunk.isEmpty else {
      if lineCount == 0 {
        throw EngineContractError.emptyTranscript
      }
      return []
    }
    guard chunk.last == 0x0A else {
      throw EngineContractError.truncatedTranscript
    }
    let lines = chunk.split(separator: 0x0A, omittingEmptySubsequences: true)
    guard !lines.isEmpty else {
      if lineCount == 0 {
        throw EngineContractError.emptyTranscript
      }
      return []
    }

    let decoder = EngineTranscriptDecoder()
    var next = self
    var records = [ValidatedEngineJournalRecord]()
    records.reserveCapacity(lines.count)

    for line in lines {
      let lineNumber = next.lineCount + 1
      guard line.count <= EngineTranscriptDecoder.maximumLineBytes else {
        throw EngineContractError.lineTooLong(lineNumber)
      }
      let envelope = try decoder.decodeLine(Data(line), lineNumber: lineNumber)
      try next.validationState.validate(envelope, lineNumber: lineNumber, decoder: decoder)
      let validatedRecord = try Self.validatedRecord(for: envelope, lineNumber: lineNumber)
      next.lineCount = lineNumber
      next.decodedLineCount += 1
      records.append(
        ValidatedEngineJournalRecord(
          sequence: envelope.sequence,
          record: validatedRecord
        )
      )
    }

    self = next
    return records
  }

  static func validatedRecord(
    for envelope: EngineContractEnvelope,
    lineNumber: Int
  ) throws -> ValidatedEngineRecord {
    switch envelope.message {
    case .inspection(let message):
      guard let support = EngineSupport(rawValue: message.support) else {
        throw EngineContractError.invalidMessage(lineNumber)
      }
      return .inspection(deviceIdentifier: message.deviceIdentifier, support: support)
    case .inventory(let message):
      return .inventory(
        ValidatedEngineInventory(
          layoutDigest: message.layoutDigest,
          systemStoreIdentifier: message.systemStoreIdentifier,
          candidates: message.candidates.map {
            ValidatedEngineCandidate(
              kind: $0.kind,
              sourceIdentifier: $0.sourceIdentifier,
              offsetBytes: $0.offsetBytes,
              lengthBytes: $0.lengthBytes,
              minimumInstallBytes: $0.minimumInstallBytes,
              minimumContainerBytes: $0.minimumContainerBytes,
              identityDigest: $0.identityDigest,
              recommendedInstallBytes: $0.recommendedInstallBytes,
              recommendedContainerBytes: $0.recommendedContainerBytes
            )
          }
        )
      )
    case .plan(let message):
      return .plan(
        ValidatedEnginePlan(
          planDigest: message.planDigest,
          deviceIdentifier: message.deviceIdentifier,
          storeIdentifier: message.storeIdentifier,
          layoutDigest: message.layoutDigest,
          candidateKind: message.candidateKind,
          sourceIdentifier: message.sourceIdentifier,
          offsetBytes: message.offsetBytes,
          lengthBytes: message.lengthBytes,
          engineVersion: message.engineVersion,
          engineDigest: message.engineDigest,
          metadataDigest: message.metadataDigest,
          payloadDigest: message.payloadDigest,
          repairManifestDigest: message.repairManifestDigest,
          requiredHumanSteps: message.requiredHumanSteps
        )
      )
    case .event(let message):
      return .event(planDigest: message.planDigest, name: message.name)
    case .checkpoint(let message):
      return .checkpoint(
        ValidatedEngineCheckpoint(
          identifier: message.identifier,
          phase: message.phase,
          evidenceDigest: message.evidenceDigest
        )
      )
    case .completion(let message):
      guard let outcome = EngineCompletionOutcome(rawValue: message.outcome) else {
        throw EngineContractError.invalidMessage(lineNumber)
      }
      return .completion(outcome)
    }
  }
}

public enum ModelAdmission: Equatable, Sendable {
  case admitted(PinnedInstallerRecord)
  case unsupported(deviceIdentifier: String)
}

public struct ValidatedSupportCatalog: Sendable {
  public let acceptedIdentity: AcceptedCatalogIdentity
  private let catalog: SupportCatalog

  fileprivate init(
    catalog: SupportCatalog,
    acceptedIdentity: AcceptedCatalogIdentity
  ) {
    self.catalog = catalog
    self.acceptedIdentity = acceptedIdentity
  }

  public var schemaVersion: Int {
    catalog.schemaVersion
  }

  public var sequence: UInt64 {
    acceptedIdentity.sequence
  }

  public var installerCompatibility: InstallerCompatibility? {
    catalog.installerCompatibility
  }

  /// The channel the catalog was signed for, or nil for one published before
  /// the field existed (or a sealed developer/offline catalog).
  public var channel: String? {
    catalog.channel
  }

  /// Optional declarative hardware profiles declared on Schema 5+.
  public var hardwareProfiles: HardwareProfilesCatalog? {
    catalog.hardwareProfiles
  }

  /// Every model identifier the signed catalog admits, sorted.
  public var deviceIdentifiers: [String] {
    catalog.deviceIdentifiers
  }

  public func admission(for deviceIdentifier: String) -> ModelAdmission {
    guard let record = catalog.record(for: deviceIdentifier) else {
      return .unsupported(deviceIdentifier: deviceIdentifier)
    }
    return .admitted(record)
  }

  /// Effective minimum installer version for `deviceIdentifier`:
  /// `max(topLevel.minimumVersion, model.minimumInstallerVersion)`.
  public func effectiveMinimumInstallerVersion(
    for deviceIdentifier: String
  ) -> InstallerVersion? {
    let topLevel = catalog.installerCompatibility?.minimumVersion
    let perBoard = catalog.record(for: deviceIdentifier)?.minimumInstallerVersion
    switch (topLevel, perBoard) {
    case (let top?, let board?):
      return max(top, board)
    case (let top?, nil):
      return top
    case (nil, let board?):
      return board
    case (nil, nil):
      return nil
    }
  }

  /// Resolves a board's declarative hardware profile intersected with the
  /// compiled capability ceiling (returns `nil` for any board not admitted
  /// in `models`).
  public func resolvedHardwareProfile(
    for deviceIdentifier: String
  ) -> ResolvedBoardHardwareProfile? {
    CompiledHardwareCapabilityCeiling.resolve(
      deviceIdentifier: deviceIdentifier,
      in: self
    )
  }
}

public struct AcceptedCatalogIdentity: Equatable, Sendable {
  public let format: Int
  public let sequence: UInt64
  public let payloadDigest: String

  public init(sequence: UInt64, payloadDigest: String) throws {
    guard sequence > 0, SHA256Digest(rawValue: payloadDigest) != nil else {
      throw SupportCatalogSequenceError.invalidStoredIdentity
    }
    format = 1
    self.sequence = sequence
    self.payloadDigest = payloadDigest
  }

}

public enum SupportCatalogSequenceError: Error, Equatable, Sendable {
  case invalidStoredIdentity
  case rollback(stored: UInt64, candidate: UInt64)
  case sequenceReuse(UInt64)
}
