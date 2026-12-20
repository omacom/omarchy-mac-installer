#if os(macOS)
  import Darwin
  import Foundation

  /// Versioned (`schemaVersion: 1`), bounded, credential-free error payload
  /// bridged across the privileged helper XPC seam.
  public struct TypedHelperErrorPayload: Codable, Equatable, Sendable {
    public static let currentSchemaVersion = 1
    public static let maximumEncodedBytes = 4_096
    public static let maximumCodeCharacters = 64

    public enum Category: String, Codable, Equatable, Sendable {
      case catalogAuthentication = "catalog_authentication"
      case payloadImport = "payload_import"
      case insufficientDiskSpace = "insufficient_disk_space"
      case credentialsRejected = "credentials_rejected"
      case recoveryAuthorizationRequired = "recovery_authorization_required"
      case engineFailed = "engine_failed"
      case helperBusy = "helper_busy"
      case helperRetiring = "helper_retiring"
      case helperBeingReplaced = "helper_being_replaced"
      case earlierRemovalBlocked = "earlier_removal_blocked"
      case bootSessionUnavailable = "boot_session_unavailable"
      case cancelled = "cancelled"
      case invalidRequest = "invalid_request"
      case internalFailure = "internal_failure"
    }

    public let schemaVersion: Int
    public let category: Category
    public let code: String
    /// True ONLY when helper state or the root-owned journal proves no disk
    /// mutation began; false makes no claim.
    public let diskUnchanged: Bool
    public let exitStatus: Int32?
    public let engineReasonRawValue: Int?
    /// Bounded, single-line printable ASCII summary for diagnostics/display
    /// only. Never trusted for security decisions.
    public let summary: String

    public init(
      schemaVersion: Int = TypedHelperErrorPayload.currentSchemaVersion,
      category: Category,
      code: String,
      diskUnchanged: Bool,
      exitStatus: Int32? = nil,
      engineReasonRawValue: Int? = nil,
      summary: String
    ) {
      self.schemaVersion = schemaVersion
      self.category = category
      self.code = Self.sanitizedCode(code)
      self.diskUnchanged = diskUnchanged
      self.exitStatus = exitStatus
      self.engineReasonRawValue = engineReasonRawValue
      self.summary = EngineFailureNotice.sanitizedSummary(summary)
    }

    enum CodingKeys: String, CodingKey {
      case schemaVersion = "schema_version"
      case category
      case code
      case diskUnchanged = "disk_unchanged"
      case exitStatus = "exit_status"
      case engineReasonRawValue = "engine_reason_raw_value"
      case summary
    }

    public static func sanitizedCode(_ value: String) -> String {
      var result = ""
      for scalar in value.unicodeScalars {
        if result.count >= maximumCodeCharacters { break }
        if (scalar.value >= 48 && scalar.value <= 57)
          || (scalar.value >= 65 && scalar.value <= 90)
          || (scalar.value >= 97 && scalar.value <= 122)
          || scalar == "_" || scalar == "-" || scalar == "."
        {
          result.unicodeScalars.append(scalar)
        }
      }
      return result.isEmpty ? "unknown" : result
    }

    public static func from(_ error: any Error) -> TypedHelperErrorPayload {
      if error is CancellationError {
        return TypedHelperErrorPayload(
          category: .cancelled,
          code: "cancelled",
          diskUnchanged: false,
          summary: "Operation was cancelled."
        )
      }
      if let authError = error as? HelperCatalogAuthError {
        return fromCatalogAuthError(authError)
      }
      if let importError = error as? HardenedPayloadImportError {
        return fromHardenedImportError(importError)
      }
      if let handoffError = error as? EngineHandoffImportError {
        return fromHandoffImportError(handoffError)
      }
      if let executionError = error as? PinnedAsahiEngineExecutionError {
        switch executionError {
        case .engineFailed(let report):
          return TypedHelperErrorPayload(
            category: .engineFailed,
            code: "engine_\(report.notice.reason.rawValue)",
            diskUnchanged: report.notice.diskUnchanged,
            exitStatus: report.notice.exitStatus,
            engineReasonRawValue: report.notice.reason.rawValue,
            summary: report.notice.summary
          )
        case .recoveryAuthorizationFailed:
          return TypedHelperErrorPayload(
            category: .recoveryAuthorizationRequired,
            code: "recovery_authorization_failed",
            diskUnchanged: false,
            summary: "Recovery authorization did not complete."
          )
        default:
          return TypedHelperErrorPayload(
            category: .internalFailure,
            code: "engine_execution_failed",
            diskUnchanged: false,
            summary: "Pinned engine execution failed."
          )
        }
      }
      if let helperError = error as? ClosedEngineHelperError {
        return fromHelperError(helperError)
      }
      return TypedHelperErrorPayload(
        category: .internalFailure,
        code: "unexpected_error",
        diskUnchanged: false,
        summary: "The helper could not complete the request."
      )
    }

    private static func fromCatalogAuthError(
      _ error: HelperCatalogAuthError
    ) -> TypedHelperErrorPayload {
      let (code, summary): (String, String) =
        switch error {
        case .missingCatalogEnvelope:
          ("missing_catalog_envelope", "Signed catalog envelope is missing.")
        case .invalidCatalogEnvelope:
          ("invalid_catalog_envelope", "Signed catalog envelope is malformed.")
        case .invalidTrustRoot:
          ("invalid_trust_root", "Helper trust root is invalid.")
        case .invalidCatalogSignature:
          ("invalid_catalog_signature", "Catalog Ed25519 signature failed verification.")
        case .invalidCatalogPayload:
          ("invalid_catalog_payload", "Catalog payload failed schema validation.")
        case .unsupportedCatalogSchema(let schema):
          ("unsupported_catalog_schema", "Catalog schema \(schema) is unsupported.")
        case .catalogNotYetValid:
          ("catalog_not_yet_valid", "Catalog is not yet valid.")
        case .catalogExpired:
          ("catalog_expired", "Catalog has expired.")
        case .missingExpectedChannel:
          ("missing_expected_channel", "Expected catalog channel is missing.")
        case .invalidChannel:
          ("invalid_channel", "Catalog channel is invalid.")
        case .channelMismatch(let expected, let found):
          ("channel_mismatch", "Catalog channel \(found) does not match expected \(expected).")
        case .sealedCatalogNotAllowed:
          ("sealed_catalog_not_allowed", "Sealed catalog is not permitted by this helper.")
        case .unsafeRootAcceptanceStore:
          ("unsafe_root_acceptance_store", "Helper root acceptance store failed safety checks.")
        case .catalogRollback(let stored, let candidate):
          ("catalog_rollback", "Catalog sequence \(candidate) is older than accepted \(stored).")
        case .catalogSequenceReuse(let sequence):
          ("catalog_sequence_reuse", "Catalog sequence \(sequence) reused with different payload.")
        case .installerOutdated(let current, let minimum):
          ("installer_outdated", "Installer \(current) is older than required \(minimum).")
        case .installerVersionUnavailable:
          ("installer_version_unavailable", "Installer version could not be verified.")
        case .unsupportedDevice(let device):
          ("unsupported_device", "Device \(device) is not admitted by the signed catalog.")
        case .hardwareCapabilityCeilingViolation(let field):
          ("capability_ceiling_violation", "Catalog hardware profile violated ceiling (\(field)).")
        case .unsupportedOperation(let op):
          ("unsupported_operation", "Operation \(op) is not supported by the live helper.")
        case .operationMismatch:
          ("operation_mismatch", "Authorized catalog operation does not match request.")
        case .engineVersionMismatch:
          ("engine_version_mismatch", "Request engine version does not match catalog.")
        case .artifactDigestMismatch(let role):
          ("artifact_digest_mismatch", "Verified \(role) digest does not match catalog.")
        case .artifactSizeMismatch(let role):
          ("artifact_size_mismatch", "Verified \(role) size does not match catalog.")
        case .identityMismatch(let field):
          ("identity_mismatch", "Handoff identity field \(field) does not match catalog.")
        case .planDigestMismatch:
          ("plan_digest_mismatch", "Reconstructed plan digest does not match request.")
        case .bindingDigestMismatch:
          ("binding_digest_mismatch", "Reconstructed candidate binding digest does not match.")
        case .liveGeometryUnavailable:
          ("live_geometry_unavailable", "Live disk geometry could not be observed.")
        case .liveDeviceMismatch:
          ("live_device_mismatch", "Live Mac hardware identity does not match plan.")
        case .liveStoreMismatch:
          ("live_store_mismatch", "Live system disk does not match plan.")
        case .liveLayoutDigestMismatch:
          ("live_layout_digest_mismatch", "Live disk layout changed after planning.")
        case .liveCandidateUnavailable:
          ("live_candidate_unavailable", "Approved install candidate is no longer available.")
        case .liveExtentMismatch:
          ("live_extent_mismatch", "Approved disk extent no longer fits live geometry.")
        }
      return TypedHelperErrorPayload(
        category: .catalogAuthentication,
        code: code,
        diskUnchanged: true,
        summary: summary
      )
    }

    private static func fromHardenedImportError(
      _ error: HardenedPayloadImportError
    ) -> TypedHelperErrorPayload {
      switch error {
      case .insufficientDiskSpace(let role):
        return TypedHelperErrorPayload(
          category: .insufficientDiskSpace,
          code: "enospc_\(role)",
          diskUnchanged: true,
          summary: "Not enough free space to import \(role)."
        )
      case .hardlinkedSource(let role):
        return TypedHelperErrorPayload(
          category: .payloadImport,
          code: "hardlinked_source",
          diskUnchanged: true,
          summary: "Rejected hardlinked source artifact for \(role)."
        )
      case .nonRegularSource(let role):
        return TypedHelperErrorPayload(
          category: .payloadImport,
          code: "non_regular_source",
          diskUnchanged: true,
          summary: "Rejected non-regular source descriptor for \(role)."
        )
      case .sizeMismatch(let role):
        return TypedHelperErrorPayload(
          category: .payloadImport,
          code: "size_mismatch",
          diskUnchanged: true,
          summary: "Imported \(role) size did not match expected size."
        )
      case .digestMismatch(let role):
        return TypedHelperErrorPayload(
          category: .payloadImport,
          code: "digest_mismatch",
          diskUnchanged: true,
          summary: "Imported \(role) SHA-256 digest did not match expected digest."
        )
      case .xattrSanitizationFailed(let role):
        return TypedHelperErrorPayload(
          category: .payloadImport,
          code: "xattr_sanitization_failed",
          diskUnchanged: true,
          summary: "Failed to strip extended attributes on imported \(role)."
        )
      case .aclSanitizationFailed(let role):
        return TypedHelperErrorPayload(
          category: .payloadImport,
          code: "acl_sanitization_failed",
          diskUnchanged: true,
          summary: "Failed to strip ACLs on imported \(role)."
        )
      case .flagSanitizationFailed(let role):
        return TypedHelperErrorPayload(
          category: .payloadImport,
          code: "flag_sanitization_failed",
          diskUnchanged: true,
          summary: "Failed to clear BSD flags on imported \(role)."
        )
      default:
        return TypedHelperErrorPayload(
          category: .payloadImport,
          code: "import_failed",
          diskUnchanged: true,
          summary: "Hardened artifact import failed."
        )
      }
    }

    private static func fromHandoffImportError(
      _ error: EngineHandoffImportError
    ) -> TypedHelperErrorPayload {
      switch error {
      case .insufficientDiskSpace(let role):
        return TypedHelperErrorPayload(
          category: .insufficientDiskSpace,
          code: "enospc_\(role)",
          diskUnchanged: true,
          summary: "Not enough free space to import \(role)."
        )
      case .digestMismatch(let role):
        return TypedHelperErrorPayload(
          category: .payloadImport,
          code: "digest_mismatch",
          diskUnchanged: true,
          summary: "Imported \(role) digest did not match handoff manifest."
        )
      case .sizeMismatch(let role):
        return TypedHelperErrorPayload(
          category: .payloadImport,
          code: "size_mismatch",
          diskUnchanged: true,
          summary: "Imported \(role) size did not match handoff manifest."
        )
      case .hardlinkedSource(let role):
        return TypedHelperErrorPayload(
          category: .payloadImport,
          code: "hardlinked_source",
          diskUnchanged: true,
          summary: "Rejected hardlinked source artifact for \(role)."
        )
      case .nonRegularSource(let role):
        return TypedHelperErrorPayload(
          category: .payloadImport,
          code: "non_regular_source",
          diskUnchanged: true,
          summary: "Rejected non-regular source artifact for \(role)."
        )
      case .sanitizationFailed(let role):
        return TypedHelperErrorPayload(
          category: .payloadImport,
          code: "sanitization_failed",
          diskUnchanged: true,
          summary: "Failed to sanitize metadata or permissions on imported \(role)."
        )
      case .cloneFailed(let role, let code):
        return TypedHelperErrorPayload(
          category: .payloadImport,
          code: "clone_failed_\(code)",
          diskUnchanged: true,
          summary: "Failed to clone artifact \(role) into private helper storage."
        )
      case .bindingMismatch:
        return TypedHelperErrorPayload(
          category: .invalidRequest,
          code: "binding_mismatch",
          diskUnchanged: true,
          summary: "Handoff manifest, request, and identity bindings did not match."
        )
      default:
        return TypedHelperErrorPayload(
          category: .payloadImport,
          code: "handoff_import_failed",
          diskUnchanged: true,
          summary: "Handoff package import failed safety verification."
        )
      }
    }

    private static func fromHelperError(
      _ error: ClosedEngineHelperError
    ) -> TypedHelperErrorPayload {
      switch error {
      case .busy:
        return TypedHelperErrorPayload(
          category: .helperBusy,
          code: "busy",
          diskUnchanged: true,
          summary: "Another privileged helper job is already running."
        )
      case .retiring:
        return TypedHelperErrorPayload(
          category: .helperRetiring,
          code: "retiring",
          diskUnchanged: true,
          summary: "The helper is retiring after removal."
        )
      case .beingReplaced:
        return TypedHelperErrorPayload(
          category: .helperBeingReplaced,
          code: "being_replaced",
          diskUnchanged: true,
          summary: "The helper is held for replacement by another build."
        )
      case .invalidMachineOwnerCredentials:
        return TypedHelperErrorPayload(
          category: .credentialsRejected,
          code: "invalid_credentials",
          diskUnchanged: true,
          summary: "Machine owner credentials were rejected."
        )
      case .earlierRemovalUnfinished:
        return TypedHelperErrorPayload(
          category: .earlierRemovalBlocked,
          code: "earlier_removal_unfinished",
          diskUnchanged: true,
          summary: "An earlier removal record did not finish."
        )
      case .earlierInstallRecordUncleared:
        return TypedHelperErrorPayload(
          category: .earlierRemovalBlocked,
          code: "earlier_install_record_uncleared",
          diskUnchanged: true,
          summary: "Earlier installation journals could not be retired."
        )
      case .bootSessionUnavailable:
        return TypedHelperErrorPayload(
          category: .bootSessionUnavailable,
          code: "boot_session_unavailable",
          diskUnchanged: true,
          summary: "Current boot session UUID could not be recorded."
        )
      case .invalidOperation:
        return TypedHelperErrorPayload(
          category: .invalidRequest,
          code: "invalid_operation",
          diskUnchanged: true,
          summary: "Invalid helper operation."
        )
      default:
        return TypedHelperErrorPayload(
          category: .internalFailure,
          code: "helper_rejected",
          diskUnchanged: false,
          summary: "Helper rejected the request."
        )
      }
    }
  }

  /// Strictly advisory, versioned (`schemaVersion: 1`) progress event emitted
  /// over XPC from the privileged helper to connected or reconnected clients.
  ///
  /// Durable root-owned execution journals remain the sole crash-recovery and
  /// completion source of truth.
  public struct TypedHelperProgressEvent: Codable, Equatable, Sendable {
    public static let currentSchemaVersion = 1
    public static let maximumEncodedBytes = 262_144
    public static let maximumHelperPhaseCharacters = 64

    public enum Kind: String, Codable, Equatable, Sendable {
      case helperPhase = "helper_phase"
      case journalAppend = "journal_append"
      case journalReset = "journal_reset"
      case reconnectedReplay = "reconnected_replay"
      case resyncRequired = "resync_required"
      case errorNotice = "error_notice"
    }

    public let schemaVersion: Int
    public let eventSequence: UInt64
    public let bindingDigest: String?
    public let kind: Kind
    public let helperPhase: String?
    public let journalLines: Data?
    public let journalOffsetBytes: UInt64?
    public let error: TypedHelperErrorPayload?
    /// Always `true`: typed XPC progress is strictly advisory.
    public let advisory: Bool

    public init(
      schemaVersion: Int = TypedHelperProgressEvent.currentSchemaVersion,
      eventSequence: UInt64,
      bindingDigest: String?,
      kind: Kind,
      helperPhase: String? = nil,
      journalLines: Data? = nil,
      journalOffsetBytes: UInt64? = nil,
      error: TypedHelperErrorPayload? = nil,
      advisory: Bool = true
    ) {
      self.schemaVersion = schemaVersion
      self.eventSequence = eventSequence
      self.bindingDigest = bindingDigest
      self.kind = kind
      self.helperPhase = helperPhase
      self.journalLines = journalLines
      self.journalOffsetBytes = journalOffsetBytes
      self.error = error
      self.advisory = advisory
    }

    enum CodingKeys: String, CodingKey {
      case schemaVersion = "schema_version"
      case eventSequence = "event_sequence"
      case bindingDigest = "binding_digest"
      case kind
      case helperPhase = "helper_phase"
      case journalLines = "journal_lines"
      case journalOffsetBytes = "journal_offset_bytes"
      case error
      case advisory
    }
  }

  /// Reply returned when an app attaches/reconnects to an active or completed
  /// durable journal for a given `bindingDigest`.
  public struct TypedHelperAttachReply: Codable, Equatable, Sendable {
    public static let currentSchemaVersion = 1
    public static let maximumInlineReplayBytes = 1_048_576
    public static let maximumEncodedBytes = 2_097_152

    public let schemaVersion: Int
    public let bindingDigest: String
    public let isActive: Bool
    public let hasDurableJournal: Bool
    public let journalOffsetBytes: UInt64
    public let currentHelperPhase: String?
    /// Complete newline-terminated NDJSON snapshot from offset 0 when the
    /// durable journal fits within `maximumInlineReplayBytes`, ensuring
    /// deterministic replay delivery over XPC even when `isActive == false`.
    public let replayedJournalLines: Data?
    /// First monotonic `eventSequence` reserved by the helper hub for the
    /// inline replay chunks so client-emitted replay events stay strictly
    /// monotonic with subsequent live helper events.
    public let replayStartEventSequence: UInt64?
    public let advisory: Bool

    public init(
      schemaVersion: Int = TypedHelperAttachReply.currentSchemaVersion,
      bindingDigest: String,
      isActive: Bool,
      hasDurableJournal: Bool,
      journalOffsetBytes: UInt64,
      currentHelperPhase: String?,
      replayedJournalLines: Data? = nil,
      replayStartEventSequence: UInt64? = nil,
      advisory: Bool = true
    ) {
      self.schemaVersion = schemaVersion
      self.bindingDigest = bindingDigest
      self.isActive = isActive
      self.hasDurableJournal = hasDurableJournal
      self.journalOffsetBytes = journalOffsetBytes
      self.currentHelperPhase = currentHelperPhase
      self.replayedJournalLines = replayedJournalLines
      self.replayStartEventSequence = replayStartEventSequence
      self.advisory = advisory
    }

    enum CodingKeys: String, CodingKey {
      case schemaVersion = "schema_version"
      case bindingDigest = "binding_digest"
      case isActive = "is_active"
      case hasDurableJournal = "has_durable_journal"
      case journalOffsetBytes = "journal_offset_bytes"
      case currentHelperPhase = "current_helper_phase"
      case replayedJournalLines = "replayed_journal_lines"
      case replayStartEventSequence = "replay_start_event_sequence"
      case advisory
    }
  }

  public enum TypedHelperProgressCodecError: Error, Equatable, Sendable {
    case oversizedPayload
    case invalidPayload
    case unsupportedSchema(Int)
    case nonAdvisoryEvent
    case invalidField(String)
  }

  public enum TypedHelperProgressCodec {
    public static func encode(_ event: TypedHelperProgressEvent) throws -> Data {
      guard event.schemaVersion == TypedHelperProgressEvent.currentSchemaVersion else {
        throw TypedHelperProgressCodecError.unsupportedSchema(event.schemaVersion)
      }
      guard event.advisory else {
        throw TypedHelperProgressCodecError.nonAdvisoryEvent
      }
      try validate(event)
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      let data = try encoder.encode(event)
      guard data.count <= TypedHelperProgressEvent.maximumEncodedBytes else {
        throw TypedHelperProgressCodecError.oversizedPayload
      }
      return data
    }

    public static func decodeEvent(_ data: Data) throws -> TypedHelperProgressEvent {
      guard !data.isEmpty, data.count <= TypedHelperProgressEvent.maximumEncodedBytes else {
        throw TypedHelperProgressCodecError.oversizedPayload
      }
      let event: TypedHelperProgressEvent
      do {
        event = try JSONDecoder().decode(TypedHelperProgressEvent.self, from: data)
      } catch {
        throw TypedHelperProgressCodecError.invalidPayload
      }
      guard event.schemaVersion == TypedHelperProgressEvent.currentSchemaVersion else {
        throw TypedHelperProgressCodecError.unsupportedSchema(event.schemaVersion)
      }
      guard event.advisory else {
        throw TypedHelperProgressCodecError.nonAdvisoryEvent
      }
      try validate(event)
      if let nestedError = event.error {
        let sanitizedError = try validateNestedError(nestedError)
        return TypedHelperProgressEvent(
          schemaVersion: event.schemaVersion,
          eventSequence: event.eventSequence,
          bindingDigest: event.bindingDigest,
          kind: event.kind,
          helperPhase: event.helperPhase,
          journalLines: event.journalLines,
          journalOffsetBytes: event.journalOffsetBytes,
          error: sanitizedError,
          advisory: event.advisory
        )
      }
      return event
    }

    public static func encodeError(_ payload: TypedHelperErrorPayload) throws -> Data {
      guard payload.schemaVersion == TypedHelperErrorPayload.currentSchemaVersion else {
        throw TypedHelperProgressCodecError.unsupportedSchema(payload.schemaVersion)
      }
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      let data = try encoder.encode(payload)
      guard data.count <= TypedHelperErrorPayload.maximumEncodedBytes else {
        throw TypedHelperProgressCodecError.oversizedPayload
      }
      return data
    }

    public static func decodeError(_ data: Data) throws -> TypedHelperErrorPayload {
      guard !data.isEmpty, data.count <= TypedHelperErrorPayload.maximumEncodedBytes else {
        throw TypedHelperProgressCodecError.oversizedPayload
      }
      let raw: TypedHelperErrorPayload
      do {
        raw = try JSONDecoder().decode(TypedHelperErrorPayload.self, from: data)
      } catch {
        throw TypedHelperProgressCodecError.invalidPayload
      }
      guard raw.schemaVersion == TypedHelperErrorPayload.currentSchemaVersion else {
        throw TypedHelperProgressCodecError.unsupportedSchema(raw.schemaVersion)
      }
      // Re-sanitize on decode so untrusted wire data can never inject control characters.
      return TypedHelperErrorPayload(
        schemaVersion: raw.schemaVersion,
        category: raw.category,
        code: raw.code,
        diskUnchanged: raw.diskUnchanged,
        exitStatus: raw.exitStatus,
        engineReasonRawValue: raw.engineReasonRawValue,
        summary: raw.summary
      )
    }

    public static func encodeAttachReply(_ reply: TypedHelperAttachReply) throws -> Data {
      guard reply.schemaVersion == TypedHelperAttachReply.currentSchemaVersion,
        reply.advisory,
        SHA256Digest(rawValue: reply.bindingDigest) != nil
      else {
        throw TypedHelperProgressCodecError.invalidPayload
      }
      if let replayed = reply.replayedJournalLines, !replayed.isEmpty {
        guard replayed.count <= TypedHelperAttachReply.maximumInlineReplayBytes,
          replayed.last == 0x0A
        else {
          throw TypedHelperProgressCodecError.invalidField("replayed_journal_lines")
        }
      }
      if let replayStart = reply.replayStartEventSequence {
        guard replayStart > 0 else {
          throw TypedHelperProgressCodecError.invalidField("replay_start_event_sequence")
        }
      }
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      let encoded = try encoder.encode(reply)
      guard encoded.count <= TypedHelperAttachReply.maximumEncodedBytes else {
        throw TypedHelperProgressCodecError.oversizedPayload
      }
      return encoded
    }

    public static func decodeAttachReply(_ data: Data) throws -> TypedHelperAttachReply {
      guard !data.isEmpty, data.count <= TypedHelperAttachReply.maximumEncodedBytes else {
        throw TypedHelperProgressCodecError.oversizedPayload
      }
      let reply: TypedHelperAttachReply
      do {
        reply = try JSONDecoder().decode(TypedHelperAttachReply.self, from: data)
      } catch {
        throw TypedHelperProgressCodecError.invalidPayload
      }
      guard reply.schemaVersion == TypedHelperAttachReply.currentSchemaVersion else {
        throw TypedHelperProgressCodecError.unsupportedSchema(reply.schemaVersion)
      }
      guard reply.advisory else {
        throw TypedHelperProgressCodecError.nonAdvisoryEvent
      }
      guard SHA256Digest(rawValue: reply.bindingDigest) != nil else {
        throw TypedHelperProgressCodecError.invalidField("binding_digest")
      }
      if let replayed = reply.replayedJournalLines, !replayed.isEmpty {
        guard replayed.count <= TypedHelperAttachReply.maximumInlineReplayBytes,
          replayed.last == 0x0A
        else {
          throw TypedHelperProgressCodecError.invalidField("replayed_journal_lines")
        }
      }
      if let replayStart = reply.replayStartEventSequence {
        guard replayStart > 0 else {
          throw TypedHelperProgressCodecError.invalidField("replay_start_event_sequence")
        }
      }
      return reply
    }

    private static func validateNestedError(
      _ raw: TypedHelperErrorPayload
    ) throws -> TypedHelperErrorPayload {
      guard raw.schemaVersion == TypedHelperErrorPayload.currentSchemaVersion else {
        throw TypedHelperProgressCodecError.unsupportedSchema(raw.schemaVersion)
      }
      guard !raw.code.isEmpty,
        raw.code.count <= TypedHelperErrorPayload.maximumCodeCharacters
      else {
        throw TypedHelperProgressCodecError.invalidField("error.code")
      }
      _ = try encodeError(raw)
      let sanitized = TypedHelperErrorPayload(
        schemaVersion: raw.schemaVersion,
        category: raw.category,
        code: raw.code,
        diskUnchanged: raw.diskUnchanged,
        exitStatus: raw.exitStatus,
        engineReasonRawValue: raw.engineReasonRawValue,
        summary: raw.summary
      )
      _ = try encodeError(sanitized)
      return sanitized
    }

    private static func validate(_ event: TypedHelperProgressEvent) throws {
      guard event.eventSequence > 0 else {
        throw TypedHelperProgressCodecError.invalidField("event_sequence")
      }
      if let bindingDigest = event.bindingDigest {
        guard SHA256Digest(rawValue: bindingDigest) != nil else {
          throw TypedHelperProgressCodecError.invalidField("binding_digest")
        }
      }
      if let phase = event.helperPhase {
        guard !phase.isEmpty,
          phase.utf8.count <= TypedHelperProgressEvent.maximumHelperPhaseCharacters,
          phase.utf8.allSatisfy({ byte in
            (byte >= 48 && byte <= 57)
              || (byte >= 65 && byte <= 90)
              || (byte >= 97 && byte <= 122)
              || byte == 95 || byte == 45
          })
        else {
          throw TypedHelperProgressCodecError.invalidField("helper_phase")
        }
      }
      if let lines = event.journalLines, !lines.isEmpty {
        guard lines.last == 0x0A else {
          throw TypedHelperProgressCodecError.invalidField("journal_lines")
        }
      }
      if let nestedError = event.error {
        _ = try validateNestedError(nestedError)
      }
    }
  }

  /// Extended advisory progress client protocol. Inherits from
  /// `ClosedEngineProgressClient` so older apps exporting only
  /// `engineJournalDidAppend(_:)` remain 100% compatible.
  @objc public protocol ClosedEngineTypedProgressClient: ClosedEngineProgressClient {
    /// Fire-and-forget JSON-encoded `TypedHelperProgressEvent` (`schemaVersion: 1`).
    @objc optional func helperDidEmitTypedProgress(_ encodedEvent: Data)
  }

  public protocol TypedHelperProgressSink: Sendable {
    func didEmitTypedProgress(_ event: TypedHelperProgressEvent)
  }

  public final class XPCTypedProgressSink: TypedHelperProgressSink, @unchecked Sendable {
    private let client: any ClosedEngineTypedProgressClient

    public init(client: any ClosedEngineTypedProgressClient) {
      self.client = client
    }

    public func didEmitTypedProgress(_ event: TypedHelperProgressEvent) {
      guard let encoded = try? TypedHelperProgressCodec.encode(event) else {
        return
      }
      client.helperDidEmitTypedProgress?(encoded)
    }
  }

  /// App-side exported XPC object forwarding both legacy raw NDJSON chunks and
  /// typed `schemaVersion: 1` advisory progress events.
  ///
  /// When `deferLiveDelivery` is true (used during `attachProgress`), live XPC
  /// callbacks are buffered in arrival order until
  /// `deliverInlineReplayAndRelease(reply:)` finishes emitting the inline
  /// durable journal snapshot AND draining every buffered live callback before
  /// flipping to direct delivery. Bounded buffer overflow surfaces an explicit
  /// `.resyncRequired` event instead of silently dropping updates.
  public final class TypedEngineProgressClientRelay: NSObject,
    ClosedEngineTypedProgressClient, @unchecked Sendable
  {
    private enum BufferedCallback {
      case raw(Data)
      case typed(TypedHelperProgressEvent)
    }

    private let lock = NSLock()
    private let journalHandler: (@Sendable (Data) -> Void)?
    private let typedHandler: (@Sendable (TypedHelperProgressEvent) -> Void)?
    private let maximumBufferedDeliveries: Int
    private var deferringLiveDelivery: Bool
    private var bufferedCallbacks = [BufferedCallback]()
    private var overflowed = false

    public init(
      journalHandler: (@Sendable (Data) -> Void)? = nil,
      typedHandler: (@Sendable (TypedHelperProgressEvent) -> Void)? = nil,
      deferLiveDelivery: Bool = false,
      maximumBufferedDeliveries: Int = 256
    ) {
      self.journalHandler = journalHandler
      self.typedHandler = typedHandler
      self.deferringLiveDelivery = deferLiveDelivery
      self.maximumBufferedDeliveries = max(1, maximumBufferedDeliveries)
    }

    public func engineJournalDidAppend(_ completeLines: Data) {
      let deliverNow = lock.withLock { () -> Bool in
        if deferringLiveDelivery {
          if bufferedCallbacks.count < maximumBufferedDeliveries {
            bufferedCallbacks.append(.raw(completeLines))
          } else {
            overflowed = true
          }
          return false
        }
        return true
      }
      if deliverNow {
        journalHandler?(completeLines)
      }
    }

    public func helperDidEmitTypedProgress(_ encodedEvent: Data) {
      guard let event = try? TypedHelperProgressCodec.decodeEvent(encodedEvent) else {
        return
      }
      let deliverNow = lock.withLock { () -> Bool in
        if deferringLiveDelivery {
          if bufferedCallbacks.count < maximumBufferedDeliveries {
            bufferedCallbacks.append(.typed(event))
          } else {
            overflowed = true
          }
          return false
        }
        return true
      }
      if deliverNow {
        typedHandler?(event)
      }
    }

    /// Emits any inline durable journal replay embedded in `reply`, then drains
    /// all buffered live notifications in FIFO order under serialization and
    /// switches to direct delivery only once the buffer is empty.
    func deliverInlineReplayAndRelease(reply: TypedHelperAttachReply) {
      var lastEmittedSequence: UInt64 = 0
      if let replayed = reply.replayedJournalLines, !replayed.isEmpty {
        let chunks = TypedHelperProgressHub.splitLineBounded(
          replayed,
          maxBytes: TypedHelperProgressHub.maximumReplayChunkBytes
        )
        var runningOffset: UInt64 = 0
        var replaySequence = reply.replayStartEventSequence ?? 1
        for chunk in chunks {
          runningOffset += UInt64(chunk.count)
          let event = TypedHelperProgressEvent(
            eventSequence: replaySequence,
            bindingDigest: reply.bindingDigest,
            kind: .reconnectedReplay,
            helperPhase: reply.currentHelperPhase,
            journalLines: chunk,
            journalOffsetBytes: runningOffset,
            advisory: true
          )
          lastEmittedSequence = replaySequence
          replaySequence &+= 1
          if replaySequence == 0 { replaySequence = 1 }
          journalHandler?(chunk)
          typedHandler?(event)
        }
      }

      var typedOffsetThreshold: UInt64 = reply.journalOffsetBytes
      while true {
        let step = lock.withLock { () -> (callbacks: [BufferedCallback], emitResync: Bool)? in
          if bufferedCallbacks.isEmpty && !overflowed {
            deferringLiveDelivery = false
            return nil
          }
          let drained = bufferedCallbacks
          let needsResync = overflowed
          bufferedCallbacks.removeAll()
          overflowed = false
          return (drained, needsResync)
        }
        guard let step else { break }

        for item in step.callbacks {
          switch item {
          case .raw(let chunk):
            journalHandler?(chunk)
          case .typed(let event):
            if event.kind == .journalReset {
              typedOffsetThreshold = event.journalOffsetBytes ?? 0
            } else if event.kind == .journalAppend {
              if let offset = event.journalOffsetBytes,
                offset <= typedOffsetThreshold
              {
                continue
              }
              if let offset = event.journalOffsetBytes {
                typedOffsetThreshold = offset
              }
            }
            let orderedEvent: TypedHelperProgressEvent
            if event.eventSequence <= lastEmittedSequence {
              lastEmittedSequence &+= 1
              if lastEmittedSequence == 0 { lastEmittedSequence = 1 }
              orderedEvent = TypedHelperProgressEvent(
                schemaVersion: event.schemaVersion,
                eventSequence: lastEmittedSequence,
                bindingDigest: event.bindingDigest,
                kind: event.kind,
                helperPhase: event.helperPhase,
                journalLines: event.journalLines,
                journalOffsetBytes: event.journalOffsetBytes,
                error: event.error,
                advisory: event.advisory
              )
            } else {
              lastEmittedSequence = event.eventSequence
              orderedEvent = event
            }
            typedHandler?(orderedEvent)
          }
        }

        if step.emitResync {
          lastEmittedSequence &+= 1
          if lastEmittedSequence == 0 { lastEmittedSequence = 1 }
          let resync = TypedHelperProgressEvent(
            eventSequence: lastEmittedSequence,
            bindingDigest: reply.bindingDigest,
            kind: .resyncRequired,
            helperPhase: reply.currentHelperPhase,
            journalOffsetBytes: typedOffsetThreshold,
            advisory: true
          )
          typedHandler?(resync)
        }
      }
    }
  }

  /// Coordinates advisory typed + raw journal streaming across active runs and
  /// reconnected clients while keeping durable root-owned journals authoritative.
  ///
  /// All sink invocations run outside the internal lock so a slow or
  /// disconnected XPC peer can never block or fail the privileged run.
  final class TypedHelperProgressHub: @unchecked Sendable {
    /// Bounded raw chunk size per replay event so base64 JSON stays comfortably
    /// within `TypedHelperProgressEvent.maximumEncodedBytes` (256 KiB).
    static let maximumReplayChunkBytes = 131_072

    private enum PendingDelivery {
      case typedEvent(TypedHelperProgressEvent)
      case journalRetired(TypedHelperProgressEvent)
      case journalChunk(
        chunk: Data,
        startOffset: UInt64,
        endOffset: UInt64,
        isReset: Bool,
        event: TypedHelperProgressEvent
      )
    }

    private struct Subscriber {
      let id: UUID
      let bindingFilter: String?
      let typedSink: (any TypedHelperProgressSink)?
      let journalSink: (any EngineJournalProgressSink)?
      var isReplaying: Bool
      var runEnded: Bool
      var lastHelperPhase: String?
      var deliveredJournalOffsetBytes: UInt64
      var lastEmittedSequence: UInt64
      var overflowed: Bool
      var pendingJournalReset: Bool
      var pendingDeliveries: [PendingDelivery]
    }

    private struct ResolvedDelivery {
      let typedSink: (any TypedHelperProgressSink)?
      let typedEvent: TypedHelperProgressEvent?
      let rawSink: (any EngineJournalProgressSink)?
      let rawChunk: Data?
    }

    private let lock = NSLock()
    private let maximumPendingDeliveries: Int
    private var activeRunID: UUID?
    private var activeBindingDigest: String?
    private var currentHelperPhase: String?
    private var activeJournalOffsetBytes: UInt64 = 0
    private var nextEventSequence: UInt64 = 1
    private var subscribers = [UUID: Subscriber]()

    init(maximumPendingDeliveries: Int = 128) {
      self.maximumPendingDeliveries = max(1, maximumPendingDeliveries)
    }

    var activeSubscriberCount: Int {
      lock.withLock { subscribers.count }
    }

    func beginRun(
      bindingDigest: String?,
      submitterTypedSink: (any TypedHelperProgressSink)?,
      submitterJournalSink: (any EngineJournalProgressSink)?
    ) -> (runID: UUID, subscriberID: UUID?) {
      lock.withLock {
        let runID = UUID()
        activeRunID = runID
        activeBindingDigest = bindingDigest
        currentHelperPhase = nil
        activeJournalOffsetBytes = 0
        var subscriberID: UUID?
        if submitterTypedSink != nil || submitterJournalSink != nil {
          let id = UUID()
          subscribers[id] = Subscriber(
            id: id,
            bindingFilter: nil,
            typedSink: submitterTypedSink,
            journalSink: submitterJournalSink,
            isReplaying: false,
            runEnded: false,
            lastHelperPhase: nil,
            deliveredJournalOffsetBytes: 0,
            lastEmittedSequence: 0,
            overflowed: false,
            pendingJournalReset: false,
            pendingDeliveries: []
          )
          subscriberID = id
        }
        return (runID, subscriberID)
      }
    }

    func setActiveBindingDigest(_ bindingDigest: String) {
      lock.withLock {
        activeBindingDigest = bindingDigest
        if let phase = currentHelperPhase {
          for (id, var sub) in subscribers
          where !sub.runEnded && sub.bindingFilter == bindingDigest {
            sub.lastHelperPhase = phase
            subscribers[id] = sub
          }
        }
      }
    }

    func endRun(runID: UUID, submitterSubscriberID: UUID?) {
      lock.withLock {
        if let submitterSubscriberID {
          subscribers.removeValue(forKey: submitterSubscriberID)
        }
        if activeRunID == runID {
          let endedBinding = activeBindingDigest
          if let endedBinding {
            for (id, var sub) in subscribers where sub.bindingFilter == endedBinding {
              if sub.isReplaying {
                // Keep replaying subscriber alive until `attach` finishes
                // draining buffered completion/error/resync notifications, and
                // freeze its run-scoped helper phase snapshot once so a
                // same-binding restart's `endRun` cannot overwrite it.
                if !sub.runEnded {
                  sub.runEnded = true
                  sub.lastHelperPhase = currentHelperPhase ?? sub.lastHelperPhase
                  subscribers[id] = sub
                }
              } else {
                subscribers.removeValue(forKey: id)
              }
            }
          }
          activeRunID = nil
          activeBindingDigest = nil
          currentHelperPhase = nil
          activeJournalOffsetBytes = 0
        }
      }
    }

    func detachSubscriber(_ id: UUID) {
      lock.withLock {
        _ = subscribers.removeValue(forKey: id)
      }
    }

    /// Resets replay/offset state for active and replaying subscribers watching
    /// `bindingDigest` when an earlier uncommitted journal is retired before a
    /// fresh replacement journal begins.
    func noteJournalRetired(bindingDigest: String) {
      let (event, targets) = lock.withLock {
        () -> (TypedHelperProgressEvent, [any TypedHelperProgressSink]) in
        let effectiveBinding = activeBindingDigest ?? bindingDigest
        if activeBindingDigest == bindingDigest {
          activeJournalOffsetBytes = 0
        }
        let sequence = allocateSequenceLocked()
        let event = TypedHelperProgressEvent(
          eventSequence: sequence,
          bindingDigest: effectiveBinding,
          kind: .journalReset,
          helperPhase: currentHelperPhase,
          journalLines: nil,
          journalOffsetBytes: 0,
          advisory: true
        )
        var liveTargets = [any TypedHelperProgressSink]()
        for (id, var sub) in subscribers {
          if sub.runEnded {
            continue
          }
          if let filter = sub.bindingFilter, filter != bindingDigest {
            continue
          }
          if sub.isReplaying {
            if let phase = event.helperPhase {
              sub.lastHelperPhase = phase
            }
            if sub.pendingDeliveries.count < maximumPendingDeliveries {
              sub.pendingDeliveries.append(.journalRetired(event))
            } else {
              sub.overflowed = true
              sub.pendingJournalReset = true
            }
            subscribers[id] = sub
            continue
          }
          sub.deliveredJournalOffsetBytes = 0
          sub.lastEmittedSequence = max(sub.lastEmittedSequence, event.eventSequence)
          if let phase = event.helperPhase {
            sub.lastHelperPhase = phase
          }
          subscribers[id] = sub
          if let sink = sub.typedSink {
            liveTargets.append(sink)
          }
        }
        return (event, liveTargets)
      }
      for sink in targets {
        sink.didEmitTypedProgress(event)
      }
    }

    func emitHelperPhase(_ phase: String, bindingDigest: String? = nil) {
      let (event, targets) = lock.withLock {
        () -> (TypedHelperProgressEvent, [any TypedHelperProgressSink]) in
        currentHelperPhase = phase
        let effectiveBinding = bindingDigest ?? activeBindingDigest
        let sequence = allocateSequenceLocked()
        let event = TypedHelperProgressEvent(
          eventSequence: sequence,
          bindingDigest: effectiveBinding,
          kind: .helperPhase,
          helperPhase: phase,
          journalOffsetBytes: activeJournalOffsetBytes,
          advisory: true
        )
        return (event, collectTypedTargetsLocked(for: event, bindingDigest: effectiveBinding))
      }
      for sink in targets {
        sink.didEmitTypedProgress(event)
      }
    }

    func emitError(_ error: any Error, bindingDigest: String? = nil) {
      let payload = TypedHelperErrorPayload.from(error)
      let (event, targets) = lock.withLock {
        () -> (TypedHelperProgressEvent, [any TypedHelperProgressSink]) in
        let effectiveBinding = bindingDigest ?? activeBindingDigest
        let sequence = allocateSequenceLocked()
        let event = TypedHelperProgressEvent(
          eventSequence: sequence,
          bindingDigest: effectiveBinding,
          kind: .errorNotice,
          helperPhase: currentHelperPhase,
          journalOffsetBytes: activeJournalOffsetBytes,
          error: payload,
          advisory: true
        )
        return (event, collectTypedTargetsLocked(for: event, bindingDigest: effectiveBinding))
      }
      for sink in targets {
        sink.didEmitTypedProgress(event)
      }
    }

    func emitJournalChunk(_ completeLines: Data, isReset: Bool, offsetBytes: UInt64) {
      let chunks = Self.splitLineBounded(completeLines, maxBytes: Self.maximumReplayChunkBytes)
      guard !chunks.isEmpty else { return }

      var deliveries = [ResolvedDelivery]()

      lock.withLock {
        let effectiveBinding = activeBindingDigest
        let startOffset: UInt64 =
          offsetBytes >= UInt64(completeLines.count)
          ? offsetBytes - UInt64(completeLines.count)
          : 0
        var runningOffset = startOffset
        for (index, chunk) in chunks.enumerated() {
          let chunkStart = runningOffset
          let chunkEnd = runningOffset + UInt64(chunk.count)
          runningOffset = chunkEnd
          activeJournalOffsetBytes = chunkEnd
          let chunkIsReset = isReset && index == 0
          let sequence = allocateSequenceLocked()
          let kind: TypedHelperProgressEvent.Kind = chunkIsReset ? .journalReset : .journalAppend
          let event = TypedHelperProgressEvent(
            eventSequence: sequence,
            bindingDigest: effectiveBinding,
            kind: kind,
            helperPhase: currentHelperPhase,
            journalLines: chunk,
            journalOffsetBytes: chunkEnd,
            advisory: true
          )
          for (id, var sub) in subscribers {
            if sub.runEnded {
              continue
            }
            if let filter = sub.bindingFilter, filter != effectiveBinding {
              continue
            }
            if sub.isReplaying {
              if let phase = event.helperPhase {
                sub.lastHelperPhase = phase
              }
              if sub.pendingDeliveries.count < maximumPendingDeliveries {
                sub.pendingDeliveries.append(
                  .journalChunk(
                    chunk: chunk,
                    startOffset: chunkStart,
                    endOffset: chunkEnd,
                    isReset: chunkIsReset,
                    event: event
                  )
                )
              } else {
                sub.overflowed = true
              }
              subscribers[id] = sub
              continue
            }
            guard
              let sliced = Self.sliceForSubscriber(
                chunk: chunk,
                startOffset: chunkStart,
                endOffset: chunkEnd,
                isReset: chunkIsReset,
                deliveredOffset: sub.deliveredJournalOffsetBytes
              )
            else {
              continue
            }
            sub.deliveredJournalOffsetBytes = sliced.newDeliveredOffset
            sub.lastEmittedSequence = max(sub.lastEmittedSequence, event.eventSequence)
            subscribers[id] = sub
            let subscriberEvent: TypedHelperProgressEvent
            if sliced.data.count == chunk.count {
              subscriberEvent = event
            } else {
              subscriberEvent = TypedHelperProgressEvent(
                eventSequence: event.eventSequence,
                bindingDigest: event.bindingDigest,
                kind: event.kind,
                helperPhase: event.helperPhase,
                journalLines: sliced.data,
                journalOffsetBytes: chunkEnd,
                advisory: true
              )
            }
            deliveries.append(
              ResolvedDelivery(
                typedSink: sub.typedSink,
                typedEvent: sub.typedSink == nil ? nil : subscriberEvent,
                rawSink: sub.journalSink,
                rawChunk: sub.journalSink == nil ? nil : sliced.data
              )
            )
          }
        }
      }

      for delivery in deliveries {
        if let rawSink = delivery.rawSink, let rawChunk = delivery.rawChunk {
          rawSink.journalDidAppend(rawChunk)
        }
        if let typedSink = delivery.typedSink, let typedEvent = delivery.typedEvent {
          typedSink.didEmitTypedProgress(typedEvent)
        }
      }
    }

    /// Replays the durable root-owned journal from offset 0 for a reconnecting
    /// client, and attaches it to live events if `bindingDigest` is currently
    /// running.
    ///
    /// When `embedReplayInReply` is true and the durable journal fits within
    /// `TypedHelperAttachReply.maximumInlineReplayBytes`, the snapshot rides
    /// directly inside the returned `TypedHelperAttachReply` with reserved
    /// monotonic `replayStartEventSequence` so XPC clients receive strictly
    /// ordered, monotonic replay even when `isActive == false`.
    func attach(
      bindingDigest: String,
      workingDirectory: URL,
      expectedOwner: uid_t,
      typedSink: (any TypedHelperProgressSink)?,
      journalSink: (any EngineJournalProgressSink)?,
      embedReplayInReply: Bool = false,
      beforeSnapshotReadHook: (() -> Void)? = nil
    ) throws -> (reply: TypedHelperAttachReply, subscriberID: UUID?) {
      guard SHA256Digest(rawValue: bindingDigest) != nil else {
        throw ClosedEngineHelperError.invalidOperation
      }

      // Register under lock with `isReplaying = true` whenever any sink is
      // supplied — even if the binding is currently inactive or pre-binding —
      // so any `setActiveBindingDigest(bindingDigest)` or `beginRun` transition
      // while reading disk buffers live events cleanly and `reply.isActive == true`
      // always pairs with a registered live `subscriberID != nil`. Inactive
      // attachments detach under lock before returning.
      let (isActive, phase, subscriberID) = lock.withLock {
        () -> (Bool, String?, UUID?) in
        let active = activeRunID != nil && activeBindingDigest == bindingDigest
        let initialPhase = active ? currentHelperPhase : nil
        guard typedSink != nil || journalSink != nil else {
          return (active, initialPhase, nil)
        }
        let id = UUID()
        subscribers[id] = Subscriber(
          id: id,
          bindingFilter: bindingDigest,
          typedSink: typedSink,
          journalSink: journalSink,
          isReplaying: true,
          runEnded: false,
          lastHelperPhase: initialPhase,
          deliveredJournalOffsetBytes: 0,
          lastEmittedSequence: 0,
          overflowed: false,
          pendingJournalReset: false,
          pendingDeliveries: []
        )
        return (active, initialPhase, id)
      }

      beforeSnapshotReadHook?()

      let snapshot = Self.readDurableJournalSnapshot(
        bindingDigest: bindingDigest,
        workingDirectory: workingDirectory,
        expectedOwner: expectedOwner
      )
      let snapshotOffset = UInt64(snapshot?.count ?? 0)
      let inlineReplay: Data?
      if embedReplayInReply,
        let snapshot,
        !snapshot.isEmpty,
        snapshot.count <= TypedHelperAttachReply.maximumInlineReplayBytes
      {
        inlineReplay = snapshot
      } else {
        inlineReplay = nil
      }

      var replayStartSequence: UInt64?
      var replayLastSequence: UInt64 = 0
      if let inlineReplay {
        let chunks = Self.splitLineBounded(inlineReplay, maxBytes: Self.maximumReplayChunkBytes)
        if !chunks.isEmpty {
          let (startSeq, endSeq) = lock.withLock {
            allocateSequenceRangeLocked(count: UInt64(chunks.count))
          }
          replayStartSequence = startSeq
          replayLastSequence = endSeq
        }
      } else if let snapshot, !snapshot.isEmpty {
        let chunks = Self.splitLineBounded(snapshot, maxBytes: Self.maximumReplayChunkBytes)
        var runningOffset: UInt64 = 0
        for chunk in chunks {
          runningOffset += UInt64(chunk.count)
          let sequence = lock.withLock { allocateSequenceLocked() }
          replayLastSequence = sequence
          let replayEvent = TypedHelperProgressEvent(
            eventSequence: sequence,
            bindingDigest: bindingDigest,
            kind: .reconnectedReplay,
            helperPhase: phase,
            journalLines: chunk,
            journalOffsetBytes: runningOffset,
            advisory: true
          )
          journalSink?.journalDidAppend(chunk)
          typedSink?.didEmitTypedProgress(replayEvent)
        }
      }

      var finalIsActive = isActive
      var finalSubscriberID = subscriberID
      var finalPhase = phase
      if let subscriberID {
        lock.withLock {
          if var sub = subscribers[subscriberID] {
            sub.deliveredJournalOffsetBytes = snapshotOffset
            sub.lastEmittedSequence = replayLastSequence
            subscribers[subscriberID] = sub
          }
        }
        // Keep `isReplaying == true` throughout draining so live producers
        // cannot overtake buffered deliveries AND `endRun` cannot drop pending
        // completion/error/resync notifications. Flip to live or detach inside
        // the lock only once `pendingDeliveries` is empty and no overflow remains.
        while true {
          let batch = lock.withLock { () -> [ResolvedDelivery]? in
            guard var sub = subscribers[subscriberID] else {
              finalIsActive = false
              finalSubscriberID = nil
              finalPhase = nil
              return nil
            }
            if sub.pendingDeliveries.isEmpty && !sub.overflowed {
              let stillActive =
                !sub.runEnded && activeRunID != nil && activeBindingDigest == bindingDigest
              if stillActive {
                sub.isReplaying = false
                subscribers[subscriberID] = sub
                finalIsActive = true
                finalSubscriberID = subscriberID
                finalPhase = currentHelperPhase ?? sub.lastHelperPhase ?? phase
              } else {
                subscribers.removeValue(forKey: subscriberID)
                finalIsActive = false
                finalSubscriberID = nil
                finalPhase = nil
              }
              return nil
            }
            let drained = drainPendingLocked(
              &sub,
              bindingDigest: bindingDigest,
              fallbackPhase: phase
            )
            subscribers[subscriberID] = sub
            return drained
          }
          guard let batch else { break }
          for delivery in batch {
            if let rawSink = delivery.rawSink, let rawChunk = delivery.rawChunk {
              rawSink.journalDidAppend(rawChunk)
            }
            if let typedSink = delivery.typedSink, let typedEvent = delivery.typedEvent {
              typedSink.didEmitTypedProgress(typedEvent)
            }
          }
        }
      } else {
        let current = lock.withLock { () -> (Bool, String?) in
          let active = activeRunID != nil && activeBindingDigest == bindingDigest
          return (active, active ? currentHelperPhase : nil)
        }
        finalIsActive = current.0
        finalPhase = current.1
      }

      let reply = TypedHelperAttachReply(
        bindingDigest: bindingDigest,
        isActive: finalIsActive,
        hasDurableJournal: snapshot != nil,
        journalOffsetBytes: snapshotOffset,
        currentHelperPhase: finalPhase,
        replayedJournalLines: inlineReplay,
        replayStartEventSequence: replayStartSequence,
        advisory: true
      )
      return (reply, finalSubscriberID)
    }

    // MARK: Private lock helpers

    private func drainPendingLocked(
      _ sub: inout Subscriber,
      bindingDigest: String,
      fallbackPhase: String?
    ) -> [ResolvedDelivery] {
      var resolved = [ResolvedDelivery]()
      let items = sub.pendingDeliveries
      sub.pendingDeliveries.removeAll()
      let hadOverflow = sub.overflowed
      sub.overflowed = false

      for item in items {
        switch item {
        case .typedEvent(let event):
          guard let sink = sub.typedSink else { continue }
          let orderedEvent = monotonicEventLocked(event, for: &sub)
          resolved.append(
            ResolvedDelivery(
              typedSink: sink,
              typedEvent: orderedEvent,
              rawSink: nil,
              rawChunk: nil
            )
          )
        case .journalRetired(let event):
          sub.deliveredJournalOffsetBytes = 0
          guard let sink = sub.typedSink else { continue }
          let orderedEvent = monotonicEventLocked(event, for: &sub)
          resolved.append(
            ResolvedDelivery(
              typedSink: sink,
              typedEvent: orderedEvent,
              rawSink: nil,
              rawChunk: nil
            )
          )
        case .journalChunk(let chunk, let startOffset, let endOffset, let isReset, let event):
          guard
            let sliced = Self.sliceForSubscriber(
              chunk: chunk,
              startOffset: startOffset,
              endOffset: endOffset,
              isReset: isReset,
              deliveredOffset: sub.deliveredJournalOffsetBytes
            )
          else {
            continue
          }
          sub.deliveredJournalOffsetBytes = sliced.newDeliveredOffset
          let baseEvent: TypedHelperProgressEvent
          if sliced.data.count == chunk.count {
            baseEvent = event
          } else {
            baseEvent = TypedHelperProgressEvent(
              eventSequence: event.eventSequence,
              bindingDigest: event.bindingDigest,
              kind: event.kind,
              helperPhase: event.helperPhase,
              journalLines: sliced.data,
              journalOffsetBytes: endOffset,
              advisory: true
            )
          }
          let orderedEvent = monotonicEventLocked(baseEvent, for: &sub)
          resolved.append(
            ResolvedDelivery(
              typedSink: sub.typedSink,
              typedEvent: sub.typedSink == nil ? nil : orderedEvent,
              rawSink: sub.journalSink,
              rawChunk: sub.journalSink == nil ? nil : sliced.data
            )
          )
        }
      }

      if hadOverflow {
        if sub.pendingJournalReset {
          sub.deliveredJournalOffsetBytes = 0
          sub.pendingJournalReset = false
        }
        if let sink = sub.typedSink {
          let sequence = allocateSequenceLocked()
          sub.lastEmittedSequence = max(sub.lastEmittedSequence, sequence)
          let resyncPhase =
            sub.runEnded
            ? (sub.lastHelperPhase ?? fallbackPhase)
            : (sub.lastHelperPhase ?? currentHelperPhase ?? fallbackPhase)
          let resyncEvent = TypedHelperProgressEvent(
            eventSequence: sequence,
            bindingDigest: bindingDigest,
            kind: .resyncRequired,
            helperPhase: resyncPhase,
            journalOffsetBytes: sub.deliveredJournalOffsetBytes,
            advisory: true
          )
          resolved.append(
            ResolvedDelivery(
              typedSink: sink,
              typedEvent: resyncEvent,
              rawSink: nil,
              rawChunk: nil
            )
          )
        }
      }
      return resolved
    }

    private func monotonicEventLocked(
      _ event: TypedHelperProgressEvent,
      for sub: inout Subscriber
    ) -> TypedHelperProgressEvent {
      if event.eventSequence > sub.lastEmittedSequence {
        sub.lastEmittedSequence = event.eventSequence
        return event
      }
      let freshSequence = allocateSequenceLocked()
      sub.lastEmittedSequence = max(sub.lastEmittedSequence, freshSequence)
      return TypedHelperProgressEvent(
        schemaVersion: event.schemaVersion,
        eventSequence: freshSequence,
        bindingDigest: event.bindingDigest,
        kind: event.kind,
        helperPhase: event.helperPhase,
        journalLines: event.journalLines,
        journalOffsetBytes: event.journalOffsetBytes,
        error: event.error,
        advisory: event.advisory
      )
    }

    private static func sliceForSubscriber(
      chunk: Data,
      startOffset: UInt64,
      endOffset: UInt64,
      isReset: Bool,
      deliveredOffset: UInt64
    ) -> (data: Data, newDeliveredOffset: UInt64)? {
      if isReset {
        return (chunk, endOffset)
      }
      if endOffset <= deliveredOffset {
        return nil
      }
      if startOffset < deliveredOffset {
        let skip = Int(deliveredOffset - startOffset)
        guard skip < chunk.count else { return nil }
        let trimmed = Data(chunk.dropFirst(skip))
        guard !trimmed.isEmpty else { return nil }
        return (trimmed, endOffset)
      }
      return (chunk, endOffset)
    }

    private func allocateSequenceLocked() -> UInt64 {
      let current = nextEventSequence
      nextEventSequence &+= 1
      if nextEventSequence == 0 { nextEventSequence = 1 }
      return current
    }

    private func allocateSequenceRangeLocked(count: UInt64) -> (start: UInt64, end: UInt64) {
      let start = allocateSequenceLocked()
      var end = start
      if count > 1 {
        for _ in 1..<count {
          end = allocateSequenceLocked()
        }
      }
      return (start, end)
    }

    private func collectTypedTargetsLocked(
      for event: TypedHelperProgressEvent,
      bindingDigest: String?
    ) -> [any TypedHelperProgressSink] {
      var targets = [any TypedHelperProgressSink]()
      for (id, var sub) in subscribers {
        if sub.runEnded {
          continue
        }
        if let filter = sub.bindingFilter, filter != bindingDigest {
          continue
        }
        if sub.isReplaying {
          if let phase = event.helperPhase {
            sub.lastHelperPhase = phase
          }
          if sub.pendingDeliveries.count < maximumPendingDeliveries {
            sub.pendingDeliveries.append(.typedEvent(event))
          } else {
            sub.overflowed = true
          }
          subscribers[id] = sub
          continue
        }
        if let sink = sub.typedSink {
          sub.lastEmittedSequence = max(sub.lastEmittedSequence, event.eventSequence)
          subscribers[id] = sub
          targets.append(sink)
        }
      }
      return targets
    }

    static func readDurableJournalSnapshot(
      bindingDigest: String,
      workingDirectory: URL,
      expectedOwner: uid_t
    ) -> Data? {
      guard
        let journalURL = EngineJournalLocator.journalURL(
          workingDirectory: workingDirectory,
          bindingDigest: bindingDigest
        )
      else {
        return nil
      }
      let workFD = Darwin.open(
        workingDirectory.path,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW
      )
      guard workFD >= 0 else { return nil }
      defer { Darwin.close(workFD) }
      var workStat = stat()
      guard fstat(workFD, &workStat) == 0,
        (workStat.st_mode & S_IFMT) == S_IFDIR,
        workStat.st_mode & 0o077 == 0,
        workStat.st_uid == expectedOwner
      else {
        return nil
      }

      let journalsDirName = journalURL.deletingLastPathComponent().lastPathComponent
      let journalsFD = openat(
        workFD,
        journalsDirName,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW
      )
      guard journalsFD >= 0 else { return nil }
      defer { Darwin.close(journalsFD) }
      var journalsStat = stat()
      guard fstat(journalsFD, &journalsStat) == 0,
        (journalsStat.st_mode & S_IFMT) == S_IFDIR,
        journalsStat.st_mode & 0o077 == 0,
        journalsStat.st_uid == expectedOwner
      else {
        return nil
      }

      let fd = openat(
        journalsFD,
        journalURL.lastPathComponent,
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK
      )
      guard fd >= 0 else { return nil }
      defer { Darwin.close(fd) }

      var status = stat()
      guard fstat(fd, &status) == 0,
        (status.st_mode & S_IFMT) == S_IFREG,
        status.st_mode & 0o077 == 0,
        status.st_uid == expectedOwner,
        status.st_nlink == 1,
        status.st_size >= 0,
        status.st_size <= PinnedAsahiEngineExecutor.maximumTranscriptBytes
      else {
        return nil
      }
      if status.st_size == 0 {
        return Data()
      }
      let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
      guard let data = try? handle.read(upToCount: Int(status.st_size)),
        !data.isEmpty
      else {
        return nil
      }
      guard let lastNewline = data.lastIndex(of: 0x0A) else {
        return Data()
      }
      return Data(data[data.startIndex...lastNewline])
    }

    static func splitLineBounded(_ lines: Data, maxBytes: Int) -> [Data] {
      guard !lines.isEmpty else { return [] }
      let limit = max(1, maxBytes)
      var result = [Data]()
      var remaining = lines[...]
      while !remaining.isEmpty {
        if remaining.count <= limit {
          result.append(Data(remaining))
          break
        }
        let window = remaining.prefix(limit)
        if let boundary = window.lastIndex(of: 0x0A) {
          result.append(Data(remaining[remaining.startIndex...boundary]))
          remaining = remaining[remaining.index(after: boundary)...]
        } else if let nextBoundary = remaining.firstIndex(of: 0x0A) {
          result.append(Data(remaining[remaining.startIndex...nextBoundary]))
          remaining = remaining[remaining.index(after: nextBoundary)...]
        } else {
          result.append(Data(remaining))
          break
        }
      }
      return result
    }
  }

  /// Adapts the unchanged `EngineJournalTailer` (including its 4->3 rollback /
  /// atomic replace / truncation detection) into `TypedHelperProgressHub`
  /// without disturbing raw NDJSON forwarding.
  final class TypedHelperProgressJournalBridge: EngineJournalProgressSink,
    @unchecked Sendable
  {
    private let lock = NSLock()
    private let hub: TypedHelperProgressHub
    private let expectFreshJournal: Bool
    private var hasEmittedLines = false
    private var currentOffsetBytes: UInt64 = 0

    init(hub: TypedHelperProgressHub, expectFreshJournal: Bool = false) {
      self.hub = hub
      self.expectFreshJournal = expectFreshJournal
    }

    func journalDidAppend(_ completeLines: Data) {
      guard !completeLines.isEmpty else { return }
      let (isReset, updatedOffset) = lock.withLock { () -> (Bool, UInt64) in
        let replayFromSequenceOne =
          (hasEmittedLines || expectFreshJournal) && Self.startsWithSequenceOne(completeLines)
        if replayFromSequenceOne {
          currentOffsetBytes = UInt64(completeLines.count)
        } else {
          currentOffsetBytes += UInt64(completeLines.count)
        }
        hasEmittedLines = true
        return (replayFromSequenceOne, currentOffsetBytes)
      }
      hub.emitJournalChunk(completeLines, isReset: isReset, offsetBytes: updatedOffset)
    }

    static func startsWithSequenceOne(_ chunk: Data) -> Bool {
      guard let firstLine = firstNonEmptyLine(in: chunk),
        let object = try? JSONSerialization.jsonObject(with: firstLine) as? [String: Any],
        let number = object["sequence"] as? NSNumber,
        CFGetTypeID(number) != CFBooleanGetTypeID(),
        !CFNumberIsFloatType(number)
      else {
        return false
      }
      return number.int64Value == 1
    }

    private static func firstNonEmptyLine(in data: Data) -> Data? {
      var start = data.startIndex
      while start < data.endIndex {
        if let newline = data[start...].firstIndex(of: 0x0A) {
          if newline > start {
            return Data(data[start..<newline])
          }
          start = data.index(after: newline)
        } else {
          return Data(data[start...])
        }
      }
      return nil
    }
  }
#endif
