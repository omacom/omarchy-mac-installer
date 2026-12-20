import Foundation
import OmarchyAppleInstallerTrustCore

struct EngineInspectionRunner: Sendable {
  /// Native Swift inspection using an already-probed `StorageTopology` and
  /// `HostFirmwareProfile` (zero engine archive unpack, zero Python subprocess).
  func inspectNative(
    topology: StorageTopology,
    firmware: HostFirmwareProfile,
    metadata: InstallerPayloadMetadata,
    firmwareCatalog: FirmwareCatalog = .current,
    signedHardwareProfile: ResolvedBoardHardwareProfile? = nil,
    requireFirmwareEligibility: Bool = false
  ) throws -> EngineInspectionResult {
    let output = try NativeInstallPlanner(
      firmwareCatalog: firmwareCatalog,
      signedHardwareProfile: signedHardwareProfile
    ).inspect(
      topology: topology,
      firmware: firmware,
      metadata: metadata,
      requireFirmwareEligibility: requireFirmwareEligibility
    )
    return EngineInspectionResult(
      transcript: output.transcript,
      validated: output.validated,
      recognition: output.recognition
    )
  }

  /// Explicit Python engine archive inspection adapter retained for fallback,
  /// repair manifests, and canary verification.
  func inspect() async throws -> EngineInspectionResult {
    let scratch = try scratchDirectory()
    let archive = try ValidationEngineArtifactLocator().locate()
    return try await inspect(archive, in: scratch)
  }

  func inspect(
    _ archive: PinnedAsahiEngineArchive
  ) async throws -> EngineInspectionResult {
    try await inspect(archive, in: scratchDirectory())
  }

  private func inspect(
    _ archive: PinnedAsahiEngineArchive,
    in scratch: URL
  ) async throws -> EngineInspectionResult {
    let transcript = try await PinnedAsahiEngineExecutor().inspect(
      archive,
      in: scratch
    )
    return EngineInspectionResult(
      transcript: transcript,
      validated: try AppleInstallerTrustCore()
        .validateEngineTranscript(transcript)
    )
  }

  private func scratchDirectory() throws -> URL {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(
      InstallerProductIdentity.appIdentifier + "-engine",
      isDirectory: true
    )
    if !FileManager.default.fileExists(atPath: directory.path) {
      try FileManager.default.createDirectory(
        at: directory,
        withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o700]
      )
    }
    return directory
  }
}

struct EngineInspectionResult: Sendable {
  let transcript: Data
  let validated: ValidatedEngineTranscript
  let recognition: StorageInstallRecognition?

  init(
    transcript: Data,
    validated: ValidatedEngineTranscript,
    recognition: StorageInstallRecognition? = nil
  ) {
    self.transcript = transcript
    self.validated = validated
    self.recognition = recognition
  }
}

enum InstallerAppError: Error {
  case hostChanged
  case workspaceUnavailable
  case inspectionRequired
  case approvalUnavailable
  case previewFixtureUnavailable
}
