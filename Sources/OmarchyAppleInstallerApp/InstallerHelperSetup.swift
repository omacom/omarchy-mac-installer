import Foundation
import OmarchyAppleInstallerTrustCore
import OmarchyInstallerUXCore
import os

/// The app's one way to check and install its privileged helper, shared by
/// the install flow and the removal sheet. It keeps no credential.
enum InstallerHelperSetup {
  private static let logger = Logger(
    subsystem: InstallerProductIdentity.appIdentifier, category: "helper")

  /// Builds that declare their helper for `SMJobBless` install it with that;
  /// builds signed ad hoc, which `SMJobBless` refuses, install it themselves.
  static let declared = SMJobBlessInstallerHelperBlesser.isDeclared()
  static let canInstall = declared || AdHocInstallerHelperBlesser.isAvailable()

  private static var blesser: any InstallerHelperBlessing {
    if declared { return SMJobBlessInstallerHelperBlesser() }
    if canInstall { return AdHocInstallerHelperBlesser() }
    return UnavailableInstallerHelperBlesser()
  }

  private static let provisioner = InstallerHelperProvisioner(
    probe: SystemInstallerHelperProbe(submitter: submitter),
    blesser: blesser,
    credentialValidator: OpenDirectoryMachineOwnerCredentialValidator(),
    administrators: OpenDirectoryAdministratorMembership(),
    bundledHelperVersion: InstallerHelperProvisioner.bundledHelperVersion(),
    housekeeping: SystemInstallerHelperHousekeeping(submitter: submitter)
  )

  static var display: HelperDisplay {
    HelperDisplay(status: provisioner.registrationStatus, canInstall: canInstall)
  }

  /// Checks passive launchd/binary state first so a stopped mismatched helper
  /// reports `.outdated` without waking it over XPC.
  static func probeDisplay() async -> HelperDisplay {
    await probeDisplay(
      passiveStatus: {
        let observation = await StartupHelperWorkProbe(submitter: submitter).observeDetailed()
        return StartupHelperWorkProbe.passiveHelperStatus(
          observation: observation, canInstall: canInstall)
      },
      liveProbe: { await provisioner.probeStatus() },
      canInstall: canInstall
    )
  }

  static func probeDisplay(
    passiveStatus: @Sendable () async -> InstallerHelperStatus?,
    liveProbe: @Sendable () async -> InstallerHelperStatus,
    canInstall: Bool
  ) async -> HelperDisplay {
    if let passive = await passiveStatus() {
      return HelperDisplay(status: passive, canInstall: canInstall)
    }
    return HelperDisplay(status: await liveProbe(), canInstall: canInstall)
  }

  /// A connection to the helper from the bundled release configuration.
  @Sendable static func submitter() throws -> AuthenticatedEngineXPCSubmitter {
    let configuration = try InstallerReleaseConfigurationLocator().loadFromMainBundle()
    return try AuthenticatedEngineXPCSubmitter(
      machServiceName: configuration.helperMachServiceName,
      helperCodeSigningRequirement: configuration.helperCodeSigningRequirement
    )
  }

  /// A connection for Remove Omarchy that pins the live XPC peer to the exact
  /// `cdhash` of this app's bundled helper binary whenever `canInstall` is true,
  /// preventing a still-running older same-team / same-version daemon from
  /// servicing review or confirmed removal after an in-place app upgrade.
  @Sendable static func removalSubmitter() throws -> AuthenticatedEngineXPCSubmitter {
    let configuration = try InstallerReleaseConfigurationLocator().loadFromMainBundle()
    let requirement: String
    if canInstall {
      guard
        let pinned = StartupHelperWorkProbe.bundledHelperPinnedCodeSigningRequirement(
          baseRequirement: configuration.helperCodeSigningRequirement
        )
      else {
        throw EngineXPCSubmissionError.invalidCodeSigningRequirement
      }
      requirement = pinned
    } else {
      requirement = configuration.helperCodeSigningRequirement
    }
    return try AuthenticatedEngineXPCSubmitter(
      machServiceName: configuration.helperMachServiceName,
      helperCodeSigningRequirement: requirement,
      requireDirectRemovalEndpoint: canInstall
    )
  }

  /// Makes the helper ready for the action just authorized. Throws
  /// `EngineXPCSubmissionError.machineOwnerCredentialsRejected` for wrong
  /// credentials and `InstallerHelperSetupError` for everything else.
  static func ensure(
    _ authorization: MachineOwnerAuthorization, reenablingSwitchedOff: Bool = false
  ) async throws {
    switch await provisioner.ensureCurrent(
      authorization, reenablingSwitchedOff: reenablingSwitchedOff)
    {
    case .alreadyCurrent, .installedSilently, .installedWithDialog:
      return
    case .credentialsRejected:
      throw EngineXPCSubmissionError.machineOwnerCredentialsRejected
    case .notAdministrator:
      throw InstallerHelperSetupError.notAdministrator
    case .cancelled:
      throw InstallerHelperSetupError.cancelled
    case .disabled:
      throw InstallerHelperSetupError.switchedOff
    case .busy:
      throw InstallerHelperSetupError.busy
    case .unavailable:
      throw InstallerHelperSetupError.unavailable
    case .failed(let message):
      logger.error("Helper setup failed: \(message, privacy: .public)")
      throw InstallerHelperSetupError.failed(message)
    }
  }
}
