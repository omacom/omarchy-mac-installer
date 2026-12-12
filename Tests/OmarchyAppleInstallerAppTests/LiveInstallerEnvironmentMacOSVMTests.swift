import Foundation
import OmarchyAppleInstallerTrustCore
import OmarchyInstallerUXCore
import Testing

@testable import OmarchyAppleInstallerApp

struct LiveInstallerEnvironmentMacOSVMTests {
  private struct EngineRunFailed: Error {}

  private func authorization() throws -> MachineOwnerAuthorization {
    try MachineOwnerAuthorization(username: "owner", password: Data("owner-password".utf8))
  }

  private func environmentHoldingAuthorization() async throws -> LiveInstallerEnvironment {
    let environment = LiveInstallerEnvironment()
    try await environment.holdingMacOSVMAuthorization(authorization(), setUpMacOSVM: true) {}
    #expect(environment.holdsMacOSVMAuthorization)
    return environment
  }

  @Test func executeRefusesTheVMBeforeAnythingWhenNoPlanOffersIt() async throws {
    let environment = LiveInstallerEnvironment()
    do {
      _ = try await environment.execute(
        operation: .install, authorization: authorization(), encryptLinuxDisk: true,
        setUpMacOSVM: true, macOSVMAccount: nil, journal: { _ in })
      Issue.record("the VM must be refused without an eligible plan")
    } catch let failure as InstallerPreSubmissionFailure {
      #expect(failure.underlying.localizedDescription == PlainLanguage.macOSVMModelUnsupported)
    }
    #expect(!environment.holdsMacOSVMAuthorization)
  }

  @Test func executeWithoutAPlanIsRefusedAndStoresNoAuthorization() async throws {
    let environment = LiveInstallerEnvironment()
    do {
      _ = try await environment.execute(
        operation: .install, authorization: authorization(), encryptLinuxDisk: true,
        setUpMacOSVM: false, macOSVMAccount: nil, journal: { _ in })
      Issue.record("an install without a plan must be refused")
    } catch let failure as InstallerPreSubmissionFailure {
      guard case InstallerAppError.approvalUnavailable = failure.underlying else {
        Issue.record("unexpected refusal \(failure.underlying)")
        return
      }
    }
    #expect(!environment.holdsMacOSVMAuthorization)
  }

  @Test func aSuccessfulInstallThatSetsUpTheVMKeepsTheAuthorization() async throws {
    let environment = LiveInstallerEnvironment()
    let result = try await environment.holdingMacOSVMAuthorization(
      authorization(), setUpMacOSVM: true
    ) {
      #expect(!environment.holdsMacOSVMAuthorization)
      return 7
    }
    #expect(result == 7)
    #expect(environment.holdsMacOSVMAuthorization)
    environment.discardMacOSVMAuthorization()
    #expect(!environment.holdsMacOSVMAuthorization)
  }

  @Test func aSuccessfulInstallWithoutTheVMDropsAnEarlierAuthorization() async throws {
    let environment = try await environmentHoldingAuthorization()
    try await environment.holdingMacOSVMAuthorization(authorization(), setUpMacOSVM: false) {
      #expect(!environment.holdsMacOSVMAuthorization)
    }
    #expect(!environment.holdsMacOSVMAuthorization)
  }

  @Test func aFailedEngineRunDropsTheAuthorization() async throws {
    let environment = try await environmentHoldingAuthorization()
    await #expect(throws: EngineRunFailed.self) {
      try await environment.holdingMacOSVMAuthorization(authorization(), setUpMacOSVM: true) {
        throw EngineRunFailed()
      }
    }
    #expect(!environment.holdsMacOSVMAuthorization)
  }

  @Test func replanningDropsTheAuthorization() async throws {
    let environment = try await environmentHoldingAuthorization()
    do {
      _ = try await environment.preparePlan(omarchyBytes: nil, progress: { _ in })
      Issue.record("a plan without an inspection must be refused")
    } catch InstallerAppError.inspectionRequired {
    }
    #expect(!environment.holdsMacOSVMAuthorization)
  }

  @Test func noPlanMeansNoHostFactsAndNoStep() async throws {
    let environment = LiveInstallerEnvironment()
    #expect(await environment.macOSVMHostFacts() == nil)
    await #expect(throws: MacOSVMStepRunner.Failure.self) {
      try await environment.prepareMacOSVMTransfer()
    }
    await #expect(throws: MacOSVMStepRunner.Failure.self) {
      try await environment.downloadMacOSVMImage { _ in }
    }
    await #expect(throws: MacOSVMStepRunner.Failure.self) {
      try await environment.runMacOSVMStep { _ in }
    }
  }

  @Test func anInstallWhoseConfLacksTheVMLineDropsTheAuthorization() async throws {
    let environment = try await environmentHoldingAuthorization()
    let recorded = try await environment.holdingMacOSVMAuthorization(
      authorization(), setUpMacOSVM: true, keep: { $0 }, during: { false })
    #expect(!recorded)
    #expect(!environment.holdsMacOSVMAuthorization)
  }

  @Test func anAuthorizationDroppedMidRunIsNotStoredAgain() async throws {
    let environment = LiveInstallerEnvironment()
    try await environment.holdingMacOSVMAuthorization(authorization(), setUpMacOSVM: true) {
      environment.discardMacOSVMAuthorization()
    }
    #expect(!environment.holdsMacOSVMAuthorization)
  }

  @Test func onlyAConfirmedVMLineLetsTheStepRun() {
    for handoff in [
      InstallConfHandoff.recorded, .macOSVMAccountNotSaved, .macOSVMAccountUnconfirmed,
    ] {
      #expect(handoff.recordedMacOSVM)
    }
    #expect(!InstallConfHandoff.notRecorded.recordedMacOSVM)
    #expect(!InstallConfHandoff.unconfirmed(encrypt: true).recordedMacOSVM)
  }

  @Test func theCompletionSaysWhyTheVMWasNotSetUp() {
    let steps = ["enterOneTrueRecovery"]
    let skipped = LiveInstallerEnvironment.completionDisplay(
      nextAction: .enterRecovery, requiredHumanSteps: steps, installConf: .notRecorded,
      macOSVMRequested: true, macOSVMRecorded: false)
    #expect(!skipped.macOSVMRecorded)
    #expect(skipped.handoff?.warning?.contains(PlainLanguage.macOSVMNotRecorded) == true)
    #expect(skipped.handoff?.warning?.contains(PlainLanguage.encryptionChoiceNotRecorded) == true)

    let media = LiveInstallerEnvironment.completionDisplay(
      nextAction: .attachInstallationMedia, requiredHumanSteps: steps, macOSVMRequested: true,
      macOSVMRecorded: false)
    #expect(!media.macOSVMRecorded)
    #expect(media.handoff?.warning == PlainLanguage.macOSVMNotRecorded)

    let fine = LiveInstallerEnvironment.completionDisplay(
      nextAction: .enterRecovery, requiredHumanSteps: steps, installConf: .recorded,
      macOSVMRequested: true, macOSVMRecorded: true)
    #expect(fine.macOSVMRecorded)
    #expect(fine.handoff?.warning == nil)

    let unticked = LiveInstallerEnvironment.completionDisplay(
      nextAction: .enterRecovery, requiredHumanSteps: steps, installConf: .recorded)
    #expect(unticked.macOSVMRecorded)
  }

  @Test func macOSFreeSpaceCountsForResizeAndFreeSpacePlans() {
    func free(_ kind: String, source: String = "disk0s2") -> UInt64? {
      LiveInstallerEnvironment.macOSFreeBeforeAllocation(
        candidateKind: kind, sourceIdentifier: source, physicalStoreIdentifier: "disk0s2",
        containerFreeBytes: 300_000_000_000, reservedBytes: 20_000_000_000)
    }
    #expect(free("resize") == 280_000_000_000)
    #expect(free("free", source: "free-1") == 280_000_000_000)
    #expect(free("resize", source: "disk0s5") == nil)
    #expect(free("replace") == nil)
    #expect(
      LiveInstallerEnvironment.macOSFreeBeforeAllocation(
        candidateKind: "free", sourceIdentifier: "x", physicalStoreIdentifier: "disk0s2",
        containerFreeBytes: 10, reservedBytes: 20) == 0)
  }
}
