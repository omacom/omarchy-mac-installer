import Foundation

struct RecoveryFailure: Error { let message: String }

@main struct RecoveryInstallationJournalCheck {
  enum Injected: Error { case stop }
  static func main() throws {
    for phase in RecoveryInstallationPhase.allCases {
      let record = RecoveryInstallationJournal(
        operation: "operation-" + UUID().uuidString, systemUUID: "system", groupUUID: "group",
        espUUID: "esp", stage1SHA256: "first", stage2SHA256: "second", originalFiles: [],
        replacedISC: false, iscVarWasPresent: false, phase: phase)
      let resumed = try JSONDecoder().decode(
        RecoveryInstallationJournal.self, from: JSONEncoder().encode(record))
      try resumed.validate(
        system: "system", group: "group", esp: "esp", stage1: "first", stage2: "second")
      precondition(resumed.phase == phase)
      precondition(resumed.operationKind == .install)
      let updateRecord = RecoveryInstallationJournal(
        operation: "operation-" + UUID().uuidString, systemUUID: "system", groupUUID: "group",
        espUUID: "esp", stage1SHA256: "first", stage2SHA256: "second", originalFiles: [],
        replacedISC: false, iscVarWasPresent: false, phase: phase, kind: .update)
      let resumedUpdate = try JSONDecoder().decode(
        RecoveryInstallationJournal.self, from: JSONEncoder().encode(updateRecord))
      precondition(resumedUpdate.operationKind == .update)
      try resumedUpdate.validate(
        system: "system", group: "group", esp: "esp", stage1: "first", stage2: "second",
        expectedKind: .update)
      // In-place update resumes cleanly against a refreshed validated live Stage 2
      // (for example after Linux ran `update-m1n1`), while stage1SHA256 still
      // pins the exact staged Stage 1 build.
      try resumedUpdate.validate(
        system: "system", group: "group", esp: "esp", stage1: "first", stage2: "refreshed",
        expectedKind: .update)
      do {
        try resumedUpdate.validate(
          system: "system", group: "group", esp: "esp", stage1: "different-stage1",
          stage2: "second", expectedKind: .update)
        preconditionFailure("Update journal accepted changed Stage 1")
      } catch {}
      let machoSamePlan = resumedUpdate.planUpdateResume(
        isMachO: true, receiptStage2SHA256: "second", liveStage2SHA256: "second")
      let machoRefreshedPlan = resumedUpdate.planUpdateResume(
        isMachO: true, receiptStage2SHA256: "second", liveStage2SHA256: "refreshed")
      let rawRefreshedPlan = resumedUpdate.planUpdateResume(
        isMachO: false, receiptStage2SHA256: "second", liveStage2SHA256: "refreshed")
      if phase.mayRestoreFiles {
        precondition(
          machoRefreshedPlan
            == UpdateResumePlan(
              restoreFiles: true, syncConfinedBundle: false, effectivePhase: .prepared))
        precondition(
          rawRefreshedPlan
            == UpdateResumePlan(
              restoreFiles: true, syncConfinedBundle: false, effectivePhase: .prepared))
      } else if phase == .committed {
        precondition(
          machoSamePlan
            == UpdateResumePlan(
              restoreFiles: false, syncConfinedBundle: true, effectivePhase: .committed))
        // Committed update resumed after Linux refreshed Stage 2 must re-run
        // finalize/commit (without repeating bputil or kmutil) so baseline and
        // receipt stay in sync with the live ESP bundle.
        precondition(
          machoRefreshedPlan
            == UpdateResumePlan(
              restoreFiles: false, syncConfinedBundle: true, effectivePhase: .finalizing))
        precondition(
          rawRefreshedPlan
            == UpdateResumePlan(
              restoreFiles: false, syncConfinedBundle: false, effectivePhase: .finalizing))
        let staleReceiptPlan = resumedUpdate.planUpdateResume(
          isMachO: false, receiptStage2SHA256: "older", liveStage2SHA256: "second")
        precondition(
          staleReceiptPlan
            == UpdateResumePlan(
              restoreFiles: false, syncConfinedBundle: false, effectivePhase: .finalizing))
      } else {
        // Post-enrollment Mach-O resume must sync boot-ctxr.bin before verify/enroll.
        precondition(
          machoRefreshedPlan
            == UpdateResumePlan(
              restoreFiles: false, syncConfinedBundle: true, effectivePhase: phase))
        precondition(
          rawRefreshedPlan
            == UpdateResumePlan(
              restoreFiles: false, syncConfinedBundle: false, effectivePhase: phase))
      }
      do {
        try resumedUpdate.validate(
          system: "system", group: "group", esp: "esp", stage1: "first", stage2: "second",
          expectedKind: .install)
        preconditionFailure("Update journal accepted by install")
      } catch {}
      do {
        try resumed.validate(
          system: "other", group: "group", esp: "esp", stage1: "first", stage2: "second")
        preconditionFailure("Changed target accepted")
      } catch {}
      do {
        try resumed.validate(
          system: "system", group: "group", esp: "esp", stage1: "first", stage2: "new")
        preconditionFailure("Changed bundle accepted")
      } catch {}
    }
    precondition(RecoveryInstallationPhase.bundleInstalled.mayRestoreFiles)
    precondition(!RecoveryInstallationPhase.enrollmentRequested.mayRestoreFiles)
    precondition(RecoveryInstallationPhase.enrollmentRequested.needsEnrollment)
    precondition(!RecoveryInstallationPhase.enrolled.needsEnrollment)
    precondition(!RecoveryInstallationPhase.finalizing.mayRestoreFiles)
    let steps = [
      "policyRequested", "authorize", "policyAuthorized", "bundle", "bundleInstalled",
      "verify", "enrollmentRequested", "enroll", "enrolled", "finalizing",
      "finalize", "commit", "committed",
    ]
    for stop in steps {
      var observed = [String]()
      var durable = RecoveryInstallationPhase.prepared
      func step(_ name: String) throws {
        observed.append(name)
        if name == stop { throw Injected.stop }
      }
      do {
        try RecoveryInstallationCoordinator.run(
          phase: .prepared,
          persist: { phase in
            try step(phase.rawValue)
            durable = phase
          },
          authorizePolicy: { try step("authorize") }, installBundle: { try step("bundle") },
          verifyBundle: { try step("verify") }, enroll: { try step("enroll") },
          finalize: { try step("finalize") }, commit: { try step("commit") })
        preconditionFailure("Fault was not injected")
      } catch Injected.stop {}
      precondition(observed == Array(steps.prefix(through: steps.firstIndex(of: stop)!)))
      if observed.contains("enroll") { precondition(!durable.mayRestoreFiles) }
      if observed.contains("finalize") { precondition(durable == .finalizing) }
    }
    for phase in [
      RecoveryInstallationPhase.enrollmentRequested, .enrolled, .finalizing, .committed,
    ] {
      var invoked = [String]()
      try RecoveryInstallationCoordinator.run(
        phase: phase, persist: { _ in },
        authorizePolicy: { preconditionFailure("Repeated policy mutation") },
        installBundle: { preconditionFailure("Overwrote retained bundle") },
        verifyBundle: { invoked.append("verify") }, enroll: { invoked.append("enroll") },
        finalize: { invoked.append("finalize") }, commit: { invoked.append("commit") })
      precondition(invoked.first == "verify")
      precondition(invoked.contains("enroll") == (phase == .enrollmentRequested))
      precondition(invoked.contains("finalize") == (phase != .committed))
    }
    print("PASS installation interruption phases, target/build binding and ambiguous enrollment")
  }
}
