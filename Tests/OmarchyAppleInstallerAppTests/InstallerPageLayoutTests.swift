#if os(macOS)
  import AppKit
  import Observation
  import OmarchyAppleInstallerTrustCore
  import OmarchyInstallerUXCore
  import RecoveryAccountCore
  import SwiftUI
  import XCTest
  @testable import OmarchyAppleInstallerApp

  @MainActor
  final class InstallerPageLayoutTests: XCTestCase {
    func testColumnMetricsMatchStableWindowMinimum() {
      let requiredWidth =
        InstallerPageMetrics.columnWidth + InstallerPageMetrics.columnMargin * 2
      XCTAssertGreaterThan(700, requiredWidth)
      XCTAssertEqual(OmarchyTheme.cardRadius, 12)
      XCTAssertEqual(OmarchyTheme.controlRadius, 8)
    }

    func testPageLayoutKeepsHeaderAndFooterPinnedAcrossContentHeights() throws {
      let short = try hostLayout(contentAlignment: .center, rowCount: 1)
      defer { short.window.close() }
      let tall = try hostLayout(contentAlignment: .top, rowCount: 30)
      defer { tall.window.close() }

      XCTAssertEqual(short.header.minY, tall.header.minY, accuracy: 1)
      XCTAssertEqual(short.header.maxY, tall.header.maxY, accuracy: 1)
      XCTAssertEqual(short.footer.minY, tall.footer.minY, accuracy: 1)
      XCTAssertEqual(short.footer.maxY, tall.footer.maxY, accuracy: 1)
    }

    func testCenteredContentSitsEquidistantBetweenHeaderAndFooter() throws {
      let window = NSWindow(
        contentRect: CGRect(x: 0, y: 0, width: 760, height: 500),
        styleMask: [.titled, .fullSizeContentView],
        backing: .buffered,
        defer: false
      )
      window.titlebarAppearsTransparent = true
      window.titleVisibility = .hidden
      window.isReleasedWhenClosed = false
      defer { window.close() }
      var headerFrame: CGRect?
      var contentFrame: CGRect?
      var footerFrame: CGRect?
      let view = NSHostingView(
        rootView: InstallerPageLayout(
          contentAlignment: .center,
          footerAlignment: .trailing
        ) {
          VStack(spacing: Space.s + Space.xxs) {
            OmarchyWordmark()
              .frame(maxWidth: 396, maxHeight: 93)
            HStack(spacing: Space.s + Space.xxs) {
              Text("SIMULATED MAC · 464 GB FREE · 230 GB FOR OMARCHY")
                .font(OmarchyTheme.eyebrow)
              StatusBadge(text: "Supported", kind: .ok)
              StatusBadge(text: "Edge", kind: .ok)
            }
          }
          .onGeometryChange(for: CGRect.self) {
            $0.frame(in: .named("page"))
          } action: {
            headerFrame = $0
          }
        } content: {
          VStack(alignment: .leading, spacing: Space.s) {
            Text("Finish setup")
              .font(OmarchyTheme.heading)
              .padding(.bottom, Space.xs)
            ForEach(
              PlainLanguage.recoverySteps(for: [
                "enterOneTrueRecovery", "authenticateMachineOwner",
              ])
            ) { step in
              RecoveryStepRow(step: step)
            }
          }
          .onGeometryChange(for: CGRect.self) {
            $0.frame(in: .named("page"))
          } action: {
            contentFrame = $0
          }
        } actions: {
          Button("Shut down") {}
            .omarchyPrimaryButton()
            .onGeometryChange(for: CGRect.self) {
              $0.frame(in: .named("page"))
            } action: {
              footerFrame = $0
            }
        }
        .frame(width: 760, height: 500)
        .ignoresSafeArea(.container, edges: .top)
        .coordinateSpace(.named("page"))
      )
      window.contentView = view
      for _ in 0..<15 {
        view.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.02))
        if headerFrame != nil, contentFrame != nil, footerFrame != nil { break }
      }
      let header = try XCTUnwrap(headerFrame)
      let content = try XCTUnwrap(contentFrame)
      let footer = try XCTUnwrap(footerFrame)
      let gapAbove = content.minY - header.maxY
      let gapBelow = footer.minY - content.maxY
      XCTAssertEqual(
        gapAbove, gapBelow, accuracy: 2,
        "header=\(header) content=\(content) footer=\(footer) gapAbove=\(gapAbove) gapBelow=\(gapBelow)"
      )
    }

    func testRecoveryStepsFitWithoutClippingInDefaultWindow() throws {
      let window = NSWindow(
        contentRect: CGRect(x: 0, y: 0, width: 760, height: 500),
        styleMask: [.titled, .fullSizeContentView],
        backing: .buffered,
        defer: false
      )
      window.titlebarAppearsTransparent = true
      window.titleVisibility = .hidden
      window.isReleasedWhenClosed = false
      defer { window.close() }
      var headerFrame: CGRect?
      var contentFrame: CGRect?
      var footerFrame: CGRect?
      let handoff = HandoffDisplay(
        headline: PlainLanguage.recoveryHeadline,
        steps: PlainLanguage.recoverySteps(
          for: ["enterOneTrueRecovery", "authenticateMachineOwner"]
        ),
        warning: nil
      )
      let warningHandoff = HandoffDisplay(
        headline: PlainLanguage.recoveryHeadline,
        steps: handoff.steps,
        warning: "Test warning"
      )
      let alignment = OnePageInstallerView.pageContentAlignment(
        for: .awaitingRecovery(handoff),
        hasPendingRecoveryHandoff: false
      )
      XCTAssertEqual(alignment, .center)
      XCTAssertEqual(
        OnePageInstallerView.pageContentAlignment(
          for: .awaitingRecovery(warningHandoff),
          hasPendingRecoveryHandoff: false
        ),
        .top
      )
      let view = NSHostingView(
        rootView: InstallerPageLayout(
          contentAlignment: alignment,
          footerAlignment: .trailing
        ) {
          VStack(spacing: Space.s + Space.xxs) {
            OmarchyWordmark()
              .frame(maxWidth: 396, maxHeight: 93)
            HStack(spacing: Space.s + Space.xxs) {
              Text("APPLE M4 · 464 GB FREE · 230 GB FOR OMARCHY")
                .font(OmarchyTheme.eyebrow)
              StatusBadge(text: "Supported", kind: .ok)
              StatusBadge(text: "Edge", kind: .ok)
            }
          }
          .onGeometryChange(for: CGRect.self) {
            $0.frame(in: .named("page"))
          } action: {
            headerFrame = $0
          }
        } content: {
          VStack(alignment: .leading, spacing: Space.s) {
            Text(handoff.headline)
              .font(OmarchyTheme.heading)
              .padding(.bottom, Space.xs)
            ForEach(handoff.steps) { step in
              RecoveryStepRow(step: step)
            }
          }
          .onGeometryChange(for: CGRect.self) {
            $0.frame(in: .named("page"))
          } action: {
            contentFrame = $0
          }
        } actions: {
          Button(PlainLanguage.recoveryShutDown) {}
            .omarchyPrimaryButton()
            .onGeometryChange(for: CGRect.self) {
              $0.frame(in: .named("page"))
            } action: {
              footerFrame = $0
            }
        }
        .frame(width: 760, height: 500)
        .ignoresSafeArea(.container, edges: .top)
        .coordinateSpace(.named("page"))
      )
      window.contentView = view
      for _ in 0..<15 {
        view.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.02))
        if headerFrame != nil, contentFrame != nil, footerFrame != nil { break }
      }
      let header = try XCTUnwrap(headerFrame)
      let content = try XCTUnwrap(contentFrame)
      let footer = try XCTUnwrap(footerFrame)
      XCTAssertGreaterThanOrEqual(
        content.minY, header.maxY,
        "Recovery content clipped under header: header=\(header) content=\(content)"
      )
      XCTAssertLessThanOrEqual(
        content.maxY, footer.minY,
        "Recovery content overflowed default 760x500 window: content=\(content) footer=\(footer)"
      )
    }

    func testDiskSizePromptRendersWithValidation() {
      var input = DiskSizeInput()
      input.begin(bytes: 137_438_953_472, minimum: 80_000_000_000, maximum: 700_000_000_000)
      let host = NSHostingView(
        rootView: DiskSizePrompt(
          input: .constant(input),
          minimumBytes: 80_000_000_000,
          maximumBytes: 700_000_000_000,
          onApply: {},
          onCancel: {}
        )
      )
      host.layoutSubtreeIfNeeded()
      XCTAssertEqual(host.fittingSize.width, 320, accuracy: 1)
      XCTAssertGreaterThan(host.fittingSize.height, 120)
    }

    func testExistingInstallPanelOmitsInlineNoteWhenRecoveryAccountWasSkipped() async {
      let target = RecoveryAccountTarget(
        volumeName: "Omarchy",
        systemUUID: "11111111-1111-4111-8111-111111111111",
        dataUUID: "22222222-2222-4222-8222-222222222222",
        groupUUID: "33333333-3333-4333-8333-333333333333",
        prebootUUID: "44444444-4444-4444-8444-444444444444")

      let skipped = InstallerSession(
        environment: MockExistingInstallEnvironment(
          accountReply: RecoveryAccountReply(
            ticket: "skipped-ticket", target: target, accountDeferred: true)))
      await skipped.inspect()
      XCTAssertTrue(skipped.recoveryAccountDeferred)
      XCTAssertFalse(skipped.recoveryAccountStarted)
      XCTAssertTrue(skipped.canSetUpRecoveryAccount)
      XCTAssertNil(OnePageInstallerView.existingInstallRecoveryNote(for: skipped))

      let startedRecord = RecoveryAccountRecord(
        target: target, username: "omarchy-owner",
        generatedUID: "55555555-5555-4555-8555-555555555555", phase: "awaiting-ownership")
      let started = InstallerSession(
        environment: MockExistingInstallEnvironment(
          accountReply: RecoveryAccountReply(
            ticket: "started-ticket", target: target, record: startedRecord,
            accountDeferred: true)))
      await started.inspect()
      XCTAssertTrue(started.recoveryAccountDeferred)
      XCTAssertTrue(started.recoveryAccountStarted)
      XCTAssertEqual(
        OnePageInstallerView.existingInstallRecoveryNote(for: started),
        PlainLanguage.recoveryAccountStartedNote)
    }

    func testPostStartRemovalNoteReflectsWhetherAnyDiskCheckpointCompleted() async throws {
      let auth = try MachineOwnerAuthorization(
        username: "testuser",
        password: Data("secret".utf8)
      )
      let journalPrefix = [
        #"{"payload":{"device_identifier":"apple,j314s","support":"supported"},"schema_version":1,"sequence":1,"type":"inspection"}"#,
        #"{"payload":{"candidates":[{"kind":"resize","length_bytes":994662584320,"minimum_container_bytes":201113731072,"minimum_install_bytes":76562825216,"offset_bytes":524312576,"source_identifier":"disk0s2"}],"layout_digest":"sha256:45772bb3571562eea859a31406a494f4e1dcfc85928097af5e78e880ce94f7f0","system_store_identifier":"disk0"},"schema_version":1,"sequence":2,"type":"inventory"}"#,
        #"{"payload":{"candidate_kind":"resize","device_identifier":"apple,j314s","engine_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","engine_version":"simulation","layout_digest":"sha256:45772bb3571562eea859a31406a494f4e1dcfc85928097af5e78e880ce94f7f0","length_bytes":137438953472,"metadata_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","offset_bytes":857747943424,"payload_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","plan_digest":"5aa8b12b40e4ad60d9ca4156f3a946bcf1f8e5f491185f40cff4f43b8d29272a","required_human_steps":["enterOneTrueRecovery","authenticateMachineOwner"],"source_identifier":"disk0s2","store_identifier":"disk0"},"schema_version":1,"sequence":3,"type":"plan"}"#,
        #"{"payload":{"name":"apfs_preparation_started","plan_digest":"5aa8b12b40e4ad60d9ca4156f3a946bcf1f8e5f491185f40cff4f43b8d29272a"},"schema_version":1,"sequence":4,"type":"event"}"#,
      ]
      let preparedCheckpoint =
        #"{"payload":{"evidence_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","identifier":"apfs-target-prepared","phase":"apfs_preparation","plan_digest":"5aa8b12b40e4ad60d9ca4156f3a946bcf1f8e5f491185f40cff4f43b8d29272a"},"schema_version":1,"sequence":5,"type":"checkpoint"}"#

      func failedRemedy(of session: InstallerSession) throws -> String {
        guard case .failed(let display) = session.phase else {
          XCTFail("Expected failed phase, got \(session.phase)")
          return ""
        }
        return try XCTUnwrap(display.remedy)
      }

      // 0. Proven diskUnchanged == true for apfsResizeBlocked releases the post-start latch
      //    (no post-start removal callout) and offers Check again with a smaller size.
      let unchangedEnv = MockPostStartFailureEnvironment(
        journalData: Data(),
        error: EngineXPCSubmissionError.engineFailed(
          EngineFailureNotice(
            reason: .apfsResizeBlocked,
            exitStatus: 1,
            diskUnchanged: true,
            summary: EngineFailureReason.apfsResizeBlockedCanonicalSummary
          )
        )
      )
      let unchangedSession = InstallerSession(environment: unchangedEnv)
      await unchangedSession.inspect()
      await unchangedSession.continueToPlan()
      unchangedSession.continueToPlanReview()
      unchangedSession.setAcknowledged(true)
      unchangedSession.approve()
      unchangedSession.presentInstallCredentials()
      await unchangedSession.submit(auth)

      XCTAssertFalse(unchangedSession.hasExecutionStarted)
      let unchangedRemedy = try failedRemedy(of: unchangedSession)
      XCTAssertTrue(
        unchangedRemedy.hasPrefix("Choose Check again and try a smaller size for Omarchy."))
      XCTAssertFalse(unchangedRemedy.contains("Reopen this installer"))
      XCTAssertFalse(unchangedRemedy.contains("Installation → Remove Omarchy…"))

      // 1. Failure during APFS shrink (4-line journal, no completed checkpoint): both remedy
      //    and postStartRemovalNote agree on reopening to verify the disk layout first.
      let shrinkFailEnv = MockPostStartFailureEnvironment(
        journalData: Data((journalPrefix.joined(separator: "\n") + "\n").utf8),
        error: EngineXPCSubmissionError.engineFailed(
          EngineFailureNotice(
            reason: .apfsResizeBlocked,
            exitStatus: 1,
            diskUnchanged: false,
            summary: EngineFailureReason.apfsResizeBlockedCanonicalSummary
          )
        )
      )
      let shrinkSession = InstallerSession(environment: shrinkFailEnv)
      await shrinkSession.inspect()
      await shrinkSession.continueToPlan()
      shrinkSession.continueToPlanReview()
      shrinkSession.setAcknowledged(true)
      shrinkSession.approve()
      shrinkSession.presentInstallCredentials()
      await shrinkSession.submit(auth)

      XCTAssertTrue(shrinkSession.hasExecutionStarted)
      XCTAssertEqual(shrinkSession.journal.decodedLineCount, 4)
      XCTAssertFalse(shrinkSession.journal.degraded)
      XCTAssertTrue(shrinkSession.journal.checkpoints.isEmpty)
      XCTAssertTrue(shrinkSession.journal.isPreCheckpointVerified)
      let uncommittedNote = try XCTUnwrap(
        OnePageInstallerView.postStartRemovalNote(for: shrinkSession)
      )
      XCTAssertTrue(uncommittedNote.contains("reopening the installer"))
      XCTAssertTrue(uncommittedNote.contains("Installation → Remove Omarchy…"))
      XCTAssertFalse(uncommittedNote.contains("won’t work"))
      let shrinkRemedy = try failedRemedy(of: shrinkSession)
      XCTAssertTrue(shrinkRemedy.hasPrefix("Reopen this installer to verify the disk layout"))
      XCTAssertTrue(shrinkRemedy.contains("Installation → Remove Omarchy…"))
      XCTAssertFalse(shrinkRemedy.contains("Save the error details"))

      // 2. Failure after a completed disk checkpoint (5-line journal) keeps the Remove Omarchy
      //    requirement in both postStartRemovalNote and apfsResizeBlocked remedy.
      let postCheckpointEnv = MockPostStartFailureEnvironment(
        journalData: Data(
          ((journalPrefix + [preparedCheckpoint]).joined(separator: "\n") + "\n").utf8),
        error: EngineXPCSubmissionError.engineFailed(
          EngineFailureNotice(
            reason: .unclassified,
            exitStatus: 1,
            diskUnchanged: false,
            summary: "stub failed"
          )
        )
      )
      let checkpointSession = InstallerSession(environment: postCheckpointEnv)
      await checkpointSession.inspect()
      await checkpointSession.continueToPlan()
      checkpointSession.continueToPlanReview()
      checkpointSession.setAcknowledged(true)
      checkpointSession.approve()
      checkpointSession.presentInstallCredentials()
      await checkpointSession.submit(auth)

      XCTAssertTrue(checkpointSession.hasExecutionStarted)
      XCTAssertFalse(checkpointSession.journal.checkpoints.isEmpty)
      XCTAssertFalse(checkpointSession.journal.isPreCheckpointVerified)
      let committedNote = try XCTUnwrap(
        OnePageInstallerView.postStartRemovalNote(for: checkpointSession)
      )
      XCTAssertTrue(committedNote.contains("Retrying without removing it won’t work."))

      let postCheckpointResizeEnv = MockPostStartFailureEnvironment(
        journalData: Data(
          ((journalPrefix + [preparedCheckpoint]).joined(separator: "\n") + "\n").utf8),
        error: EngineXPCSubmissionError.engineFailed(
          EngineFailureNotice(
            reason: .apfsResizeBlocked,
            exitStatus: 1,
            diskUnchanged: false,
            summary: EngineFailureReason.apfsResizeBlockedCanonicalSummary
          )
        )
      )
      let postCheckpointResizeSession = InstallerSession(environment: postCheckpointResizeEnv)
      await postCheckpointResizeSession.inspect()
      await postCheckpointResizeSession.continueToPlan()
      postCheckpointResizeSession.continueToPlanReview()
      postCheckpointResizeSession.setAcknowledged(true)
      postCheckpointResizeSession.approve()
      postCheckpointResizeSession.presentInstallCredentials()
      await postCheckpointResizeSession.submit(auth)

      XCTAssertTrue(postCheckpointResizeSession.hasExecutionStarted)
      XCTAssertFalse(postCheckpointResizeSession.journal.isPreCheckpointVerified)
      let postCheckpointResizeNote = try XCTUnwrap(
        OnePageInstallerView.postStartRemovalNote(for: postCheckpointResizeSession)
      )
      XCTAssertTrue(postCheckpointResizeNote.contains("Retrying without removing it won’t work."))
      XCTAssertFalse(postCheckpointResizeNote.contains("reopening the installer"))
      let postCheckpointResizeRemedy = try failedRemedy(of: postCheckpointResizeSession)
      XCTAssertTrue(postCheckpointResizeRemedy.hasPrefix("Save the error details"))
      XCTAssertTrue(postCheckpointResizeRemedy.contains("Choose Installation → Remove Omarchy…"))
      XCTAssertFalse(postCheckpointResizeRemedy.contains("Reopen this installer"))

      // 3. Empty advisory journal stream (decodedLineCount == 0, not degraded) must fail closed
      //    in both postStartRemovalNote and PlainLanguage remedy even for apfsResizeBlocked.
      let emptyStreamEnv = MockPostStartFailureEnvironment(
        journalData: Data(),
        error: EngineXPCSubmissionError.engineFailed(
          EngineFailureNotice(
            reason: .apfsResizeBlocked,
            exitStatus: 1,
            diskUnchanged: false,
            summary: EngineFailureReason.apfsResizeBlockedCanonicalSummary
          )
        )
      )
      let emptyStreamSession = InstallerSession(environment: emptyStreamEnv)
      await emptyStreamSession.inspect()
      await emptyStreamSession.continueToPlan()
      emptyStreamSession.continueToPlanReview()
      emptyStreamSession.setAcknowledged(true)
      emptyStreamSession.approve()
      emptyStreamSession.presentInstallCredentials()
      await emptyStreamSession.submit(auth)

      XCTAssertTrue(emptyStreamSession.hasExecutionStarted)
      XCTAssertEqual(emptyStreamSession.journal.decodedLineCount, 0)
      XCTAssertFalse(emptyStreamSession.journal.degraded)
      XCTAssertTrue(emptyStreamSession.journal.checkpoints.isEmpty)
      XCTAssertFalse(emptyStreamSession.journal.isPreCheckpointVerified)
      let emptyStreamNote = try XCTUnwrap(
        OnePageInstallerView.postStartRemovalNote(for: emptyStreamSession)
      )
      XCTAssertTrue(emptyStreamNote.contains("Retrying without removing it won’t work."))
      XCTAssertFalse(emptyStreamNote.contains("reopening the installer"))
      let emptyStreamRemedy = try failedRemedy(of: emptyStreamSession)
      XCTAssertTrue(emptyStreamRemedy.hasPrefix("Save the error details"))
      XCTAssertTrue(emptyStreamRemedy.contains("Choose Installation → Remove Omarchy…"))
      XCTAssertFalse(emptyStreamRemedy.contains("Reopen this installer"))

      // 4. Truncated advisory journal prefix (< 3 decoded lines, before plan) must fail closed
      //    in both postStartRemovalNote and PlainLanguage remedy.
      let partialPrefixEnv = MockPostStartFailureEnvironment(
        journalData: Data((journalPrefix.prefix(2).joined(separator: "\n") + "\n").utf8),
        error: EngineXPCSubmissionError.engineFailed(
          EngineFailureNotice(
            reason: .apfsResizeBlocked,
            exitStatus: 1,
            diskUnchanged: false,
            summary: EngineFailureReason.apfsResizeBlockedCanonicalSummary
          )
        )
      )
      let partialPrefixSession = InstallerSession(environment: partialPrefixEnv)
      await partialPrefixSession.inspect()
      await partialPrefixSession.continueToPlan()
      partialPrefixSession.continueToPlanReview()
      partialPrefixSession.setAcknowledged(true)
      partialPrefixSession.approve()
      partialPrefixSession.presentInstallCredentials()
      await partialPrefixSession.submit(auth)

      XCTAssertTrue(partialPrefixSession.hasExecutionStarted)
      XCTAssertEqual(partialPrefixSession.journal.decodedLineCount, 2)
      XCTAssertFalse(partialPrefixSession.journal.degraded)
      XCTAssertTrue(partialPrefixSession.journal.checkpoints.isEmpty)
      XCTAssertFalse(partialPrefixSession.journal.isPreCheckpointVerified)
      let partialPrefixNote = try XCTUnwrap(
        OnePageInstallerView.postStartRemovalNote(for: partialPrefixSession)
      )
      XCTAssertTrue(partialPrefixNote.contains("Retrying without removing it won’t work."))
      XCTAssertFalse(partialPrefixNote.contains("reopening the installer"))
      let partialPrefixRemedy = try failedRemedy(of: partialPrefixSession)
      XCTAssertTrue(partialPrefixRemedy.hasPrefix("Save the error details"))
      XCTAssertTrue(partialPrefixRemedy.contains("Choose Installation → Remove Omarchy…"))
      XCTAssertFalse(partialPrefixRemedy.contains("Reopen this installer"))

      // 5. Degraded advisory journal (even after 4 valid pre-checkpoint lines) must fail closed
      //    in both postStartRemovalNote and PlainLanguage remedy for apfsResizeBlocked.
      let degradedEnv = MockPostStartFailureEnvironment(
        journalChunks: [
          Data((journalPrefix.joined(separator: "\n") + "\n").utf8),
          Data("{\"type\":\"checkpoint\"".utf8),
        ],
        error: EngineXPCSubmissionError.engineFailed(
          EngineFailureNotice(
            reason: .apfsResizeBlocked,
            exitStatus: 1,
            diskUnchanged: false,
            summary: EngineFailureReason.apfsResizeBlockedCanonicalSummary
          )
        )
      )
      let degradedSession = InstallerSession(environment: degradedEnv)
      await degradedSession.inspect()
      await degradedSession.continueToPlan()
      degradedSession.continueToPlanReview()
      degradedSession.setAcknowledged(true)
      degradedSession.approve()
      degradedSession.presentInstallCredentials()
      await degradedSession.submit(auth)

      XCTAssertTrue(degradedSession.hasExecutionStarted)
      XCTAssertEqual(degradedSession.journal.decodedLineCount, 4)
      XCTAssertTrue(degradedSession.journal.degraded)
      XCTAssertTrue(degradedSession.journal.checkpoints.isEmpty)
      XCTAssertFalse(degradedSession.journal.isPreCheckpointVerified)
      let degradedNote = try XCTUnwrap(
        OnePageInstallerView.postStartRemovalNote(for: degradedSession)
      )
      XCTAssertTrue(degradedNote.contains("Retrying without removing it won’t work."))
      XCTAssertFalse(degradedNote.contains("reopening the installer"))
      let degradedRemedy = try failedRemedy(of: degradedSession)
      XCTAssertTrue(degradedRemedy.hasPrefix("Save the error details"))
      XCTAssertTrue(degradedRemedy.contains("Choose Installation → Remove Omarchy…"))
      XCTAssertFalse(degradedRemedy.contains("Reopen this installer"))
    }

    private func hostLayout(
      contentAlignment: Alignment,
      rowCount: Int
    ) throws -> (window: NSWindow, header: CGRect, footer: CGRect) {
      let window = NSWindow(
        contentRect: CGRect(x: 0, y: 0, width: 760, height: 460),
        styleMask: [.borderless],
        backing: .buffered,
        defer: false
      )
      window.isReleasedWhenClosed = false
      var headerFrame: CGRect?
      var footerFrame: CGRect?
      let view = NSHostingView(
        rootView: InstallerPageLayout(
          contentAlignment: contentAlignment,
          footerAlignment: .trailing
        ) {
          Text("Header")
            .onGeometryChange(for: CGRect.self) {
              $0.frame(in: .named("page"))
            } action: {
              headerFrame = $0
            }
        } content: {
          VStack(spacing: Space.m) {
            ForEach(0..<rowCount, id: \.self) { index in
              Text("Row \(index)")
            }
          }
        } actions: {
          Button("Continue") {}
            .omarchyPrimaryButton()
            .onGeometryChange(for: CGRect.self) {
              $0.frame(in: .named("page"))
            } action: {
              footerFrame = $0
            }
        }
        .frame(width: 760, height: 460)
        .coordinateSpace(.named("page"))
      )
      window.contentView = view
      for _ in 0..<10 {
        view.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.02))
        if headerFrame != nil, footerFrame != nil { break }
      }
      return (
        window,
        try XCTUnwrap(headerFrame, "Header was not laid out"),
        try XCTUnwrap(footerFrame, "Footer was not laid out")
      )
    }

    func testIndeterminateProgressOffsetBouncesContinuouslyAcrossCycles() {
      let halfCycle = ProgressTrack.indeterminateHalfCycleDuration
      let origin = Date(timeIntervalSinceReferenceDate: 0)

      XCTAssertEqual(ProgressTrack.indeterminateNormalizedOffset(at: origin), 0, accuracy: 1e-9)
      XCTAssertEqual(
        ProgressTrack.indeterminateNormalizedOffset(
          at: origin.addingTimeInterval(halfCycle * 0.5)),
        0.5,
        accuracy: 1e-9
      )
      XCTAssertEqual(
        ProgressTrack.indeterminateNormalizedOffset(at: origin.addingTimeInterval(halfCycle)),
        1,
        accuracy: 1e-9
      )
      XCTAssertEqual(
        ProgressTrack.indeterminateNormalizedOffset(
          at: origin.addingTimeInterval(halfCycle * 1.5)),
        0.5,
        accuracy: 1e-9
      )
      XCTAssertEqual(
        ProgressTrack.indeterminateNormalizedOffset(at: origin.addingTimeInterval(halfCycle * 2)),
        0,
        accuracy: 1e-9
      )
      // Periodic continuity across multiple cycles and negative reference timestamps.
      XCTAssertEqual(
        ProgressTrack.indeterminateNormalizedOffset(
          at: origin.addingTimeInterval(halfCycle * 20 + halfCycle)),
        1,
        accuracy: 1e-9
      )
      XCTAssertEqual(
        ProgressTrack.indeterminateNormalizedOffset(at: origin.addingTimeInterval(-halfCycle)),
        1,
        accuracy: 1e-9
      )
      // Non-positive or non-finite cycle durations fall back to centered 0.5 safely.
      XCTAssertEqual(
        ProgressTrack.indeterminateNormalizedOffset(at: origin, halfCycleDuration: 0),
        0.5,
        accuracy: 1e-9
      )
      XCTAssertEqual(
        ProgressTrack.indeterminateNormalizedOffset(at: origin, halfCycleDuration: .nan),
        0.5,
        accuracy: 1e-9
      )
    }

    func testIndeterminateProgressPillRectStaysWithinTrackBounds() {
      let trackSize = CGSize(width: 400, height: 14)
      let start = ProgressTrack.indeterminatePillRect(
        in: trackSize, barHeight: 14, normalizedOffset: 0)
      let mid = ProgressTrack.indeterminatePillRect(
        in: trackSize, barHeight: 14, normalizedOffset: 0.5)
      let end = ProgressTrack.indeterminatePillRect(
        in: trackSize, barHeight: 14, normalizedOffset: 1)

      XCTAssertEqual(start.minX, 0, accuracy: 1e-6)
      XCTAssertEqual(start.width, 136, accuracy: 1e-6)
      XCTAssertEqual(mid.minX, (400 - 136) / 2, accuracy: 1e-6)
      XCTAssertEqual(end.maxX, 400, accuracy: 1e-6)

      // Narrow tracks clamp pill width so the pill never overflows the capsule.
      let narrow = ProgressTrack.indeterminatePillRect(
        in: CGSize(width: 24, height: 14), barHeight: 14, normalizedOffset: 1)
      XCTAssertEqual(narrow.minX, 0, accuracy: 1e-6)
      XCTAssertEqual(narrow.width, 24, accuracy: 1e-6)

      // Zero-area tracks return .zero and non-finite offsets center cleanly.
      XCTAssertEqual(
        ProgressTrack.indeterminatePillRect(in: .zero, barHeight: 14, normalizedOffset: 0.5),
        .zero
      )
      let nanOffset = ProgressTrack.indeterminatePillRect(
        in: trackSize, barHeight: 14, normalizedOffset: .nan)
      XCTAssertEqual(nanOffset.minX, (400 - 136) / 2, accuracy: 1e-6)
    }

    func testIndeterminateProgressTrackSurvivesActivityDisclosureExpansion() throws {
      struct ActivityHarness: View {
        @Bindable var state: ActivityDisclosureHarnessState
        let startDate: Date

        var body: some View {
          InstallerPageLayout(contentAlignment: .center, footerAlignment: .leading) {
            Text("Header")
          } content: {
            Panel {
              VStack(alignment: .leading, spacing: Space.s) {
                TimelineView(.periodic(from: startDate, by: 1)) { context in
                  ProgressTrack(fraction: nil, reduceMotionOverride: false)
                    .onGeometryChange(for: CGRect.self) {
                      $0.frame(in: .named("harness"))
                    } action: {
                      state.trackFrame = $0
                    }
                    .onChange(of: context.date, initial: true) { _, _ in
                      state.outerTickCount += 1
                    }
                }
                DisclosureGroup("View activity", isExpanded: $state.expanded) {
                  VStack(alignment: .leading, spacing: Space.xs) {
                    ForEach(0..<12, id: \.self) { index in
                      Text("Verified step \(index)")
                    }
                  }
                  .frame(maxWidth: .infinity, alignment: .leading)
                }
                .onGeometryChange(for: CGFloat.self) {
                  $0.size.height
                } action: {
                  state.disclosureHeight = $0
                }
              }
            }
          } actions: {
            Text("Footer")
          }
          .frame(width: 760, height: 460)
          .coordinateSpace(.named("harness"))
        }
      }

      let window = NSWindow(
        contentRect: CGRect(x: 0, y: 0, width: 760, height: 460),
        styleMask: [.titled],
        backing: .buffered,
        defer: false
      )
      window.isReleasedWhenClosed = false
      defer { window.close() }

      let state = ActivityDisclosureHarnessState()
      let hosting = NSHostingView(rootView: ActivityHarness(state: state, startDate: Date()))
      window.contentView = hosting
      window.orderBack(nil)

      /// Captures the live rendered hosting view bitmap and returns the horizontal
      /// span `(minX, maxX)` of rendered accent-colored pixels along the track's
      /// vertical midpoint. Fails (returns `nil`) if `Canvas` did not paint the pill.
      func sampleRenderedAccentPillCenterX() -> Double? {
        hosting.layoutSubtreeIfNeeded()
        let bounds = hosting.bounds
        guard bounds.width > 0, bounds.height > 0,
          state.trackFrame.width > 100, state.trackFrame.height > 4,
          let rep = hosting.bitmapImageRepForCachingDisplay(in: bounds)
        else { return nil }
        hosting.cacheDisplay(in: bounds, to: rep)
        let scaleX = Double(rep.pixelsWide) / Double(bounds.width)
        let scaleY = Double(rep.pixelsHigh) / Double(bounds.height)
        // NSBitmapImageRep pixel y=0 is top when view is flipped (NSHostingView is flipped).
        let midY = Int((Double(state.trackFrame.midY) * scaleY).rounded())
        let minCol = max(0, Int((Double(state.trackFrame.minX) * scaleX).rounded()))
        let maxCol = min(
          rep.pixelsWide - 1, Int((Double(state.trackFrame.maxX) * scaleX).rounded()))
        guard midY >= 0, midY < rep.pixelsHigh, maxCol > minCol else { return nil }
        var firstAccent: Int?
        var lastAccent: Int?
        for col in minCol...maxCol {
          guard let color = rep.colorAt(x: col, y: midY)?.usingColorSpace(.sRGB) else { continue }
          // OmarchyTheme.accent is blue-dominant (light #2E7DE9 / dark #7AA2F7); track is neutral.
          if color.blueComponent - color.redComponent > 0.2 {
            if firstAccent == nil { firstAccent = col }
            lastAccent = col
          }
        }
        guard let firstAccent, let lastAccent, lastAccent > firstAccent else { return nil }
        return Double(firstAccent + lastAccent) / (2 * scaleX)
      }

      /// Collects rendered accent pill X centers bucketed by `state.outerTickCount`
      /// and returns the highest number of distinct pill positions observed within
      /// a single unchanged outer 1-second tick (proving the inner animation drives
      /// movement on its own without help from outer timeline updates).
      func collectDistinctPillCentersBetweenOuterTicks(
        targetCount: Int = 4, maxSteps: Int = 45
      ) -> Int {
        var perTick = [Int: Set<Int>]()
        for _ in 0..<maxSteps {
          let tick = state.outerTickCount
          if let cx = sampleRenderedAccentPillCenterX() {
            perTick[tick, default: []].insert(Int(cx.rounded()))
            if (perTick[tick]?.count ?? 0) >= targetCount {
              return perTick[tick]?.count ?? 0
            }
          }
          RunLoop.main.run(until: Date().addingTimeInterval(0.03))
        }
        return perTick.values.map(\.count).max() ?? 0
      }

      func pump(until condition: () -> Bool, maxSteps: Int = 80) {
        for _ in 0..<maxSteps {
          hosting.layoutSubtreeIfNeeded()
          hosting.displayIfNeeded()
          RunLoop.main.run(until: Date().addingTimeInterval(0.02))
          if condition() { break }
        }
      }

      // 1. Before expansion: confirm layout & real painted accent pill sweeps across distinct X
      //    positions strictly between outer 1-second timeline ticks.
      pump(until: { state.trackFrame.width > 300 && state.disclosureHeight > 0 })
      let collapsedTrackWidth = state.trackFrame.width
      let collapsedDisclosureHeight = state.disclosureHeight
      XCTAssertGreaterThan(collapsedTrackWidth, 300)
      XCTAssertEqual(state.trackFrame.height, 14, accuracy: 1)
      let beforeMoves = collectDistinctPillCentersBetweenOuterTicks()
      XCTAssertGreaterThanOrEqual(
        beforeMoves, 4,
        "Rendered indeterminate pill should paint and sweep between 1s outer ticks before expanding activity"
      )

      // 2. Expand "View activity" inside an animated SwiftUI transaction (without replacing rootView),
      //    confirm the disclosure visibly expanded and an outer 1-second TimelineView tick fires,
      //    then assert the real rendered accent pill keeps moving between outer 1-second ticks.
      let ticksBeforeExpand = state.outerTickCount
      withAnimation(.easeInOut(duration: 0.12)) {
        state.expanded = true
      }
      pump(
        until: {
          state.disclosureHeight > collapsedDisclosureHeight + 80
            && state.outerTickCount > ticksBeforeExpand
        },
        maxSteps: 90
      )
      XCTAssertGreaterThan(
        state.disclosureHeight, collapsedDisclosureHeight + 80,
        "Expanded activity disclosure should visibly grow")
      XCTAssertGreaterThan(
        state.outerTickCount, ticksBeforeExpand, "Outer 1-second periodic timeline should tick")

      let expandedMoves = collectDistinctPillCentersBetweenOuterTicks()
      XCTAssertEqual(state.trackFrame.width, collapsedTrackWidth, accuracy: 1)
      XCTAssertEqual(state.trackFrame.height, 14, accuracy: 1)
      XCTAssertGreaterThanOrEqual(
        expandedMoves, 4,
        "Rendered indeterminate pill must keep sweeping between 1s outer ticks after expanding View activity"
      )

      // 3. Collapse "View activity" inside an animated transaction, assert it returns to collapsed
      //    height, and assert the rendered accent pill still sweeps between outer 1-second ticks.
      withAnimation(.easeInOut(duration: 0.12)) {
        state.expanded = false
      }
      pump(until: { abs(state.disclosureHeight - collapsedDisclosureHeight) <= 2 })
      XCTAssertEqual(
        state.disclosureHeight, collapsedDisclosureHeight, accuracy: 2,
        "Activity disclosure should return to its collapsed height")

      let collapsedMoves = collectDistinctPillCentersBetweenOuterTicks()
      XCTAssertEqual(state.trackFrame.width, collapsedTrackWidth, accuracy: 1)
      XCTAssertEqual(state.trackFrame.height, 14, accuracy: 1)
      XCTAssertGreaterThanOrEqual(
        collapsedMoves, 4,
        "Rendered indeterminate pill must keep sweeping between 1s outer ticks after collapsing View activity"
      )
    }
  }

  @Observable
  @MainActor
  private final class ActivityDisclosureHarnessState {
    var expanded = false
    var outerTickCount = 0
    var trackFrame: CGRect = .zero
    var disclosureHeight: CGFloat = 0
  }

  private final class MockExistingInstallEnvironment: InstallerEnvironment, @unchecked Sendable {
    private let accountReply: RecoveryAccountReply

    init(accountReply: RecoveryAccountReply) {
      self.accountReply = accountReply
    }

    var installationBlocked: Bool { false }
    var engineSupported: Bool { true }
    var hasApprovedPlan: Bool { false }
    var helperStatus: HelperDisplay { HelperDisplay(status: .current, canInstall: true) }
    var payloadPrefetchState: PayloadPrefetchState { .idle }

    func inspectRecoveryAccount() async throws -> RecoveryAccountReply? { accountReply }

    func inspect() async throws -> HostDisplay {
      HostDisplay(
        chipAndSpace: "Apple M2 · 133 GB free",
        supported: true,
        existingInstalls: [
          ExistingInstallDisplay(sourceIdentifier: "disk0s3", sizeDescription: "89 GB")
        ])
    }

    func preparePlan(
      omarchyBytes: UInt64?,
      progress: @escaping @Sendable (AssetProgressUpdate) -> Void
    ) async throws -> PlanPreparationDisplay {
      .existingInstallChoice([
        ExistingInstallDisplay(sourceIdentifier: "disk0s3", sizeDescription: "89 GB")
      ])
    }

    func approve() throws {}
    func discardApproval() {}
    func refreshHelperStatus() -> HelperDisplay {
      HelperDisplay(status: .current, canInstall: true)
    }
    func probeHelperStatus() async -> HelperDisplay {
      HelperDisplay(status: .current, canInstall: true)
    }
    func ensureHelper(
      _ authorization: MachineOwnerAuthorization, reenablingSwitchedOff: Bool
    ) async throws {}
    func execute(
      operation: InstallOperationKind,
      authorization: MachineOwnerAuthorization,
      encryptLinuxDisk: Bool,
      journal: @escaping @Sendable (Data) -> Void
    ) async throws -> CompletionDisplay {
      fatalError("execute should not be called for an existing installation")
    }
    func prefetchPayload(
      progress: @escaping @Sendable (PayloadPrefetchState) -> Void
    ) async throws {}
    func waitUntilPayloadVerified() async throws {}
    func cancelPayloadPrefetch() {}
    func restartPayloadPrefetch() {}
    func channelAvailability() async -> [ReleaseChannel: ReleaseChannelAvailability] { [:] }
  }

  private final class MockPostStartFailureEnvironment: InstallerEnvironment, @unchecked Sendable {
    private let journalChunks: [Data]
    private let error: any Error
    private var approved = false

    init(journalData: Data, error: any Error) {
      self.journalChunks = [journalData]
      self.error = error
    }

    init(journalChunks: [Data], error: any Error) {
      self.journalChunks = journalChunks
      self.error = error
    }

    var installationBlocked: Bool { false }
    var engineSupported: Bool { true }
    var hasApprovedPlan: Bool { approved }
    var helperStatus: HelperDisplay { HelperDisplay(status: .current, canInstall: true) }
    var payloadPrefetchState: PayloadPrefetchState { .verified }

    func inspect() async throws -> HostDisplay {
      HostDisplay(chipAndSpace: "Apple M4 · 300 GB free", supported: true)
    }

    func preparePlan(
      omarchyBytes: UInt64?,
      progress: @escaping @Sendable (AssetProgressUpdate) -> Void
    ) async throws -> PlanPreparationDisplay {
      .plan(
        PlanDisplay(
          diskTotalBytes: 500_000_000_000,
          omarchyBytes: omarchyBytes ?? 250_000_000_000,
          bindingDigest: "binding-1",
          macOSFreeBeforeAllocationBytes: 300_000_000_000,
          recommendedOmarchyBytes: 250_000_000_000
        )
      )
    }

    func approve() throws { approved = true }
    func discardApproval() { approved = false }
    func refreshHelperStatus() -> HelperDisplay {
      HelperDisplay(status: .current, canInstall: true)
    }
    func probeHelperStatus() async -> HelperDisplay {
      HelperDisplay(status: .current, canInstall: true)
    }
    func ensureHelper(
      _ authorization: MachineOwnerAuthorization, reenablingSwitchedOff: Bool
    ) async throws {}
    func execute(
      operation: InstallOperationKind,
      authorization: MachineOwnerAuthorization,
      encryptLinuxDisk: Bool,
      journal: @escaping @Sendable (Data) -> Void
    ) async throws -> CompletionDisplay {
      for chunk in journalChunks {
        journal(chunk)
      }
      throw error
    }
    func prefetchPayload(
      progress: @escaping @Sendable (PayloadPrefetchState) -> Void
    ) async throws {}
    func waitUntilPayloadVerified() async throws {}
    func cancelPayloadPrefetch() {}
    func restartPayloadPrefetch() {}
    func channelAvailability() async -> [ReleaseChannel: ReleaseChannelAvailability] { [:] }
  }
#endif
