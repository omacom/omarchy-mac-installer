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

    func testOptionsTerminalRecoveryStepsFitWithoutClippingInDefaultWindow() throws {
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
      let optionsHandoff = HandoffDisplay(
        headline: PlainLanguage.recoveryHeadline,
        steps: PlainLanguage.recoverySteps(
          for: ["enterOneTrueRecovery", "authenticateMachineOwner"],
          entryPath: .optionsTerminal
        ),
        warning: nil
      )
      let warningHandoff = HandoffDisplay(
        headline: PlainLanguage.recoveryHeadline,
        steps: optionsHandoff.steps,
        warning: "Test warning"
      )
      let alignment = OnePageInstallerView.pageContentAlignment(
        for: .awaitingRecovery(optionsHandoff),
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
            Text(optionsHandoff.headline)
              .font(OmarchyTheme.heading)
              .padding(.bottom, Space.xs)
            ForEach(optionsHandoff.steps) { step in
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
        "Options recovery content clipped under header: header=\(header) content=\(content)"
      )
      XCTAssertLessThanOrEqual(
        content.maxY, footer.minY,
        "Options recovery content overflowed default 760x500 window: content=\(content) footer=\(footer)"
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
#endif
