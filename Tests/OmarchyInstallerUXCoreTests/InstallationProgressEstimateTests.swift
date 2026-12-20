#if os(macOS)
  import XCTest
  @testable import OmarchyInstallerUXCore

  final class InstallationProgressEstimateTests: XCTestCase {
    func testEstimateAdvancesWithoutClaimingCompletion() {
      var estimate = InstallationProgressEstimate()
      estimate.update(elapsed: 60, completedStages: 0)
      let first = estimate.fraction
      estimate.update(elapsed: 120, completedStages: 0)
      XCTAssertGreaterThan(estimate.fraction, first)
      estimate.update(elapsed: 100_000, completedStages: 3)
      XCTAssertLessThan(estimate.fraction, 1)
      XCTAssertNil(estimate.remainingMinutes(elapsed: 800))
    }

    func testClockOrCheckpointRegressionCannotMoveTheBarBack() {
      var estimate = InstallationProgressEstimate()
      estimate.update(elapsed: 400, completedStages: 2)
      XCTAssertEqual(estimate.remainingMinutes(elapsed: 10), 1)
      let previous = estimate.fraction
      estimate.update(elapsed: 10, completedStages: 0)
      XCTAssertEqual(estimate.fraction, previous)
    }

    func testResizePhaseSuppressesCountdownAndTransitionsSmoothlyAfterPreparation() {
      var estimate = InstallationProgressEstimate(expectedSeconds: 300)
      estimate.update(elapsed: 90, completedStages: 0)

      // T1.5-1: Resize plan during apfs_preparation suppresses remaining minutes.
      XCTAssertNil(estimate.remainingMinutes(elapsed: 90, isShrinkingMacOS: true))

      // T1.5-3: Non-resize plan keeps existing estimate behavior.
      XCTAssertEqual(estimate.remainingMinutes(elapsed: 90, isShrinkingMacOS: false), 4)

      // T1.5-2: Transitioning past apfs-target-prepared resumes estimate without moving bar back.
      let beforeStage1 = estimate.fraction
      estimate.update(elapsed: 120, completedStages: 1)
      XCTAssertGreaterThanOrEqual(estimate.fraction, beforeStage1)
      XCTAssertNotNil(estimate.remainingMinutes(elapsed: 120, isShrinkingMacOS: false))
    }

    func testLongAPFSShrinkDisplaysIndeterminateAndResumesCleanlyAfterward() {
      var estimate = InstallationProgressEstimate(expectedSeconds: 300)
      // Brief preflight before shrink starts.
      estimate.update(elapsed: 10, completedStages: 0, isShrinkingMacOS: false)
      let beforeShrink = estimate.fraction
      XCTAssertGreaterThan(beforeShrink, 0)
      XCTAssertEqual(estimate.displayedFraction(isShrinkingMacOS: false), beforeShrink)

      // 45-minute APFS shrink: displayed bar stays indeterminate (nil) and
      // internal fraction does not creep up to 0.95.
      for minute in stride(from: 1, through: 45, by: 5) {
        let elapsed = TimeInterval(minute * 60)
        estimate.update(
          elapsed: elapsed, completedStages: 0, isShrinkingMacOS: true, shrinkStartedElapsed: 10)
        XCTAssertNil(estimate.displayedFraction(isShrinkingMacOS: true))
        XCTAssertEqual(estimate.fraction, beforeShrink)
        XCTAssertNil(estimate.remainingMinutes(elapsed: elapsed, isShrinkingMacOS: true))
      }

      // Shrink finishes after 45 minutes; post-shrink stage 1 starts cleanly at
      // the 15% milestone with a valid countdown instead of sitting stuck at 95%.
      let postShrinkElapsed: TimeInterval = 45 * 60 + 15
      estimate.update(elapsed: postShrinkElapsed, completedStages: 1, isShrinkingMacOS: false)
      XCTAssertEqual(estimate.displayedFraction(isShrinkingMacOS: false), 0.15)
      XCTAssertEqual(
        estimate.remainingMinutes(elapsed: postShrinkElapsed, isShrinkingMacOS: false), 5)

      // Joining mid-shrink with a known shrinkStartedElapsed also discounts shrink time.
      var midJoin = InstallationProgressEstimate(expectedSeconds: 300)
      midJoin.update(
        elapsed: 2_100, completedStages: 0, isShrinkingMacOS: true, shrinkStartedElapsed: 5)
      XCTAssertNil(midJoin.displayedFraction(isShrinkingMacOS: true))
      midJoin.update(elapsed: 2_110, completedStages: 1, isShrinkingMacOS: false)
      XCTAssertEqual(midJoin.displayedFraction(isShrinkingMacOS: false), 0.15)
      XCTAssertEqual(midJoin.remainingMinutes(elapsed: 2_110, isShrinkingMacOS: false), 5)
    }

    func testTimingHistoryIgnoresLegacyV1ValueAndStoresNonShrinkDuration() throws {
      let suiteName = "InstallationTimingHistoryTests.\(UUID().uuidString)"
      let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
      defer { defaults.removePersistentDomain(forName: suiteName) }

      // Legacy v1 value inflated by an earlier 35-minute shrink must not carry over.
      defaults.set(2_100.0, forKey: "installer.fast-v1.completedSeconds")
      XCTAssertEqual(InstallationTimingHistory.expectedSeconds(in: defaults), 300)

      InstallationTimingHistory.recordCompleted(seconds: 240, in: defaults)
      XCTAssertEqual(InstallationTimingHistory.expectedSeconds(in: defaults), 240)

      // Out-of-bounds durations are ignored.
      InstallationTimingHistory.recordCompleted(seconds: 5, in: defaults)
      XCTAssertEqual(InstallationTimingHistory.expectedSeconds(in: defaults), 240)
    }
  }
#endif
