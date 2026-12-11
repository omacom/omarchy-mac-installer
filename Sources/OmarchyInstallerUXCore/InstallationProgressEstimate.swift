#if os(macOS)
  import Foundation

  /// Presentation only: an estimate never authorizes a transition or reports completion.
  // Five minutes is an initial prediction for the fast engine, not a measured guarantee.
  public struct InstallationProgressEstimate: Sendable {
    public private(set) var fraction: Double = 0
    public let expectedSeconds: TimeInterval
    private var shrinkEnteredAtElapsed: TimeInterval?
    private var totalShrinkSeconds: TimeInterval = 0

    public init(expectedSeconds: TimeInterval = 5 * 60) {
      self.expectedSeconds = max(1, expectedSeconds)
    }

    /// Nil while APFS is shrinking macOS so the bar switches to indeterminate
    /// rather than parking near 95% for 30–60+ minutes.
    public func displayedFraction(isShrinkingMacOS: Bool) -> Double? {
      isShrinkingMacOS ? nil : fraction
    }

    public mutating func update(
      elapsed: TimeInterval,
      completedStages: Int,
      isShrinkingMacOS: Bool = false,
      shrinkStartedElapsed: TimeInterval? = nil
    ) {
      let elapsed = max(0, elapsed)
      if isShrinkingMacOS {
        if shrinkEnteredAtElapsed == nil {
          let entered = shrinkStartedElapsed.map { min(elapsed, max(0, $0)) } ?? elapsed
          shrinkEnteredAtElapsed = entered
        }
        return
      }
      if let entered = shrinkEnteredAtElapsed {
        totalShrinkSeconds += max(0, elapsed - entered)
        shrinkEnteredAtElapsed = nil
      }
      let effectiveElapsed = max(0, elapsed - totalShrinkSeconds)
      let timed =
        effectiveElapsed <= expectedSeconds
        ? 0.9 * effectiveElapsed / expectedSeconds
        : 0.9 + 0.05 * (1 - exp(-(effectiveElapsed - expectedSeconds) / expectedSeconds))
      let milestones = [0.0, 0.15, 0.90, 0.95]
      fraction = min(0.95, max(fraction, timed, milestones[min(3, max(0, completedStages))]))
    }

    public func remainingMinutes(elapsed: TimeInterval) -> Int? {
      remainingMinutes(elapsed: elapsed, isShrinkingMacOS: false)
    }

    public func remainingMinutes(elapsed: TimeInterval, isShrinkingMacOS: Bool) -> Int? {
      let effectiveElapsed = effectiveNonShrinkElapsed(at: elapsed)
      guard !isShrinkingMacOS, effectiveElapsed < expectedSeconds else { return nil }
      let remaining = min(expectedSeconds - effectiveElapsed, expectedSeconds * (1 - fraction))
      return max(1, Int(ceil(remaining / 60)))
    }

    private func effectiveNonShrinkElapsed(at elapsed: TimeInterval) -> TimeInterval {
      let elapsed = max(0, elapsed)
      let activeShrink = shrinkEnteredAtElapsed.map { max(0, elapsed - $0) } ?? 0
      return max(0, elapsed - totalShrinkSeconds - activeShrink)
    }
  }
#endif
