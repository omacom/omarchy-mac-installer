#if os(macOS)
  import Foundation

  /// Calibrated only by successful live installs; simulator runs never write history.
  /// Records non-shrink install seconds so long APFS shrinks do not inflate
  /// post-shrink countdowns on later installs.
  public enum InstallationTimingHistory {
    private static let key = "installer.fast-v2.nonShrinkCompletedSeconds"

    public static var expectedSeconds: TimeInterval {
      expectedSeconds(in: .standard)
    }

    public static func expectedSeconds(in defaults: UserDefaults) -> TimeInterval {
      let value = defaults.double(forKey: key)
      return value.isFinite && value >= 30 && value <= 3_600 ? value : 300
    }

    public static func recordCompleted(
      seconds: TimeInterval,
      in defaults: UserDefaults = .standard
    ) {
      guard seconds.isFinite, seconds >= 30, seconds <= 3_600 else { return }
      defaults.set(seconds, forKey: key)
    }
  }
#endif
