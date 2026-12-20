import Foundation

/// A three-component installer version, ordered numerically.
///
/// The installer's own version is independent of the Omarchy release it
/// installs: the app ships on its own line and a signed catalog states which
/// installer versions it still accepts.
public struct InstallerVersion: Comparable, Hashable, Sendable,
  CustomStringConvertible
{
  public let major: Int
  public let minor: Int
  public let patch: Int

  public init(major: Int, minor: Int, patch: Int) {
    self.major = major
    self.minor = minor
    self.patch = patch
  }

  /// Parses exactly `major.minor.patch`. Anything else is rejected so a
  /// malformed catalog value can never compare as "new enough".
  public init?(_ string: String) {
    let components = string.split(separator: ".", omittingEmptySubsequences: false)
    guard components.count == 3 else {
      return nil
    }
    var numbers = [Int]()
    for component in components {
      guard !component.isEmpty,
        component.allSatisfy(\.isASCII),
        component.allSatisfy(\.isNumber),
        component == "0" || !component.hasPrefix("0"),
        let number = Int(component)
      else {
        return nil
      }
      numbers.append(number)
    }
    self.init(major: numbers[0], minor: numbers[1], patch: numbers[2])
  }

  public var description: String {
    "\(major).\(minor).\(patch)"
  }

  public static func < (lhs: InstallerVersion, rhs: InstallerVersion) -> Bool {
    (lhs.major, lhs.minor, lhs.patch) < (rhs.major, rhs.minor, rhs.patch)
  }

  /// The running app's version, or `nil` when there is no parseable `X.Y.Z`
  /// bundle version — a bare SwiftPM build or a suffixed dry-run build.
  /// Production `.standard` builds combine this with `InstallerVersionPolicy`
  /// so a `nil` version fails closed instead of bypassing catalog minimums.
  public static func current(bundle: Bundle = .main) -> InstallerVersion? {
    guard
      let value = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString")
        as? String
    else {
      return nil
    }
    return InstallerVersion(value)
  }
}

/// How catalog installer-version checks behave when `InstallerVersion.current()`
/// is `nil` (for example, a suffixed `2.4.0-rc.1` dry-run build or an unbundled
/// SwiftPM executable).
///
/// Production `.standard` builds fail closed (`.failClosed`) so a missing or
/// suffixed `CFBundleShortVersionString` can never silently bypass
/// `installer.minimumVersion` or per-board `minimumInstallerVersion`.
/// Developer, private-test, and unbundled SwiftPM runs without a bundle version
/// use `.skipWhenUnknown`.
public enum InstallerVersionPolicy: Equatable, Sendable {
  case failClosed
  case skipWhenUnknown

  public static func current(bundle: Bundle = .main) -> Self {
    let info = bundle.infoDictionary ?? [:]
    if info["OmarchyDeveloperBuild"] as? Bool == true
      || info["OmarchyPrivatePlainTest"] as? Bool == true
      || info["OmarchyPrivateLimineTest"] as? Bool == true
    {
      return .skipWhenUnknown
    }
    if bundle.bundleURL.pathExtension == "app" {
      return .failClosed
    }
    if let raw = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
      !raw.isEmpty
    {
      return .failClosed
    }
    return .skipWhenUnknown
  }
}
