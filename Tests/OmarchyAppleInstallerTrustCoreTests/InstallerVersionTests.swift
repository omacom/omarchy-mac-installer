import XCTest

@testable import OmarchyAppleInstallerTrustCore

final class InstallerVersionTests: XCTestCase {
  func testParsesThreeComponentVersions() {
    let version = InstallerVersion("2.10.3")
    XCTAssertEqual(version?.major, 2)
    XCTAssertEqual(version?.minor, 10)
    XCTAssertEqual(version?.patch, 3)
    XCTAssertEqual(version?.description, "2.10.3")
  }

  func testRejectsAnythingOtherThanThreeNumericComponents() {
    for value in [
      "2.0", "2.0.0.0", "v2.0.0", "2.0.0-rc", "2..0", "", "a.b.c", " 2.0.0",
      "2.0.0 ", "2.0.+0", "01.0.0", "2.0.007",
    ] {
      XCTAssertNil(InstallerVersion(value), "accepted \(value)")
    }
  }

  func testAcceptsAZeroComponent() {
    XCTAssertNotNil(InstallerVersion("0.0.0"))
    XCTAssertEqual(InstallerVersion("0.1.0")?.description, "0.1.0")
  }

  func testOrdersNumericallyNotLexically() {
    let versions = ["2.0.0", "10.0.0", "2.10.0", "2.2.0", "1.99.99"]
      .compactMap(InstallerVersion.init)
      .sorted()
    XCTAssertEqual(
      versions.map(\.description),
      ["1.99.99", "2.0.0", "2.2.0", "2.10.0", "10.0.0"]
    )
  }

  func testPatchRolloverOrdersNumerically() {
    XCTAssertTrue(InstallerVersion("2.0.10")! > InstallerVersion("2.0.9")!)
    XCTAssertTrue(InstallerVersion("2.0.100")! > InstallerVersion("2.0.99")!)
  }

  func testEqualVersionsCompareEqual() {
    XCTAssertEqual(InstallerVersion("2.0.0"), InstallerVersion("2.0.0"))
    XCTAssertTrue(InstallerVersion("2.0.0")! >= InstallerVersion("2.0.0")!)
  }

  func testCurrentReadsTheBundleShortVersionString() {
    let bundle = FixtureBundle(version: "2.1.0")
    XCTAssertEqual(
      InstallerVersion.current(bundle: bundle),
      InstallerVersion("2.1.0")
    )
  }

  func testCurrentIsNilWhenTheBundleHasNoVersion() {
    XCTAssertNil(InstallerVersion.current(bundle: FixtureBundle(version: nil)))
  }

  func testCurrentIsNilWhenTheBundleVersionIsMalformed() {
    XCTAssertNil(
      InstallerVersion.current(bundle: FixtureBundle(version: "4.0.2-mac.1.19"))
    )
  }

  func testVersionPolicyFailsClosedOnStandardAppBundlesAndSuffixedVersions() {
    let appURL = URL(fileURLWithPath: "/Applications/Fixture Installer.app")
    let cliURL = URL(fileURLWithPath: "/usr/local/bin/omarchy-tool")

    // Standard .app with valid version, suffixed version, or missing version: always failClosed.
    XCTAssertEqual(
      InstallerVersionPolicy.current(bundle: FixtureBundle(version: "2.5.0", url: appURL)),
      .failClosed
    )
    XCTAssertEqual(
      InstallerVersionPolicy.current(bundle: FixtureBundle(version: "2.5.0-rc.1", url: appURL)),
      .failClosed
    )
    XCTAssertEqual(
      InstallerVersionPolicy.current(bundle: FixtureBundle(version: nil, url: appURL)),
      .failClosed
    )

    // Non-standard profiles opt into skipWhenUnknown.
    for flag in ["OmarchyDeveloperBuild", "OmarchyPrivatePlainTest", "OmarchyPrivateLimineTest"] {
      XCTAssertEqual(
        InstallerVersionPolicy.current(
          bundle: FixtureBundle(version: "2.5.0-dev.1", url: appURL, extraInfo: [flag: true])
        ),
        .skipWhenUnknown,
        flag
      )
    }

    // Bare unbundled binary with no version skips; one with a suffixed version fails closed.
    XCTAssertEqual(
      InstallerVersionPolicy.current(bundle: FixtureBundle(version: nil, url: cliURL)),
      .skipWhenUnknown
    )
    XCTAssertEqual(
      InstallerVersionPolicy.current(bundle: FixtureBundle(version: "2.5.0-rc.1", url: cliURL)),
      .failClosed
    )
  }
}

/// A bundle whose only interesting behaviour is the version and profile flags
/// it reports, so both `.app` and unbundled SwiftPM cases can be exercised
/// without a real app bundle.
private final class FixtureBundle: Bundle, @unchecked Sendable {
  private let version: String?
  private let customURL: URL
  private let extraInfo: [String: Any]

  init(
    version: String?,
    url: URL = URL(fileURLWithPath: "/usr/local/bin/fixture"),
    extraInfo: [String: Any] = [:]
  ) {
    self.version = version
    self.customURL = url
    self.extraInfo = extraInfo
    super.init()
  }

  override var bundleURL: URL {
    customURL
  }

  override var infoDictionary: [String: Any]? {
    var dict = extraInfo
    if let version {
      dict["CFBundleShortVersionString"] = version
    }
    return dict
  }

  override func object(forInfoDictionaryKey key: String) -> Any? {
    infoDictionary?[key]
  }
}
