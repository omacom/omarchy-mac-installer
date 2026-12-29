#if os(macOS)
  import AppKit
  import OmarchyInstallerUXCore
  import SwiftUI
  import XCTest

  @testable import OmarchyAppleInstallerApp

  @MainActor
  final class MigrationSheetRenderingTests: XCTestCase {
    func testMigrationMessagesAndActionsFitTheInstallerWindow() throws {
      let export = TryOmarchyExportDisplay(
        id: "export", publishedAt: Date(timeIntervalSince1970: 1_800_000_000),
        entries: 200_000, expandedBytes: 200_000_000_000, bundleBytes: 100_000_000_000)
      let offers: [TrialMigrationOffer] = [
        .looking, .waiting(stopping: false), .waiting(stopping: true),
        .none(canExport: false), .none(canExport: true), .unavailable,
        .export(export, .checking), .export(export, .verified),
        .export(export, .failed(PlainLanguage.tryExportFailure(.changedDuringVerification))),
      ]
      for offer in offers {
        let view = NSHostingView(
          rootView: MigrationSheet(
            offer: offer, onPrimary: {}, onInstallWithoutMigrating: {}, onCancel: {}))
        let size = view.fittingSize
        XCTAssertEqual(size.width, 660, accuracy: 1, offer.message)
        XCTAssertGreaterThan(size.height, 100, offer.message)
        XCTAssertLessThan(size.height, 600, offer.message)
        view.setFrameSize(size)
        view.layoutSubtreeIfNeeded()
        let bitmap = try XCTUnwrap(view.bitmapImageRepForCachingDisplay(in: view.bounds))
        view.cacheDisplay(in: view.bounds, to: bitmap)
      }
    }
  }
#endif
