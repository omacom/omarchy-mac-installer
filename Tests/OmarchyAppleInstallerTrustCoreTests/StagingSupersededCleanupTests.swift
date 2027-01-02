#if os(macOS)
  import Foundation
  import XCTest
  @testable import OmarchyAppleInstallerTrustCore

  final class StagingSupersededCleanupTests: XCTestCase {
    func testPrunesSupersededReleaseDirectoriesKeepingActiveAndUnrelatedEntries() throws {
      let fm = FileManager.default
      let stagingRoot = fm.temporaryDirectory.appendingPathComponent(
        "staging-cleanup-\(UUID().uuidString)",
        isDirectory: true
      )
      try fm.createDirectory(at: stagingRoot, withIntermediateDirectories: true)
      defer { try? fm.removeItem(at: stagingRoot) }

      let staleEdge1 = stagingRoot.appendingPathComponent(
        "omarchy-mac-edge-2026.12.31-045017c1a9b2-111111111111",
        isDirectory: true
      )
      let staleEdge2 = stagingRoot.appendingPathComponent(
        "omarchy-mac-edge-2026.12.31-065018d2b3c4-222222222222",
        isDirectory: true
      )
      let staleStable = stagingRoot.appendingPathComponent(
        "omarchy-mac-stable-2026.12.20-aaaa1111bbbb-333333333333",
        isDirectory: true
      )
      let protectedPrefetch = stagingRoot.appendingPathComponent(
        "omarchy-mac-edge-2026.12.31-075019e3c4d5-444444444444",
        isDirectory: true
      )
      let activeEdge = stagingRoot.appendingPathComponent(
        "omarchy-mac-edge-2026.12.31-0838e3ce9ffa-e5654786302f",
        isDirectory: true
      )
      let unrelatedDir = stagingRoot.appendingPathComponent("downloads-cache", isDirectory: true)
      let unrelatedFile = stagingRoot.appendingPathComponent("notes.txt", isDirectory: false)

      for dir in [staleEdge1, staleEdge2, staleStable, protectedPrefetch, activeEdge, unrelatedDir]
      {
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        try Data("payload".utf8).write(to: dir.appendingPathComponent("artifact.zip"))
      }
      try Data("keep".utf8).write(to: unrelatedFile)

      // Symlink named like a release directory must never be followed or unlinked.
      let outsideTarget = fm.temporaryDirectory.appendingPathComponent(
        "staging-outside-\(UUID().uuidString)",
        isDirectory: true
      )
      try fm.createDirectory(at: outsideTarget, withIntermediateDirectories: true)
      defer { try? fm.removeItem(at: outsideTarget) }
      let outsideMarker = outsideTarget.appendingPathComponent("sentinel.txt")
      try Data("untouched".utf8).write(to: outsideMarker)
      let symlinkRelease = stagingRoot.appendingPathComponent(
        "omarchy-mac-edge-2026.12.30-symlink",
        isDirectory: false
      )
      try fm.createSymbolicLink(at: symlinkRelease, withDestinationURL: outsideTarget)

      let pruned = InstallerAssetPreparer.pruneSupersededReleaseDirectories(
        in: stagingRoot,
        keeping: activeEdge.lastPathComponent,
        additionalProtectedRevisions: [protectedPrefetch.lastPathComponent]
      )
      XCTAssertEqual(
        Set(pruned.map(\.lastPathComponent)),
        Set([
          staleEdge1.lastPathComponent,
          staleEdge2.lastPathComponent,
          staleStable.lastPathComponent,
        ])
      )
      XCTAssertFalse(fm.fileExists(atPath: staleEdge1.path))
      XCTAssertFalse(fm.fileExists(atPath: staleEdge2.path))
      XCTAssertFalse(fm.fileExists(atPath: staleStable.path))
      XCTAssertTrue(
        fm.fileExists(atPath: protectedPrefetch.appendingPathComponent("artifact.zip").path)
      )
      XCTAssertTrue(fm.fileExists(atPath: activeEdge.appendingPathComponent("artifact.zip").path))
      XCTAssertTrue(fm.fileExists(atPath: unrelatedDir.path))
      XCTAssertTrue(fm.fileExists(atPath: unrelatedFile.path))
      XCTAssertTrue(fm.fileExists(atPath: outsideMarker.path))
    }

    func testChannelScopedPrunePreservesOtherChannelsAndInvalidRevisionFailsClosed() throws {
      let fm = FileManager.default
      let stagingRoot = fm.temporaryDirectory.appendingPathComponent(
        "staging-channel-\(UUID().uuidString)",
        isDirectory: true
      )
      try fm.createDirectory(at: stagingRoot, withIntermediateDirectories: true)
      defer { try? fm.removeItem(at: stagingRoot) }

      let staleEdge = stagingRoot.appendingPathComponent(
        "omarchy-mac-edge-2026.12.31-old",
        isDirectory: true
      )
      let activeEdge = stagingRoot.appendingPathComponent(
        "omarchy-mac-edge-2026.12.31-new",
        isDirectory: true
      )
      let stableDir = stagingRoot.appendingPathComponent(
        "omarchy-mac-stable-2026.12.20-keep",
        isDirectory: true
      )
      for dir in [staleEdge, activeEdge, stableDir] {
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
      }

      // Invalid revision token refuses to delete anything.
      XCTAssertTrue(
        InstallerAssetPreparer.pruneSupersededReleaseDirectories(
          in: stagingRoot,
          keeping: "../bad"
        ).isEmpty
      )
      XCTAssertTrue(fm.fileExists(atPath: staleEdge.path))

      let pruned = InstallerAssetPreparer.pruneSupersededReleaseDirectories(
        in: stagingRoot,
        keeping: activeEdge.lastPathComponent,
        channel: "edge"
      )
      XCTAssertEqual(pruned.map(\.lastPathComponent), [staleEdge.lastPathComponent])
      XCTAssertFalse(fm.fileExists(atPath: staleEdge.path))
      XCTAssertTrue(fm.fileExists(atPath: activeEdge.path))
      XCTAssertTrue(fm.fileExists(atPath: stableDir.path))
    }
  }
#endif
