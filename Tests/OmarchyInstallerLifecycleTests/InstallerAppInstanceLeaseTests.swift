import Foundation
import XCTest

@testable import OmarchyAppleInstallerTrustCore

final class InstallerAppInstanceLeaseTests: XCTestCase {
  func testSecondLeaseFailsWhileFirstLeaseIsHeld() throws {
    let lockFile = try temporaryLockFile()
    let first = try InstallerAppInstanceLease.acquire(at: lockFile)

    XCTAssertThrowsError(try InstallerAppInstanceLease.acquire(at: lockFile)) { error in
      XCTAssertEqual(error as? InstallerAppInstanceLeaseError, .alreadyRunning)
    }

    withExtendedLifetime(first) {}
  }

  func testReleasedLeaseCanBeAcquiredAgain() throws {
    let lockFile = try temporaryLockFile()
    let first = try InstallerAppInstanceLease.acquire(at: lockFile)
    first.release()

    let second = try InstallerAppInstanceLease.acquire(at: lockFile)
    withExtendedLifetime(second) {}
  }

  func testSymlinkLockFileFailsClosed() throws {
    let directory = try temporaryDirectory()
    let target = directory.appendingPathComponent("target")
    let link = directory.appendingPathComponent("instance.lock")
    XCTAssertTrue(FileManager.default.createFile(atPath: target.path, contents: Data()))
    try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)

    XCTAssertThrowsError(try InstallerAppInstanceLease.acquire(at: link)) { error in
      XCTAssertEqual(error as? InstallerAppInstanceLeaseError, .unsafeLockPath)
    }
    XCTAssertNil(InstallerAppInstanceLease.readRecordedHolder(at: link))
  }

  func testAcquireRecordsHolderMetadataAndReleaseClearsIt() throws {
    let lockFile = try temporaryLockFile()
    let expected = InstallerAppInstanceLeaseHolder(
      pid: 4242,
      executablePath: "/Applications/Omarchy Installer.app/Contents/MacOS/OmarchyAppleInstallerApp",
      bundleIdentifier: "org.omarchy.installer",
      isSimulation: true
    )

    let lease = try InstallerAppInstanceLease.acquire(at: lockFile, holder: expected)
    XCTAssertEqual(InstallerAppInstanceLease.readRecordedHolder(at: lockFile), expected)

    // A contended second acquire must not overwrite or truncate the active holder's metadata.
    XCTAssertThrowsError(try InstallerAppInstanceLease.acquire(at: lockFile)) { error in
      XCTAssertEqual(error as? InstallerAppInstanceLeaseError, .alreadyRunning)
    }
    XCTAssertEqual(InstallerAppInstanceLease.readRecordedHolder(at: lockFile), expected)

    lease.release()
    XCTAssertNil(InstallerAppInstanceLease.readRecordedHolder(at: lockFile))
  }

  func testReadLiveHolderVerifiesPIDAndExecutablePath() throws {
    let lockFile = try temporaryLockFile()
    let recorded = InstallerAppInstanceLeaseHolder(
      pid: 7777,
      executablePath: "/Users/dev/project/.build/debug/OmarchyAppleInstallerApp",
      bundleIdentifier: nil,
      isSimulation: true
    )
    let lease = try InstallerAppInstanceLease.acquire(at: lockFile, holder: recorded)
    defer { lease.release() }

    // Ignores our own PID so a process never identifies itself as another holder.
    XCTAssertNil(
      InstallerAppInstanceLease.readLiveHolder(
        at: lockFile,
        currentPID: 7777,
        executablePathForPID: { _ in recorded.executablePath }
      )
    )

    // Returns nil when the recorded process is no longer alive.
    XCTAssertNil(
      InstallerAppInstanceLease.readLiveHolder(
        at: lockFile,
        currentPID: 8888,
        executablePathForPID: { _ in nil }
      )
    )

    // Returns nil when the PID was recycled by an unrelated executable.
    XCTAssertNil(
      InstallerAppInstanceLease.readLiveHolder(
        at: lockFile,
        currentPID: 8888,
        executablePathForPID: { _ in "/Applications/Safari.app/Contents/MacOS/Safari" }
      )
    )

    // Returns verified holder when another live PID matches the recorded path.
    XCTAssertEqual(
      InstallerAppInstanceLease.readLiveHolder(
        at: lockFile,
        currentPID: 8888,
        executablePathForPID: { pid in
          pid == 7777 ? recorded.executablePath : nil
        }
      ),
      recorded
    )
  }

  func testReadRecordedHolderHandlesEmptyPlainPIDAndMalformedFiles() throws {
    let lockFile = try temporaryLockFile()

    // Empty older lock file returns nil.
    XCTAssertTrue(FileManager.default.createFile(atPath: lockFile.path, contents: Data()))
    XCTAssertNil(InstallerAppInstanceLease.readRecordedHolder(at: lockFile))

    // Plain integer PID format is accepted and enriched via proc_pidpath.
    try Data("5150\n".utf8).write(to: lockFile)
    XCTAssertEqual(
      InstallerAppInstanceLease.readRecordedHolder(at: lockFile),
      InstallerAppInstanceLeaseHolder(pid: 5150)
    )
    XCTAssertEqual(
      InstallerAppInstanceLease.readLiveHolder(
        at: lockFile,
        currentPID: 9999,
        executablePathForPID: { pid in
          pid == 5150 ? "/usr/local/bin/omarchy-sim" : nil
        }
      ),
      InstallerAppInstanceLeaseHolder(pid: 5150, executablePath: "/usr/local/bin/omarchy-sim")
    )

    // Malformed content returns nil.
    try Data("not-a-pid-or-json\n".utf8).write(to: lockFile)
    XCTAssertNil(InstallerAppInstanceLease.readRecordedHolder(at: lockFile))

    // Non-positive PID in JSON is rejected.
    try Data(#"{"pid":0}"#.utf8).write(to: lockFile)
    XCTAssertNil(InstallerAppInstanceLease.readRecordedHolder(at: lockFile))
  }

  private func temporaryLockFile() throws -> URL {
    try temporaryDirectory().appendingPathComponent("instance.lock")
  }

  private func temporaryDirectory() throws -> URL {
    let directory = FileManager.default.temporaryDirectory
      .appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(
      at: directory,
      withIntermediateDirectories: false,
      attributes: [.posixPermissions: 0o700]
    )
    addTeardownBlock {
      try? FileManager.default.removeItem(at: directory)
    }
    return directory
  }
}
