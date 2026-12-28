#if os(macOS)
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class DiskutilInstallConfMountTests: XCTestCase {
    private let destination = URL(
      fileURLWithPath: "/private/var/run/omarchy-mount-test", isDirectory: true)

    func testAlreadyMountedESPIsVerifiedBeforeReuse() throws {
      let disk = MountFixture(mountPoint: "/Volumes/EFI - OMARC")
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run, openMount: disk.openMount)
      let descriptor = try operatorUnderTest.mount("disk5s1", at: destination)
      defer { Darwin.close(descriptor) }
      XCTAssertEqual(disk.openedMounts, ["disk5s1:/Volumes/EFI - OMARC"])
      XCTAssertEqual(disk.calls.map { $0[0] }, ["info"])
    }

    func testUnmountedESPIsMountedAtThePrivateDestination() throws {
      let disk = MountFixture()
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run, openMount: disk.openMount)
      let descriptor = try operatorUnderTest.mount("disk5s1", at: destination)
      defer { Darwin.close(descriptor) }
      XCTAssertEqual(disk.mountPoint, destination.path)
      XCTAssertEqual(disk.openedMounts, ["disk5s1:\(destination.path)"])
      XCTAssertEqual(disk.calls.map { $0[0] }, ["info", "mount", "info"])
    }

    func testSuccessfulCommandAtWrongMountPointIsRejected() {
      let disk = MountFixture(forcedMountPoint: "/Volumes/EFI - OMARC", refusesUnmount: true)
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run, restartSpotlightServer: disk.restartSpotlightServer,
        sleep: disk.recordSleep)
      XCTAssertThrowsError(try operatorUnderTest.mount("disk5s1", at: destination)) {
        XCTAssertEqual($0 as? InstallConfESPError, .mountFailed)
      }
      XCTAssertEqual(disk.spotlightRestarts, 0)
      XCTAssertEqual(disk.sleeps, [])
      XCTAssertEqual(disk.calls.last, ["unmount", "disk5s1"])
    }

    func testMountThatAttachesThenFailsIsUnmounted() {
      let disk = MountFixture(failsAfterMount: true)
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run, restartSpotlightServer: disk.restartSpotlightServer,
        sleep: disk.recordSleep)
      XCTAssertThrowsError(try operatorUnderTest.mount("disk5s1", at: destination))
      XCTAssertNil(disk.mountPoint)
      XCTAssertEqual(disk.spotlightRestarts, 0)
      XCTAssertEqual(disk.calls.last, ["unmount", "disk5s1"])
    }

    func testReadOnlyMountIsRejectedAndUnmounted() {
      let disk = MountFixture(writable: false)
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run, restartSpotlightServer: disk.restartSpotlightServer,
        sleep: disk.recordSleep)
      XCTAssertThrowsError(try operatorUnderTest.mount("disk5s1", at: destination))
      XCTAssertNil(disk.mountPoint)
      XCTAssertEqual(disk.spotlightRestarts, 0)
      XCTAssertEqual(disk.calls.last, ["unmount", "disk5s1"])
    }

    func testReadOnlyExistingMountIsRejectedWithoutUnmounting() {
      let disk = MountFixture(mountPoint: "/Volumes/EFI - OMARC", writable: false)
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run, restartSpotlightServer: disk.restartSpotlightServer,
        sleep: disk.recordSleep)
      XCTAssertThrowsError(try operatorUnderTest.mount("disk5s1", at: destination))
      XCTAssertEqual(disk.calls.map { $0[0] }, ["info"])
      XCTAssertEqual(disk.mountPoint, "/Volumes/EFI - OMARC")
      XCTAssertEqual(disk.spotlightRestarts, 0)
    }

    func testBusyExistingMountDoesNotBlockSavingTheChoice() throws {
      let disk = MountFixture(mountPoint: "/Volumes/EFI - OMARC", refusesUnmount: true)
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run, openMount: disk.openMount,
        restartSpotlightServer: disk.restartSpotlightServer, sleep: disk.recordSleep)
      let descriptor = try operatorUnderTest.mount("disk5s1", at: destination)
      defer { Darwin.close(descriptor) }
      XCTAssertEqual(disk.calls.map { $0[0] }, ["info"])
      XCTAssertEqual(disk.mountPoint, "/Volumes/EFI - OMARC")
      XCTAssertEqual(disk.spotlightRestarts, 0)
    }

    func testBusyPostWriteUnmountRestartsSpotlightOnceAndRetriesAfterSettleWait() throws {
      let disk = MountFixture(mountPoint: "/Volumes/EFI - OMARC", unmountRefusals: 2)
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run, openMount: disk.openMount,
        restartSpotlightServer: disk.restartSpotlightServer,
        retryDelays: [0.25, 0.5, 1.0],
        sleep: disk.recordSleep)
      try operatorUnderTest.unmountAfterWrite("disk5s1")
      XCTAssertEqual(disk.spotlightRestarts, 1)
      XCTAssertEqual(disk.sleeps, [0.25, 0.5])
      XCTAssertEqual(
        disk.calls, [["unmount", "disk5s1"], ["unmount", "disk5s1"], ["unmount", "disk5s1"]])
      XCTAssertNil(disk.mountPoint)
    }

    func testPostWriteUnmountThatSucceedsLeavesSpotlightAlone() throws {
      let disk = MountFixture(mountPoint: "/Volumes/EFI - OMARC")
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run, openMount: disk.openMount,
        restartSpotlightServer: disk.restartSpotlightServer, sleep: disk.recordSleep)
      try operatorUnderTest.unmountAfterWrite("disk5s1")
      XCTAssertEqual(disk.spotlightRestarts, 0)
      XCTAssertEqual(disk.sleeps, [])
      XCTAssertEqual(disk.calls, [["unmount", "disk5s1"]])
    }

    func testPostWriteUnmountStillBusyAfterSettleRetriesIsNeverForced() {
      let disk = MountFixture(mountPoint: "/Volumes/EFI - OMARC", refusesUnmount: true)
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run, openMount: disk.openMount,
        restartSpotlightServer: disk.restartSpotlightServer,
        retryDelays: [0.25, 0.5, 1.0],
        sleep: disk.recordSleep)
      XCTAssertThrowsError(try operatorUnderTest.unmountAfterWrite("disk5s1")) {
        XCTAssertEqual($0 as? InstallConfESPError, .unmountFailed)
      }
      XCTAssertEqual(disk.spotlightRestarts, 1)
      XCTAssertEqual(disk.sleeps, [0.25, 0.5, 1.0])
      XCTAssertEqual(
        disk.calls,
        [
          ["unmount", "disk5s1"], ["unmount", "disk5s1"],
          ["unmount", "disk5s1"], ["unmount", "disk5s1"],
        ])
      XCTAssertEqual(disk.mountPoint, "/Volumes/EFI - OMARC")
    }

    func testNonBusyPostWriteUnmountErrorsNeverRestartSpotlight() {
      let nonBusyErrors: [Error] = [
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "", stderr: "disk5s1 was already unmounted"),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "", stderr: "Unmount failed for disk5s1"),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "", stderr: "Unable to find disk for disk5s1"),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "", stderr: "Volume EFI - OMARC on disk5s1 failed to unmount"),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "",
          stderr: "Volume EFI - OMARC on disk5s1 failed to unmount: Input/output error"),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "", stderr: "Error: -69888: Couldn't unmount disk"),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "", stderr: "Dissenter status: kDAReturnNotMounted"),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "",
          stderr:
            "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 123 (Finder)\nDissenter status: 0xF8DA0008"
        ),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "",
          stderr:
            "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 123 (Finder)"
        ),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "",
          stderr:
            "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 123 (Finder)\nResource busy"
        ),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "",
          stderr:
            "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 123 (Finder)\nDissenter status: 0xF8DA0002"
        ),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "",
          stderr:
            "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 412 (bash)"
        ),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "",
          stderr:
            "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 412 (kernel)"
        ),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "",
          stderr:
            "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 412 (/usr/local/bin/mds)"
        ),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "",
          stderr:
            "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 412 (/usr/local/bin/kernel)"
        ),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "",
          stderr:
            "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 412 (/Applications/Xcode (Beta).app/Contents/Developer/usr/bin/xctest)"
        ),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "",
          stderr:
            "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 412 (/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/159.0/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer))"
        ),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "",
          stderr:
            "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 412 (/Applications/VeryLongTruncatedTool.app/Contents/MacOS/Tool"
        ),
        BoundedProcessError.nonZeroExit(status: 1, stderrLastLine: "Resource busy"),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "", stderr: "Dissenter parent PPID 49168 (launchd)"),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "Process PID 49168 exited", stderr: "Error: unmount failed"),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "",
          stderr: "Volume EFI - OMARC on disk5s1 failed to unmount: Operation not permitted"),
        DiskutilCommandError.nonZeroExit(
          status: 1, stdout: "Unmount failed: Resource busy",
          stderr: "disk5s1 was already unmounted"),
        BoundedProcessError.timedOut(30),
        BoundedProcessError.setupFailed,
        InstallConfESPError.mountFailed,
      ]
      for error in nonBusyErrors {
        let disk = MountFixture(
          mountPoint: "/Volumes/EFI - OMARC", unmountRefusals: 1, unmountError: error)
        let operatorUnderTest = DiskutilInstallConfESPOperator(
          commands: disk.run, openMount: disk.openMount,
          restartSpotlightServer: disk.restartSpotlightServer, sleep: disk.recordSleep)
        XCTAssertThrowsError(try operatorUnderTest.unmountAfterWrite("disk5s1")) {
          XCTAssertEqual($0 as? InstallConfESPError, .unmountFailed)
        }
        XCTAssertEqual(disk.spotlightRestarts, 0, "unexpected restart for \(error)")
        XCTAssertEqual(disk.sleeps, [], "unexpected sleep for \(error)")
        XCTAssertEqual(disk.calls, [["unmount", "disk5s1"]])
      }
    }

    func testStdoutOnlyBusyUnmountTriggersRestartAndSucceeds() throws {
      let busyCases = [
        "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 123 (mds)",
        "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 124 (mds_stores)",
        "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 125 (mdsync)",
        "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 126 (mdworker_shared)",
        "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 127 (/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Versions/A/Support/mds_stores)",
        "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 128 (/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdsync)",
        "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 0 (kernel)",
        "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 0 (kernel_task)",
        "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 129 (indeterminate)",
        "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 130 (unknown)",
        "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 131",
      ]
      for stdoutMessage in busyCases {
        let stdoutBusy = DiskutilCommandError.nonZeroExit(
          status: 1, stdout: stdoutMessage, stderr: "")
        let disk = MountFixture(
          mountPoint: "/Volumes/EFI - OMARC", unmountRefusals: 1, unmountError: stdoutBusy)
        let operatorUnderTest = DiskutilInstallConfESPOperator(
          commands: disk.run, openMount: disk.openMount,
          restartSpotlightServer: disk.restartSpotlightServer,
          retryDelays: [0.25, 0.5, 1.0],
          sleep: disk.recordSleep)
        try operatorUnderTest.unmountAfterWrite("disk5s1")
        XCTAssertEqual(disk.spotlightRestarts, 1, "expected restart for \(stdoutMessage)")
        XCTAssertEqual(disk.sleeps, [0.25], "expected settle wait for \(stdoutMessage)")
        XCTAssertEqual(disk.calls, [["unmount", "disk5s1"], ["unmount", "disk5s1"]])
        XCTAssertNil(disk.mountPoint)
      }
    }

    func testPostWriteUnmountStopsRetryingImmediatelyOnNonBusyRetryError() {
      let disk = MountFixture(
        mountPoint: "/Volumes/EFI - OMARC",
        unmountErrors: [
          MountFixture.defaultBusyError,
          DiskutilCommandError.nonZeroExit(
            status: 1, stdout: "", stderr: "disk5s1 was already unmounted"),
        ])
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run, openMount: disk.openMount,
        restartSpotlightServer: disk.restartSpotlightServer,
        retryDelays: [0.25, 0.5, 1.0],
        sleep: disk.recordSleep)
      XCTAssertThrowsError(try operatorUnderTest.unmountAfterWrite("disk5s1")) {
        XCTAssertEqual($0 as? InstallConfESPError, .unmountFailed)
      }
      XCTAssertEqual(disk.spotlightRestarts, 1)
      XCTAssertEqual(disk.sleeps, [0.25])
      XCTAssertEqual(disk.calls, [["unmount", "disk5s1"], ["unmount", "disk5s1"]])
    }

    func testPlainUnmountNeverRestartsSpotlightEvenWhenBusy() {
      let disk = MountFixture(mountPoint: "/Volumes/EFI - OMARC", refusesUnmount: true)
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run, openMount: disk.openMount,
        restartSpotlightServer: disk.restartSpotlightServer, sleep: disk.recordSleep)
      XCTAssertThrowsError(try operatorUnderTest.unmount("disk5s1")) {
        XCTAssertEqual($0 as? InstallConfESPError, .unmountFailed)
      }
      XCTAssertEqual(disk.spotlightRestarts, 0)
      XCTAssertEqual(disk.sleeps, [])
      XCTAssertEqual(disk.calls, [["unmount", "disk5s1"]])
    }

    func testFailedSpotlightRestartSkipsRetryLoop() {
      let disk = MountFixture(
        mountPoint: "/Volumes/EFI - OMARC", refusesUnmount: true, spotlightRestartSucceeds: false)
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run, openMount: disk.openMount,
        restartSpotlightServer: disk.restartSpotlightServer,
        retryDelays: [0.25, 0.5, 1.0],
        sleep: disk.recordSleep)
      XCTAssertThrowsError(try operatorUnderTest.unmountAfterWrite("disk5s1")) {
        XCTAssertEqual($0 as? InstallConfESPError, .unmountFailed)
      }
      XCTAssertEqual(disk.spotlightRestarts, 1)
      XCTAssertEqual(disk.sleeps, [])
      XCTAssertEqual(disk.calls, [["unmount", "disk5s1"]])
    }

    func testMountWriterRunsSpotlightRestartOnlyOnceOnPersistentBusyUnmount() throws {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("esp-writer-busy-\(UUID().uuidString)", isDirectory: true)
      let existing = root.appendingPathComponent("existing", isDirectory: true)
      try FileManager.default.createDirectory(at: existing, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let disk = MountFixture(
        mountPoint: existing.path, refusesUnmount: true,
        existingMountDirectory: existing)
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run, openMount: disk.openExistingMount,
        restartSpotlightServer: disk.restartSpotlightServer,
        retryDelays: [0.25, 0.5, 1.0],
        sleep: disk.recordSleep)
      let writer = InstallConfESPMountWriter(disks: operatorUnderTest, workingDirectory: root)
      let conf = try InstallConf(encrypt: false, lane: "edge")

      XCTAssertThrowsError(
        try writer.write(conf, storeIdentifier: "disk5", offsetBytes: 50, lengthBytes: 200)
      ) { XCTAssertEqual($0 as? InstallConfESPError, .unmountFailed) }

      XCTAssertEqual(disk.spotlightRestarts, 1)
      XCTAssertEqual(disk.sleeps, [0.25, 0.5, 1.0])
      let unmountCalls = disk.calls.filter { $0.first == "unmount" }
      XCTAssertEqual(unmountCalls.count, 4)
      XCTAssertEqual(
        try Data(contentsOf: existing.appendingPathComponent(InstallConf.relativePath)),
        conf.serializedData)
    }

    func testMountWriterDoesNotRestartSpotlightWhenWriteFailsAndDeferUnmounts() throws {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("esp-writer-readback-\(UUID().uuidString)", isDirectory: true)
      let existing = root.appendingPathComponent("existing", isDirectory: true)
      try FileManager.default.createDirectory(at: existing, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let disk = MountFixture(
        mountPoint: existing.path, refusesUnmount: true,
        existingMountDirectory: existing)
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run, openMount: disk.openExistingMount,
        restartSpotlightServer: disk.restartSpotlightServer,
        retryDelays: [0.25, 0.5, 1.0],
        sleep: disk.recordSleep)
      let writer = InstallConfESPMountWriter(
        disks: operatorUnderTest, workingDirectory: root,
        contentsOf: { _ in Data("tampered".utf8) })

      XCTAssertThrowsError(
        try writer.write(
          try InstallConf(encrypt: true, lane: "stable"),
          storeIdentifier: "disk5", offsetBytes: 50, lengthBytes: 200)
      ) { XCTAssertEqual($0 as? InstallConfESPError, .readbackMismatch) }

      XCTAssertEqual(disk.spotlightRestarts, 0)
      XCTAssertEqual(disk.sleeps, [])
      let unmountCalls = disk.calls.filter { $0.first == "unmount" }
      XCTAssertEqual(unmountCalls.count, 1)
    }

    func testRestartSystemSpotlightServerLogsNonZeroExitTimeoutAndLaunchFailure() {
      let messages = LockedMessages()
      let ok = DiskutilInstallConfESPOperator.restartSystemSpotlightServer(
        runProcess: { executable, arguments, timeout in
          XCTAssertEqual(executable, "/bin/launchctl")
          XCTAssertEqual(arguments, ["kickstart", "-k", "system/com.apple.metadata.mds"])
          XCTAssertEqual(timeout, DiskutilInstallConfESPOperator.spotlightRestartTimeout)
          return BoundedProcessResult(
            stdout: Data(), stderr: Data(), exitedNormally: true, terminationStatus: 0)
        },
        log: messages.append)
      XCTAssertTrue(ok)
      XCTAssertEqual(messages.all, [])

      let nonZero = DiskutilInstallConfESPOperator.restartSystemSpotlightServer(
        runProcess: { _, _, _ in
          BoundedProcessResult(
            stdout: Data(),
            stderr: Data("Could not kickstart service: 1: Operation not permitted\n".utf8),
            exitedNormally: true,
            terminationStatus: 1)
        },
        log: messages.append)
      XCTAssertFalse(nonZero)

      let timedOut = DiskutilInstallConfESPOperator.restartSystemSpotlightServer(
        runProcess: { _, _, _ in throw BoundedProcessError.timedOut(10) },
        log: messages.append)
      XCTAssertFalse(timedOut)

      let launchFailed = DiskutilInstallConfESPOperator.restartSystemSpotlightServer(
        runProcess: { _, _, _ in throw BoundedProcessError.setupFailed },
        log: messages.append)
      XCTAssertFalse(launchFailed)

      let logged = messages.all
      XCTAssertEqual(logged.count, 3)
      guard logged.count == 3 else { return }
      XCTAssertTrue(logged[0].contains("exit status 1"))
      XCTAssertTrue(logged[0].contains("Operation not permitted"))
      XCTAssertTrue(logged[1].contains("timed out after 10s"))
      XCTAssertTrue(logged[2].contains("could not start"))
    }

    func testBusyUnmountDiagnosticDistinguishesBusyFromOtherFailures() {
      XCTAssertTrue(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr:
            "Volume EFI - OMARC on disk0s4 failed to unmount: dissented by PID 123 (mds)\nDissenter parent PPID 1 (launchd)"
        ))
      XCTAssertTrue(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "",
          stdout:
            "Volume EFI - OMARC on disk0s4 failed to unmount: dissented by PID 123 (mds)"))
      XCTAssertTrue(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "Unmount failed: Resource busy"))
      XCTAssertTrue(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "Unmount failed: Device busy"))
      XCTAssertTrue(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "Dissenter status: 0xF8DA0002"))
      XCTAssertTrue(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "Dissenter status: kDAReturnBusy"))
      XCTAssertTrue(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "Unmount failed: status 0x10 (EBUSY), dissenter code 49168"))
      XCTAssertFalse(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "Volume EFI - OMARC on disk0s4 failed to unmount"))
      XCTAssertFalse(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "Volume EFI - OMARC on disk0s4 failed to unmount: Input/output error"))
      XCTAssertFalse(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "Error: -69888: Couldn't unmount disk"))
      XCTAssertFalse(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "Dissenter status: kDAReturnNotMounted"))
      XCTAssertFalse(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr:
            "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 123 (Finder)\nDissenter status: 0xF8DA0008"
        ))
      XCTAssertFalse(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "Dissenter parent PPID 49168 (launchd)"))
      XCTAssertFalse(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "Error: unmount failed", stdout: "Process PID 49168 exited"))
      XCTAssertFalse(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "Process PID 49168 exited"))
      XCTAssertFalse(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "disk5s1 was already unmounted",
          stdout: "Unmount failed: Resource busy"))
      XCTAssertFalse(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "disk5s1 was already unmounted"))
      XCTAssertFalse(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "Unmount failed for disk5s1"))
      XCTAssertFalse(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "Unable to find disk for disk5s1"))
      XCTAssertFalse(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "Error 0x100 on disk5s1"))
      XCTAssertFalse(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(
          stderr: "flags (0xC010)"))
      XCTAssertFalse(
        DiskutilInstallConfESPOperator.isBusyUnmountDiagnostic(stderr: ""))
    }

    func testExistingPathOnAnotherFilesystemIsRejected() {
      let disk = MountFixture(mountPoint: FileManager.default.temporaryDirectory.path)
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run, restartSpotlightServer: disk.restartSpotlightServer,
        sleep: disk.recordSleep)
      XCTAssertThrowsError(try operatorUnderTest.mount("disk5s1", at: destination)) {
        XCTAssertEqual($0 as? InstallConfESPError, .mountFailed)
      }
      XCTAssertEqual(disk.calls.map { $0[0] }, ["info"])
    }

    func testUnverifiedExistingMountIsRejected() {
      let disk = MountFixture(mountPoint: "/Volumes/EFI - OMARC")
      let operatorUnderTest = DiskutilInstallConfESPOperator(
        commands: disk.run,
        openMount: { _, _ in throw InstallConfESPError.mountFailed },
        restartSpotlightServer: disk.restartSpotlightServer,
        sleep: disk.recordSleep)
      XCTAssertThrowsError(try operatorUnderTest.mount("disk5s1", at: destination))
      XCTAssertEqual(disk.calls.map { $0[0] }, ["info"])
    }
  }

  private final class LockedMessages: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String] = []

    var all: [String] { lock.withLock { storage } }

    func append(_ message: String) {
      lock.withLock { storage.append(message) }
    }
  }

  /// Models diskutil's successful no-op when mounting an already mounted volume.
  private final class MountFixture: @unchecked Sendable {
    static let defaultBusyError: Error = DiskutilCommandError.nonZeroExit(
      status: 1,
      stdout: "",
      stderr:
        "Volume EFI - OMARC on disk5s1 failed to unmount: dissented by PID 123 (mds)\nDissenter parent PPID 1 (launchd)"
    )

    var mountPoint: String?
    let forcedMountPoint: String?
    let writable: Bool
    var unmountRefusalsRemaining: Int
    let unmountError: Error
    var queuedUnmountErrors: [Error]
    let failsAfterMount: Bool
    let spotlightRestartSucceeds: Bool
    let existingMountDirectory: URL?
    var calls: [[String]] = []
    var openedMounts: [String] = []
    var spotlightRestarts = 0
    var sleeps: [TimeInterval] = []

    init(
      mountPoint: String? = nil, forcedMountPoint: String? = nil,
      writable: Bool = true, refusesUnmount: Bool = false, unmountRefusals: Int = 0,
      unmountError: Error = MountFixture.defaultBusyError,
      unmountErrors: [Error] = [],
      failsAfterMount: Bool = false, spotlightRestartSucceeds: Bool = true,
      existingMountDirectory: URL? = nil
    ) {
      self.mountPoint = mountPoint
      self.forcedMountPoint = forcedMountPoint
      self.writable = writable
      self.unmountRefusalsRemaining = refusesUnmount ? Int.max : unmountRefusals
      self.unmountError = unmountError
      self.queuedUnmountErrors = unmountErrors
      self.failsAfterMount = failsAfterMount
      self.spotlightRestartSucceeds = spotlightRestartSucceeds
      self.existingMountDirectory = existingMountDirectory
    }

    func restartSpotlightServer() -> Bool {
      spotlightRestarts += 1
      return spotlightRestartSucceeds
    }

    func recordSleep(_ seconds: TimeInterval) {
      sleeps.append(seconds)
    }

    func openMount(_ identifier: String, at mountPoint: URL) throws -> Int32 {
      openedMounts.append("\(identifier):\(mountPoint.path)")
      let descriptor = Darwin.open(
        FileManager.default.temporaryDirectory.path, O_RDONLY | O_DIRECTORY)
      guard descriptor >= 0 else { throw InstallConfESPError.mountFailed }
      return descriptor
    }

    func openExistingMount(_ identifier: String, at mountPoint: URL) throws -> Int32 {
      openedMounts.append("\(identifier):\(mountPoint.path)")
      let target = existingMountDirectory ?? FileManager.default.temporaryDirectory
      let descriptor = Darwin.open(target.path, O_RDONLY | O_DIRECTORY)
      guard descriptor >= 0 else { throw InstallConfESPError.mountFailed }
      return descriptor
    }

    func run(_ arguments: [String]) throws -> Data {
      calls.append(arguments)
      switch arguments[0] {
      case "list":
        let listing: [String: Any] = [
          "AllDisksAndPartitions": [
            [
              "DeviceIdentifier": "disk5",
              "Partitions": [
                ["DeviceIdentifier": "disk5s1"]
              ],
            ]
          ]
        ]
        return try PropertyListSerialization.data(
          fromPropertyList: listing, format: .xml, options: 0)
      case "info":
        var info: [String: Any] = [
          "DeviceIdentifier": "disk5s1",
          "ParentWholeDisk": "disk5",
          "Content": "EFI",
          "VolumeName": "EFI - OMARC",
          "PartitionMapPartitionOffset": NSNumber(value: UInt64(100)),
          "Size": NSNumber(value: UInt64(50)),
          "WritableVolume": writable,
        ]
        if let mountPoint { info["MountPoint"] = mountPoint }
        return try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
      case "mount":
        if mountPoint == nil { mountPoint = forcedMountPoint ?? arguments[2] }
        if failsAfterMount { throw InstallConfESPError.mountFailed }
      case "unmount":
        if !queuedUnmountErrors.isEmpty {
          throw queuedUnmountErrors.removeFirst()
        }
        if unmountRefusalsRemaining > 0 {
          unmountRefusalsRemaining -= 1
          throw unmountError
        }
        mountPoint = nil
      default:
        XCTFail("Unexpected disk command: \(arguments)")
      }
      return Data()
    }
  }
#endif
