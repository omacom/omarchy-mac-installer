#if os(macOS)
  import Darwin
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class EngineFailureDiagnosticsTests: XCTestCase {
    private let password = Data("correct horse".utf8)

    func testExactPasswordBytesAreRemovedEverywhere() {
      let raw = Data("a correct horse b\ncorrect horsecorrect horse\n".utf8)
      let redacted = EngineStandardErrorRedactor.redact(
        raw, truncated: false, secrets: [password])
      XCTAssertFalse(redacted.contains("correct horse"))
      XCTAssertEqual(redacted.components(separatedBy: "[redacted]").count - 1, 3)
    }

    func testCredentialKeyValuesAndBytesLiteralsAreRedacted() {
      let raw = Data(
        """
        password=abc123 Token: xyz
        API_KEY = "k e y" and more
        secret:'s'
        Authorization: Bearer TOPSECRET1
        token="prefix\\"TOPSECRET2"
        {"token":"JSONSECRET1","ok":1}
        {"token":

          "MULTILINESECRET1"
        }
        {"token":"JSONFIRST","secret":
          "MULTILINESECRET2"
        }
        {"auth.token": "DOTSECRET", "access token": "SPACESECRET"}
        {"tokens":
          ["ARRAYSECRET1", "ARRAY]SECRET2"]
        }
        "secret": "before\u{2028}U2028SECRET1\u{2029}U2029SECRET2"
        'password': 'JSONSECRET2'
        "api_key" : "JSONSECRET3"
        "Authorization": "Bearer JSONSECRET4"
        curl -H 'Bearer abcdefgh12345678'
        token=
        Could not detect logged in user.
        ok=1
        value b'\\x00secret-bytes' and b"other"
        AsahiAdapterError: machine owner password is invalid

        """.utf8)
      let redacted = EngineStandardErrorRedactor.redact(raw, truncated: false, secrets: [])
      for leaked in [
        "abc123", "xyz", "k e y", "and more", "'s'", "secret-bytes", "other", "TOPSECRET",
        "JSONSECRET1", "JSONFIRST", "MULTILINESECRET1", "MULTILINESECRET2", "DOTSECRET",
        "SPACESECRET", "ARRAYSECRET1", "ARRAY]SECRET2", "U2028SECRET1", "U2029SECRET2",
        "JSONSECRET2", "JSONSECRET3", "JSONSECRET4", "abcdefgh12345678",
      ] {
        XCTAssertFalse(redacted.contains(leaked), leaked)
      }
      XCTAssertTrue(redacted.contains("ok=1"))
      XCTAssertTrue(redacted.contains("Could not detect logged in user."))
      XCTAssertEqual(
        EngineStandardErrorRedactor.upstreamStandardOutputSummary(in: redacted),
        "Could not detect logged in user."
      )
      // Plain messages that only mention a credential stay readable.
      XCTAssertTrue(redacted.contains("machine owner password is invalid"))
    }

    func testPasswordSplitByTerminalEscapesIsStillRemoved() {
      let raw = Data("x correct\u{1B}[0m horse y\n".utf8)
      let redacted = EngineStandardErrorRedactor.redact(
        raw, truncated: false, secrets: [password])
      XCTAssertEqual(redacted, "x [redacted] y\n")
    }

    func testCollectorGivesUpOnAStderrHeldOpenAndClosesItsDescriptor() throws {
      let pipe = Pipe()
      let collector = BoundedStandardErrorCollector()
      try collector.start(reading: pipe.fileHandleForReading)
      try pipe.fileHandleForWriting.write(contentsOf: Data("partial".utf8))
      let started = Date()
      let result = collector.finish(timeout: .now() + 0.3)
      XCTAssertLessThan(Date().timeIntervalSince(started), 2)
      XCTAssertEqual(String(decoding: result.data, as: UTF8.self), "partial")
      try pipe.fileHandleForWriting.close()
    }

    func testCollectorStopsAWriterThatNeverStops() throws {
      // A separate process, like a stray engine descendant, writes forever.
      let pipe = Pipe()
      let collector = BoundedStandardErrorCollector(limit: 1_024)
      try collector.start(reading: pipe.fileHandleForReading)
      let writer = Process()
      writer.executableURL = URL(fileURLWithPath: "/usr/bin/yes")
      writer.standardOutput = pipe
      writer.standardError = FileHandle.nullDevice
      try writer.run()
      defer {
        if writer.isRunning { writer.terminate() }
        writer.waitUntilExit()
      }
      let started = Date()
      let result = collector.finish(timeout: .now() + 0.3)
      XCTAssertLessThan(Date().timeIntervalSince(started), 2)
      XCTAssertLessThanOrEqual(result.data.count, 1_024)
      XCTAssertTrue(result.truncated)
    }

    func testSummaryIsRedactedAfterItsOwnNormalization() {
      let secret = Data("alpha-S3cret!".utf8)
      let line = "omarchy_asahi.AsahiAdapterError: alpha-\u{202E}S3cret! and alpha-\u{E9}S3cret!"
      let summary = EngineStandardErrorRedactor.summary(from: line, secrets: [secret])
      XCTAssertFalse(summary.contains("S3cret"), summary)
      let tail = EngineStandardErrorRedactor.redact(
        Data(line.utf8), truncated: false, secrets: [secret])
      XCTAssertFalse(tail.contains("alpha-S3cret!"), tail)
      XCTAssertFalse(tail.contains("\u{202E}"))
    }

    func testShortAuthorizationTokensAreRedacted() {
      let redacted = EngineStandardErrorRedactor.redact(
        Data("curl Basic dTpw then bearer abc123 and basic eHl6\n".utf8), truncated: false,
        secrets: [])
      XCTAssertFalse(redacted.contains("dTpw"))
      XCTAssertFalse(redacted.contains("abc123"))
      XCTAssertFalse(redacted.contains("eHl6"))
      XCTAssertFalse(
        EngineStandardErrorRedactor.summary(
          from: "omarchy_asahi.AsahiAdapterError: basic dTpw", secrets: []
        ).contains("dTpw"))
    }

    func testSummaryLimitIsAppliedOnlyAfterRedaction() {
      let secret = Data("ABCDEFGHIJ0123456789Z".utf8)
      let prefix = "omarchy_asahi.AsahiAdapterError: "
      let padding = String(repeating: "p", count: 180 - prefix.count)
      let line = prefix + padding + "ABCDE\u{E9}FGHIJ0123456789Z"
      let summary = EngineStandardErrorRedactor.summary(from: line, secrets: [secret])
      XCTAssertFalse(summary.contains("FGHIJ0123"), summary)
      XCTAssertLessThanOrEqual(summary.count, EngineFailureNotice.maximumSummaryCharacters)
    }

    func testTruncatedTailDropsItsPartialFirstLine() {
      // A cut through the middle of a password leaves only its suffix, which
      // the exact-bytes pass cannot recognize; the partial line must go.
      let raw = Data("rse leaked-suffix\nsecond line\n".utf8)
      let redacted = EngineStandardErrorRedactor.redact(
        raw, truncated: true, secrets: [password])
      XCTAssertEqual(redacted, "second line\n")
      XCTAssertEqual(
        EngineStandardErrorRedactor.redact(Data("no newline".utf8), truncated: true, secrets: []),
        "")
    }

    func testTerminalEscapesAndControlCharactersAreRemoved() {
      let raw = Data("\u{1B}[31mred\u{1B}[0m\u{07}bell\r\n".utf8)
      XCTAssertEqual(
        EngineStandardErrorRedactor.redact(raw, truncated: false, secrets: []), "redbell\n")
    }

    func testFinalExceptionIsTheLastNonEmptyLine() throws {
      let text = """
        Traceback (most recent call last):
          File "x.py", line 1
        omarchy_execution.ExecutionAdmissionError: approved extent changed

        """
      let final = try XCTUnwrap(EngineStandardErrorRedactor.finalException(in: text))
      XCTAssertEqual(final.exception, "ExecutionAdmissionError")
      XCTAssertEqual(final.message, "approved extent changed")
      XCTAssertNil(EngineStandardErrorRedactor.finalException(in: "just output\n"))
      XCTAssertNil(EngineStandardErrorRedactor.finalException(in: "Note: not an exception\n"))
    }

    func testUpstreamStandardOutputSummaryMapsOnlyAllowlistedFailures() {
      XCTAssertEqual(
        EngineStandardErrorRedactor.upstreamStandardOutputSummary(
          in: """
            Using OS 'Macintosh HD' (disk3s1s1) for machine authentication.
            Your login user bob is not a machine admin.

            These users are machine admins: alice

            You have to be a machine admin to install Omarchy.
            """),
        "Login user is not a machine admin."
      )
      XCTAssertEqual(
        EngineStandardErrorRedactor.upstreamStandardOutputSummary(
          in: "Your login user bob is not a machine admin.\n"),
        "Login user is not a machine admin."
      )
      XCTAssertEqual(
        EngineStandardErrorRedactor.upstreamStandardOutputSummary(
          in: "Unable to determine primary OS.\n"),
        "Unable to determine primary OS."
      )
      XCTAssertEqual(
        EngineStandardErrorRedactor.upstreamStandardOutputSummary(
          in: "No admin users found in the primary OS. Cannot continue.\n"),
        "No admin users found in the primary OS."
      )
      XCTAssertEqual(
        EngineStandardErrorRedactor.upstreamStandardOutputSummary(
          in: "Could not detect logged in user.\n"),
        "Could not detect logged in user."
      )
      XCTAssertEqual(
        EngineStandardErrorRedactor.upstreamStandardOutputSummary(
          in: "Your macOS version is too old.\nPlease upgrade to macOS 12.3 or newer.\n"),
        "macOS version is too old for the installer engine."
      )
      XCTAssertEqual(
        EngineStandardErrorRedactor.upstreamStandardOutputSummary(
          in: "This device is not supported yet!\n"),
        "Device is not supported by the installer engine."
      )
      // Arbitrary unstructured stdout must never cross XPC as a summary.
      XCTAssertNil(
        EngineStandardErrorRedactor.upstreamStandardOutputSummary(
          in: "diskutil debug output /Users/private/info\n"))
      XCTAssertNil(EngineStandardErrorRedactor.upstreamStandardOutputSummary(in: ""))
      XCTAssertNil(EngineStandardErrorRedactor.upstreamStandardOutputSummary(in: "   \n\t\n"))
    }

    func testClassificationNeedsAKnownExceptionAndAnExactMessage() {
      XCTAssertEqual(
        EngineFailureReason.classify(
          exception: "ExecutionAdmissionError", message: "approved extent changed"),
        .approvedSpaceChanged)
      XCTAssertEqual(
        EngineFailureReason.classify(
          exception: "ExecutionAdmissionError", message: "disk layout changed"),
        .diskLayoutChanged)
      XCTAssertEqual(
        EngineFailureReason.classify(
          exception: "ExecutionAdmissionError", message: "device is explicitly unsupported"),
        .deviceUnsupported)
      XCTAssertEqual(
        EngineFailureReason.classify(
          exception: "ExecutionAdmissionError", message: "plan digest mismatch"),
        .planIntegrity)
      XCTAssertEqual(
        EngineFailureReason.classify(exception: "ValueError", message: "approved extent changed"),
        .unclassified)
      XCTAssertEqual(
        EngineFailureReason.classify(
          exception: "ExecutionAdmissionError", message: "approved extent changed!"),
        .unclassified)
    }

    func testPreparedResumeMismatchHasItsOwnDiagnostic() {
      XCTAssertEqual(
        EngineFailureReason.classify(
          exception: "AsahiAdapterError",
          message: "prepared resume target does not match checkpoint"
        ).rawValue, 5)
      XCTAssertEqual(
        EngineFailureReason.classify(
          exception: "ValueError",
          message: "prepared resume target does not match checkpoint"), .unclassified)
    }

    func testFirmwareTooOldNamesTheMacOSToUpdateTo() throws {
      // The end of the engine's stderr on a MacBook Neo running macOS 26.6.
      let text = """
        Traceback (most recent call last):
          File "main.py", line 618, in choose_ipsw
        omarchy_firmware.FirmwareRequirementError: system firmware is older than macOS 26.6.2

        """
      let final = try XCTUnwrap(EngineStandardErrorRedactor.finalException(in: text))
      XCTAssertEqual(
        EngineFailureReason.classify(exception: final.exception, message: final.message),
        .macOSUpdateRequired)
      XCTAssertEqual(EngineFailureReason.requiredMacOSVersion(inSummary: final.line), "26.6.2")
      XCTAssertEqual(
        EngineFailureReason.classify(
          exception: "FirmwareRequirementError", message: "no installation firmware fits this Mac"),
        .unclassified)
      for message in [
        "system firmware is older than macOS 26.6.2 or newer",
        "system firmware is older than macOS",
        "system firmware is older than macOS 26.6.2.1",
      ] {
        XCTAssertEqual(
          EngineFailureReason.classify(exception: "FirmwareRequirementError", message: message),
          .unclassified, message)
      }
      XCTAssertEqual(
        EngineFailureReason.classify(
          exception: "AsahiAdapterError", message: "system firmware is older than macOS 26.6.2"),
        .unclassified)
      XCTAssertNil(EngineFailureReason.requiredMacOSVersion(inSummary: "unrelated: text"))
    }

    func testSummaryIsOneBoundedPrintableLine() {
      let notice = EngineFailureNotice(
        reason: .unclassified, exitStatus: 1, diskUnchanged: false,
        summary: "a\u{1B}b\tc\u{202E}d\nsecond line" + String(repeating: "x", count: 500))
      XCTAssertEqual(notice.summary, "ab cd")
      let long = EngineFailureNotice(
        reason: .unclassified, exitStatus: 1, diskUnchanged: false,
        summary: String(repeating: "y", count: 500))
      XCTAssertEqual(long.summary.count, EngineFailureNotice.maximumSummaryCharacters)
    }

    func testCollectorKeepsOnlyTheTail() {
      let collector = BoundedStandardErrorCollector(limit: 8)
      collector.append(Data("0123456789".utf8))
      collector.append(Data("ab".utf8))
      let result = collector.finish(timeout: .now())
      XCTAssertEqual(String(decoding: result.data, as: UTF8.self), "456789ab")
      XCTAssertTrue(result.truncated)
    }

    func testDiagnosticsStoreWritesPrivateReportsAndPrunes() throws {
      let root = try temporaryDirectory()
      defer { try? FileManager.default.removeItem(at: root) }
      let report = EngineFailureReport(
        notice: EngineFailureNotice(
          reason: .approvedSpaceChanged, exitStatus: 1, diskUnchanged: true,
          summary: "omarchy_execution.ExecutionAdmissionError: approved extent changed"),
        redactedStandardErrorTail: "tail line\n")

      var last: URL?
      for index in 0..<(EngineFailureDiagnosticsStore.maximumRetainedReports + 3) {
        last = EngineFailureDiagnosticsStore.write(
          report, operation: "install", in: root,
          now: Date(timeIntervalSince1970: TimeInterval(1_800_000_000 + index)))
      }
      let url = try XCTUnwrap(last)
      let directory = root.appendingPathComponent("diagnostics")
      XCTAssertEqual(try mode(of: directory), 0o700)
      XCTAssertEqual(try mode(of: url), 0o600)
      let body = try String(contentsOf: url, encoding: .utf8)
      XCTAssertTrue(body.contains("reason: approvedSpaceChanged"))
      XCTAssertTrue(body.contains("disk unchanged (journal has no mutation record): true"))
      XCTAssertTrue(body.contains("tail line"))
      XCTAssertFalse(body.contains("--- engine stdout (redacted tail) ---"))
      XCTAssertEqual(
        try FileManager.default.contentsOfDirectory(atPath: directory.path).count,
        EngineFailureDiagnosticsStore.maximumRetainedReports)
    }

    func testDiagnosticsStoreWritesRedactedStandardOutputTailWhenPresent() throws {
      let root = try temporaryDirectory()
      defer { try? FileManager.default.removeItem(at: root) }
      let report = EngineFailureReport(
        notice: EngineFailureNotice(
          reason: .unclassified, exitStatus: 1, diskUnchanged: false,
          summary: "You have to be a machine admin to install Omarchy."),
        redactedStandardErrorTail: "",
        redactedStandardOutputTail:
          "Your login user bob is not a machine admin.\nYou have to be a machine admin to install Omarchy.\n"
      )
      let url = try XCTUnwrap(
        EngineFailureDiagnosticsStore.write(report, operation: "install", in: root))
      XCTAssertEqual(try mode(of: url), 0o600)
      let body = try String(contentsOf: url, encoding: .utf8)
      XCTAssertTrue(body.contains("--- engine stderr (redacted tail) ---"))
      XCTAssertTrue(body.contains("--- engine stdout (redacted tail) ---"))
      XCTAssertTrue(body.contains("Your login user bob is not a machine admin."))
    }

    func testDiagnosticsStoreRefusesAnOpenDirectory() throws {
      let root = try temporaryDirectory()
      defer { try? FileManager.default.removeItem(at: root) }
      let directory = root.appendingPathComponent("diagnostics")
      try FileManager.default.createDirectory(
        at: directory, withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o755])
      let report = EngineFailureReport(
        notice: EngineFailureNotice(
          reason: .unclassified, exitStatus: 1, diskUnchanged: false, summary: ""),
        redactedStandardErrorTail: "")
      XCTAssertNil(EngineFailureDiagnosticsStore.write(report, operation: "install", in: root))
    }

    func testUserLogHoldsOnlyTheNotice() throws {
      let root = try temporaryDirectory()
      defer { try? FileManager.default.removeItem(at: root) }
      let directory = root.appendingPathComponent("Logs/\(InstallerProductIdentity.appName)")
      let url = try XCTUnwrap(
        EngineFailureUserLog.write(
          EngineFailureNotice(
            reason: .approvedSpaceChanged, exitStatus: 1, diskUnchanged: true,
            summary: "omarchy_execution.ExecutionAdmissionError: approved extent changed"),
          operation: "install", in: directory))
      XCTAssertEqual(try mode(of: url), 0o600)
      let body = try String(contentsOf: url, encoding: .utf8)
      XCTAssertTrue(body.contains("approved extent changed"))
      XCTAssertTrue(body.contains("/var/db/\(InstallerProductIdentity.appIdentifier)/diagnostics"))
    }

    func testPlanningErrorInconsistentMacOSResizeMetricsClassifiesAsReason7WithoutBroadMatch() {
      XCTAssertEqual(EngineFailureReason.inconsistentMacOSResizeMetrics.rawValue, 7)
      XCTAssertEqual(EngineFailureReason.approvedSpaceChanged.rawValue, 1)
      XCTAssertEqual(EngineFailureReason.diskLayoutChanged.rawValue, 2)
      XCTAssertEqual(EngineFailureReason.deviceUnsupported.rawValue, 3)
      XCTAssertEqual(EngineFailureReason.planIntegrity.rawValue, 4)
      XCTAssertEqual(EngineFailureReason.preparedResumeMismatch.rawValue, 5)
      XCTAssertEqual(EngineFailureReason.macOSUpdateRequired.rawValue, 6)

      let matched = EngineStandardErrorRedactor.finalException(
        in: "Traceback\nomarchy_planner.PlanningError: inconsistent macOS resize metrics\n"
      )
      XCTAssertEqual(matched?.exception, "PlanningError")
      XCTAssertEqual(
        EngineFailureReason.classify(
          exception: matched?.exception ?? "",
          message: matched?.message ?? ""
        ),
        .inconsistentMacOSResizeMetrics
      )

      let unrelated = EngineStandardErrorRedactor.finalException(
        in: "Traceback\nomarchy_planner.PlanningError: insufficient free space\n"
      )
      XCTAssertEqual(
        EngineFailureReason.classify(
          exception: unrelated?.exception ?? "",
          message: unrelated?.message ?? ""
        ),
        .unclassified
      )
    }

    func testAPFSResizeBlocked69606DetectionAcrossOutputFormatsAndFalsePositives() {
      XCTAssertEqual(EngineFailureReason.apfsResizeBlocked.rawValue, 10)

      let matchingInputs = [
        "Error: -69606: A problem occurred while resizing APFS Container structures",
        "Error: -69606: A problem occurred while resizing APFS Container structures\nUnderlying error: 35",
        "Started APFS operation\nError: -69606: A problem occurred while resizing APFS Container structures",
        "Erreur : -69606 : Un probleme est survenu lors du redimensionnement",
        "Fehler: -69606: Beim Aendern der Groesse ist ein Problem aufgetreten",
        "storagekitd: got resizeErr=49187=0xc023 DMErr=-69606",
        "APFS Container resize failed (-69606)",
        "-69606",
        "nonZeroExit(status: 1, stderrLastLine: Optional(\"Error: -69606: A problem occurred while resizing APFS Container structures\"))",
      ]
      for input in matchingInputs {
        XCTAssertTrue(
          EngineFailureReason.isAPFSResizeBlockedError(input),
          "Expected -69606 match for: \(input)"
        )
      }

      let nonMatchingInputs = [
        "",
        "Error: -69716: Storage system verify or repair failed",
        "Error: -69605: There is not enough free space in the APFS Container",
        "Error: -69742: The target disk is too small for this operation",
        "Error: -69888: Couldn't unmount disk",
        "Error: -69519: The target disk is too small",
        "Error: -696060: synthetic longer code",
        "Error: -169606: synthetic prefixed code",
        "69606",
        "https://updates.cdn-apple.com/2023SummerFCS/fullrestores/032-69606/UniversalMac_13.5_22G74_Restore.ipsw",
        "foo-69606",
        "--69606",
      ]
      for input in nonMatchingInputs {
        XCTAssertFalse(
          EngineFailureReason.isAPFSResizeBlockedError(input),
          "Must not match non-69606 text: \(input)"
        )
      }

      XCTAssertEqual(
        EngineFailureReason.apfsResizeBlockedDiagnosticLine(
          stderr:
            "Error: -69606: A problem occurred while resizing APFS Container structures\nUnderlying error: 35\n",
          stdout: "Started APFS operation\n"
        ),
        "Error: -69606: A problem occurred while resizing APFS Container structures"
      )
      XCTAssertEqual(
        EngineFailureReason.apfsResizeBlockedDiagnosticLine(
          stderr: "",
          stdout:
            "Started APFS operation\nError: -69606: A problem occurred while resizing APFS Container structures\n"
        ),
        "Error: -69606: A problem occurred while resizing APFS Container structures"
      )
      XCTAssertNil(
        EngineFailureReason.apfsResizeBlockedDiagnosticLine(
          stderr: "Error: -69716: Storage system verify or repair failed\n",
          stdout: "Started APFS operation\n"
        )
      )
    }

    func testPythonFallbackResizeContainer69606Detection() {
      let cmd =
        "Command '['diskutil', 'apfs', 'resizeContainer', 'disk0s2', '238385451008']' returned non-zero exit status 1."
      XCTAssertTrue(
        EngineFailureReason.isPythonResizeContainerBlocked69606(
          exception: "CalledProcessError",
          message: cmd,
          stderr: "Error: -69606: A problem occurred while resizing APFS Container structures\n",
          stdout: ""
        )
      )
      XCTAssertTrue(
        EngineFailureReason.isPythonResizeContainerBlocked69606(
          exception: "CalledProcessError",
          message: cmd,
          stderr: "",
          stdout:
            "Started APFS operation\nError: -69606: A problem occurred while resizing APFS Container structures\n"
        )
      )
      XCTAssertFalse(
        EngineFailureReason.isPythonResizeContainerBlocked69606(
          exception: "CalledProcessError",
          message: cmd,
          stderr: "Error: -69716: Storage system verify or repair failed\n",
          stdout: ""
        )
      )
      XCTAssertFalse(
        EngineFailureReason.isPythonResizeContainerBlocked69606(
          exception: "CalledProcessError",
          message:
            "Command '['diskutil', 'addPartition', 'disk0s2', 'apfs', 'Omarchy', '2500000000']' returned non-zero exit status 1.",
          stderr: "Error: -69606: A problem occurred while resizing APFS Container structures\n",
          stdout: ""
        )
      )
      XCTAssertFalse(
        EngineFailureReason.isPythonResizeContainerBlocked69606(
          exception: "RuntimeError",
          message: cmd,
          stderr: "Error: -69606: A problem occurred while resizing APFS Container structures\n",
          stdout: ""
        )
      )
    }

    private func temporaryDirectory() throws -> URL {
      let url = FileManager.default.temporaryDirectory.appendingPathComponent(
        "omarchy-engine-diagnostics-\(UUID().uuidString.lowercased())", isDirectory: true)
      try FileManager.default.createDirectory(
        at: url, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
      return url
    }

    private func mode(of url: URL) throws -> Int {
      let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
      return (attributes[.posixPermissions] as? NSNumber)?.intValue ?? -1
    }
  }
#endif
