#if os(macOS)
  import Darwin
  import Foundation
  @testable import OmarchyAppleInstallerTrustCore
  @testable import RecoveryAccountCore
  import XCTest

  final class RecoveryAppInventoryTests: XCTestCase {
    private var temporaryRoot: URL!

    override func setUpWithError() throws {
      try super.setUpWithError()
      let raw = FileManager.default.temporaryDirectory
        .appendingPathComponent("recovery-app-inventory-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: raw, withIntermediateDirectories: true)
      temporaryRoot = raw.resolvingSymlinksInPath()
    }

    override func tearDownWithError() throws {
      if let temporaryRoot {
        try? FileManager.default.removeItem(at: temporaryRoot)
      }
      try super.tearDownWithError()
    }

    private func repositoryRoot() -> URL {
      URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
    }

    private final class OutputBox: @unchecked Sendable {
      private let lock = NSLock()
      private var storage = Data()
      var data: Data {
        get {
          lock.lock()
          defer { lock.unlock() }
          return storage
        }
        set {
          lock.lock()
          storage = newValue
          lock.unlock()
        }
      }
    }

    private func runProcessCapturingOutput(
      executableURL: URL,
      arguments: [String],
      environment: [String: String]? = nil
    ) throws -> (status: Int32, stdout: Data, stderr: Data) {
      let process = Process()
      process.executableURL = executableURL
      process.arguments = arguments
      if let environment {
        process.environment = environment
      }
      let stdoutPipe = Pipe()
      let stderrPipe = Pipe()
      process.standardOutput = stdoutPipe
      process.standardError = stderrPipe
      try process.run()
      // Drain stdout and stderr concurrently to avoid pipe-buffer deadlocks (N5).
      let group = DispatchGroup()
      let stdoutBox = OutputBox()
      let stderrBox = OutputBox()
      group.enter()
      DispatchQueue.global(qos: .userInitiated).async {
        stdoutBox.data = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
        group.leave()
      }
      group.enter()
      DispatchQueue.global(qos: .userInitiated).async {
        stderrBox.data = stderrPipe.fileHandleForReading.readDataToEndOfFile()
        group.leave()
      }
      process.waitUntilExit()
      group.wait()
      return (process.terminationStatus, stdoutBox.data, stderrBox.data)
    }

    private func pythonAppInventoryJSON(for appURL: URL) throws -> (status: Int32, stdout: Data) {
      let overlaySrc = repositoryRoot().appendingPathComponent("Engine/overlay/src").path
      var env = ProcessInfo.processInfo.environment
      env["PYTHONPATH"] = overlaySrc
      let result = try runProcessCapturingOutput(
        executableURL: URL(fileURLWithPath: "/usr/bin/env"),
        arguments: [
          "python3",
          "-c",
          """
          import json
          from pathlib import Path
          import sys
          from omarchy_recovery import app_inventory
          sys.stdout.write(json.dumps(app_inventory(Path(sys.argv[1])), sort_keys=True, indent=2) + "\\n")
          """,
          appURL.path,
        ],
        environment: env)
      return (result.status, result.stdout)
    }

    private func makeValidAppBundle(
      named name: String = InstallerProductIdentity.recoveryAppBundleName
    ) throws -> URL {
      let app = temporaryRoot.appendingPathComponent(name, isDirectory: true)
      let fm = FileManager.default
      try fm.createDirectory(
        at: app.appendingPathComponent("Contents/MacOS", isDirectory: true),
        withIntermediateDirectories: true)
      try fm.createDirectory(
        at: app.appendingPathComponent("Contents/Resources/en.lproj", isDirectory: true),
        withIntermediateDirectories: true)
      try fm.createDirectory(
        at: app.appendingPathComponent("Contents/Resources/nested/deep", isDirectory: true),
        withIntermediateDirectories: true)

      let infoPlist = Data(
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
        <key>CFBundleExecutable</key><string>OmarchyRecovery</string>
        <key>OmarchyRecoveryBuildMode</key><string>recovery</string>
        </dict></plist>
        """.utf8)
      try infoPlist.write(to: app.appendingPathComponent("Contents/Info.plist"))

      let executable = app.appendingPathComponent("Contents/MacOS/OmarchyRecovery")
      try Data([0xCF, 0xFA, 0xED, 0xFE, 0x01, 0x02, 0x03, 0x04]).write(to: executable)
      XCTAssertEqual(chmod(executable.path, 0o755), 0)

      try Data(
        "\"CFBundleDisplayName\" = \"\(InstallerBuildConfiguration.recoveryAppName)\";\n".utf8
      ).write(
        to: app.appendingPathComponent("Contents/Resources/en.lproj/InfoPlist.strings"))
      try Data("nested payload bytes".utf8).write(
        to: app.appendingPathComponent("Contents/Resources/nested/deep/data.bin"))
      try Data().write(to: app.appendingPathComponent("Contents/Resources/nested/empty.txt"))
      try Data("unicode payload".utf8).write(
        to: app.appendingPathComponent("Contents/Resources/nested/caf\u{00E9}.txt"))
      return app
    }

    func testDifferentialParityWithPythonAcrossNestedResourcesAndAppleDoubleRules() throws {
      let app = try makeValidAppBundle()
      let appleDouble = Data([0x00, 0x05, 0x16, 0x07, 0x00, 0x02, 0x00, 0x00])

      // Real AppleDouble sidecars for a file and a directory must be skipped.
      try appleDouble.write(to: app.appendingPathComponent("Contents/._Info.plist"))
      try appleDouble.write(to: app.appendingPathComponent("Contents/._."))
      // Non-AppleDouble "._" entries (orphan, wrong magic, and "._..") must remain in inventory.
      try appleDouble.write(to: app.appendingPathComponent("Contents/._orphan.txt"))
      try Data("not-appledouble".utf8).write(
        to: app.appendingPathComponent("Contents/MacOS/._OmarchyRecovery"))
      try appleDouble.write(to: app.appendingPathComponent("Contents/._.."))

      let swiftData = try RecoveryInstallData.appInventoryJSON(at: app)
      let pythonResult = try pythonAppInventoryJSON(for: app)
      XCTAssertEqual(pythonResult.status, 0)
      XCTAssertEqual(swiftData, pythonResult.stdout)

      let outputURL = temporaryRoot.appendingPathComponent("omarchy-recovery-app.json")
      try RecoveryInstallData.writeAppInventory(appURL: app, outputURL: outputURL)
      XCTAssertEqual(try Data(contentsOf: outputURL), pythonResult.stdout)

      // Verify AppleDouble sidecars were skipped while non-sidecar "._" entries stayed.
      let inventory = try RecoveryInstallData.appInventory(at: app)
      XCTAssertNil(inventory.files["Contents/._Info.plist"])
      XCTAssertNil(inventory.files["Contents/._."])
      XCTAssertNotNil(inventory.files["Contents/._orphan.txt"])
      XCTAssertNotNil(inventory.files["Contents/MacOS/._OmarchyRecovery"])
      XCTAssertNotNil(inventory.files["Contents/._.."])
      XCTAssertNotNil(inventory.files["Contents/Resources/nested/deep/data.bin"])
    }

    func testDifferentialParityForEmptyAppDirectory() throws {
      let emptyApp = temporaryRoot.appendingPathComponent("Empty.app", isDirectory: true)
      try FileManager.default.createDirectory(at: emptyApp, withIntermediateDirectories: true)

      let swiftData = try RecoveryInstallData.appInventoryJSON(at: emptyApp)
      let pythonResult = try pythonAppInventoryJSON(for: emptyApp)
      XCTAssertEqual(pythonResult.status, 0)
      XCTAssertEqual(swiftData, pythonResult.stdout)
      XCTAssertEqual(
        String(decoding: swiftData, as: UTF8.self),
        "{\n  \"buildMode\": \"recovery\",\n  \"files\": {},\n  \"schema\": 1\n}\n")
    }

    func testExecutableBitChangeDoesNotAlterByteInventory() throws {
      let app = try makeValidAppBundle()
      let executable = app.appendingPathComponent("Contents/MacOS/OmarchyRecovery")
      let before = try RecoveryInstallData.appInventoryJSON(at: app)
      XCTAssertEqual(chmod(executable.path, 0o644), 0)
      let after = try RecoveryInstallData.appInventoryJSON(at: app)
      XCTAssertEqual(before, after)
      let pythonResult = try pythonAppInventoryJSON(for: app)
      XCTAssertEqual(pythonResult.status, 0)
      XCTAssertEqual(after, pythonResult.stdout)
    }

    func testSymlinksAreRejectedAtRootInsideBundleAndAtOutputDestination() throws {
      let app = try makeValidAppBundle()

      // Symlinked root bundle
      let rootSymlink = temporaryRoot.appendingPathComponent("Link.app")
      try FileManager.default.createSymbolicLink(at: rootSymlink, withDestinationURL: app)
      XCTAssertThrowsError(try RecoveryInstallData.appInventory(at: rootSymlink))
      XCTAssertNotEqual(try pythonAppInventoryJSON(for: rootSymlink).status, 0)

      // File symlink inside Resources
      let fileSymlink = app.appendingPathComponent("Contents/Resources/link.txt")
      try FileManager.default.createSymbolicLink(
        at: fileSymlink,
        withDestinationURL: app.appendingPathComponent("Contents/Info.plist"))
      XCTAssertThrowsError(try RecoveryInstallData.appInventory(at: app))
      XCTAssertNotEqual(try pythonAppInventoryJSON(for: app).status, 0)
      try FileManager.default.removeItem(at: fileSymlink)

      // Directory symlink inside Contents
      let dirSymlink = app.appendingPathComponent("Contents/LinkedDir")
      try FileManager.default.createSymbolicLink(
        at: dirSymlink,
        withDestinationURL: app.appendingPathComponent("Contents/Resources"))
      XCTAssertThrowsError(try RecoveryInstallData.appInventory(at: app))
      XCTAssertNotEqual(try pythonAppInventoryJSON(for: app).status, 0)
      try FileManager.default.removeItem(at: dirSymlink)

      // Output destination symlink must be rejected without touching target
      let preserved = temporaryRoot.appendingPathComponent("preserved.txt")
      try Data("keep-me".utf8).write(to: preserved)
      let outputSymlink = temporaryRoot.appendingPathComponent("out-link.json")
      try FileManager.default.createSymbolicLink(at: outputSymlink, withDestinationURL: preserved)
      XCTAssertThrowsError(
        try RecoveryInstallData.writeAppInventory(appURL: app, outputURL: outputSymlink))
      XCTAssertEqual(try Data(contentsOf: preserved), Data("keep-me".utf8))
    }

    func testNonRegularEntryAndUnreadableModeAreRejected() throws {
      let app = try makeValidAppBundle()

      // Named pipe (FIFO) is a non-regular entry
      let fifo = app.appendingPathComponent("Contents/Resources/unexpected.fifo")
      XCTAssertEqual(mkfifo(fifo.path, 0o600), 0)
      XCTAssertThrowsError(try RecoveryInstallData.appInventory(at: app))
      XCTAssertNotEqual(try pythonAppInventoryJSON(for: app).status, 0)
      try FileManager.default.removeItem(at: fifo)

      // Unreadable file mode (0o000) fails closed
      let unreadable = app.appendingPathComponent("Contents/Resources/unreadable.bin")
      try Data("secret".utf8).write(to: unreadable)
      XCTAssertEqual(chmod(unreadable.path, 0o000), 0)
      defer { _ = chmod(unreadable.path, 0o600) }
      XCTAssertThrowsError(try RecoveryInstallData.appInventory(at: app))
      XCTAssertNotEqual(try pythonAppInventoryJSON(for: app).status, 0)
    }

    func testMissingOrRegularFileRootIsRejected() throws {
      let missing = temporaryRoot.appendingPathComponent("Missing.app")
      XCTAssertThrowsError(try RecoveryInstallData.appInventory(at: missing))
      XCTAssertNotEqual(try pythonAppInventoryJSON(for: missing).status, 0)

      let regular = temporaryRoot.appendingPathComponent("NotABundle.app")
      try Data("plain".utf8).write(to: regular)
      XCTAssertThrowsError(try RecoveryInstallData.appInventory(at: regular))
      XCTAssertNotEqual(try pythonAppInventoryJSON(for: regular).status, 0)
    }

    func testUnicodeEdgeCasesStrictUTF8CombiningAppleDoubleAndDistinctNFCNFD() throws {
      // R1(a): Malformed UTF-8 bytes fail closed instead of silently decoding U+FFFD.
      XCTAssertThrowsError(try RecoveryInstallData.decodeStrictUTF8([0x61, 0xFF, 0xFE, 0x62]))
      XCTAssertEqual(try RecoveryInstallData.decodeStrictUTF8(Array("ok".utf8)), "ok")

      // R1(b): Distinct NFC and NFD keys stay distinct in scalar-exact sorted JSON output.
      let nfc = "Contents/Resources/caf\u{00E9}.txt"
      let nfd = "Contents/Resources/cafe\u{0301}.txt"
      let inventory = RecoveryAppInventory(
        orderedFiles: [
          RecoveryAppInventoryRecord(
            path: nfc, bytes: 3, sha256: String(repeating: "a", count: 64)),
          RecoveryAppInventoryRecord(
            path: nfd, bytes: 4, sha256: String(repeating: "b", count: 64)),
        ])
      let encoded = String(
        decoding: RecoveryInstallData.encodeAppInventoryJSON(inventory), as: UTF8.self)
      // 'e' (U+0065) sorts before U+00E9 in Python code-point order; both entries must appear.
      let nfdRange = try XCTUnwrap(encoded.range(of: "cafe\\u0301.txt"))
      let nfcRange = try XCTUnwrap(encoded.range(of: "caf\\u00e9.txt"))
      XCTAssertLessThan(nfdRange.lowerBound, nfcRange.lowerBound)
      XCTAssertEqual(inventory.orderedFiles.count, 2)

      // R1(c): Combining mark immediately after "._" matches Python byte/scalar prefix slicing.
      let app = try makeValidAppBundle(named: "Combining.app")
      let combiningName = "\u{0301}mark.txt"
      let appleDouble = Data([0x00, 0x05, 0x16, 0x07, 0x00, 0x02, 0x00, 0x00])
      try Data("mark".utf8).write(
        to: app.appendingPathComponent("Contents/Resources/\(combiningName)"))
      try appleDouble.write(
        to: app.appendingPathComponent("Contents/Resources/._\(combiningName)"))

      let swiftData = try RecoveryInstallData.appInventoryJSON(at: app)
      let pythonResult = try pythonAppInventoryJSON(for: app)
      XCTAssertEqual(pythonResult.status, 0)
      XCTAssertEqual(swiftData, pythonResult.stdout)
      let parsed = try RecoveryInstallData.appInventory(at: app)
      XCTAssertFalse(
        parsed.orderedFiles.contains {
          Array($0.path.utf8).contains(0x5F) && $0.path.contains("._")
        })

      // R1/B14: Multi-byte UTF-8 filename exceeding 255 UTF-8 bytes must not be truncated.
      // 100 x U+3042 (3 UTF-8 bytes each, no NFD expansion) + ".txt" = 304 UTF-8 bytes (< 255 chars).
      let longUTF8Name = String(repeating: "\u{3042}", count: 100) + ".txt"
      XCTAssertGreaterThan(longUTF8Name.utf8.count, 255)
      try Data("long-utf8".utf8).write(
        to: app.appendingPathComponent("Contents/Resources/\(longUTF8Name)"))
      let longSwift = try RecoveryInstallData.appInventoryJSON(at: app)
      let longPython = try pythonAppInventoryJSON(for: app)
      XCTAssertEqual(longPython.status, 0)
      XCTAssertEqual(longSwift, longPython.stdout)
      let longParsed = try RecoveryInstallData.appInventory(at: app)
      XCTAssertNotNil(longParsed.files["Contents/Resources/\(longUTF8Name)"])
    }

    func testWriteAppInventoryRejectsInBundleSymlinkParentAndNonRegularOutputs() throws {
      let app = try makeValidAppBundle()

      // B16: Output equal to appURL or nested anywhere inside appURL must be rejected.
      XCTAssertThrowsError(
        try RecoveryInstallData.writeAppInventory(appURL: app, outputURL: app))
      XCTAssertThrowsError(
        try RecoveryInstallData.writeAppInventory(
          appURL: app,
          outputURL: app.appendingPathComponent("omarchy-recovery-app.json")))
      XCTAssertThrowsError(
        try RecoveryInstallData.writeAppInventory(
          appURL: app,
          outputURL: app.appendingPathComponent("Contents/Resources/nested/out.json")))
      XCTAssertFalse(
        FileManager.default.fileExists(
          atPath: app.appendingPathComponent("Contents/Resources/nested/out.json").path))

      // B16: Symlinked parent directory is rejected via O_NOFOLLOW.
      let realOutDir = temporaryRoot.appendingPathComponent("real-out", isDirectory: true)
      try FileManager.default.createDirectory(at: realOutDir, withIntermediateDirectories: true)
      let symlinkOutDir = temporaryRoot.appendingPathComponent("link-out")
      try FileManager.default.createSymbolicLink(at: symlinkOutDir, withDestinationURL: realOutDir)
      XCTAssertThrowsError(
        try RecoveryInstallData.writeAppInventory(
          appURL: app,
          outputURL: symlinkOutDir.appendingPathComponent("out.json")))
      XCTAssertFalse(
        FileManager.default.fileExists(
          atPath: realOutDir.appendingPathComponent("out.json").path))

      // B16: FIFO and directory outputs are rejected without disturbing them.
      let fifoOut = realOutDir.appendingPathComponent("pipe.json")
      XCTAssertEqual(mkfifo(fifoOut.path, 0o600), 0)
      XCTAssertThrowsError(
        try RecoveryInstallData.writeAppInventory(appURL: app, outputURL: fifoOut))
      XCTAssertThrowsError(
        try RecoveryInstallData.writeAppInventory(
          appURL: app,
          outputURL: URL(fileURLWithPath: realOutDir.path + "/", isDirectory: true)))

      // Atomic replacement of an existing regular file leaves no stray temporary files.
      let validOut = realOutDir.appendingPathComponent("omarchy-recovery-app.json")
      try Data("stale".utf8).write(to: validOut)
      try RecoveryInstallData.writeAppInventory(appURL: app, outputURL: validOut)
      let pythonResult = try pythonAppInventoryJSON(for: app)
      XCTAssertEqual(pythonResult.status, 0)
      XCTAssertEqual(try Data(contentsOf: validOut), pythonResult.stdout)
      let dirEntries = try FileManager.default.contentsOfDirectory(atPath: realOutDir.path)
      XCTAssertFalse(dirEntries.contains { $0.hasPrefix(".omarchy-inventory-") })
    }

    func testRecoveryAccountQualificationCLIGeneratesByteIdenticalInventoryAndFailsClosed() throws {
      let debugBinary = repositoryRoot().appendingPathComponent(
        ".build/debug/RecoveryAccountQualification")
      try XCTSkipUnless(
        FileManager.default.isExecutableFile(atPath: debugBinary.path),
        "RecoveryAccountQualification debug binary not built at \(debugBinary.path)")

      let app = try makeValidAppBundle()
      let outputURL = temporaryRoot.appendingPathComponent("cli-inventory.json")

      let runCLI: ([String]) throws -> Int32 = { arguments in
        try self.runProcessCapturingOutput(executableURL: debugBinary, arguments: arguments).status
      }

      XCTAssertEqual(try runCLI(["--app-inventory", app.path, outputURL.path]), 0)
      let pythonResult = try pythonAppInventoryJSON(for: app)
      XCTAssertEqual(pythonResult.status, 0)
      XCTAssertEqual(try Data(contentsOf: outputURL), pythonResult.stdout)

      // Trailing-slash output and in-bundle output fail closed via CLI.
      XCTAssertEqual(try runCLI(["--app-inventory", app.path, outputURL.path + "/"]), 1)
      XCTAssertEqual(
        try runCLI([
          "--app-inventory", app.path, app.appendingPathComponent("inside.json").path,
        ]),
        1)
      XCTAssertFalse(
        FileManager.default.fileExists(atPath: app.appendingPathComponent("inside.json").path))

      // Bad arg count and missing app both fail closed with non-zero status.
      XCTAssertEqual(try runCLI(["--app-inventory", app.path]), 2)
      let missingApp = temporaryRoot.appendingPathComponent("NoSuch.app")
      let failedOut = temporaryRoot.appendingPathComponent("should-not-exist.json")
      XCTAssertEqual(try runCLI(["--app-inventory", missingApp.path, failedOut.path]), 1)
      XCTAssertFalse(FileManager.default.fileExists(atPath: failedOut.path))
    }
  }
#endif
