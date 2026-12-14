import Foundation
import XCTest

@testable import OmarchyAppleInstallerTrustCore

/// The app and the engine must agree on a second copy: its name, and whether
/// the pinned image can be installed beside another Omarchy at all.
final class SideBySideContractTests: XCTestCase {
  private static let repositoryRoot = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .deletingLastPathComponent()

  private static let nameCases: [[String]] = [
    ["Omarchy"], ["Omarchy", "Omarchy"], ["Omarchy 2"], ["Omarchy", "Omarchy 3"],
    ["Omarchy", "Omarchy 2"], ["Omarchy 3", "Omarchy 2", "Omarchy"],
  ]

  /// Runs the engine's own code: an inventory journal whose replace
  /// candidates carry these names, and next_install_name over them.
  private func engine(_ cases: [[String]]) throws -> (transcripts: [Data], names: [String]) {
    let scratch = FileManager.default.temporaryDirectory.appendingPathComponent(
      "omarchy-side-by-side-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: scratch) }
    let script = """
      import json, sys
      from types import SimpleNamespace
      sys.modules["osinstall"] = SimpleNamespace(OSInstaller=object)
      sys.modules["util"] = SimpleNamespace(align_down=lambda value, align: value - value % align)
      sys.path.insert(0, sys.argv[1])
      from omarchy_contract import Journal
      from omarchy_planner import next_install_name
      names = []
      for index, labels in enumerate(json.loads(sys.argv[3])):
          journal = Journal(f"{sys.argv[2]}/{index}.jsonl")
          journal.inspection("apple,j314s", "supported")
          journal.inventory("disk0", [
              {"kind": "replace", "source_identifier": f"disk0s{3 + 4 * slot}",
               "offset_bytes": (500 + 200 * slot) << 30, "length_bytes": 100 << 30,
               "minimum_install_bytes": 50 << 30, "minimum_container_bytes": 0,
               "identity_digest": "sha256:" + "%064x" % slot, "install_name": label}
              for slot, label in enumerate(labels)])
          parts = [SimpleNamespace(label=None, os=[SimpleNamespace(stub=True, label=label)])
                   for label in labels]
          names.append(next_install_name(parts, "Omarchy"))
      print(json.dumps(names))
      """
    let process = Process()
    process.executableURL =
      ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"]
      .first { FileManager.default.isExecutableFile(atPath: $0) }
      .map { URL(fileURLWithPath: $0) } ?? URL(fileURLWithPath: "/usr/bin/python3")
    let source = Self.repositoryRoot.appendingPathComponent("Engine/overlay/src")
    let input = String(decoding: try JSONEncoder().encode(cases), as: UTF8.self)
    process.arguments = ["-I", "-c", script, source.path, scratch.path, input]
    let output = Pipe()
    let errors = Pipe()
    process.standardOutput = output
    process.standardError = errors
    try process.run()
    let stdout = output.fileHandleForReading.readDataToEndOfFile()
    let stderr = errors.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    XCTAssertEqual(process.terminationStatus, 0, String(decoding: stderr, as: UTF8.self))
    let names = try JSONDecoder().decode([String].self, from: stdout)
    let transcripts = try cases.indices.map {
      try Data(contentsOf: scratch.appendingPathComponent("\($0).jsonl"))
    }
    return (transcripts, names)
  }

  func testTheAppNamesASecondCopyAsTheEngineWill() throws {
    let engine = try engine(Self.nameCases)
    XCTAssertEqual(engine.names.count, Self.nameCases.count)
    for (index, labels) in Self.nameCases.enumerated() {
      let transcript = try AppleInstallerTrustCore().validateEngineTranscript(
        engine.transcripts[index])
      let reported = try XCTUnwrap(transcript.inventory).candidates.map(\.installName)
      XCTAssertEqual(reported.compactMap { $0 }.sorted(), labels.sorted(), "\(labels)")
      XCTAssertEqual(OmarchyInstallName.next(existing: reported), engine.names[index], "\(labels)")
    }
    XCTAssertEqual(engine.names[1], "Omarchy 2")
  }

  func testOnlyAReplaceCandidateMayNameItsInstall() throws {
    let engine = try engine([["Omarchy 2"]])
    let line = try XCTUnwrap(
      String(decoding: engine.transcripts[0], as: UTF8.self).split(separator: "\n").dropFirst()
        .first)
    for (from, to) in [
      (#""kind":"replace""#, #""kind":"free""#),
      (#""install_name":"Omarchy 2""#, #""install_name":"""#),
      (#""install_name":"Omarchy 2""#, #""install_name":2"#),
      (#""install_name":"Omarchy 2""#, #""install_name":" Omarchy 2""#),
    ] {
      let changed = String(decoding: engine.transcripts[0], as: UTF8.self)
        .replacingOccurrences(of: line, with: line.replacingOccurrences(of: from, with: to))
      XCTAssertThrowsError(
        try AppleInstallerTrustCore().validateEngineTranscript(Data(changed.utf8)), to)
    }
  }

  func testThePinnedImageSaysWhetherItCanGoBesideAnotherOmarchy() throws {
    func metadata(_ target: [String: Any]) throws -> Data {
      var entry: [String: Any] = [
        "omarchy_target": "apple-silicon-full-os", "default_os_name": "Omarchy",
      ]
      entry.merge(target) { $1 }
      return try JSONSerialization.data(withJSONObject: ["os_list": [entry]])
    }
    XCTAssertTrue(
      try ImageFilesystemIdentity.supportsSecondCopy(
        metadata: metadata(["filesystem_identity": "omarchy-per-install-v1"])))
    XCTAssertFalse(try ImageFilesystemIdentity.supportsSecondCopy(metadata: metadata([:])))
    for unknown: Any in ["omarchy-per-install-v2", 1, NSNull()] {
      XCTAssertThrowsError(
        try ImageFilesystemIdentity.supportsSecondCopy(
          metadata: metadata(["filesystem_identity": unknown])))
    }
    XCTAssertThrowsError(try ImageFilesystemIdentity.supportsSecondCopy(metadata: Data("[]".utf8)))

    // The image this checkout pins today carries no contract.
    XCTAssertFalse(
      try ImageFilesystemIdentity.supportsSecondCopy(
        metadataURL: Self.repositoryRoot.appendingPathComponent("Engine/installer_data.json")))
  }
}
