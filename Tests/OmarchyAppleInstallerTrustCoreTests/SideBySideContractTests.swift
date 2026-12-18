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

  /// Disks beside one complete "Omarchy" install, as the engine's own
  /// collect_inventory reports them: the journal it writes, and the name it
  /// would give the stub (next_install_name over every partition and label).
  private static let diskCases = ["complete", "leftoverStub", "unrelatedVolume", "empty"]

  private func engineInventory(
    _ disks: [String]
  ) throws -> (transcripts: [Data], names: [String]) {
    let scratch = FileManager.default.temporaryDirectory.appendingPathComponent(
      "omarchy-new-name-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: scratch) }
    let script = """
      import json, sys
      from types import SimpleNamespace as N
      class OSInstaller:
          def __init__(self, dutil, data, template):
              self.min_recommended_size = template["minimum_size"]
      sys.modules["osinstall"] = N(OSInstaller=OSInstaller)
      sys.modules["util"] = N(align_down=lambda value, align: value - value % align)
      sys.path.insert(0, sys.argv[1])
      from omarchy_contract import Journal
      from omarchy_planner import collect_inventory, next_install_name
      G, M = 1 << 30, 1 << 20
      def part(name, offset, size, type, uuid, label=None, os=None, info=None):
          return N(name=name, offset=offset, size=size, type=type, uuid=uuid, label=label,
                   free=False, os=os, container=None, info=info or {})
      def complete():
          stub = part("disk0s3", 500 * G, 500 * M, "Apple_APFS", "U-STUB",
                      os=[N(stub=True, label="Omarchy", vgid="V1")])
          esp = part("disk0s4", stub.offset + stub.size, 500 * M, "EFI", "U-ESP",
                     info={"VolumeName": "EFI - OMARC"})
          boot = part("disk0s5", esp.offset + esp.size, 2 * G, "Linux Filesystem", "U-BOOT")
          root = part("disk0s6", boot.offset + boot.size, 120 * G, "Linux Filesystem", "U-ROOT")
          return [stub, esp, boot, root]
      disks = {
          "complete": complete(),
          "leftoverStub": complete() + [part("disk0s7", 700 * G, 500 * M, "Apple_APFS", "U-LEFT",
                                             os=[N(stub=True, label="Omarchy 2", vgid="V2")])],
          "unrelatedVolume": complete() + [part("disk0s7", 700 * G, 50 * G, "Apple_APFS",
                                                "U-DATA", label="Omarchy 2")],
          "empty": [],
      }
      names = []
      for index, disk in enumerate(json.loads(sys.argv[3])):
          installer = N(
              data={"os_list": [{"omarchy_target": "apple-silicon-full-os",
                                 "minimum_size": 64 * G, "default_os_name": "Omarchy"}]},
              dutil=None, sys_disk="disk0", parts=disks[disk])
          inventory = collect_inventory(installer, [], [], 2 * G, M)
          journal = Journal(f"{sys.argv[2]}/{index}.jsonl")
          journal.inspection("apple,j314s", "supported")
          journal.inventory(inventory["system_store_identifier"], inventory["candidates"],
                            inventory.get("new_install_name"))
          names.append(next_install_name(installer.parts, "Omarchy"))
      print(json.dumps(names))
      """
    let process = Process()
    process.executableURL =
      ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"]
      .first { FileManager.default.isExecutableFile(atPath: $0) }
      .map { URL(fileURLWithPath: $0) } ?? URL(fileURLWithPath: "/usr/bin/python3")
    let source = Self.repositoryRoot.appendingPathComponent("Engine/overlay/src")
    let input = String(decoding: try JSONEncoder().encode(disks), as: UTF8.self)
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
    let transcripts = try disks.indices.map {
      try Data(contentsOf: scratch.appendingPathComponent("\($0).jsonl"))
    }
    return (transcripts, names)
  }

  func testTheEngineReportsTheNameItWillCreate() throws {
    let engine = try engineInventory(Self.diskCases)
    let expected = [
      "complete": "Omarchy 2", "leftoverStub": "Omarchy 3", "unrelatedVolume": "Omarchy 3",
      "empty": "Omarchy",
    ]
    for (index, disk) in Self.diskCases.enumerated() {
      // The Swift layout digest, name included, matches the engine's.
      let inventory = try XCTUnwrap(
        AppleInstallerTrustCore().validateEngineTranscript(engine.transcripts[index]).inventory)
      XCTAssertEqual(engine.names[index], expected[disk], disk)
      XCTAssertEqual(inventory.newInstallName, engine.names[index], disk)
    }
    // The leftover stub and the unrelated volume are no complete install, so
    // naming from the replace candidates alone promised the wrong copy.
    let leftover = try XCTUnwrap(
      AppleInstallerTrustCore().validateEngineTranscript(engine.transcripts[1]).inventory)
    XCTAssertEqual(leftover.candidates.map(\.installName), ["Omarchy"])
    XCTAssertEqual(
      OmarchyInstallName.next(existing: leftover.candidates.map(\.installName)), "Omarchy 2")
  }

  func testTheReportedNameIsBoundIntoTheLayout() throws {
    let transcript = String(
      decoding: try engineInventory(["leftoverStub"]).transcripts[0], as: UTF8.self)
    for to in [
      #""new_install_name":"Omarchy 2""#, #""new_install_name":"""#,
      #""new_install_name":3"#, #""new_install_name":null"#,
      #""new_install_name":" Omarchy 3""#,
    ] {
      let changed = transcript.replacingOccurrences(
        of: #""new_install_name":"Omarchy 3""#, with: to)
      XCTAssertNotEqual(changed, transcript)
      XCTAssertThrowsError(
        try AppleInstallerTrustCore().validateEngineTranscript(Data(changed.utf8)), to)
    }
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
