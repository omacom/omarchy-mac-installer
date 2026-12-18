import CryptoKit
import Foundation
import Testing

@testable import OmarchyMacOSVM
@testable import OmarchyMacOSVMRestore

final class Scratch {
  let url = FileManager.default.temporaryDirectory
    .appendingPathComponent("omarchy-restore-tests-\(UUID().uuidString)", isDirectory: true)
  var work: URL { url.appendingPathComponent("work", isDirectory: true) }
  var transfer: URL { url.appendingPathComponent("transfer", isDirectory: true) }

  init() throws {
    try FileManager.default.createDirectory(at: work, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: transfer, withIntermediateDirectories: true)
  }

  deinit { try? FileManager.default.removeItem(at: url) }

  func names(in directory: URL) throws -> [String] {
    try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted()
  }
}

struct ParseTests {
  @Test func parsesEveryCommand() throws {
    let run = try parseOptions([
      "run", "--work", "/w", "--transfer", "/t", "--keep-work", "--follow-parent",
      "--hardware-model", "factory-v2", "--replace-incompatible",
    ])
    #expect(run.command == "run")
    #expect(run.work?.path == "/w")
    #expect(run.transfer?.path == "/t")
    #expect(run.keepWork && run.followParent && run.replaceIncompatible)
    #expect(run.hardwareModel == .factory)

    let download = try parseOptions(["download", "--work", "/w", "--hardware-model", "legacy"])
    #expect(download.command == "download")
    #expect(download.transfer == nil)
    #expect(download.hardwareModel == .legacy)
    #expect(!download.keepWork && !download.followParent && !download.replaceIncompatible)

    #expect(try parseOptions(["restore", "--work", "/w"]).hardwareModel == .default)
    #expect(try parseOptions(["stage", "--work", "/w", "--transfer", "/t"]).command == "stage")
  }

  @Test func refusesBadArguments() {
    for arguments in [
      [], ["install", "--work", "/w"], ["download"], ["download", "--work"],
      ["run", "--work", "/w"], ["stage", "--work", "/w"], ["download", "--work", "/w", "--bogus"],
      ["download", "--work", "/w", "--hardware-model"],
      ["download", "--work", "/w", "--hardware-model", "factory-v3"],
      ["run", "--transfer", "/t"],
    ] {
      #expect(throws: UsageError.self, "\(arguments)") { try parseOptions(arguments) }
    }
  }

  @Test func theUsageNamesEveryOption() {
    for option in [
      "run|download|restore|stage", "--work", "--transfer", "--keep-work", "--follow-parent",
      "--hardware-model", "factory|factory-v2|legacy", "--replace-incompatible",
    ] {
      #expect(usageText.contains(option), "\(option)")
    }
  }
}

struct ErrorMessageTests {
  @Test func printsWhatEachErrorSaysForItself() throws {
    let record = MacOSVMTransfer.RecordReadError(name: "archive.done", underlying: "busy")
    #expect(errorMessage(record) == record.errorDescription)
    #expect(errorMessage(record).contains("the transfer there is left as it is"))
    #expect(errorMessage(StepError("no VMXFER directory")) == "no VMXFER directory")
    #expect(errorMessage(MacOSVMBundleError("bad aux")) == "bad aux")

    let scratch = try Scratch()
    let missing = scratch.url.appendingPathComponent("missing")
    do {
      _ = try Data(contentsOf: missing)
      Issue.record("reading a missing file succeeded")
    } catch {
      let message = errorMessage(error)
      #expect(message == error.localizedDescription)
      #expect(!message.contains("Error Domain="))
    }
  }
}

@MainActor
@Suite(.serialized)
struct DownloadStateTests {
  @Test func partialPlanResumesCompletesOrDiscards() {
    #expect(Step.partialPlan(have: 0, total: 10) == .resume)
    #expect(Step.partialPlan(have: 9, total: 10) == .resume)
    #expect(Step.partialPlan(have: 10, total: 10) == .complete)
    #expect(Step.partialPlan(have: 11, total: 10) == .discard)
  }

  @Test func theDownloadGivesUpOnAStalledConnection() {
    let arguments = Step.downloadArguments(
      partial: URL(fileURLWithPath: "/work/ipsw/restore.ipsw.partial"),
      headers: URL(fileURLWithPath: "/work/ipsw/restore.ipsw.headers"),
      url: URL(string: "https://example.invalid/restore.ipsw")!)
    func value(after flag: String) -> String? {
      arguments.firstIndex(of: flag).flatMap { $0 + 1 < arguments.count ? arguments[$0 + 1] : nil }
    }
    #expect(value(after: "--connect-timeout") == "30")
    #expect(value(after: "--speed-limit") == "1024")
    #expect(value(after: "--speed-time") == "120")
    #expect(value(after: "--continue-at") == "-")
    #expect(value(after: "--output") == "/work/ipsw/restore.ipsw.partial")
    #expect(value(after: "--dump-header") == "/work/ipsw/restore.ipsw.headers")
    #expect(arguments.last == "https://example.invalid/restore.ipsw")
    #expect(!arguments.contains { $0.hasPrefix("--retry") })
  }

  @Test func onlyTransientFailuresAreRetried() {
    for status: Int32 in [6, 7, 18, 28, 56] {
      #expect(Step.isRetryable(curlStatus: status, httpStatus: nil), "curl \(status)")
    }
    for http in [408, 429, 500, 503, 504] {
      #expect(Step.isRetryable(curlStatus: 22, httpStatus: http), "HTTP \(http)")
    }
    for http in [400, 403, 404, 410, 416] {
      #expect(!Step.isRetryable(curlStatus: 22, httpStatus: http), "HTTP \(http)")
    }
    #expect(!Step.isRetryable(curlStatus: 22, httpStatus: nil))
    for status: Int32 in [3, 23] {
      #expect(!Step.isRetryable(curlStatus: status, httpStatus: nil), "curl \(status)")
    }
  }

  @Test func theLastResponseAfterRedirectsDecides() {
    let headers =
      "HTTP/1.1 301 Moved Permanently\r\nLocation: https://example.invalid/b\r\n\r\n"
      + "HTTP/2 404 \r\ncontent-length: 0\r\n\r\n"
    #expect(Step.lastHTTPStatus(in: headers) == 404)
    #expect(Step.lastHTTPStatus(in: "") == nil)
    #expect(Step.lastHTTPStatus(in: "HTTP/1.1\r\n") == nil)
  }

  @Test func anOversizedPartialIsDeletedSoTheNextTryResumesFromZero() throws {
    let scratch = try Scratch()
    let step = Step(work: scratch.work, transfer: nil)
    try FileManager.default.createDirectory(
      at: step.ipswDirectory, withIntermediateDirectories: true)
    try Data(count: 12).write(to: step.ipswPartial)
    #expect(try step.prepareResume(total: 10) == 0)
    #expect(!Files.exists(step.ipswPartial))

    try Data(count: 7).write(to: step.ipswPartial)
    #expect(try step.prepareResume(total: 10) == 7)
    #expect(Files.exists(step.ipswPartial))
  }

  @Test func anUnverifiedImageGoesBackToThePartialName() throws {
    let scratch = try Scratch()
    let step = Step(work: scratch.work, transfer: nil)
    try FileManager.default.createDirectory(
      at: step.ipswDirectory, withIntermediateDirectories: true)
    try Data(count: 5).write(to: step.ipsw)
    try Data(count: 2).write(to: step.ipswPartial)
    try Data("stale\n".utf8).write(to: step.ipswVerified)
    #expect(try step.prepareResume(total: 10) == 5)
    #expect(!Files.exists(step.ipsw))
    #expect(!Files.exists(step.ipswVerified))
  }

  @Test func theSha1MarkerMustMatchTheImageOnDisk() throws {
    let scratch = try Scratch()
    let step = Step(work: scratch.work, transfer: nil)
    #expect(Step.verifiedMark(size: 42) == "\(MacOSVMPin.ipswSHA1) 42\n")
    #expect(!step.hasVerifiedDownload)
    try FileManager.default.createDirectory(
      at: step.ipswDirectory, withIntermediateDirectories: true)
    try Data(count: 42).write(to: step.ipsw)
    #expect(!step.hasVerifiedDownload)
    try Data(Step.verifiedMark(size: 41).utf8).write(to: step.ipswVerified)
    #expect(!step.hasVerifiedDownload)
    try Data(Step.verifiedMark(size: 42).utf8).write(to: step.ipswVerified)
    #expect(step.hasVerifiedDownload)
    try FileManager.default.removeItem(at: step.ipsw)
    #expect(!step.hasVerifiedDownload)
  }
}

@MainActor
func makeBundle(in work: URL, model: MacOSVMHardwareModel = .factory, manifest: Bool = true)
  throws
{
  let layout = MacOSVMBundleLayout(workDirectory: work)
  try FileManager.default.createDirectory(at: layout.guest, withIntermediateDirectories: true)
  try FileManager.default.createDirectory(at: layout.extras, withIntermediateDirectories: true)
  let descriptor = try PropertyListSerialization.data(
    fromPropertyList: ["DataRepresentationVersion": model == .factory ? 2 : 1], format: .binary,
    options: 0)
  try JSONSerialization.data(withJSONObject: ["hardwareModel": descriptor.base64EncodedString()])
    .write(to: layout.configuration)
  try Data(repeating: 0x11, count: 4096).write(to: layout.disk)
  if model == .factory { try Data("ZTD73MF6NC\n".utf8).write(to: layout.serial) }
  try Data("ProductVersion: 26.0\n".utf8).write(
    to: layout.extras.appendingPathComponent("host-sw_vers.txt"))
  try Data(repeating: 0x22, count: 64).write(
    to: layout.extras.appendingPathComponent("AVPBooter.vmapple2.mBoot-1.bin"))
  try Data((model.rawValue + "\n").utf8).write(to: layout.hardwareModelRecord)
  if manifest { try Data("ab  guest/vm.json\n".utf8).write(to: layout.manifest) }
}

@MainActor
@Suite(.serialized)
struct StageTests {
  func sha256(_ url: URL) throws -> String {
    SHA256.hash(data: try Data(contentsOf: url)).map { String(format: "%02x", $0) }.joined()
  }

  @Test func packsTheBundleAndWritesTheChecksumListLast() async throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work)
    let step = Step(work: scratch.work, transfer: scratch.transfer)
    try await step.stage(keepWork: true)

    let transfer = scratch.transfer
    #expect(MacOSVMTransfer.isStaged(at: transfer, hardwareModel: .factory))
    #expect(
      try String(
        contentsOf: transfer.appendingPathComponent(MacOSVMTransfer.archiveDoneFileName),
        encoding: .utf8) == "factory\n")
    let names = MacOSVMTransfer.checksummedFileNames(
      bootROMFileName: "AVPBooter.vmapple2.mBoot-1.bin")
    let expected = try names.map {
      MacOSVMBundleDocuments.checksumLine(
        sha256: try sha256(transfer.appendingPathComponent($0)), path: $0)
    }.joined()
    #expect(
      try String(
        contentsOf: transfer.appendingPathComponent(MacOSVMTransfer.checksumFileName),
        encoding: .utf8) == expected)
    #expect(try !scratch.names(in: transfer).contains { $0.hasSuffix(".partial") })
    #expect(MacOSVMBundleLayout(workDirectory: scratch.work).isComplete(for: .factory))
  }

  @Test func aDoneMarkerWithoutItsArchiveIsPackedAgain() async throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work)
    let step = Step(work: scratch.work, transfer: scratch.transfer)
    try await step.stage(keepWork: true)
    let archive = scratch.transfer.appendingPathComponent(MacOSVMTransfer.archiveFileName)
    try FileManager.default.removeItem(at: archive)

    try await step.stage(keepWork: true)
    #expect(Files.exists(archive))
    #expect(MacOSVMTransfer.isStaged(at: scratch.transfer, hardwareModel: .factory))
  }

  @Test func cleansTheWorkDirectoryUnlessKept() async throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work)
    let step = Step(work: scratch.work, transfer: scratch.transfer)
    try FileManager.default.createDirectory(
      at: step.ipswDirectory, withIntermediateDirectories: true)
    try await step.stage(keepWork: false)
    #expect(!Files.exists(step.layout.root))
    #expect(!Files.exists(step.ipswDirectory))
  }

  @Test func refusesWithoutAMatchingRestore() async throws {
    let scratch = try Scratch()
    let step = Step(work: scratch.work, transfer: scratch.transfer)
    await #expect(throws: StepError.self) { try await step.stage(keepWork: true) }
    try makeBundle(in: scratch.work, model: .legacy)
    await #expect(throws: StepError.self) { try await step.stage(keepWork: true) }
    try FileManager.default.removeItem(at: step.layout.root)
    try makeBundle(in: scratch.work, model: .factory, manifest: false)
    await #expect(throws: StepError.self) { try await step.stage(keepWork: true) }
  }

  @Test func replacesAnIncompatibleTransferOnlyWhenAsked() async throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work)
    let notes = scratch.transfer.appendingPathComponent("notes.txt")
    try Data("mine\n".utf8).write(to: notes)
    for name in [
      MacOSVMTransfer.archiveFileName, MacOSVMTransfer.archiveDoneFileName,
      MacOSVMTransfer.checksumFileName, "AVPBooter.vmapple2.mBoot-0.bin",
    ] {
      try Data().write(to: scratch.transfer.appendingPathComponent(name))
    }
    let step = Step(work: scratch.work, transfer: scratch.transfer)
    await #expect(throws: StepError.self) { try await step.stage(keepWork: true) }
    #expect(Files.exists(scratch.transfer.appendingPathComponent("AVPBooter.vmapple2.mBoot-0.bin")))

    try await step.stage(keepWork: true, replaceIncompatible: true)
    #expect(MacOSVMTransfer.isStaged(at: scratch.transfer, hardwareModel: .factory))
    #expect(
      !Files.exists(scratch.transfer.appendingPathComponent("AVPBooter.vmapple2.mBoot-0.bin")))
    #expect(try Data(contentsOf: notes) == Data("mine\n".utf8))
  }

  @Test func replacingAnIncompatibleTransferKeepsAFolderNamedLikeAnArtifact() async throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work)
    for name in [MacOSVMTransfer.archiveDoneFileName, MacOSVMTransfer.checksumFileName] {
      try Data().write(to: scratch.transfer.appendingPathComponent(name))
    }
    let folder = scratch.transfer.appendingPathComponent(MacOSVMTransfer.archiveFileName)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
    let notes = folder.appendingPathComponent("notes.txt")
    try Data("mine\n".utf8).write(to: notes)
    let elsewhere = scratch.url.appendingPathComponent("elsewhere", isDirectory: true)
    try FileManager.default.createDirectory(at: elsewhere, withIntermediateDirectories: false)
    let elsewhereNotes = elsewhere.appendingPathComponent("notes.txt")
    try Data("mine\n".utf8).write(to: elsewhereNotes)
    let link = scratch.transfer.appendingPathComponent("AVPBooter.vmapple2.mBoot-0.bin")
    try FileManager.default.createSymbolicLink(at: link, withDestinationURL: elsewhere)
    let step = Step(work: scratch.work, transfer: scratch.transfer)
    #expect(try MacOSVMTransfer.hasIncompatibleStagedFiles(at: scratch.transfer))

    await #expect(throws: MacOSVMTransfer.RemovalError.self) {
      try await step.stage(keepWork: true, replaceIncompatible: true)
    }
    #expect(try Data(contentsOf: notes) == Data("mine\n".utf8))
    #expect(try Data(contentsOf: elsewhereNotes) == Data("mine\n".utf8))
    #expect((try? FileManager.default.destinationOfSymbolicLink(atPath: link.path)) == nil)
    #expect(
      !Files.exists(scratch.transfer.appendingPathComponent(MacOSVMTransfer.checksumFileName)))
    #expect(!MacOSVMTransfer.isStaged(at: scratch.transfer, hardwareModel: .factory))
  }

  @Test func aStageNeverEmptiesAFolderNamedLikeTheArchive() async throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work)
    let folder = scratch.transfer.appendingPathComponent(MacOSVMTransfer.archiveFileName)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
    let notes = folder.appendingPathComponent("notes.txt")
    try Data("mine\n".utf8).write(to: notes)
    let step = Step(work: scratch.work, transfer: scratch.transfer)

    await #expect(throws: MacOSVMTransfer.RemovalError.self) {
      try await step.stage(keepWork: true)
    }
    #expect(try Data(contentsOf: notes) == Data("mine\n".utf8))
  }

  @Test func neverReplacesATransferWhoseDoneMarkerCantBeRead() async throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work)
    let staged = [
      MacOSVMTransfer.archiveFileName, MacOSVMTransfer.checksumFileName,
      MacOSVMTransfer.hardwareModelFileName, "AVPBooter.vmapple2.mBoot-0.bin",
    ]
    for name in staged {
      try Data("factory\n".utf8).write(to: scratch.transfer.appendingPathComponent(name))
    }
    try FileManager.default.createDirectory(
      at: scratch.transfer.appendingPathComponent(MacOSVMTransfer.archiveDoneFileName),
      withIntermediateDirectories: false)
    let step = Step(work: scratch.work, transfer: scratch.transfer)
    await #expect(throws: MacOSVMTransfer.RecordReadError.self) {
      try await step.stage(keepWork: true, replaceIncompatible: true)
    }
    await #expect(throws: MacOSVMTransfer.RecordReadError.self) {
      try await step.run(keepWork: true, replaceIncompatible: true)
    }
    for name in staged {
      #expect(Files.exists(scratch.transfer.appendingPathComponent(name)), "\(name)")
    }
  }

  @Test func anInterruptedRestageWithdrawsTheChecksumAndARerunFinishesIt() async throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work)
    let step = Step(work: scratch.work, transfer: scratch.transfer)
    try await step.stage(keepWork: true)
    let transfer = scratch.transfer
    let checksum = transfer.appendingPathComponent(MacOSVMTransfer.checksumFileName)
    let archive = transfer.appendingPathComponent(MacOSVMTransfer.archiveFileName)
    let notes = transfer.appendingPathComponent("notes.txt")
    try Data("mine\n".utf8).write(to: notes)
    let packed = try sha256(archive)
    let packedAt = try FileManager.default.attributesOfItem(atPath: archive.path)[.modificationDate]
    #expect(try String(contentsOf: checksum, encoding: .utf8).contains("mBoot-1"))

    let newer = "AVPBooter.vmapple2.mBoot-2.bin"
    try Data(repeating: 0x66, count: 64).write(
      to: step.layout.extras.appendingPathComponent(newer))
    let hostVersion = step.layout.extras.appendingPathComponent("host-sw_vers.txt")
    let saved = try Data(contentsOf: hostVersion)
    try FileManager.default.removeItem(at: hostVersion)
    await #expect(throws: (any Error).self) { try await step.stage(keepWork: true) }

    #expect(!Files.exists(transfer.appendingPathComponent("AVPBooter.vmapple2.mBoot-1.bin")))
    #expect(!Files.exists(checksum))
    #expect(!MacOSVMTransfer.isStaged(at: transfer, hardwareModel: .factory))
    #expect(try MacOSVMTransfer.hasResumablePackedArchive(at: transfer, hardwareModel: .factory))

    try saved.write(to: hostVersion)
    try await step.run(keepWork: true, replaceIncompatible: false)
    #expect(MacOSVMTransfer.isStaged(at: transfer, hardwareModel: .factory))
    #expect(try sha256(archive) == packed)
    #expect(
      try FileManager.default.attributesOfItem(atPath: archive.path)[.modificationDate] as? Date
        == packedAt as? Date)
    let expected = try MacOSVMTransfer.checksummedFileNames(bootROMFileName: newer).map {
      MacOSVMBundleDocuments.checksumLine(
        sha256: try sha256(transfer.appendingPathComponent($0)), path: $0)
    }.joined()
    #expect(try String(contentsOf: checksum, encoding: .utf8) == expected)
    #expect(try Data(contentsOf: notes) == Data("mine\n".utf8))
    #expect(try !scratch.names(in: transfer).contains { $0.hasSuffix(".partial") })
  }

  @Test func aChecksumThatCantBeRemovedStopsTheRestageWithNothingChanged() async throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work)
    let step = Step(work: scratch.work, transfer: scratch.transfer)
    try await step.stage(keepWork: true)
    let transfer = scratch.transfer
    let checksum = transfer.appendingPathComponent(MacOSVMTransfer.checksumFileName)
    let before = try scratch.names(in: transfer)
    let listed = try Data(contentsOf: checksum)
    try Data(repeating: 0x66, count: 64).write(
      to: step.layout.extras.appendingPathComponent("AVPBooter.vmapple2.mBoot-2.bin"))
    try FileManager.default.setAttributes(
      [.posixPermissions: 0o555], ofItemAtPath: transfer.path)
    defer {
      try? FileManager.default.setAttributes(
        [.posixPermissions: 0o755], ofItemAtPath: transfer.path)
    }

    await #expect(throws: (any Error).self) { try await step.stage(keepWork: true) }
    #expect(try scratch.names(in: transfer) == before)
    #expect(try Data(contentsOf: checksum) == listed)
  }

  @Test func removingAMissingCommitMarkerIsNotAnError() throws {
    let scratch = try Scratch()
    let marker = scratch.transfer.appendingPathComponent(MacOSVMTransfer.checksumFileName)
    try Step.removeCommitMarker(marker)
    try Data("x\n".utf8).write(to: marker)
    try Step.removeCommitMarker(marker)
    #expect(!Files.exists(marker))
  }

  @Test func aFolderNamedLikeTheCommitMarkerIsRefusedAndKept() throws {
    let scratch = try Scratch()
    let folder = scratch.transfer.appendingPathComponent(MacOSVMTransfer.checksumFileName)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    let notes = folder.appendingPathComponent("notes.txt")
    try Data("mine\n".utf8).write(to: notes)

    #expect(throws: (any Error).self) { try Step.removeCommitMarker(folder) }
    #expect(try Data(contentsOf: notes) == Data("mine\n".utf8))
  }

  @Test func aSymlinkCommitMarkerIsRemovedWithoutItsTarget() throws {
    let scratch = try Scratch()
    let target = scratch.url.appendingPathComponent("notes.txt")
    try Data("mine\n".utf8).write(to: target)
    let marker = scratch.transfer.appendingPathComponent(MacOSVMTransfer.checksumFileName)
    try FileManager.default.createSymbolicLink(at: marker, withDestinationURL: target)

    try Step.removeCommitMarker(marker)
    #expect(
      (try? FileManager.default.destinationOfSymbolicLink(atPath: marker.path)) == nil)
    #expect(try Data(contentsOf: target) == Data("mine\n".utf8))
  }
}

@MainActor
@Suite(.serialized)
struct RunTests {
  @Test func damagedTransferPreservesLocalWork() async throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work)
    let step = Step(work: scratch.work, transfer: scratch.transfer)
    try await step.stage(keepWork: true)
    try FileManager.default.createDirectory(
      at: step.ipswDirectory, withIntermediateDirectories: true)
    try Data().write(to: scratch.transfer.appendingPathComponent(MacOSVMTransfer.archiveFileName))
    await #expect(throws: StepError.self) {
      try await step.run(keepWork: false, replaceIncompatible: true)
    }
    await #expect(throws: StepError.self) {
      try await step.stage(keepWork: false, replaceIncompatible: true)
    }
    #expect(Files.exists(step.layout.root))
    #expect(Files.exists(step.ipswDirectory))
  }

  @Test func anAlreadyStagedTransferGivesTheWorkSpaceBack() async throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work)
    let step = Step(work: scratch.work, transfer: scratch.transfer)
    try await step.stage(keepWork: true)
    try FileManager.default.createDirectory(
      at: step.ipswDirectory, withIntermediateDirectories: true)

    try await step.run(keepWork: true, replaceIncompatible: false)
    #expect(Files.exists(step.ipswDirectory))
    #expect(Files.exists(step.layout.root))

    try await step.run(keepWork: false, replaceIncompatible: false)
    #expect(!Files.exists(step.ipswDirectory))
    #expect(!Files.exists(step.layout.root))
  }

  @Test func aLoneStaleDoneMarkerIsRefusedBeforeAnyDownload() async throws {
    let scratch = try Scratch()
    try Data("legacy\n".utf8).write(
      to: scratch.transfer.appendingPathComponent(MacOSVMTransfer.archiveDoneFileName))
    let step = Step(work: scratch.work, transfer: scratch.transfer)
    await #expect(throws: StepError.self) {
      try await step.run(keepWork: true, replaceIncompatible: false)
    }
    #expect(!Files.exists(step.ipswDirectory))
  }

  @Test func aRestoredButUnfinishedBundleNeedsNoDownload() async throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work, manifest: false)
    let step = Step(work: scratch.work, transfer: nil)
    try await step.downloadOnly()
    #expect(!Files.exists(step.ipswDirectory))
  }
}

@Suite(.serialized)
struct SupportTests {
  @Test func stoppingWaitsForAChildIgnoringTermination() throws {
    let child = Process()
    child.executableURL = URL(fileURLWithPath: "/bin/sh")
    child.arguments = ["-c", "trap '' TERM; echo ready; exec /bin/sleep 5"]
    let pipe = Pipe()
    child.standardOutput = pipe
    try child.run()
    _ = pipe.fileHandleForReading.availableData
    Reporter.terminateAndWait(child, grace: .milliseconds(100))
    #expect(!child.isRunning)
    #expect(child.terminationStatus == SIGKILL)
  }

  @Test func theWorkLockIsExclusive() throws {
    let scratch = try Scratch()
    var first: WorkLock? = try WorkLock.acquire(scratch.work)
    #expect(throws: StepError.self) {
      _ = try WorkLock.acquire(scratch.work, waitingUpTo: .zero)
    }
    #expect(first != nil)
    first = nil
    _ = try WorkLock.acquire(scratch.work, waitingUpTo: .zero)
  }

  @Test func writeReplacesInPlaceAndLeavesNoTemporary() throws {
    let scratch = try Scratch()
    let file = scratch.transfer.appendingPathComponent("host-model.txt")
    try Files.write(Data("old\n".utf8), to: file)
    try Files.write(Data("new\n".utf8), to: file)
    #expect(try Data(contentsOf: file) == Data("new\n".utf8))
    #expect(try scratch.names(in: scratch.transfer) == ["host-model.txt"])
    #expect(throws: (any Error).self) {
      try Files.write(Data(), to: scratch.url.appendingPathComponent("missing/file"))
    }
  }

  @Test func digestMatchesAndStopsWhenAsked() throws {
    let scratch = try Scratch()
    let file = scratch.work.appendingPathComponent("data")
    let data = Data(repeating: 0x5A, count: 100_000)
    try data.write(to: file)
    let expected = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    #expect(try Files.digest(file, using: SHA256.self, stopWhen: { false }) == expected)
    #expect(throws: StepError("stopped")) {
      try Files.digest(file, using: SHA256.self, stopWhen: { true })
    }
  }

  @Test func outputFailsLoudly() throws {
    #expect(try Subprocess.output("/bin/echo", ["hi"]) == "hi\n")
    #expect(throws: StepError.self) { try Subprocess.output("/usr/bin/false", []) }
    #expect(throws: StepError.self) { try Subprocess.output("/nonexistent/tool", []) }
  }
}

@Suite(.serialized)
struct ChildSignalTests {
  @Test func childrenStartWithDefaultSignalDispositions() throws {
    let previous = (signal(SIGPIPE, SIG_IGN), signal(SIGTERM, SIG_IGN))
    defer {
      signal(SIGPIPE, previous.0)
      signal(SIGTERM, previous.1)
    }
    let output = try Subprocess.output(
      "/bin/bash",
      [
        "-c",
        "yes | head -c1 >/dev/null; echo pipe=${PIPESTATUS[0]}; "
          + "bash -c 'kill -TERM $$; echo survived'; echo term=$?",
      ])
    #expect(output == "pipe=141\nterm=143\n")
  }
}

@MainActor
final class FakeDownload {
  struct Sentinel: Error {}
  var lengthCalls = 0
  var curlCalls = [[String]]()
  var attempts: [(Step, [String]) throws -> Int32]
  var step: Step

  init(
    work: URL, total: UInt64, free: UInt64 = .max,
    attempts: [(Step, [String]) throws -> Int32] = []
  ) {
    self.attempts = attempts
    step = Step(work: work, transfer: nil)
    step.retryDelay = .zero
    step.availableBytes = { _ in free }
    step.remoteLength = { [unowned self] _ in
      self.lengthCalls += 1
      return total
    }
    step.runCurl = { [unowned self] arguments, _ in
      self.curlCalls.append(arguments)
      guard !self.attempts.isEmpty else { throw Sentinel() }
      return try self.attempts.removeFirst()(self.step, arguments)
    }
  }

  static func append(_ count: Int, to url: URL) throws {
    if !Files.exists(url) { try Data().write(to: url) }
    let handle = try FileHandle(forWritingTo: url)
    try handle.seekToEnd()
    try handle.write(contentsOf: Data(repeating: 0x33, count: count))
    try handle.close()
  }

  static func headers(_ arguments: [String]) -> URL {
    URL(fileURLWithPath: arguments[arguments.firstIndex(of: "--dump-header")! + 1])
  }
}

@MainActor
@Suite(.serialized)
struct DownloadFailureTests {
  @Test func refusesWithoutTheSpaceForTheImageAndTheGuest() async throws {
    let scratch = try Scratch()
    let fake = FakeDownload(work: scratch.work, total: 100, free: MacOSVMBudget.guestWorkBytes)
    await #expect(throws: StepError.self) { try await fake.step.downloadIfNeeded() }
    #expect(fake.curlCalls.isEmpty)

    let enough = FakeDownload(
      work: scratch.work, total: 100, free: MacOSVMBudget.guestWorkBytes + 100)
    await #expect(throws: FakeDownload.Sentinel.self) { try await enough.step.downloadIfNeeded() }
    #expect(enough.curlCalls.count == 1)
  }

  @Test func aWrongSha1IsDeleted() async throws {
    let scratch = try Scratch()
    let fake = FakeDownload(work: scratch.work, total: 64)
    try FileManager.default.createDirectory(
      at: fake.step.ipswDirectory, withIntermediateDirectories: true)
    try Data(repeating: 0x44, count: 64).write(to: fake.step.ipswPartial)
    await #expect(throws: StepError.self) { try await fake.step.downloadIfNeeded() }
    #expect(fake.curlCalls.isEmpty)
    #expect(!Files.exists(fake.step.ipswPartial))
    #expect(!Files.exists(fake.step.ipsw))
    #expect(!Files.exists(fake.step.ipswVerified))
  }

  @Test func aShortDownloadIsKeptForTheNextResume() async throws {
    let scratch = try Scratch()
    let fake = FakeDownload(
      work: scratch.work, total: 100,
      attempts: [
        { step, _ in
          try FakeDownload.append(40, to: step.ipswPartial)
          return 0
        }
      ])
    await #expect(throws: StepError.self) { try await fake.step.downloadIfNeeded() }
    #expect(Files.size(fake.step.ipswPartial) == 40)
    #expect(!Files.exists(fake.step.ipsw))
  }

  @Test func anOversizedDownloadIsDeleted() async throws {
    let scratch = try Scratch()
    let fake = FakeDownload(
      work: scratch.work, total: 100,
      attempts: [
        { step, _ in
          try FakeDownload.append(150, to: step.ipswPartial)
          return 0
        }
      ])
    await #expect(throws: StepError.self) { try await fake.step.downloadIfNeeded() }
    #expect(!Files.exists(fake.step.ipswPartial))
    #expect(!Files.exists(fake.step.ipsw))
  }

  @Test func aDroppedConnectionResumesWhereTheFileEnds() async throws {
    let scratch = try Scratch()
    var sizesAtStart = [UInt64]()
    let fake = FakeDownload(
      work: scratch.work, total: 100,
      attempts: [
        { step, _ in
          sizesAtStart.append(Files.size(step.ipswPartial))
          try FakeDownload.append(60, to: step.ipswPartial)
          return 18
        },
        { step, _ in
          sizesAtStart.append(Files.size(step.ipswPartial))
          try FakeDownload.append(40, to: step.ipswPartial)
          return 0
        },
      ])
    await #expect(throws: StepError.self) { try await fake.step.downloadIfNeeded() }
    #expect(fake.curlCalls.count == 2)
    #expect(sizesAtStart == [0, 60])
    #expect(fake.curlCalls.allSatisfy { $0.contains("--continue-at") })
    #expect(!Files.exists(fake.step.ipswPartial))
    #expect(!Files.exists(FakeDownload.headers(fake.curlCalls[0])))
  }

  @Test func aPermanentHTTPErrorFailsAtOnce() async throws {
    let scratch = try Scratch()
    let fake = FakeDownload(
      work: scratch.work, total: 100,
      attempts: Array(
        repeating: { _, arguments in
          try Data("HTTP/1.1 404 Not Found\r\n\r\n".utf8).write(
            to: FakeDownload.headers(arguments))
          return 22
        }, count: 8))
    do {
      try await fake.step.downloadIfNeeded()
      Issue.record("a 404 download succeeded")
    } catch let error as StepError {
      #expect(error.description.contains("HTTP 404"))
    }
    #expect(fake.curlCalls.count == 1)
  }

  @Test func aServerErrorIsRetried() async throws {
    let scratch = try Scratch()
    let fake = FakeDownload(
      work: scratch.work, total: 100,
      attempts: [
        { _, arguments in
          try Data("HTTP/1.1 503 Service Unavailable\r\n\r\n".utf8).write(
            to: FakeDownload.headers(arguments))
          return 22
        },
        { step, _ in
          try FakeDownload.append(100, to: step.ipswPartial)
          return 0
        },
      ])
    await #expect(throws: StepError.self) { try await fake.step.downloadIfNeeded() }
    #expect(fake.curlCalls.count == 2)
  }

  @Test func aDeadNetworkGivesUpAfterEightAttempts() async throws {
    let scratch = try Scratch()
    let fake = FakeDownload(
      work: scratch.work, total: 100,
      attempts: Array(repeating: { _, _ in 7 }, count: 20))
    await #expect(throws: StepError.self) { try await fake.step.downloadIfNeeded() }
    #expect(fake.curlCalls.count == Step.downloadAttempts)
  }
}

@MainActor
@Suite(.serialized)
struct RestoreIfNeededTests {
  func expectKept(_ layout: MacOSVMBundleLayout, manifest: Bool) {
    #expect(Files.exists(layout.disk))
    #expect(Files.exists(layout.configuration))
    #expect(Files.exists(layout.hardwareModelRecord))
    #expect(Files.exists(layout.manifest) == manifest)
  }

  @Test(arguments: [true, false])
  func anotherModelsRestoreIsKeptWithoutTheFlag(manifest: Bool) async throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work, model: .legacy, manifest: manifest)
    let fake = FakeDownload(work: scratch.work, total: 100)
    await #expect(throws: StepError.self) { try await fake.step.restoreIfNeeded() }
    expectKept(fake.step.layout, manifest: manifest)
    #expect(fake.lengthCalls == 0)
    #expect(!Files.exists(fake.step.ipswDirectory))
  }

  @Test(arguments: [true, false])
  func anotherModelsRestoreIsReplacedOnlyWithTheFlag(manifest: Bool) async throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work, model: .legacy, manifest: manifest)
    let fake = FakeDownload(work: scratch.work, total: 100)
    await #expect(throws: FakeDownload.Sentinel.self) {
      try await fake.step.restoreIfNeeded(replaceIncompatible: true)
    }
    #expect(!Files.exists(fake.step.layout.root))
    #expect(fake.lengthCalls == 1)
  }

  @Test func aFinishedRestoreOfThisModelIsLeftAlone() async throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work, model: .legacy)
    let fake = FakeDownload(work: scratch.work, total: 100)
    fake.step.hardwareModel = .legacy
    try await fake.step.restoreIfNeeded()
    expectKept(fake.step.layout, manifest: true)
    #expect(fake.lengthCalls == 0)
  }
}

@MainActor
@Suite(.serialized)
struct BootROMTests {
  @Test func theNewestVersionWinsWhateverTheListingOrder() {
    let names = [
      "AVPBooter.vmapple2.mBoot-9.1.bin", "README.txt", "AVPBooter.vmapple2.mBoot-10.0.bin",
      "AVPBooter.vmapple2.bin", "AVPBooter.vmapple2.mBoot-2.bin",
    ]
    for order in [names, names.reversed(), names.sorted()] {
      #expect(Step.bootROMFileName(among: order) == "AVPBooter.vmapple2.mBoot-10.0.bin")
    }
    #expect(Step.bootROMFileName(among: ["README.txt"]) == nil)
  }

  @Test func aRestageLeavesOnlyTheChecksummedROMOnVMXFER() async throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work)
    let step = Step(work: scratch.work, transfer: scratch.transfer)
    try await step.stage(keepWork: true)
    let stale = scratch.transfer.appendingPathComponent("AVPBooter.vmapple2.mBoot-0.bin")
    try Data(repeating: 0x55, count: 64).write(to: stale)
    let newer = "AVPBooter.vmapple2.mBoot-2.bin"
    try Data(repeating: 0x66, count: 64).write(
      to: step.layout.extras.appendingPathComponent(newer))

    try await step.stage(keepWork: true)
    let roms = try scratch.names(in: scratch.transfer).filter(
      MacOSVMTransfer.isBootROMFileName)
    #expect(roms == [newer])
    let checksums = try String(
      contentsOf: scratch.transfer.appendingPathComponent(MacOSVMTransfer.checksumFileName),
      encoding: .utf8)
    #expect(checksums.contains(newer))
  }
}

@MainActor
@Suite(
  .serialized,
  .enabled(
    if: FileManager.default.fileExists(atPath: MacOSVMPin.bootROMPath),
    "needs Virtualization's boot ROM"))
struct FinishBundleTests {
  func sha256(_ url: URL) throws -> String {
    SHA256.hash(data: try Data(contentsOf: url)).map { String(format: "%02x", $0) }.joined()
  }

  func auxiliary() -> Data {
    var data = Data(
      count: MacOSVMBundleLayout.auxiliaryHeaderBytes + MacOSVMBundleLayout.auxiliaryFlashBytes)
    for (offset, word) in [(0, MacOSVMBundleLayout.auxiliaryMagic), (8, 1), (16, 1)] {
      withUnsafeBytes(of: word.littleEndian) {
        data.replaceSubrange(offset..<(offset + 8), with: $0)
      }
    }
    data[MacOSVMBundleLayout.auxiliaryHeaderBytes] = 0x77
    return data
  }

  @Test func writesTheManifestInOrderWithoutHiddenFilesOrStaleROMs() throws {
    let scratch = try Scratch()
    try makeBundle(in: scratch.work, manifest: false)
    let step = Step(work: scratch.work, transfer: nil)
    let layout = step.layout
    try auxiliary().write(to: layout.auxiliary)
    try Data("junk".utf8).write(to: layout.guest.appendingPathComponent(".DS_Store"))
    try Data("junk".utf8).write(to: layout.extras.appendingPathComponent(".hidden"))
    let stale = "AVPBooter.vmapple2.mBoot-1.bin"

    try step.finishBundle()

    let rom = try Data(contentsOf: URL(fileURLWithPath: MacOSVMPin.bootROMPath))
    let romName = MacOSVMBundleLayout.bootROMFileName(
      version: MacOSVMBundleDocuments.bootROMVersion(rom))
    if romName != stale {
      #expect(!Files.exists(layout.extras.appendingPathComponent(stale)))
    }
    #expect(try Data(contentsOf: layout.extras.appendingPathComponent(romName)) == rom)
    #expect(
      try Data(contentsOf: layout.trimmedAuxiliary)
        == MacOSVMBundleLayout.auxiliaryFlash(auxiliary()))
    let files = [
      "guest/aux.img", "guest/aux.img.trimmed", "guest/disk.img", "guest/serial",
      "guest/vm.json", "extras/\(romName)", "extras/hardware-model.txt",
      "extras/host-sw_vers.txt", "extras/restorer.txt",
    ]
    let expected = try files.map {
      MacOSVMBundleDocuments.checksumLine(
        sha256: try sha256(layout.root.appendingPathComponent($0)), path: $0)
    }.joined()
    #expect(try String(contentsOf: layout.manifest, encoding: .utf8) == expected)
    #expect(layout.isComplete(for: .factory))
    #expect(Files.exists(layout.readme))
  }
}
