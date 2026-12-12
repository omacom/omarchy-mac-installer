import Foundation
import Testing

@testable import OmarchyAppleInstallerApp
@testable import OmarchyMacOSVM

struct MacOSVMStepRunnerTests {
  private let scratch = ScratchDirectories()

  @Test func defaultsToFactoryV2HardwareModel() {
    let log = MessageLog()
    func resolve(_ value: String?) -> MacOSVMHardwareModel {
      MacOSVMStepRunner.resolvedHardwareModel(
        override: value, developerBuild: true, log: log.append)
    }
    #expect(resolve(nil) == .factory)
    #expect(resolve("factory") == .factory)
    #expect(resolve("factory-v2") == .factory)
    #expect(resolve("legacy") == .legacy)
    #expect(log.messages.isEmpty)
  }

  @Test func anUnrecognisedHardwareModelIsLoggedAndNotUsed() {
    let log = MessageLog()
    #expect(
      MacOSVMStepRunner.resolvedHardwareModel(
        override: "unexpected", developerBuild: true, log: log.append) == .factory)
    #expect(log.messages.count == 1)
    #expect(log.messages.first?.contains("“unexpected” isn’t a hardware model") == true)
  }

  @Test func publicBuildsIgnoreTheHardwareModelDefault() {
    let log = MessageLog()
    #expect(
      MacOSVMStepRunner.resolvedHardwareModel(
        override: "legacy", developerBuild: false, log: log.append) == .factory)
    #expect(log.messages.count == 1)
    #expect(log.messages.first?.contains("only developer builds") == true)
    #expect(
      MacOSVMStepRunner.resolvedHardwareModel(
        override: nil, developerBuild: false, log: log.append) == .factory)
    #expect(log.messages.count == 1)
  }

  @Test func downloadArgumentsNameTheWorkDirectoryAndModel() {
    let arguments = MacOSVMStepRunner.downloadArguments(
      workDirectory: URL(fileURLWithPath: "/tmp/work", isDirectory: true),
      hardwareModel: .legacy)
    #expect(
      arguments == [
        "download", "--work", "/tmp/work", "--follow-parent", "--hardware-model", "legacy",
      ])
  }

  @Test func describeNamesSecondsAndMinutes() {
    #expect(MacOSVMStepRunner.describe(.seconds(1)) == "1 second")
    #expect(MacOSVMStepRunner.describe(.seconds(0)) == "0 seconds")
    #expect(MacOSVMStepRunner.describe(.milliseconds(400)) == "0 seconds")
    #expect(MacOSVMStepRunner.describe(.seconds(119)) == "119 seconds")
    #expect(MacOSVMStepRunner.describe(.seconds(120)) == "2 minutes")
    #expect(MacOSVMStepRunner.describe(.seconds(20 * 60)) == "20 minutes")
    #expect(MacOSVMStepRunner.describe(.seconds(-5)) == "0 seconds")
  }

  @Test func dispatchIntervalKeepsSubSecondPrecision() {
    #expect(MacOSVMStepRunner.dispatchInterval(.seconds(2)) == .nanoseconds(2_000_000_000))
    #expect(MacOSVMStepRunner.dispatchInterval(.milliseconds(1_500)) == .nanoseconds(1_500_000_000))
    #expect(MacOSVMStepRunner.dispatchInterval(.nanoseconds(7)) == .nanoseconds(7))
    #expect(MacOSVMStepRunner.dispatchInterval(.zero) == .nanoseconds(0))
  }

  @Test func availableBytesOfAMissingMountPointIsUnknownRatherThanItsParents() {
    let gone = URL(fileURLWithPath: "/Volumes/VMXFER")
    let measured = PathLog()
    #expect(
      MacOSVMStepRunner.availableBytes(
        at: gone, nearestExistingAncestor: false, exists: { $0.path == "/Volumes" },
        capacity: {
          measured.append($0.path)
          return .init(importantUsage: 30, available: 20)
        }, statfsFree: { _ in 10 }) == nil)
    #expect(measured.paths.isEmpty)
    #expect(
      MacOSVMStepRunner.availableBytes(
        at: gone, exists: { $0.path == "/Volumes" },
        capacity: { _ in .init(importantUsage: 30, available: 20) }, statfsFree: { _ in 10 })
        == 30)
  }

  @Test func mountPointIsReadFromDiskutilInfoAndAFailureIsNotNotMounted() throws {
    func info(_ root: [String: Any]) throws -> Data {
      try PropertyListSerialization.data(fromPropertyList: root, format: .xml, options: 0)
    }
    #expect(
      try MacOSVMStepRunner.mountPoint(fromInfo: info(["MountPoint": "/Volumes/VMXFER"]))
        == URL(fileURLWithPath: "/Volumes/VMXFER", isDirectory: true))
    #expect(try MacOSVMStepRunner.mountPoint(fromInfo: info(["MountPoint": ""])) == nil)
    #expect(
      try MacOSVMStepRunner.mountPoint(fromInfo: info(["DeviceIdentifier": "disk0s7"])) == nil)
    #expect(throws: (any Error).self) {
      try MacOSVMStepRunner.mountPoint(fromInfo: Data("not a plist".utf8))
    }
  }

  @Test func availableBytesPrefersTheImportantUsageFigure() {
    let free = MacOSVMStepRunner.availableBytes(
      at: URL(fileURLWithPath: "/v"), exists: { _ in true },
      capacity: { _ in .init(importantUsage: 30, available: 20) }, statfsFree: { _ in 10 })
    #expect(free == 30)
  }

  @Test func availableBytesFallsBackToAvailableThenStatfsThenZero() {
    let url = URL(fileURLWithPath: "/v")
    #expect(
      MacOSVMStepRunner.availableBytes(
        at: url, exists: { _ in true },
        capacity: { _ in .init(importantUsage: 0, available: 20) }, statfsFree: { _ in 10 }) == 20)
    #expect(
      MacOSVMStepRunner.availableBytes(
        at: url, exists: { _ in true },
        capacity: { _ in .init(importantUsage: nil, available: 0) }, statfsFree: { _ in 10 }) == 10)
    #expect(
      MacOSVMStepRunner.availableBytes(
        at: url, exists: { _ in true },
        capacity: { _ in .init(importantUsage: 0, available: 0) }, statfsFree: { _ in nil }) == 0)
    #expect(
      MacOSVMStepRunner.availableBytes(
        at: url, exists: { _ in true }, capacity: { _ in nil }, statfsFree: { _ in 10 }) == 10)
    #expect(
      MacOSVMStepRunner.availableBytes(
        at: url, exists: { _ in true }, capacity: { _ in nil }, statfsFree: { _ in nil }) == nil)
  }

  @Test func availableBytesMeasuresTheNearestExistingAncestor() throws {
    let measured = PathLog()
    let free = MacOSVMStepRunner.availableBytes(
      at: URL(fileURLWithPath: "/a/b/c", isDirectory: true),
      exists: { $0.path == "/a" },
      capacity: {
        measured.append($0.path)
        return .init(importantUsage: 5, available: nil)
      },
      statfsFree: { _ in nil })
    #expect(free == 5)
    #expect(measured.paths == ["/a"])
    let missing = try scratch.make().appendingPathComponent("not/yet", isDirectory: true)
    #expect((MacOSVMStepRunner.availableBytes(at: missing) ?? 0) > 0)
    #expect(!FileManager.default.fileExists(atPath: missing.path))
  }

  @Test func runTakesAStagedTransferAndReclaimsTheWorkDirectory() async throws {
    let volume = try scratch.make()
    try Self.stage(at: volume, recordedModel: "factory")
    let work = try scratch.make()
    let bundle = MacOSVMBundleLayout(workDirectory: work)
    let ipsw = MacOSVMWorkLayout(workDirectory: work).ipswDirectory
    try FileManager.default.createDirectory(at: bundle.guest, withIntermediateDirectories: true)
    try Data(count: 64).write(to: bundle.disk)
    try FileManager.default.createDirectory(at: ipsw, withIntermediateDirectories: true)
    try Data(count: 64).write(to: MacOSVMWorkLayout(workDirectory: work).ipswPartial)
    let log = ProgressLog()
    let helperCalls = ArgumentsLog()
    try await MacOSVMStepRunner.run(
      hardwareModel: .factory,
      transferDirectory: { volume },
      workDirectory: { create in
        #expect(!create, "reclaiming the work directory must not create it")
        return work
      },
      runHelper: { helperCalls.append($0) },
      progress: log.append)
    #expect(helperCalls.calls.isEmpty)
    #expect(!FileManager.default.fileExists(atPath: bundle.root.path))
    #expect(!FileManager.default.fileExists(atPath: ipsw.path))
    #expect(
      log.reports == [
        MacOSVMProgress(stage: .preparingDisk), MacOSVMProgress(stage: .cleaningUp),
        MacOSVMProgress(stage: .done, detail: "already on VMXFER"),
      ])
  }

  @Test func runTakesAStagedTransferWithNothingToReclaimQuietly() async throws {
    let volume = try scratch.make()
    try Self.stage(at: volume, recordedModel: "factory")
    let work = try scratch.make()
    let log = ProgressLog()
    try await MacOSVMStepRunner.run(
      hardwareModel: .factory, transferDirectory: { volume },
      workDirectory: { create in
        #expect(!create, "reclaiming the work directory must not create it")
        return work
      },
      runHelper: { _ in Issue.record("a staged transfer needs no helper") },
      progress: log.append)
    #expect(
      log.reports == [
        MacOSVMProgress(stage: .preparingDisk),
        MacOSVMProgress(stage: .done, detail: "already on VMXFER"),
      ])
  }

  @Test func runHandsAnUnstagedTransferToTheHelper() async throws {
    let volume = try scratch.make()
    try Self.stage(at: volume, recordedModel: "legacy")
    let work = try scratch.make()
    let helperCalls = ArgumentsLog()
    try await MacOSVMStepRunner.run(
      hardwareModel: .factory, transferDirectory: { volume },
      workDirectory: { create in
        #expect(create, "the helper's work directory is made before it runs")
        return work
      },
      runHelper: { helperCalls.append($0) }, progress: { _ in })
    #expect(
      helperCalls.calls == [
        MacOSVMStepRunner.runHelperArguments(
          workDirectory: work, transferDirectory: volume, hardwareModel: .factory)
      ])
  }

  @Test func runHelperArgumentsPassReplaceIncompatible() {
    let arguments = MacOSVMStepRunner.runHelperArguments(
      workDirectory: URL(fileURLWithPath: "/tmp/work", isDirectory: true),
      transferDirectory: URL(fileURLWithPath: "/Volumes/VMXFER", isDirectory: true),
      hardwareModel: .factory)
    #expect(
      arguments == [
        "run", "--work", "/tmp/work", "--transfer", "/Volumes/VMXFER", "--follow-parent",
        "--hardware-model", "factory", "--replace-incompatible",
      ])
  }

  @Test func transferDirectoryReusesExistingMountedPartitionWithoutCallingHelper() async throws {
    let state = TransferStepState(
      maps: [Self.map(withVMXFER: "disk0s7")],
      initialMount: URL(fileURLWithPath: "/Volumes/VMXFER", isDirectory: true))

    let url = try await MacOSVMStepRunner.transferDirectory(
      physicalStore: "disk0s2",
      ensureTransferPartition: { store in
        state.recordHelperCall(store)
        return "disk0s7"
      },
      readPartitionMap: { _ in state.nextMap() },
      readMountPoint: { _ in state.currentMount() },
      mountPartition: { identifier in state.recordUserMount(identifier) },
      isWritable: { _ in true })

    #expect(url.path == "/Volumes/VMXFER")
    #expect(state.helperCalls.isEmpty)
    #expect(state.userMountedIdentifiers.isEmpty)
  }

  @Test func transferDirectoryMountsExistingUnmountedPartitionInUserSessionWithoutCallingHelper()
    async throws
  {
    let state = TransferStepState(
      maps: [Self.map(withVMXFER: "disk0s7")],
      initialMount: nil,
      mountAfterUserMount: URL(fileURLWithPath: "/Volumes/VMXFER", isDirectory: true))

    let url = try await MacOSVMStepRunner.transferDirectory(
      physicalStore: "disk0s2",
      ensureTransferPartition: { store in
        state.recordHelperCall(store)
        return "disk0s7"
      },
      readPartitionMap: { _ in state.nextMap() },
      readMountPoint: { _ in state.currentMount() },
      mountPartition: { identifier in state.recordUserMount(identifier) },
      isWritable: { _ in true })

    #expect(url.path == "/Volumes/VMXFER")
    #expect(state.helperCalls.isEmpty)
    #expect(state.userMountedIdentifiers == ["disk0s7"])
  }

  @Test func transferDirectoryCallsPrivilegedHelperThenMountsInUserSession() async throws {
    let state = TransferStepState(
      maps: [Self.map(withVMXFER: nil), Self.map(withVMXFER: "disk0s7")],
      initialMount: nil,
      mountAfterUserMount: URL(fileURLWithPath: "/Volumes/VMXFER", isDirectory: true))

    let url = try await MacOSVMStepRunner.transferDirectory(
      physicalStore: "disk0s2",
      ensureTransferPartition: { store in
        state.recordHelperCall(store)
        return "disk0s7"
      },
      readPartitionMap: { _ in state.nextMap() },
      readMountPoint: { _ in state.currentMount() },
      mountPartition: { identifier in state.recordUserMount(identifier) },
      isWritable: { _ in true })

    #expect(url.path == "/Volumes/VMXFER")
    #expect(state.helperCalls == ["disk0s2"])
    #expect(state.userMountedIdentifiers == ["disk0s7"])
  }

  @Test func transferDirectoryFailsIfPartitionMissingAfterHelperReturns() async {
    let state = TransferStepState(
      maps: [Self.map(withVMXFER: nil), Self.map(withVMXFER: nil)],
      initialMount: nil)

    await #expect(throws: MacOSVMStepRunner.Failure.self) {
      _ = try await MacOSVMStepRunner.transferDirectory(
        physicalStore: "disk0s2",
        ensureTransferPartition: { store in
          state.recordHelperCall(store)
          return "disk0s7"
        },
        readPartitionMap: { _ in state.nextMap() },
        readMountPoint: { _ in state.currentMount() },
        mountPartition: { identifier in state.recordUserMount(identifier) },
        isWritable: { _ in true })
    }
    #expect(state.helperCalls == ["disk0s2"])
    #expect(state.userMountedIdentifiers.isEmpty)
  }

  @Test func transferDirectoryFailsIfTheHelperNamesAnotherPartitionThanTheOneFound() async {
    let state = TransferStepState(
      maps: [Self.map(withVMXFER: nil), Self.map(withVMXFER: "disk0s7")],
      initialMount: nil,
      mountAfterUserMount: URL(fileURLWithPath: "/Volumes/VMXFER", isDirectory: true))
    do {
      _ = try await MacOSVMStepRunner.transferDirectory(
        physicalStore: "disk0s2",
        ensureTransferPartition: { store in
          state.recordHelperCall(store)
          return "disk0s9"
        },
        readPartitionMap: { _ in state.nextMap() },
        readMountPoint: { _ in state.currentMount() },
        mountPartition: { identifier in state.recordUserMount(identifier) },
        isWritable: { _ in true })
      Issue.record("a partition other than the helper's must not be used")
    } catch let failure as MacOSVMStepRunner.Failure {
      #expect(failure.message == "The VMXFER partition wasn’t found after creating it")
    } catch {
      Issue.record("unexpected error \(error)")
    }
    #expect(state.helperCalls == ["disk0s2"])
    #expect(state.userMountedIdentifiers.isEmpty)
  }

  @Test func transferDirectoryRefusesTwoVMXFERVolumesWithoutCallingHelper() async {
    let state = TransferStepState(
      maps: [Self.map(withVMXFER: "disk0s7", alsoVMXFER: "disk0s8")], initialMount: nil)
    do {
      _ = try await MacOSVMStepRunner.transferDirectory(
        physicalStore: "disk0s2",
        ensureTransferPartition: { store in
          state.recordHelperCall(store)
          return "disk0s9"
        },
        readPartitionMap: { _ in state.nextMap() },
        readMountPoint: { _ in state.currentMount() },
        mountPartition: { identifier in state.recordUserMount(identifier) },
        isWritable: { _ in true })
      Issue.record("two VMXFER volumes must refuse")
    } catch let failure as MacOSVMStepRunner.Failure {
      #expect(failure.message.contains("More than one partition is named VMXFER"))
    } catch {
      Issue.record("unexpected error \(error)")
    }
    #expect(state.helperCalls.isEmpty)
    #expect(state.userMountedIdentifiers.isEmpty)
  }

  @Test func transferDirectoryHandsARootOwnedMountBackToTheHelperAndRemounts() async throws {
    let state = TransferStepState(
      maps: [Self.map(withVMXFER: "disk0s7")],
      initialMount: URL(fileURLWithPath: "/Volumes/VMXFER", isDirectory: true),
      mountAfterUserMount: URL(fileURLWithPath: "/Volumes/VMXFER 1", isDirectory: true))
    let url = try await MacOSVMStepRunner.transferDirectory(
      physicalStore: "disk0s2",
      ensureTransferPartition: { store in
        state.recordHelperCall(store)
        state.unmount()
        return "disk0s7"
      },
      readPartitionMap: { _ in state.nextMap() },
      readMountPoint: { _ in state.currentMount() },
      mountPartition: { identifier in state.recordUserMount(identifier) },
      unmountPartition: { identifier in state.recordUserUnmount(identifier) },
      mountOwner: { _ in 0 }, currentUser: Self.testUser,
      isWritable: { $0.path == "/Volumes/VMXFER 1" })
    #expect(url.path == "/Volumes/VMXFER 1")
    #expect(state.helperCalls == ["disk0s2"])
    #expect(state.userMountedIdentifiers == ["disk0s7"])
    #expect(state.userUnmountedIdentifiers.isEmpty)
  }

  @Test func transferDirectoryUnmountsTheUsersOwnReadOnlyMountAndMountsItForWriting() async throws {
    let state = TransferStepState(
      maps: [Self.map(withVMXFER: "disk0s7")],
      initialMount: URL(fileURLWithPath: "/Volumes/VMXFER", isDirectory: true),
      mountAfterUserMount: URL(fileURLWithPath: "/Volumes/VMXFER", isDirectory: true))
    let url = try await MacOSVMStepRunner.transferDirectory(
      physicalStore: "disk0s2",
      ensureTransferPartition: { store in
        state.recordHelperCall(store)
        return "disk0s7"
      },
      readPartitionMap: { _ in state.nextMap() },
      readMountPoint: { _ in state.currentMount() },
      mountPartition: { identifier in state.recordUserMount(identifier) },
      unmountPartition: { identifier in state.recordUserUnmount(identifier) },
      mountOwner: { _ in Self.testUser }, currentUser: Self.testUser,
      isWritable: { _ in !state.userMountedIdentifiers.isEmpty })
    #expect(url.path == "/Volumes/VMXFER")
    #expect(state.helperCalls.isEmpty)
    #expect(state.userUnmountedIdentifiers == ["disk0s7"])
    #expect(state.userMountedIdentifiers == ["disk0s7"])
  }

  @Test func transferDirectoryFallsBackToTheHelperWhenTheUsersUnmountFails() async {
    let state = TransferStepState(
      maps: [Self.map(withVMXFER: "disk0s7")],
      initialMount: URL(fileURLWithPath: "/Volumes/VMXFER", isDirectory: true))
    do {
      _ = try await MacOSVMStepRunner.transferDirectory(
        physicalStore: "disk0s2",
        ensureTransferPartition: { store in
          state.recordHelperCall(store)
          return "disk0s7"
        },
        readPartitionMap: { _ in state.nextMap() },
        readMountPoint: { _ in state.currentMount() },
        mountPartition: { identifier in state.recordUserMount(identifier) },
        unmountPartition: { _ in throw MacOSVMStepRunner.Failure(message: "busy") },
        mountOwner: { _ in Self.testUser }, currentUser: Self.testUser,
        isWritable: { _ in false })
      Issue.record("a mount that stays read-only must fail")
    } catch let failure as MacOSVMStepRunner.Failure {
      #expect(failure.message.contains("can’t be written to by this user"))
    } catch {
      Issue.record("unexpected error \(error)")
    }
    #expect(state.helperCalls == ["disk0s2"])
  }

  @Test func transferDirectoryFailsWhenARootOwnedMountStaysAfterTheHelper() async {
    let state = TransferStepState(
      maps: [Self.map(withVMXFER: "disk0s7")],
      initialMount: URL(fileURLWithPath: "/Volumes/VMXFER", isDirectory: true))
    do {
      _ = try await MacOSVMStepRunner.transferDirectory(
        physicalStore: "disk0s2",
        ensureTransferPartition: { store in
          state.recordHelperCall(store)
          return "disk0s7"
        },
        readPartitionMap: { _ in state.nextMap() },
        readMountPoint: { _ in state.currentMount() },
        mountPartition: { identifier in state.recordUserMount(identifier) },
        unmountPartition: { identifier in state.recordUserUnmount(identifier) },
        mountOwner: { _ in 0 }, currentUser: Self.testUser,
        isWritable: { _ in false })
      Issue.record("an unwritable mount must fail")
    } catch let failure as MacOSVMStepRunner.Failure {
      #expect(failure.message.contains("can’t be written to by this user"))
    } catch {
      Issue.record("unexpected error \(error)")
    }
    #expect(state.helperCalls == ["disk0s2"])
    #expect(state.userMountedIdentifiers.isEmpty)
  }

  @Test func transferDirectoryFailsWhenTheUserMountDoesNotAppear() async {
    let state = TransferStepState(maps: [Self.map(withVMXFER: "disk0s7")], initialMount: nil)
    do {
      _ = try await MacOSVMStepRunner.transferDirectory(
        physicalStore: "disk0s2",
        ensureTransferPartition: { store in
          state.recordHelperCall(store)
          return "disk0s7"
        },
        readPartitionMap: { _ in state.nextMap() },
        readMountPoint: { _ in state.currentMount() },
        mountPartition: { identifier in state.recordUserMount(identifier) },
        isWritable: { _ in true })
      Issue.record("a mount that never appears must fail")
    } catch let failure as MacOSVMStepRunner.Failure {
      #expect(failure.message == "The VMXFER partition couldn’t be mounted")
    } catch {
      Issue.record("unexpected error \(error)")
    }
    #expect(state.helperCalls.isEmpty)
    #expect(state.userMountedIdentifiers == ["disk0s7"])
  }

  @Test func helperLaunchCancelledBeforeStartNeverStartsTheProcess() throws {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/true")
    let launch = MacOSVMStepRunner.HelperLaunch(process)
    launch.cancel()
    #expect(try launch.start() == false)
    #expect(!process.isRunning)
    #expect(launch.wasCancelled)
  }

  @Test func helperLaunchKillsAProcessThatIgnoresSIGTERMAfterTheGrace() throws {
    let marker = try scratch.make().appendingPathComponent("trapped")
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/bin/sh")
    process.arguments = [
      "-c", "trap '' TERM; : > \"$0\"; while :; do sleep 0.05; done", marker.path,
    ]
    let launch = MacOSVMStepRunner.HelperLaunch(process, terminationGrace: .milliseconds(300))
    #expect(try launch.start())
    let deadline = ContinuousClock.now + .seconds(10)
    while !FileManager.default.fileExists(atPath: marker.path), ContinuousClock.now < deadline {
      usleep(10_000)
    }
    let started = ContinuousClock.now
    launch.cancel()
    process.waitUntilExit()
    #expect(process.terminationReason == .uncaughtSignal)
    #expect(process.terminationStatus == SIGKILL)
    #expect(started.duration(to: .now) < .seconds(10))
  }

  @Test func helperLaunchCancelAfterStartTerminatesTheProcess() throws {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/bin/sleep")
    process.arguments = ["30"]
    let launch = MacOSVMStepRunner.HelperLaunch(process)
    #expect(try launch.start())
    launch.cancel()
    process.waitUntilExit()
    #expect(process.terminationReason == .uncaughtSignal)
  }

  @Test func lineBufferSplitsOnNewlinesAndKeepsThePartialTail() {
    let buffer = MacOSVMStepRunner.LineBuffer()
    #expect(buffer.append(Data("one\ntw".utf8)) == ["one"])
    #expect(buffer.append(Data("o\nthree\n".utf8)) == ["two", "three"])
    #expect(buffer.append(Data()) == [])
  }

  @Test func lastLineKeepsTheFinalNonEmptyLineWithoutAnErrorLine() {
    let last = MacOSVMStepRunner.LastLine()
    last.append(Data("warning: one\n".utf8))
    last.append(Data("the real reason \n\n".utf8))
    #expect(last.value == "the real reason")
  }

  @Test func lastLineKeepsACharacterSplitAcrossReads() {
    let last = MacOSVMStepRunner.LastLine()
    let bytes = Array("error: VMXFER can’t be written\n".utf8)
    let split = bytes.firstIndex(of: 0xE2)! + 1
    last.append(Data(bytes[..<split]))
    last.append(Data(bytes[split...]))
    #expect(last.value == "VMXFER can’t be written")
  }

  @Test func lastLineKeepsOnlyAWholeLineTail() {
    let last = MacOSVMStepRunner.LastLine()
    last.append(Data(String(repeating: "’", count: MacOSVMStepRunner.LastLine.limit).utf8))
    last.append(Data("\nerror: it’s the last one\n".utf8))
    #expect(last.value == "it’s the last one")
    let noNewline = MacOSVMStepRunner.LastLine()
    noNewline.append(Data("x".utf8))
    noNewline.append(Data(String(repeating: "’", count: MacOSVMStepRunner.LastLine.limit).utf8))
    #expect(!noNewline.value.contains("\u{FFFD}"))
  }

  @Test func lastLinePrefersTheHelpersErrorLineOverLaterChildNoise() {
    let last = MacOSVMStepRunner.LastLine()
    last.append(Data("error: an earlier one\n".utf8))
    last.append(Data("error: the real reason \n".utf8))
    last.append(Data("curl: (56) Recv failure: Connection reset by peer\n".utf8))
    #expect(last.value == "the real reason")
  }

  @Test func runHelperDecodesEveryProgressLineInOrder() async throws {
    let helper = try FakeHelper(
      in: scratch,
      """
      i=0
      while [ $i -lt 300 ]; do
        i=$((i+1))
        printf '{"stage":"downloading","fraction":0.%03d}\\n' "$i"
        echo "noise $i" >&2
      done
      echo 'not json'
      """)
    let log = ProgressLog()
    try await MacOSVMStepRunner.runHelper(
      executable: helper.url, arguments: [], stallTimeout: .seconds(60), progress: log.append)
    let fractions = log.reports.compactMap(\.fraction)
    #expect(fractions.count == 300)
    #expect(fractions == fractions.sorted())
    #expect(Set(fractions).count == 300)
  }

  @Test func runHelperTurnsANonZeroExitIntoTheHelpersErrorLine() async throws {
    let helper = try FakeHelper(
      in: scratch,
      """
      echo '{"stage":"packing","fraction":0.5}'
      echo 'error: VMXFER has 2 GB free; the VM needs up to 30 GB' >&2
      echo 'tar: Error exit delayed from previous errors' >&2
      exit 1
      """)
    let log = ProgressLog()
    do {
      try await MacOSVMStepRunner.runHelper(
        executable: helper.url, arguments: [], stallTimeout: .seconds(60), progress: log.append)
      Issue.record("a non-zero exit must throw")
    } catch let failure as MacOSVMStepRunner.Failure {
      #expect(failure.message == "VMXFER has 2 GB free; the VM needs up to 30 GB")
    }
    #expect(log.reports == [MacOSVMProgress(stage: .packing, fraction: 0.5)])
  }

  @Test func runHelperNamesTheStatusWhenTheHelperSaysNothing() async throws {
    let helper = try FakeHelper(in: scratch, "exit 3")
    do {
      try await MacOSVMStepRunner.runHelper(
        executable: helper.url, arguments: [], stallTimeout: .seconds(60), progress: { _ in })
      Issue.record("a non-zero exit must throw")
    } catch let failure as MacOSVMStepRunner.Failure {
      #expect(failure.message == "The macOS VM helper stopped (3)")
    }
  }

  @Test func runHelperPassesItsArguments() async throws {
    let helper = try FakeHelper(
      in: scratch,
      #"printf '{"stage":"verifying","detail":"%s %s"}\n' "$1" "$2""#)
    let log = ProgressLog()
    try await MacOSVMStepRunner.runHelper(
      executable: helper.url, arguments: ["download", "--follow-parent"],
      stallTimeout: .seconds(60), progress: log.append)
    #expect(log.reports.map(\.detail) == ["download --follow-parent"])
  }

  @Test func cancellingTheTaskTerminatesARunningHelper() async throws {
    let helper = try FakeHelper(
      in: scratch,
      """
      echo '{"stage":"restoring","fraction":0.1}'
      while :; do sleep 0.1; done
      """)
    let log = ProgressLog()
    let started = ContinuousClock.now
    let task = Task {
      try await MacOSVMStepRunner.runHelper(
        executable: helper.url, arguments: [], stallTimeout: .seconds(600), progress: log.append)
    }
    #expect(await eventually { !log.reports.isEmpty })
    task.cancel()
    guard let result = await outcome(of: task, within: .seconds(30)) else {
      Issue.record("cancelling did not stop the helper within 30 seconds")
      return
    }
    switch result {
    case .success: Issue.record("a cancelled run must throw")
    case .failure(let error): #expect(error is CancellationError)
    }
    #expect(started.duration(to: .now) < .seconds(30))
  }

  @Test func theWatchdogStopsAHelperWhoseProgressStopsMoving() async throws {
    let helper = try FakeHelper(
      in: scratch,
      """
      while :; do echo '{"stage":"downloading","fraction":0.5,"detail":"9 of 18 GB"}'; sleep 0.05; done
      """)
    let log = ProgressLog()
    let task = Task {
      try await MacOSVMStepRunner.runHelper(
        executable: helper.url, arguments: [], stallTimeout: .milliseconds(400),
        progress: log.append)
    }
    guard let result = await outcome(of: task, within: .seconds(30)) else {
      Issue.record("the watchdog did not stop a stalled helper within 30 seconds")
      return
    }
    switch result {
    case .success: Issue.record("a stalled helper must fail")
    case .failure(let error):
      #expect((error as? MacOSVMStepRunner.Failure)?.message.contains("made no progress") == true)
    }
    #expect(!log.reports.isEmpty)
  }

  @Test func theWatchdogLeavesAHelperWhoseProgressMovesAlone() async throws {
    let helper = try FakeHelper(
      in: scratch,
      """
      i=0
      while [ $i -lt 60 ]; do
        i=$((i+1))
        printf '{"stage":"packing","fraction":0.%02d}\\n' "$i"
        sleep 0.05
      done
      """)
    let log = ProgressLog()
    try await MacOSVMStepRunner.runHelper(
      executable: helper.url, arguments: [], stallTimeout: .seconds(2), progress: log.append)
    #expect(log.reports.count == 60)
  }

  @Test func aHelperThatCannotLaunchThrowsAtOnce() async throws {
    let missing = try scratch.make().appendingPathComponent("helper")
    let started = ContinuousClock.now
    for _ in 0..<20 {
      let task = Task {
        try await MacOSVMStepRunner.runHelper(
          executable: missing, arguments: [], stallTimeout: .seconds(60), progress: { _ in })
      }
      guard let result = await outcome(of: task, within: .seconds(10)) else {
        Issue.record("a helper that cannot launch must not wait")
        return
      }
      switch result {
      case .success:
        Issue.record("a missing helper must throw")
      case .failure(let error):
        let error = error as NSError
        #expect(error.domain == NSCocoaErrorDomain)
        #expect(error.code == NSFileNoSuchFileError)
      }
    }
    #expect(started.duration(to: .now) < .seconds(10))
  }

  @Test func cancellingAHelperThatIgnoresSIGTERMKillsIt() async throws {
    let helper = try FakeHelper(
      in: scratch,
      """
      trap '' TERM
      echo '{"stage":"restoring","fraction":0.1}'
      while :; do sleep 0.05; done
      """)
    let log = ProgressLog()
    let started = ContinuousClock.now
    let task = Task {
      try await MacOSVMStepRunner.runHelper(
        executable: helper.url, arguments: [], stallTimeout: .seconds(600),
        terminationGrace: .milliseconds(300), keepAwake: .none, progress: log.append)
    }
    #expect(await eventually { !log.reports.isEmpty })
    task.cancel()
    guard let result = await outcome(of: task, within: .seconds(20)) else {
      Issue.record("Cancel did not stop a helper that ignores SIGTERM")
      return
    }
    switch result {
    case .success: Issue.record("a cancelled run must throw")
    case .failure(let error): #expect(error is CancellationError)
    }
    #expect(started.duration(to: .now) < .seconds(20))
  }

  @Test func aStalledHelperThatIgnoresSIGTERMIsKilled() async throws {
    let helper = try FakeHelper(
      in: scratch,
      """
      trap '' TERM
      while :; do echo '{"stage":"downloading","fraction":0.5}'; sleep 0.05; done
      """)
    let task = Task {
      try await MacOSVMStepRunner.runHelper(
        executable: helper.url, arguments: [], stallTimeout: .milliseconds(400),
        terminationGrace: .milliseconds(300), keepAwake: .none, progress: { _ in })
    }
    guard let result = await outcome(of: task, within: .seconds(20)) else {
      Issue.record("the watchdog did not stop a helper that ignores SIGTERM")
      return
    }
    switch result {
    case .success: Issue.record("a stalled helper must fail")
    case .failure(let error):
      #expect((error as? MacOSVMStepRunner.Failure)?.message.contains("made no progress") == true)
    }
  }

  @Test func aHelperThatExitsCleanlyAsTheWatchdogFiresSucceeds() async throws {
    let helper = try FakeHelper(
      in: scratch,
      """
      trap 'exit 0' TERM
      while :; do echo '{"stage":"downloading","fraction":0.5}'; sleep 0.05; done
      """)
    let task = Task {
      try await MacOSVMStepRunner.runHelper(
        executable: helper.url, arguments: [], stallTimeout: .milliseconds(400),
        keepAwake: .none, progress: { _ in })
    }
    guard let result = await outcome(of: task, within: .seconds(20)) else {
      Issue.record("the watchdog did not stop the helper")
      return
    }
    if case .failure(let error) = result {
      Issue.record("a helper that exited 0 must succeed, not \(error)")
    }
  }

  @Test func timeTheStallClockDoesNotCountIsNoStall() async throws {
    let helper = try FakeHelper(
      in: scratch,
      """
      i=0
      while [ $i -lt 20 ]; do
        i=$((i+1))
        echo '{"stage":"downloading","fraction":0.5}'
        sleep 0.05
      done
      """)
    let frozen = SuspendingClock.now
    let log = ProgressLog()
    try await MacOSVMStepRunner.runHelper(
      executable: helper.url, arguments: [], stallTimeout: .milliseconds(200),
      keepAwake: .none, now: { frozen }, progress: log.append)
    #expect(log.reports.count == 20)
  }

  @Test func runHelperHoldsTheMacAwakeAndReleasesItOnEveryWayOut() async throws {
    let keepAwake = KeepAwakeLog()
    let succeeds = try FakeHelper(in: scratch, #"echo '{"stage":"done"}'"#)
    try await MacOSVMStepRunner.runHelper(
      executable: succeeds.url, arguments: [], stallTimeout: .seconds(60),
      keepAwake: keepAwake.seam, progress: { _ in })
    #expect(keepAwake.events == ["acquire", "release"])

    let fails = try FakeHelper(in: scratch, "exit 4")
    await #expect(throws: MacOSVMStepRunner.Failure.self) {
      try await MacOSVMStepRunner.runHelper(
        executable: fails.url, arguments: [], stallTimeout: .seconds(60),
        keepAwake: keepAwake.seam, progress: { _ in })
    }
    #expect(keepAwake.events == ["acquire", "release", "acquire", "release"])

    let missing = try scratch.make().appendingPathComponent("helper")
    await #expect(throws: (any Error).self) {
      try await MacOSVMStepRunner.runHelper(
        executable: missing, arguments: [], stallTimeout: .seconds(60),
        keepAwake: keepAwake.seam, progress: { _ in })
    }
    #expect(keepAwake.events.suffix(2) == ["acquire", "release"])

    let runs = try FakeHelper(
      in: scratch,
      """
      echo '{"stage":"restoring","fraction":0.1}'
      while :; do sleep 0.05; done
      """)
    let log = ProgressLog()
    let task = Task {
      try await MacOSVMStepRunner.runHelper(
        executable: runs.url, arguments: [], stallTimeout: .seconds(600),
        keepAwake: keepAwake.seam, progress: log.append)
    }
    #expect(await eventually { !log.reports.isEmpty })
    #expect(keepAwake.held)
    task.cancel()
    _ = await outcome(of: task, within: .seconds(20))
    #expect(!keepAwake.held)
    #expect(keepAwake.events.count == 8)
  }

  @Test func aGrandchildHoldingThePipesOpenDoesNotHoldTheStep() async throws {
    let helper = try FakeHelper(
      in: scratch,
      """
      (sleep 2; echo 'error: written after the readers stopped' >&2; sleep 2) &
      echo 'error: the helper’s own reason' >&2
      exit 1
      """)
    let started = ContinuousClock.now
    let task = Task {
      try await MacOSVMStepRunner.runHelper(
        executable: helper.url, arguments: [], stallTimeout: .seconds(60),
        readerTimeout: .milliseconds(300), keepAwake: .none, progress: { _ in })
    }
    guard let result = await outcome(of: task, within: .seconds(20)) else {
      Issue.record("an open pipe held the step")
      return
    }
    switch result {
    case .success: Issue.record("a non-zero exit must throw")
    case .failure(let error):
      #expect((error as? MacOSVMStepRunner.Failure)?.message == "the helper’s own reason")
    }
    #expect(started.duration(to: .now) < .seconds(2))
  }

  @Test func stallWatchdogDoesNotCountTimeTheMacSleeps() {
    let clock = ManualClock()
    let watchdog = MacOSVMStepRunner.StallWatchdog(timeout: .seconds(20 * 60), now: clock.now)
    watchdog.record(MacOSVMProgress(stage: .downloading, fraction: 0.4))
    clock.advance(by: .seconds(10 * 60))
    clock.sleep(for: .seconds(2 * 60 * 60))
    #expect(!watchdog.checkStalled())
    clock.advance(by: .seconds(10 * 60) - .milliseconds(1))
    #expect(!watchdog.checkStalled())
    clock.advance(by: .milliseconds(1))
    #expect(watchdog.checkStalled())
  }

  @Test func stallWatchdogFiresOnceAndOnlyWithoutChange() {
    let clock = ManualClock()
    let watchdog = MacOSVMStepRunner.StallWatchdog(timeout: .seconds(1), now: clock.now)
    watchdog.record(MacOSVMProgress(stage: .restoring, fraction: 0.1))
    #expect(!watchdog.checkStalled())
    clock.advance(by: .milliseconds(500))
    watchdog.record(MacOSVMProgress(stage: .restoring, fraction: 0.2))
    clock.advance(by: .milliseconds(500))
    #expect(!watchdog.checkStalled())
    watchdog.record(MacOSVMProgress(stage: .restoring, fraction: 0.2))
    clock.advance(by: .milliseconds(400))
    #expect(!watchdog.checkStalled())
    clock.advance(by: .milliseconds(200))
    #expect(watchdog.checkStalled())
    #expect(!watchdog.checkStalled())
    #expect(watchdog.hasFired)
  }

  @Test func stallWatchdogNeverFiresWhileProgressKeepsMoving() {
    let clock = ManualClock()
    let watchdog = MacOSVMStepRunner.StallWatchdog(timeout: .seconds(1), now: clock.now)
    for step in 1...30 {
      clock.advance(by: .milliseconds(900))
      #expect(!watchdog.checkStalled())
      watchdog.record(MacOSVMProgress(stage: .packing, fraction: Double(step) / 100))
    }
    #expect(!watchdog.hasFired)
    clock.advance(by: .seconds(1))
    #expect(watchdog.checkStalled())
  }

  @Test func stallWatchdogCountsFromItsStartBeforeAnyReport() {
    let clock = ManualClock()
    let watchdog = MacOSVMStepRunner.StallWatchdog(timeout: .seconds(1), now: clock.now)
    clock.advance(by: .milliseconds(999))
    #expect(!watchdog.checkStalled())
    clock.advance(by: .milliseconds(1))
    #expect(watchdog.checkStalled())
  }

  @Test func hostFactsMountAnUnmountedVMXFERReadOnlyAtTheirOwnMountPointAndUnmountIt() throws {
    let point = try scratch.make()
    let disk = DiskSeams(privateMountPoint: point)
    var measured = [URL]()
    let facts = try #require(
      MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 123, hardwareModel: .factory,
        readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7") },
        readMountPoint: { _ in disk.mount },
        makePrivateMountPoint: { try disk.makeMountPoint() },
        mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
        unmount: { try disk.unmount($0) },
        removeMountPoint: { disk.removeMountPoint($0) },
        freeBytes: {
          measured.append($0)
          return 40_000_000_000
        },
        workDirectory: { try scratch.make() }))
    #expect(
      disk.calls == [
        "make mount point", "mount readOnly disk0s7 at private", "unmount private", "rmdir private",
      ])
    #expect(measured == [point])
    #expect(disk.mount == nil)
    #expect(facts.transferPartition?.deviceIdentifier == "disk0s7")
    #expect(facts.transferAvailableBytes == 40_000_000_000)
    #expect(facts.macOSFreeBytes == 123)
    #expect(!facts.transferAlreadyStaged)
  }

  @Test func hostFactsReadStagedRecordsThroughTheirOwnMountPoint() throws {
    let point = try scratch.make()
    try Self.stage(at: point, recordedModel: "factory")
    let disk = DiskSeams(privateMountPoint: point)
    let facts = try #require(
      MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 0, hardwareModel: .factory,
        readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7") },
        readMountPoint: { _ in disk.mount },
        makePrivateMountPoint: { try disk.makeMountPoint() },
        mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
        unmount: { try disk.unmount($0) },
        removeMountPoint: { disk.removeMountPoint($0) },
        freeBytes: { _ in 1_000 },
        workDirectory: { try scratch.make() }))
    #expect(facts.transferAlreadyStaged)
    #expect(facts.transferAvailableBytes == 1_000)
    #expect(disk.mount == nil)
  }

  @Test func hostFactsLeaveABusyMountMountedAndNeverForceIt() throws {
    let point = try scratch.make()
    let disk = DiskSeams(privateMountPoint: point, unmountFailures: 1)
    let facts = try #require(
      MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 0, hardwareModel: .factory,
        readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7") },
        readMountPoint: { _ in disk.mount },
        makePrivateMountPoint: { try disk.makeMountPoint() },
        mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
        unmount: { try disk.unmount($0) },
        removeMountPoint: { disk.removeMountPoint($0) },
        freeBytes: { _ in 9 },
        workDirectory: { try scratch.make() }))
    #expect(
      disk.calls == ["make mount point", "mount readOnly disk0s7 at private", "unmount private"])
    #expect(disk.mount == point)
    #expect(facts.transferAvailableBytes == 9)
  }

  @Test func makePrivateMountPointMakesAFreshOwnerOnlyDirectoryNamedByItsRealPath() throws {
    let parent = try scratch.make()
    let first = try MacOSVMStepRunner.makePrivateMountPoint(in: parent)
    let second = try MacOSVMStepRunner.makePrivateMountPoint(in: parent)
    #expect(first != second)
    for point in [first, second] {
      let attributes = try FileManager.default.attributesOfItem(atPath: point.path)
      #expect(attributes[.type] as? FileAttributeType == .typeDirectory)
      #expect((attributes[.posixPermissions] as? NSNumber)?.intValue == 0o700)
      #expect(try FileManager.default.contentsOfDirectory(atPath: point.path).isEmpty)
      let real = try #require(realpath(point.path, nil))
      defer { free(real) }
      #expect(String(cString: real) == point.path)
      #expect(point.path.hasPrefix(String(cString: realpath(parent.path, nil)!)))
      #expect(rmdir(point.path) == 0)
    }
  }

  @Test func hostFactsCreateNoWorkDirectory() throws {
    let work = try scratch.make().appendingPathComponent("support/workspace/macos-vm")
    let disk = DiskSeams()
    let facts = try #require(
      MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 9, hardwareModel: .factory,
        readPartitionMap: { _ in Self.map(withVMXFER: nil) },
        readMountPoint: { _ in disk.mount },
        makePrivateMountPoint: { try disk.makeMountPoint() },
        mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
        unmount: { try disk.unmount($0) },
        removeMountPoint: { disk.removeMountPoint($0) },
        freeBytes: { _ in 7 },
        workDirectory: { work }))
    #expect(facts.downloadedBytes == 0)
    #expect(facts.restoredBytes == 0)
    #expect(!FileManager.default.fileExists(atPath: work.path))
    #expect(!FileManager.default.fileExists(atPath: work.deletingLastPathComponent().path))

    let mounting = DiskSeams(privateMountPoint: try scratch.make())
    _ = try #require(
      MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 9, hardwareModel: .factory,
        readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7") },
        readMountPoint: { _ in mounting.mount },
        makePrivateMountPoint: { try mounting.makeMountPoint() },
        mountReadOnly: { try mounting.mountReadOnly($0, at: $1) },
        unmount: { try mounting.unmount($0) },
        removeMountPoint: { mounting.removeMountPoint($0) },
        freeBytes: { _ in 7 },
        workDirectory: { work }))
    #expect(mounting.calls.contains("unmount private"))
    #expect(!FileManager.default.fileExists(atPath: work.path))
    #expect(!FileManager.default.fileExists(atPath: work.deletingLastPathComponent().path))
  }

  @Test func hostFactsLeavesAMountedVMXFERMounted() throws {
    let volume = try scratch.make()
    let disk = DiskSeams(privateMountPoint: try scratch.make(), initialMount: volume)
    let facts = try #require(
      MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 0, hardwareModel: .factory,
        readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7") },
        readMountPoint: { _ in disk.mount },
        makePrivateMountPoint: { try disk.makeMountPoint() },
        mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
        unmount: { try disk.unmount($0) },
        removeMountPoint: { disk.removeMountPoint($0) },
        freeBytes: { _ in 7 },
        workDirectory: { try scratch.make() }))
    #expect(disk.calls.isEmpty)
    #expect(disk.mount == volume)
    #expect(facts.transferAvailableBytes == 7)
  }

  @Test func hostFactsWithAVMXFERThatWillNotMountLeaveItsSpaceUnknown() throws {
    let disk = DiskSeams(privateMountPoint: try scratch.make(), mountFails: true)
    let facts = try #require(
      MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 0, hardwareModel: .factory,
        readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7") },
        readMountPoint: { _ in disk.mount },
        makePrivateMountPoint: { try disk.makeMountPoint() },
        mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
        unmount: { try disk.unmount($0) },
        removeMountPoint: { disk.removeMountPoint($0) },
        freeBytes: { _ in 7 },
        workDirectory: { try scratch.make() }))
    #expect(
      disk.calls == ["make mount point", "mount readOnly disk0s7 at private", "rmdir private"])
    #expect(facts.transferPartition?.deviceIdentifier == "disk0s7")
    #expect(facts.transferAvailableBytes == nil)
  }

  @Test func hostFactsWithoutAMountPointOfTheirOwnMountNothing() throws {
    let disk = DiskSeams()
    let facts = try #require(
      MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 0, hardwareModel: .factory,
        readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7") },
        readMountPoint: { _ in disk.mount },
        makePrivateMountPoint: { try disk.makeMountPoint() },
        mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
        unmount: { try disk.unmount($0) },
        removeMountPoint: { disk.removeMountPoint($0) },
        freeBytes: { _ in 7 },
        workDirectory: { try scratch.make() }))
    #expect(disk.calls == ["make mount point"])
    #expect(facts.transferAvailableBytes == nil)
  }

  @Test func hostFactsWithoutVMXFERTouchNoVolume() throws {
    let disk = DiskSeams(privateMountPoint: try scratch.make())
    let facts = try #require(
      MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 9, hardwareModel: .factory,
        readPartitionMap: { _ in Self.map(withVMXFER: nil) },
        readMountPoint: { _ in disk.mount },
        makePrivateMountPoint: { try disk.makeMountPoint() },
        mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
        unmount: { try disk.unmount($0) },
        removeMountPoint: { disk.removeMountPoint($0) },
        freeBytes: { _ in 7 },
        workDirectory: { try scratch.make() }))
    #expect(disk.calls.isEmpty)
    #expect(facts.transferPartition == nil)
    #expect(facts.transferAvailableBytes == nil)
  }

  @Test func hostFactsGiveNoFactsForTwoVMXFERVolumes() throws {
    let disk = DiskSeams(privateMountPoint: try scratch.make())
    #expect(
      MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 9, hardwareModel: .factory,
        readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7", alsoVMXFER: "disk0s8") },
        readMountPoint: { _ in disk.mount },
        makePrivateMountPoint: { try disk.makeMountPoint() },
        mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
        unmount: { try disk.unmount($0) },
        removeMountPoint: { disk.removeMountPoint($0) },
        freeBytes: { _ in 7 },
        workDirectory: { try scratch.make() }) == nil)
    #expect(disk.calls.isEmpty)
  }

  @Test func hostFactsWithAMountThatShowsNoMountPointLeaveItsSpaceUnknownAndUnmountNothing()
    throws
  {
    let disk = DiskSeams(privateMountPoint: try scratch.make(), mountLands: .nowhere)
    let facts = try #require(
      MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 0, hardwareModel: .factory,
        readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7") },
        readMountPoint: { _ in disk.mount },
        makePrivateMountPoint: { try disk.makeMountPoint() },
        mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
        unmount: { try disk.unmount($0) },
        removeMountPoint: { disk.removeMountPoint($0) },
        freeBytes: { _ in 7 },
        workDirectory: { try scratch.make() }))
    #expect(
      disk.calls == ["make mount point", "mount readOnly disk0s7 at private", "rmdir private"])
    #expect(facts.transferPartition?.deviceIdentifier == "disk0s7")
    #expect(facts.transferAvailableBytes == nil)
    #expect(!facts.transferAlreadyStaged)
  }

  @Test func hostFactsDoNotTakeAMountElsewhereForTheirOwn() throws {
    let elsewhere = try scratch.make()
    try Self.stage(at: elsewhere, recordedModel: "factory")
    let disk = DiskSeams(privateMountPoint: try scratch.make(), mountLands: .at(elsewhere))
    let facts = try #require(
      MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 0, hardwareModel: .factory,
        readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7") },
        readMountPoint: { _ in disk.mount },
        makePrivateMountPoint: { try disk.makeMountPoint() },
        mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
        unmount: { try disk.unmount($0) },
        removeMountPoint: { disk.removeMountPoint($0) },
        freeBytes: { _ in 7 },
        workDirectory: { try scratch.make() }))
    #expect(
      disk.calls == ["make mount point", "mount readOnly disk0s7 at private", "rmdir private"])
    #expect(disk.mount == elsewhere)
    #expect(facts.transferAvailableBytes == nil)
    #expect(!facts.transferAlreadyStaged)
  }

  @Test func hostFactsWhoseMountStateIsUnknownMountAndUnmountNothing() throws {
    let volume = try scratch.make()
    let disk = DiskSeams(privateMountPoint: try scratch.make(), initialMount: volume)
    let facts = try #require(
      MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 0, hardwareModel: .factory,
        readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7") },
        readMountPoint: { _ in throw MacOSVMStepRunner.Failure(message: "diskutil info failed") },
        makePrivateMountPoint: { try disk.makeMountPoint() },
        mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
        unmount: { try disk.unmount($0) },
        removeMountPoint: { disk.removeMountPoint($0) },
        freeBytes: { _ in 7 },
        workDirectory: { try scratch.make() }))
    #expect(disk.calls.isEmpty)
    #expect(disk.mount == volume)
    #expect(facts.transferPartition?.deviceIdentifier == "disk0s7")
    #expect(facts.transferAvailableBytes == nil)
  }

  @Test func hostFactsGiveNoFactsWhenTheMountGoesAwayWhileTheyRead() throws {
    let volume = try scratch.make()
    try Self.stage(at: volume, recordedModel: "factory")
    let disk = DiskSeams(privateMountPoint: try scratch.make(), initialMount: volume)
    #expect(
      MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 0, hardwareModel: .factory,
        readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7") },
        readMountPoint: { _ in disk.mount },
        makePrivateMountPoint: { try disk.makeMountPoint() },
        mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
        unmount: { try disk.unmount($0) },
        removeMountPoint: { disk.removeMountPoint($0) },
        freeBytes: { _ in
          disk.vanish()
          return 40_000_000_000
        },
        workDirectory: { try scratch.make() }) == nil)
    #expect(disk.calls.isEmpty)
  }

  @Test func hostFactsGiveNoFactsAndUnmountNothingWhenTheirOwnMountChangesWhileTheyRead()
    throws
  {
    let elsewhere = try scratch.make()
    for remount in [nil, elsewhere] {
      let point = try scratch.make()
      let disk = DiskSeams(privateMountPoint: point)
      #expect(
        MacOSVMStepRunner.hostFacts(
          physicalStore: "disk0s2", macOSFreeBytes: 0, hardwareModel: .factory,
          readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7") },
          readMountPoint: { _ in disk.mount },
          makePrivateMountPoint: { try disk.makeMountPoint() },
          mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
          unmount: { try disk.unmount($0) },
          removeMountPoint: { disk.removeMountPoint($0) },
          freeBytes: { _ in
            disk.remount(at: remount)
            return 7
          },
          workDirectory: { try scratch.make() }) == nil)
      #expect(
        disk.calls == ["make mount point", "mount readOnly disk0s7 at private", "rmdir private"])
      #expect(disk.mount == remount)
    }
  }

  @Test func hostFactsUnmountNothingWhenTheirMountIsReplacedOrGoneRightBeforeUnmounting()
    throws
  {
    let elsewhere = try scratch.make()
    for remount in [nil, elsewhere] {
      let point = try scratch.make()
      let disk = DiskSeams(privateMountPoint: point)
      var reads = 0
      let facts = try #require(
        MacOSVMStepRunner.hostFacts(
          physicalStore: "disk0s2", macOSFreeBytes: 0, hardwareModel: .factory,
          readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7") },
          readMountPoint: { _ in
            reads += 1
            if reads == 4 { disk.remount(at: remount) }
            return disk.mount
          },
          makePrivateMountPoint: { try disk.makeMountPoint() },
          mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
          unmount: { try disk.unmount($0) },
          removeMountPoint: { disk.removeMountPoint($0) },
          freeBytes: { _ in 7 },
          workDirectory: { try scratch.make() }))
      #expect(reads == 4)
      #expect(facts.transferAvailableBytes == 7)
      #expect(
        disk.calls == ["make mount point", "mount readOnly disk0s7 at private", "rmdir private"])
      #expect(disk.mount == remount)
    }
  }

  @Test func overlappingHostFactsCallsRunOneAfterTheOther() throws {
    let first = DiskSeams(privateMountPoint: try scratch.make())
    let events = MessageLog()
    let firstReading = DispatchSemaphore(value: 0)
    let done = DispatchGroup()
    let workA = try scratch.make()
    let workB = try scratch.make()
    DispatchQueue.global().async(group: done) {
      _ = MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 0, hardwareModel: .factory,
        readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7") },
        readMountPoint: { _ in first.mount },
        makePrivateMountPoint: { try first.makeMountPoint() },
        mountReadOnly: { try first.mountReadOnly($0, at: $1) },
        unmount: {
          try first.unmount($0)
          events.append("A unmounted")
        },
        removeMountPoint: { first.removeMountPoint($0) },
        freeBytes: { _ in
          firstReading.signal()
          Thread.sleep(forTimeInterval: 0.3)
          events.append("A read")
          return 1
        },
        workDirectory: { workA })
    }
    firstReading.wait()
    DispatchQueue.global().async(group: done) {
      _ = MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 0, hardwareModel: .factory,
        readPartitionMap: { _ in
          events.append("B started")
          return Self.map(withVMXFER: "disk0s7")
        },
        readMountPoint: { _ in nil },
        makePrivateMountPoint: { throw MacOSVMStepRunner.Failure(message: "not in this test") },
        mountReadOnly: { _, _ in throw MacOSVMStepRunner.Failure(message: "not in this test") },
        unmount: { _ in },
        removeMountPoint: { _ in },
        freeBytes: { _ in 1 },
        workDirectory: { workB })
    }
    #expect(done.wait(timeout: .now() + 30) == .success)
    #expect(events.messages == ["A read", "A unmounted", "B started"])
  }

  @Test func hostFactsGiveNoFactsForANonExFATVMXFER() throws {
    let disk = DiskSeams(privateMountPoint: try scratch.make())
    #expect(
      MacOSVMStepRunner.hostFacts(
        physicalStore: "disk0s2", macOSFreeBytes: 9, hardwareModel: .factory,
        readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7", fileSystemType: "msdos") },
        readMountPoint: { _ in disk.mount },
        makePrivateMountPoint: { try disk.makeMountPoint() },
        mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
        unmount: { try disk.unmount($0) },
        removeMountPoint: { disk.removeMountPoint($0) },
        freeBytes: { _ in 7 },
        workDirectory: { try scratch.make() }) == nil)
    #expect(disk.calls.isEmpty)
  }

  @Test func hostFactsSeeATransferAlreadyStagedForThisModel() throws {
    let volume = try scratch.make()
    try Self.stage(at: volume, recordedModel: "factory")
    let facts = try #require(hostFacts(onMounted: volume, free: 1_000, model: .factory))
    #expect(facts.transferAlreadyStaged)
    #expect(!facts.transferHasIncompatibleRestore)
    #expect(facts.transferAvailableBytes == 1_000)
  }

  @Test func hostFactsCallAnotherModelsTransferIncompatibleAndCountItsSpace() throws {
    let volume = try scratch.make()
    try Self.stage(at: volume, recordedModel: "legacy")
    let staged = MacOSVMTransfer.stagedFilesSize(at: volume)
    #expect(staged > 0)
    let facts = try #require(hostFacts(onMounted: volume, free: 1_000, model: .factory))
    #expect(!facts.transferAlreadyStaged)
    #expect(facts.transferHasIncompatibleRestore)
    #expect(facts.transferAvailableBytes == 1_000 + staged)
  }

  @Test func hostFactsReadTheHardwareModelTheyAreGiven() throws {
    let volume = try scratch.make()
    try Self.stage(at: volume, recordedModel: "legacy")
    let facts = try #require(hostFacts(onMounted: volume, free: 1_000, model: .legacy))
    #expect(facts.transferAlreadyStaged)
    #expect(!facts.transferHasIncompatibleRestore)
    #expect(facts.transferAvailableBytes == 1_000)
  }

  @Test func hostFactsAddACutShortArchiveToTheFreeSpace() throws {
    let volume = try scratch.make()
    try Data(count: 300).write(to: volume.appendingPathComponent(MacOSVMTransfer.archiveFileName))
    try Data(count: 20).write(
      to: volume.appendingPathComponent(MacOSVMTransfer.checksumFileName))
    let facts = try #require(hostFacts(onMounted: volume, free: 1_000, model: .factory))
    #expect(!facts.transferAlreadyStaged)
    #expect(!facts.transferHasIncompatibleRestore)
    #expect(facts.transferAvailableBytes == 1_320)
  }

  @Test func hostFactsLeaveTheSpaceUnknownWhenFreeAndReclaimableOverflow() throws {
    let volume = try scratch.make()
    try Data(count: 300).write(to: volume.appendingPathComponent(MacOSVMTransfer.archiveFileName))
    try Data(count: 20).write(
      to: volume.appendingPathComponent(MacOSVMTransfer.checksumFileName))
    let facts = try #require(
      hostFacts(onMounted: volume, free: UInt64.max - 100, model: .factory))
    #expect(facts.transferAvailableBytes == nil)
    let availability = MacOSVMSpace.evaluate(
      host: facts, omarchyBytes: MacOSVMBudget.minimumOmarchyBytes,
      freeAfterOmarchyBytes: 0, macOSFreeAfterInstallBytes: UInt64.max / 2)
    guard case .unavailable(let reason) = availability else {
      Issue.record("Expected the macOS VM to be unavailable, got \(availability)")
      return
    }
    #expect(reason.hasPrefix("Couldn’t read the free space on the VMXFER partition"))
  }

  @Test func hostFactsGiveNoFactsWhenATransferRecordCannotBeRead() throws {
    let volume = try scratch.make()
    try Self.stage(at: volume, recordedModel: "factory")
    let done = volume.appendingPathComponent(MacOSVMTransfer.archiveDoneFileName)
    try FileManager.default.removeItem(at: done)
    try FileManager.default.createDirectory(at: done, withIntermediateDirectories: false)
    #expect(hostFacts(onMounted: volume, free: 1_000, model: .factory) == nil)
  }

  @Test func commandRunnerDrainsALargeStderrWithoutDeadlock() throws {
    let result = try MacOSVMCommand.run(
      "/bin/sh", ["-c", "head -c 1048576 /dev/zero >&2; echo done"], timeout: .seconds(30))
    #expect(result.succeeded)
    #expect(String(decoding: result.output, as: UTF8.self) == "done\n")
    #expect(result.errorOutput.count == 1_048_576)
  }

  @Test func commandRunnerStopsAChildThatOutlivesItsTimeout() throws {
    let result = try MacOSVMCommand.run("/bin/sleep", ["30"], timeout: .seconds(1))
    #expect(result.timedOut)
    #expect(!result.succeeded)
  }

  @Test func commandRunnerStopsAChildThatIgnoresSIGTERM() throws {
    let pidFile = try scratch.make().appendingPathComponent("pid")
    let script = #"trap '' TERM; echo "$$" > "$1"; exec /bin/sleep 45"#
    let start = ContinuousClock.now
    let result = try MacOSVMCommand.run(
      "/bin/sh", ["-c", script, "sh", pidFile.path], timeout: .seconds(1))
    let elapsed = ContinuousClock.now - start
    #expect(result.timedOut)
    #expect(!result.succeeded)
    #expect(elapsed < .seconds(30), "returned after \(elapsed), not long after the 1 s timeout")
    let pid = try Self.pid(in: pidFile)
    #expect(!Self.isAlive(pid), "the timed-out child \(pid) is still running")
  }

  private static let pipeHolder = #"""
    i=0; while [ ! -e "$1" ] && [ "$i" -lt 450 ]; do /bin/sleep 0.1; i=$((i+1)); done
    if [ -n "$2" ]; then echo "$2"; echo "$2-noted" >&2; fi
    """#
  private static let exitingParent = #"""
    /bin/sh -c "$1" holder "$2" "$3" &
    echo "$!" > "$5"; echo started; echo noted >&2; echo "$$" > "$4"; exit 0
    """#

  private func startHolderFixture(late: String, timeout: Duration) throws -> (
    run: PendingCommand, release: URL, parentPID: URL, holderPID: URL
  ) {
    let directory = try scratch.make()
    let release = directory.appendingPathComponent("release")
    let parentPID = directory.appendingPathComponent("parent.pid")
    let holderPID = directory.appendingPathComponent("holder.pid")
    let arguments = [
      "-c", Self.exitingParent, "sh", Self.pipeHolder, release.path, late,
      parentPID.path, holderPID.path,
    ]
    let run = PendingCommand { try MacOSVMCommand.run("/bin/sh", arguments, timeout: timeout) }
    return (run, release, parentPID, holderPID)
  }

  private func releaseHolder(_ release: URL, pidFile: URL) async throws {
    FileManager.default.createFile(atPath: release.path, contents: nil)
    let pid = try #require(await Self.eventualPID(in: pidFile))
    let gone = await eventually(timeout: .seconds(10)) { !Self.isAlive(pid) }
    #expect(gone, "the fixture's holder \(pid) did not end")
  }

  @Test func commandRunnerTimesOutWhenADescendantHoldsThePipesPastTheDeadline() async throws {
    let fixture = try startHolderFixture(late: "", timeout: .seconds(2))
    let start = ContinuousClock.now
    let finished = await eventually(timeout: .seconds(30)) { fixture.run.finished }
    let elapsed = ContinuousClock.now - start
    let holder = try #require(await Self.eventualPID(in: fixture.holderPID))
    let holderAlive = Self.isAlive(holder)
    try await releaseHolder(fixture.release, pidFile: fixture.holderPID)

    #expect(finished, "returned after \(elapsed), waiting on the holder")
    let result = try #require(try fixture.run.result())
    #expect(holderAlive, "the runner stopped the child's descendant \(holder)")
    #expect(result.exited)
    #expect(result.status == 0)
    #expect(result.timedOut)
    #expect(!result.succeeded)
    #expect(String(decoding: result.output, as: UTF8.self) == "started\n")
    #expect(String(decoding: result.errorOutput, as: UTF8.self) == "noted\n")
  }

  @Test func commandRunnerKeepsOutputADescendantFinishesBeforeTheDeadline() async throws {
    let fixture = try startHolderFixture(late: "late", timeout: .seconds(60))
    let parent = try #require(await Self.eventualPID(in: fixture.parentPID))
    let reaped = await eventually(timeout: .seconds(30)) { !Self.isAlive(parent) }
    let returnedEarly = await eventually(timeout: .seconds(2)) { fixture.run.finished }
    FileManager.default.createFile(atPath: fixture.release.path, contents: nil)
    let finished = await eventually(timeout: .seconds(30)) { fixture.run.finished }
    try await releaseHolder(fixture.release, pidFile: fixture.holderPID)

    #expect(reaped, "the child \(parent) was never reaped")
    #expect(!returnedEarly, "run returned while a descendant still held the pipes")
    #expect(finished, "run did not return once the holder let go")
    let result = try #require(try fixture.run.result())
    #expect(result.exited)
    #expect(result.status == 0)
    #expect(!result.timedOut)
    #expect(result.succeeded)
    #expect(String(decoding: result.output, as: UTF8.self) == "started\nlate\n")
    #expect(String(decoding: result.errorOutput, as: UTF8.self) == "noted\nlate-noted\n")
  }

  @Test func commandRunnerStopsDrainingAtASubsecondDeadline() async throws {
    let fixture = try startHolderFixture(late: "", timeout: .milliseconds(300))
    let returned = await eventually(timeout: .milliseconds(750)) { fixture.run.finished }
    FileManager.default.createFile(atPath: fixture.release.path, contents: nil)
    let finished = await eventually(timeout: .seconds(30)) { fixture.run.finished }
    try await releaseHolder(fixture.release, pidFile: fixture.holderPID)

    #expect(returned, "run was still draining 450 ms after its 300 ms deadline")
    #expect(finished)
    let result = try #require(try fixture.run.result())
    #expect(result.exited)
    #expect(result.status == 0)
    #expect(result.timedOut)
    #expect(!result.succeeded)
    #expect(String(decoding: result.output, as: UTF8.self) == "started\n")
    #expect(String(decoding: result.errorOutput, as: UTF8.self) == "noted\n")
  }

  @Test func commandRunnerHonoursASubsecondTimeout() throws {
    var finished = false
    for _ in 1...3 {
      let result = try MacOSVMCommand.run(
        "/bin/sh", ["-c", "/bin/sleep 0.2; echo ok"], timeout: .milliseconds(950))
      if result.succeeded, String(decoding: result.output, as: UTF8.self) == "ok\n" {
        finished = true
        break
      }
    }
    #expect(finished, "a 200 ms child never finished inside a 950 ms timeout")

    let pidFile = try scratch.make().appendingPathComponent("pid")
    let start = ContinuousClock.now
    let result = try MacOSVMCommand.run(
      "/bin/sh", ["-c", #"echo "$$" > "$1"; exec /bin/sleep 45"#, "sh", pidFile.path],
      timeout: .milliseconds(300))
    let elapsed = ContinuousClock.now - start
    #expect(result.timedOut)
    #expect(!result.succeeded)
    #expect(elapsed < .seconds(30), "returned after \(elapsed)")
    if FileManager.default.fileExists(atPath: pidFile.path) {
      let pid = try Self.pid(in: pidFile)
      #expect(!Self.isAlive(pid), "the timed-out child \(pid) is still running")
    }
  }

  @Test func commandRunnerReportsANonzeroExitWithBothStreams() throws {
    let result = try MacOSVMCommand.run(
      "/bin/sh", ["-c", "echo out; echo err >&2; exit 3"], timeout: .seconds(30))
    #expect(result.exited)
    #expect(result.status == 3)
    #expect(!result.timedOut)
    #expect(!result.succeeded)
    #expect(String(decoding: result.output, as: UTF8.self) == "out\n")
    #expect(result.errorText == "err")
  }

  @Test func commandRunnerReportsAChildKilledByASignal() throws {
    let result = try MacOSVMCommand.run(
      "/bin/sh", ["-c", "echo before; kill -USR1 $$; echo after"], timeout: .seconds(30))
    #expect(!result.exited)
    #expect(result.status == SIGUSR1)
    #expect(!result.timedOut)
    #expect(!result.succeeded)
    #expect(String(decoding: result.output, as: UTF8.self) == "before\n")
  }

  @Test func commandRunnerDrainsBothStreamsFilledInTurn() throws {
    let script = """
      i=0
      while [ "$i" -lt 8 ]; do
        head -c 131072 /dev/zero
        head -c 131072 /dev/zero >&2
        i=$((i+1))
      done
      """
    let result = try MacOSVMCommand.run("/bin/sh", ["-c", script], timeout: .seconds(30))
    #expect(result.succeeded)
    #expect(result.output.count == 1_048_576)
    #expect(result.errorOutput.count == 1_048_576)
  }

  @Test func commandRunnerKeepsOnlyTheLimitAndReportsTruncatedStdout() throws {
    let pidFile = try scratch.make().appendingPathComponent("pid")
    let script = #"echo "$$" > "$1"; head -c 20000 /dev/zero; echo err >&2; exit 0"#
    let result = try MacOSVMCommand.run(
      "/bin/sh", ["-c", script, "sh", pidFile.path], timeout: .seconds(30), outputLimit: 4_096)
    #expect(result.outputTruncated)
    #expect(!result.errorOutputTruncated)
    #expect(result.truncated)
    #expect(result.output.count == 4_096)
    #expect(result.errorText == "err")
    #expect(result.exited)
    #expect(result.status == 0)
    #expect(!result.timedOut)
    #expect(!result.succeeded)
    let pid = try Self.pid(in: pidFile)
    #expect(!Self.isAlive(pid), "the child \(pid) was not reaped")
  }

  @Test func commandRunnerReportsTruncatedStderrWithTheRealExitStatus() throws {
    let script = "echo out; head -c 20000 /dev/zero >&2; exit 7"
    let result = try MacOSVMCommand.run(
      "/bin/sh", ["-c", script], timeout: .seconds(30), outputLimit: 4_096)
    #expect(!result.outputTruncated)
    #expect(result.errorOutputTruncated)
    #expect(String(decoding: result.output, as: UTF8.self) == "out\n")
    #expect(result.errorOutput.count == 4_096)
    #expect(result.exited)
    #expect(result.status == 7)
    #expect(!result.timedOut)
    #expect(!result.succeeded)
  }

  @Test func commandRunnerKeepsOutputUpToTheLimitWhole() throws {
    let atLimit = try MacOSVMCommand.run(
      "/bin/sh", ["-c", "head -c 4096 /dev/zero; printf 'e%.0s' 1 2 3 >&2"],
      timeout: .seconds(30), outputLimit: 4_096)
    #expect(atLimit.succeeded)
    #expect(!atLimit.truncated)
    #expect(atLimit.output == Data(count: 4_096))
    #expect(String(decoding: atLimit.errorOutput, as: UTF8.self) == "eee")

    let under = try MacOSVMCommand.run(
      "/bin/sh", ["-c", "printf 'one\\ntwo\\n'; printf 'three\\n' >&2"],
      timeout: .seconds(30), outputLimit: 4_096)
    #expect(under.succeeded)
    #expect(!under.truncated)
    #expect(String(decoding: under.output, as: UTF8.self) == "one\ntwo\n")
    #expect(String(decoding: under.errorOutput, as: UTF8.self) == "three\n")
  }

  @Test func commandRunnerFinishesBothBusyStreamsPastTheLimit() throws {
    let script = "head -c 1048576 /dev/zero & head -c 1048576 /dev/zero >&2 & wait"
    let result = try MacOSVMCommand.run(
      "/bin/sh", ["-c", script], timeout: .seconds(30), outputLimit: 65_536)
    #expect(result.exited)
    #expect(result.status == 0)
    #expect(!result.timedOut)
    #expect(result.outputTruncated)
    #expect(result.errorOutputTruncated)
    #expect(result.output.count == 65_536)
    #expect(result.errorOutput.count == 65_536)
    #expect(!result.succeeded)
  }

  @Test func commandRunnerHonoursTheDeadlineWhileBothStreamsStayBusy() throws {
    let script = """
      i=0
      while [ "$i" -lt 600 ]; do
        head -c 1024 /dev/zero
        head -c 1024 /dev/zero >&2
        /bin/sleep 0.05
        i=$((i+1))
      done
      """
    let start = ContinuousClock.now
    let result = try MacOSVMCommand.run(
      "/bin/sh", ["-c", script], timeout: .seconds(1), outputLimit: 4_096)
    let elapsed = ContinuousClock.now - start
    #expect(result.timedOut)
    #expect(!result.succeeded)
    #expect(elapsed < .seconds(15), "returned after \(elapsed), not soon after the 1 s timeout")
    #expect(result.output.count <= 4_096)
    #expect(result.errorOutput.count <= 4_096)
  }

  @Test func commandRunnerSetupFailsWithAnErrorForABadDescriptor() throws {
    let neverOpen = getdtablesize()
    #expect(throws: MacOSVMCommand.SetupError(step: "fcntl(F_SETFD, FD_CLOEXEC)", code: EBADF)) {
      _ = try MacOSVMCommand.closeOnExecAboveStandardStreams(neverOpen)
    }
    #expect(throws: MacOSVMCommand.SetupError(step: "fcntl(F_DUPFD_CLOEXEC)", code: EBADF)) {
      _ = try MacOSVMCommand.closeOnExecAboveStandardStreams(-1)
    }
  }

  @Test func stepRunnerRefusesPartialCommandOutput() throws {
    func failure(_ result: MacOSVMCommand.Result) -> String? {
      do {
        _ = try MacOSVMStepRunner.output(of: result, "/usr/sbin/diskutil")
        return nil
      } catch {
        return error.localizedDescription
      }
    }
    let partial = Data("partial".utf8)
    let truncated = MacOSVMCommand.Result(
      status: 0, exited: true, timedOut: false, output: partial, errorOutput: Data(),
      outputTruncated: true)
    let truncatedMessage = try #require(failure(truncated))
    #expect(truncatedMessage.contains("cut short"))
    #expect(!truncatedMessage.contains("timed out"))

    let timedOut = MacOSVMCommand.Result(
      status: 0, exited: true, timedOut: true, output: partial, errorOutput: Data())
    let timedOutMessage = try #require(failure(timedOut))
    #expect(timedOutMessage.contains("timed out"))
    #expect(!timedOutMessage.contains("cut short"))

    let complete = MacOSVMCommand.Result(
      status: 0, exited: true, timedOut: false, output: partial, errorOutput: Data())
    #expect(try MacOSVMStepRunner.output(of: complete, "/usr/sbin/diskutil") == partial)
  }

  private static func pid(in file: URL) throws -> pid_t {
    let text = try String(contentsOf: file, encoding: .utf8)
      .trimmingCharacters(in: .whitespacesAndNewlines)
    return try #require(pid_t(text))
  }

  private static func eventualPID(in file: URL) async -> pid_t? {
    _ = await eventually(timeout: .seconds(30)) { (try? pid(in: file)) != nil }
    return try? pid(in: file)
  }

  private static func isAlive(_ pid: pid_t) -> Bool {
    kill(pid, 0) == 0 || errno == EPERM
  }

  private func hostFacts(onMounted volume: URL, free: UInt64, model: MacOSVMHardwareModel)
    -> MacOSVMHostFacts?
  {
    let disk = DiskSeams(initialMount: volume)
    let facts = MacOSVMStepRunner.hostFacts(
      physicalStore: "disk0s2", macOSFreeBytes: 0, hardwareModel: model,
      readPartitionMap: { _ in Self.map(withVMXFER: "disk0s7") },
      readMountPoint: { _ in disk.mount },
      makePrivateMountPoint: { try disk.makeMountPoint() },
      mountReadOnly: { try disk.mountReadOnly($0, at: $1) },
      unmount: { try disk.unmount($0) },
      removeMountPoint: { disk.removeMountPoint($0) },
      freeBytes: { _ in free },
      workDirectory: { try scratch.make() })
    #expect(disk.calls.isEmpty)
    return facts
  }

  private static func stage(at volume: URL, recordedModel: String) throws {
    let files: [(String, Int)] = [
      (MacOSVMTransfer.checksumFileName, 64),
      (MacOSVMTransfer.archiveFileName, 4_096),
      ("AVPBooter.vmapple2.1.bin", 512),
    ]
    for (name, size) in files {
      try Data(count: size).write(to: volume.appendingPathComponent(name))
    }
    for name in [MacOSVMTransfer.hardwareModelFileName, MacOSVMTransfer.archiveDoneFileName] {
      try (recordedModel + "\n").write(
        to: volume.appendingPathComponent(name), atomically: true, encoding: .utf8)
    }
  }

  private static func map(
    withVMXFER identifier: String?, alsoVMXFER second: String? = nil,
    fileSystemType: String? = nil
  ) -> MacOSVMPartitionMap {
    let gb: UInt64 = 1_000_000_000
    var entries = [
      MacOSVMPartitionMap.Entry(
        deviceIdentifier: "disk0s2", offsetBytes: 500_000_000, sizeBytes: 300 * gb,
        volumeName: "Macintosh HD"),
      MacOSVMPartitionMap.Entry(
        deviceIdentifier: "disk0s6", offsetBytes: 300 * gb + 500_000_000, sizeBytes: 150 * gb,
        volumeName: "OMARCHY_ROOT"),
    ]
    var cursor = entries.last!.endBytes
    if let identifier {
      entries.append(
        MacOSVMPartitionMap.Entry(
          deviceIdentifier: identifier, offsetBytes: cursor, sizeBytes: 50 * gb,
          volumeName: MacOSVMTransfer.volumeName, fileSystemType: fileSystemType))
      cursor += 50 * gb
    }
    if let second {
      entries.append(
        MacOSVMPartitionMap.Entry(
          deviceIdentifier: second, offsetBytes: cursor, sizeBytes: 50 * gb,
          volumeName: MacOSVMTransfer.volumeName))
      cursor += 50 * gb
    }
    return MacOSVMPartitionMap(wholeDisk: "disk0", diskBytes: cursor + 80 * gb, entries: entries)
  }

  private static let testUser: uid_t = 4242
}

private func eventually(
  timeout: Duration = .seconds(20), _ condition: @Sendable () -> Bool
) async -> Bool {
  let deadline = ContinuousClock.now + timeout
  while ContinuousClock.now < deadline {
    if condition() { return true }
    try? await Task.sleep(for: .milliseconds(10))
  }
  return condition()
}

private func outcome(
  of task: Task<Void, any Error>, within timeout: Duration
) async -> Result<Void, any Error>? {
  let box = OutcomeBox()
  Task {
    do {
      try await task.value
      box.set(.success(()))
    } catch {
      box.set(.failure(error))
    }
  }
  guard await eventually(timeout: timeout, { box.value != nil }) else {
    task.cancel()
    return nil
  }
  return box.value
}

private final class PendingCommand: @unchecked Sendable {
  private let lock = NSLock()
  private var stored: Result<MacOSVMCommand.Result, any Error>?

  init(_ body: @escaping @Sendable () throws -> MacOSVMCommand.Result) {
    Thread.detachNewThread { [self] in
      let outcome = Result { try body() }
      lock.withLock { stored = outcome }
    }
  }

  var finished: Bool { lock.withLock { stored != nil } }
  func result() throws -> MacOSVMCommand.Result? { try lock.withLock { stored }?.get() }
}

private final class OutcomeBox: @unchecked Sendable {
  private let lock = NSLock()
  private var stored: Result<Void, any Error>?
  var value: Result<Void, any Error>? { lock.withLock { stored } }
  func set(_ result: Result<Void, any Error>) { lock.withLock { stored = result } }
}

private final class ManualClock: @unchecked Sendable {
  private let lock = NSLock()
  private var instant = SuspendingClock.now
  private(set) var slept = Duration.zero
  var now: @Sendable () -> SuspendingClock.Instant { { [self] in lock.withLock { instant } } }
  func advance(by duration: Duration) { lock.withLock { instant += duration } }
  func sleep(for duration: Duration) { lock.withLock { slept += duration } }
}

private final class MessageLog: @unchecked Sendable {
  private let lock = NSLock()
  private var stored = [String]()
  var messages: [String] { lock.withLock { stored } }
  func append(_ message: String) { lock.withLock { stored.append(message) } }
}

private final class PathLog: @unchecked Sendable {
  private let lock = NSLock()
  private var stored = [String]()
  var paths: [String] { lock.withLock { stored } }
  func append(_ path: String) { lock.withLock { stored.append(path) } }
}

private final class ArgumentsLog: @unchecked Sendable {
  private let lock = NSLock()
  private var stored = [[String]]()
  var calls: [[String]] { lock.withLock { stored } }
  func append(_ arguments: [String]) { lock.withLock { stored.append(arguments) } }
}

private final class KeepAwakeLog: @unchecked Sendable {
  private let lock = NSLock()
  private var stored = [String]()
  private var holds = 0
  var events: [String] { lock.withLock { stored } }
  var held: Bool { lock.withLock { holds > 0 } }
  var seam: MacOSVMStepRunner.KeepAwake {
    MacOSVMStepRunner.KeepAwake { [self] in
      lock.withLock {
        stored.append("acquire")
        holds += 1
      }
      return { [self] in
        lock.withLock {
          stored.append("release")
          holds -= 1
        }
      }
    }
  }
}

extension MacOSVMStepRunner.KeepAwake {
  fileprivate static let none = MacOSVMStepRunner.KeepAwake { {} }
}

private final class ScratchDirectories: @unchecked Sendable {
  private let lock = NSLock()
  private var made = [URL]()

  func make() throws -> URL {
    let directory = FileManager.default.temporaryDirectory
      .appendingPathComponent("omarchy-macos-vm-tests-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    lock.withLock { made.append(directory) }
    return directory
  }

  deinit {
    for directory in made {
      try? FileManager.default.removeItem(at: directory)
    }
  }
}

private struct FakeHelper {
  let url: URL

  init(in scratch: ScratchDirectories, _ body: String) throws {
    url = try scratch.make().appendingPathComponent("helper")
    try ("#!/bin/sh\n" + body + "\n").write(to: url, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
  }
}

private final class ProgressLog: @unchecked Sendable {
  private let lock = NSLock()
  private var stored = [MacOSVMProgress]()
  var reports: [MacOSVMProgress] { lock.withLock { stored } }
  func append(_ report: MacOSVMProgress) { lock.withLock { stored.append(report) } }
}

private final class DiskSeams: @unchecked Sendable {
  enum MountLanding {
    case requested
    case nowhere
    case at(URL)
  }

  private let lock = NSLock()
  private var mounted: URL?
  private let privateMountPoint: URL?
  private let mountLands: MountLanding
  private let mountFails: Bool
  private var unmountFailures: Int
  private var recorded = [String]()

  init(
    privateMountPoint: URL? = nil, initialMount: URL? = nil, mountLands: MountLanding = .requested,
    mountFails: Bool = false, unmountFailures: Int = 0
  ) {
    self.privateMountPoint = privateMountPoint
    self.mounted = initialMount
    self.mountLands = mountLands
    self.mountFails = mountFails
    self.unmountFailures = unmountFailures
  }

  var mount: URL? { lock.withLock { mounted } }
  var calls: [String] { lock.withLock { recorded } }

  func vanish() { remount(at: nil) }

  func remount(at point: URL?) { lock.withLock { mounted = point } }

  func makeMountPoint() throws -> URL {
    try lock.withLock {
      recorded.append("make mount point")
      guard let privateMountPoint else {
        throw MacOSVMStepRunner.Failure(message: "no mount point")
      }
      return privateMountPoint
    }
  }

  func mountReadOnly(_ identifier: String, at point: URL) throws {
    try lock.withLock {
      recorded.append("mount readOnly \(identifier) at \(name(point))")
      if mountFails { throw MacOSVMStepRunner.Failure(message: "mount failed") }
      switch mountLands {
      case .requested: mounted = point
      case .nowhere: mounted = nil
      case .at(let other): mounted = other
      }
    }
  }

  func unmount(_ point: URL) throws {
    try lock.withLock {
      recorded.append("unmount \(name(point))")
      if unmountFailures > 0 {
        unmountFailures -= 1
        throw MacOSVMStepRunner.Failure(message: "busy")
      }
      guard mounted == point else { throw MacOSVMStepRunner.Failure(message: "not mounted") }
      mounted = nil
    }
  }

  func removeMountPoint(_ point: URL) {
    lock.withLock { recorded.append("rmdir \(name(point))") }
  }

  private func name(_ point: URL) -> String {
    point == privateMountPoint ? "private" : point.path
  }
}

private final class TransferStepState: @unchecked Sendable {
  private let lock = NSLock()
  private var maps: [MacOSVMPartitionMap]
  private var mount: URL?
  private let mountAfterUserMount: URL?
  private(set) var helperCalls = [String]()
  private(set) var userMountedIdentifiers = [String]()
  private(set) var userUnmountedIdentifiers = [String]()

  init(
    maps: [MacOSVMPartitionMap],
    initialMount: URL?,
    mountAfterUserMount: URL? = nil
  ) {
    self.maps = maps
    self.mount = initialMount
    self.mountAfterUserMount = mountAfterUserMount
  }

  func nextMap() -> MacOSVMPartitionMap {
    lock.withLock {
      if maps.count > 1 {
        return maps.removeFirst()
      }
      return maps[0]
    }
  }

  func recordHelperCall(_ physicalStore: String) {
    lock.withLock { helperCalls.append(physicalStore) }
  }

  func currentMount() -> URL? {
    lock.withLock { mount }
  }

  func unmount() {
    lock.withLock { mount = nil }
  }

  func recordUserUnmount(_ identifier: String) {
    lock.withLock {
      userUnmountedIdentifiers.append(identifier)
      mount = nil
    }
  }

  func recordUserMount(_ identifier: String) {
    lock.withLock {
      userMountedIdentifiers.append(identifier)
      mount = mountAfterUserMount
    }
  }
}
