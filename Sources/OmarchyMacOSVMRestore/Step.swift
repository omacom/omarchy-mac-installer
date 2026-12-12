import CryptoKit
import Foundation
import OmarchyMacOSVM
import Virtualization

@MainActor
struct Step {
  let work: URL
  let transfer: URL?
  var hardwareModel: MacOSVMHardwareModel = .default
  var remoteLength: @MainActor (URL) async throws -> UInt64 = Step.headLength
  var runCurl: @MainActor ([String], @escaping () -> Void) async throws -> Int32 = {
    try await Subprocess.run("/usr/bin/curl", $0, poll: $1)
  }
  var availableBytes: @MainActor (URL) -> UInt64 = { Files.available($0) }
  var retryDelay: Duration = .seconds(5)
  var layout: MacOSVMBundleLayout { MacOSVMBundleLayout(workDirectory: work) }
  var workLayout: MacOSVMWorkLayout { MacOSVMWorkLayout(workDirectory: work) }
  var ipswDirectory: URL { workLayout.ipswDirectory }
  var ipsw: URL { workLayout.ipsw }
  var ipswPartial: URL { workLayout.ipswPartial }
  var ipswVerified: URL { workLayout.ipswVerified }

  static let gigabyte: UInt64 = 1_000_000_000

  func restoreIfNeeded(replaceIncompatible: Bool = false) async throws {
    try FileManager.default.createDirectory(at: work, withIntermediateDirectories: true)
    if layout.isComplete(for: hardwareModel) { return }
    if hasIncompatibleRestore {
      guard replaceIncompatible else {
        throw StepError(
          "the cached restore uses a different or unrecorded hardware model; preserve it in another work directory before restoring \(hardwareModel.rawValue)"
        )
      }
      try Files.remove(layout.root)
    }
    if !layout.isRestored(for: hardwareModel) {
      try await downloadIfNeeded()
      try await restore()
    }
    try finishBundle()
  }

  var hasIncompatibleRestore: Bool {
    if layout.isComplete { return true }
    return Files.exists(layout.hardwareModelRecord) && !layout.isRestored(for: hardwareModel)
  }

  func run(keepWork: Bool, replaceIncompatible: Bool) async throws {
    guard let transfer else { throw StepError("no VMXFER directory") }
    if try reuseStagedTransfer(in: transfer, keepWork: keepWork) { return }
    let incompatible = try MacOSVMTransfer.hasIncompatibleStagedFiles(
      at: transfer, hardwareModel: hardwareModel)
    if !replaceIncompatible, incompatible {
      throw StepError(
        "VMXFER contains a restore with a different or unrecorded hardware model; preserve it before creating a new transfer"
      )
    }
    try await restoreIfNeeded(replaceIncompatible: replaceIncompatible)
    try await stage(keepWork: keepWork, replaceIncompatible: replaceIncompatible)
  }

  func reuseStagedTransfer(in transfer: URL, keepWork: Bool) throws -> Bool {
    if MacOSVMTransfer.isStaged(at: transfer, hardwareModel: hardwareModel) {
      let roms = try FileManager.default.contentsOfDirectory(atPath: transfer.path)
        .filter(MacOSVMTransfer.isBootROMFileName)
      let manifest = transfer.appendingPathComponent(MacOSVMTransfer.checksumFileName)
      guard roms.count == 1, let rom = roms.first,
        Files.size(manifest) < 4096,
        try Data(contentsOf: manifest) == Data(transferChecksums(in: transfer, romName: rom).utf8)
      else {
        throw StepError(
          "VMXFER checksum mismatch. Local work was kept. Move the damaged transfer off VMXFER before retrying."
        )
      }
      if !keepWork { try removeWork() }
      Reporter.emit(MacOSVMProgress(stage: .done, detail: "already on VMXFER"))
      return true
    }
    return false
  }

  func removeWork() throws {
    Reporter.emit(MacOSVMProgress(stage: .cleaningUp))
    try Files.remove(layout.root)
    try Files.remove(ipswDirectory)
  }

  func downloadOnly() async throws {
    try FileManager.default.createDirectory(at: work, withIntermediateDirectories: true)
    if layout.isComplete(for: hardwareModel) || layout.isRestored(for: hardwareModel) { return }
    try await downloadIfNeeded()
  }

  static func verifiedMark(size: UInt64) -> String { "\(MacOSVMPin.ipswSHA1) \(size)\n" }

  var hasVerifiedDownload: Bool {
    guard Files.exists(ipsw), let mark = try? String(contentsOf: ipswVerified, encoding: .utf8)
    else { return false }
    return mark == Self.verifiedMark(size: Files.size(ipsw))
  }

  enum PartialPlan: Equatable {
    case resume
    case complete
    case discard
  }

  static func partialPlan(have: UInt64, total: UInt64) -> PartialPlan {
    have < total ? .resume : have == total ? .complete : .discard
  }

  func prepareResume(total: UInt64) throws -> UInt64 {
    try Files.remove(ipswVerified)
    if Files.exists(ipsw) {
      try Files.remove(ipswPartial)
      try FileManager.default.moveItem(at: ipsw, to: ipswPartial)
    }
    if Self.partialPlan(have: Files.size(ipswPartial), total: total) == .discard {
      try Files.remove(ipswPartial)
    }
    return Files.size(ipswPartial)
  }

  func downloadIfNeeded() async throws {
    try FileManager.default.createDirectory(at: ipswDirectory, withIntermediateDirectories: true)
    if hasVerifiedDownload { return }

    let total = try await remoteLength(MacOSVMPin.ipswURL)
    let have = try prepareResume(total: total)
    let needed = (total - min(total, have)) + MacOSVMBudget.guestWorkBytes
    let free = availableBytes(work)
    guard free >= needed else {
      throw StepError(
        "needs \(needed / Self.gigabyte) GB free in macOS for the download and restore; \(free / Self.gigabyte) GB is free"
      )
    }
    if have < total { try await fetch(total: total) }
    guard Files.size(ipswPartial) == total else {
      let size = Files.size(ipswPartial)
      if size > total { try Files.remove(ipswPartial) }
      throw StepError(
        "the macOS restore image is \(size) bytes, expected \(total)\(size > total ? "; it was deleted" : "")"
      )
    }
    let sha1 = try Files.digest(ipswPartial, using: Insecure.SHA1.self) { done in
      Reporter.emit(MacOSVMProgress(stage: .verifying, fraction: Double(done) / Double(total)))
    }
    guard sha1 == MacOSVMPin.ipswSHA1 else {
      try Files.remove(ipswPartial)
      throw StepError(
        "the macOS restore image has SHA-1 \(sha1), expected \(MacOSVMPin.ipswSHA1); it was deleted"
      )
    }
    try FileManager.default.moveItem(at: ipswPartial, to: ipsw)
    try Files.write(Data(Self.verifiedMark(size: total).utf8), to: ipswVerified)
  }

  static let downloadAttempts = 8

  func fetch(total: UInt64) async throws {
    let headers = ipswDirectory.appendingPathComponent(MacOSVMPin.ipswFileName + ".headers")
    defer { try? Files.remove(headers) }
    var failures = 0
    while true {
      try Files.remove(headers)
      let before = Files.size(ipswPartial)
      let status = try await runCurl(
        Self.downloadArguments(partial: ipswPartial, headers: headers, url: MacOSVMPin.ipswURL)
      ) {
        let now = Files.size(ipswPartial)
        Reporter.emit(
          MacOSVMProgress(
            stage: .downloading, fraction: Double(now) / Double(max(total, 1)),
            detail: "\(now / Self.gigabyte) of \(total / Self.gigabyte) GB"))
      }
      if status == 0 { return }
      let http = Self.lastHTTPStatus(
        in: (try? String(contentsOf: headers, encoding: .utf8)) ?? "")
      failures = Files.size(ipswPartial) > before ? 1 : failures + 1
      guard Self.isRetryable(curlStatus: status, httpStatus: http),
        failures < Self.downloadAttempts, !Reporter.stopRequested
      else {
        throw StepError(
          "downloading the macOS restore image failed (curl \(status)\(http.map { ", HTTP \($0)" } ?? ""))"
        )
      }
      try await Task.sleep(for: retryDelay)
    }
  }

  static func downloadArguments(partial: URL, headers: URL, url: URL) -> [String] {
    [
      "--fail", "--location", "--silent", "--show-error", "--connect-timeout", "30",
      "--speed-limit", "1024", "--speed-time", "120", "--dump-header", headers.path,
      "--continue-at", "-", "--output", partial.path, url.absoluteString,
    ]
  }

  static func lastHTTPStatus(in headers: String) -> Int? {
    headers.split(whereSeparator: \.isNewline).last { $0.hasPrefix("HTTP/") }.flatMap {
      let fields = $0.split(separator: " ")
      return fields.count > 1 ? Int(fields[1]) : nil
    }
  }

  static func isRetryable(curlStatus: Int32, httpStatus: Int?) -> Bool {
    switch curlStatus {
    case 22:
      guard let httpStatus else { return false }
      return httpStatus == 408 || httpStatus == 429 || (500..<600).contains(httpStatus)
    case 5, 6, 7, 16, 18, 28, 35, 52, 55, 56, 92:
      return true
    default:
      return false
    }
  }

  static func headLength(_ url: URL) async throws -> UInt64 {
    var request = URLRequest(url: url)
    request.httpMethod = "HEAD"
    let (_, response) = try await URLSession.shared.data(for: request)
    guard let http = response as? HTTPURLResponse, http.statusCode == 200,
      http.expectedContentLength > 0
    else {
      throw StepError("Apple's server did not report the restore image's size")
    }
    return UInt64(http.expectedContentLength)
  }

  func restore() async throws {
    try Files.remove(layout.root)
    let needed = MacOSVMBudget.guestWorkBytes
    let free = Files.available(work)
    guard free >= needed else {
      throw StepError(
        "needs \(needed / Self.gigabyte) GB free in macOS for the restore; \(free / Self.gigabyte) GB is free"
      )
    }
    try FileManager.default.createDirectory(at: layout.guest, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: layout.extras, withIntermediateDirectories: true)

    Reporter.emit(
      MacOSVMProgress(stage: .restoring, fraction: 0, detail: "loading the restore image"))
    let image = try await VZMacOSRestoreImage.image(from: ipsw)
    guard let requirements = image.mostFeaturefulSupportedConfiguration else {
      throw StepError("this Mac cannot run macOS \(image.buildVersion) as a VM")
    }
    let hardwareModel: VZMacHardwareModel
    switch self.hardwareModel {
    case .legacy:
      guard let model = Data(base64Encoded: MacOSVMPin.hardwareModelBase64),
        let legacy = VZMacHardwareModel(dataRepresentation: model), legacy.isSupported
      else {
        throw StepError("this Mac does not support the pinned VM hardware model")
      }
      hardwareModel = legacy
    case .factory:
      guard requirements.hardwareModel.isSupported else {
        throw StepError("this Mac does not support the restore image's hardware model")
      }
      hardwareModel = requirements.hardwareModel
    }
    guard self.hardwareModel.acceptsDescriptor(hardwareModel.dataRepresentation) else {
      throw StepError("the restore image does not provide the requested hardware model version")
    }
    let (cpus, memory) = MacOSVMPin.restoreResources(
      hostCPUCount: ProcessInfo.processInfo.activeProcessorCount,
      hostMemoryBytes: ProcessInfo.processInfo.physicalMemory,
      minimumCPUCount: requirements.minimumSupportedCPUCount,
      minimumMemoryBytes: requirements.minimumSupportedMemorySize,
      maximumCPUCount: VZVirtualMachineConfiguration.maximumAllowedCPUCount,
      maximumMemoryBytes: VZVirtualMachineConfiguration.maximumAllowedMemorySize)
    let hostCPUs = ProcessInfo.processInfo.activeProcessorCount
    guard cpus <= VZVirtualMachineConfiguration.maximumAllowedCPUCount, cpus <= hostCPUs else {
      throw StepError(
        "macOS \(image.buildVersion) needs \(cpus) CPU cores for its VM; this Mac allows \(min(hostCPUs, VZVirtualMachineConfiguration.maximumAllowedCPUCount))"
      )
    }
    guard memory <= VZVirtualMachineConfiguration.maximumAllowedMemorySize else {
      throw StepError(
        "macOS \(image.buildVersion) needs \(memory / Self.gigabyte) GB of memory for its VM; Virtualization allows \(VZVirtualMachineConfiguration.maximumAllowedMemorySize / Self.gigabyte) GB on this Mac"
      )
    }

    guard FileManager.default.createFile(atPath: layout.disk.path, contents: nil) else {
      throw StepError("cannot create \(layout.disk.path)")
    }
    let disk = try FileHandle(forWritingTo: layout.disk)
    try disk.truncate(atOffset: MacOSVMPin.diskBytes)
    try disk.close()

    let platform = VZMacPlatformConfiguration()
    platform.hardwareModel = hardwareModel
    platform.auxiliaryStorage = try VZMacAuxiliaryStorage(
      creatingStorageAt: layout.auxiliary, hardwareModel: hardwareModel, options: [.allowOverwrite])
    let machine = VZMacMachineIdentifier()
    platform.machineIdentifier = machine

    let configuration = VZVirtualMachineConfiguration()
    configuration.platform = platform
    configuration.bootLoader = VZMacOSBootLoader()
    configuration.cpuCount = cpus
    configuration.memorySize = memory
    let graphics = VZMacGraphicsDeviceConfiguration()
    graphics.displays = [
      VZMacGraphicsDisplayConfiguration(
        widthInPixels: MacOSVMPin.display.width, heightInPixels: MacOSVMPin.display.height,
        pixelsPerInch: MacOSVMPin.display.pixelsPerInch)
    ]
    configuration.graphicsDevices = [graphics]
    configuration.storageDevices = [
      VZVirtioBlockDeviceConfiguration(
        attachment: try VZDiskImageStorageDeviceAttachment(url: layout.disk, readOnly: false))
    ]
    let network = VZVirtioNetworkDeviceConfiguration()
    network.attachment = VZNATNetworkDeviceAttachment()
    if let address = VZMACAddress(string: MacOSVMPin.guestMACAddress) {
      network.macAddress = address
    }
    configuration.networkDevices = [network]
    configuration.keyboards = [VZUSBKeyboardConfiguration()]
    configuration.pointingDevices = [VZUSBScreenCoordinatePointingDeviceConfiguration()]
    configuration.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    try configuration.validate()

    let machineData = machine.dataRepresentation
    let virtualMachine = VZVirtualMachine(configuration: configuration)
    let installer = VZMacOSInstaller(virtualMachine: virtualMachine, restoringFromImageAt: ipsw)
    let observation = installer.progress.observe(\.fractionCompleted, options: [.new]) {
      progress, _ in
      let fraction = progress.fractionCompleted
      DispatchQueue.main.async {
        Reporter.emit(MacOSVMProgress(stage: .restoring, fraction: fraction))
      }
    }
    defer { observation.invalidate() }
    try await installer.install()

    let document = try MacOSVMBundleDocuments.configuration(
      hardwareModel: hardwareModel.dataRepresentation, machineIdentifier: machineData,
      cpuCount: cpus, memoryBytes: memory, disk: layout.disk, auxiliary: layout.auxiliary)
    try Files.write(document, to: layout.configuration)
    if self.hardwareModel == .factory {
      guard let ecid = MacOSVMSerial.ecid(machineIdentifier: machineData) else {
        throw StepError("the new machine identifier has no ECID")
      }
      try Files.write(Data((MacOSVMSerial.derive(ecid: ecid) + "\n").utf8), to: layout.serial)
    }
    try Files.write(Data((self.hardwareModel.rawValue + "\n").utf8), to: layout.hardwareModelRecord)
  }

  func finishBundle() throws {
    Reporter.emit(MacOSVMProgress(stage: .finishing, fraction: 0))
    let aux = try Data(contentsOf: layout.auxiliary)
    do {
      try Files.write(MacOSVMBundleLayout.auxiliaryFlash(aux), to: layout.trimmedAuxiliary)
    } catch let error as MacOSVMBundleError {
      throw StepError("the restored auxiliary storage: \(error)")
    }

    let rom = try Data(contentsOf: URL(fileURLWithPath: MacOSVMPin.bootROMPath))
    let romName = MacOSVMBundleLayout.bootROMFileName(
      version: MacOSVMBundleDocuments.bootROMVersion(rom))
    for name in try FileManager.default.contentsOfDirectory(atPath: layout.extras.path)
    where MacOSVMTransfer.isBootROMFileName(name) && name != romName {
      try Files.remove(layout.extras.appendingPathComponent(name))
    }
    try Files.write(rom, to: layout.extras.appendingPathComponent(romName))
    try Files.write(
      Data(try Subprocess.output("/usr/bin/sw_vers", []).utf8),
      to: layout.extras.appendingPathComponent("host-sw_vers.txt"))
    try Files.write(
      Data("\(MacOSVMPin.restorerName) \(MacOSVMPin.restorerVersion)\n".utf8),
      to: layout.extras.appendingPathComponent("restorer.txt"))
    try Files.write(
      Data(MacOSVMBundleDocuments.readme(date: Date(), hardwareModel: hardwareModel).utf8),
      to: layout.readme)

    var manifest = ""
    var files = [String]()
    for directory in ["guest", "extras"] {
      let names = try FileManager.default.contentsOfDirectory(
        atPath: layout.root.appendingPathComponent(directory).path
      ).filter { !$0.hasPrefix(".") }.sorted()
      files += names.map { "\(directory)/\($0)" }
    }
    let total = files.reduce(UInt64(0)) { $0 + Files.size(layout.root.appendingPathComponent($1)) }
    var done: UInt64 = 0
    for file in files {
      let url = layout.root.appendingPathComponent(file)
      let base = done
      let digest = try Files.digest(url, using: SHA256.self) { read in
        Reporter.emit(
          MacOSVMProgress(stage: .finishing, fraction: Double(base + read) / Double(max(total, 1))))
      }
      done += Files.size(url)
      manifest += MacOSVMBundleDocuments.checksumLine(sha256: digest, path: file)
    }
    try Files.write(Data(manifest.utf8), to: layout.manifest)
  }

  static func bootROMFileName(among names: [String]) -> String? {
    names.filter(MacOSVMTransfer.isBootROMFileName).max {
      $0.compare($1, options: .numeric) == .orderedAscending
    }
  }

  func stage(keepWork: Bool, replaceIncompatible: Bool = false) async throws {
    guard let transfer else { throw StepError("no VMXFER directory") }
    guard layout.isComplete(for: hardwareModel) else {
      throw StepError("no completed restore matching the requested hardware model in \(work.path)")
    }
    let archive = transfer.appendingPathComponent(MacOSVMTransfer.archiveFileName)
    let archiveDone = transfer.appendingPathComponent(MacOSVMTransfer.archiveDoneFileName)
    if try MacOSVMTransfer.hasIncompatibleStagedFiles(at: transfer, hardwareModel: hardwareModel) {
      guard replaceIncompatible else {
        throw StepError(
          "VMXFER has an archive with a different or unrecorded hardware model; preserve it before staging this restore"
        )
      }
      try MacOSVMTransfer.removeStagedFiles(at: transfer)
    }
    let checksum = transfer.appendingPathComponent(MacOSVMTransfer.checksumFileName)
    // Explicit restaging replaces the ROM and model file, but may reuse the packed archive.
    if Files.exists(checksum), Files.exists(archiveDone), Files.exists(archive) {
      let digest = try Files.digest(archive, using: SHA256.self) { read in
        Reporter.emit(
          MacOSVMProgress(
            stage: .checksumming,
            fraction: Double(read) / Double(max(Files.size(archive), 1))))
      }
      let line = MacOSVMBundleDocuments.checksumLine(
        sha256: digest, path: MacOSVMTransfer.archiveFileName)
      guard Files.size(checksum) < 4096, try Data(contentsOf: checksum).starts(with: line.utf8)
      else { throw StepError("VMXFER archive checksum mismatch. Local work was kept.") }
    }
    try Self.removeCommitMarker(checksum)

    if Files.exists(archiveDone), !Files.exists(archive) {
      try MacOSVMTransfer.removeFile(at: archiveDone)
    }
    if !Files.exists(archiveDone) {
      try MacOSVMTransfer.removeFile(at: archive)
      let used = try FileManager.default.subpathsOfDirectory(atPath: layout.root.path).reduce(
        UInt64(0)
      ) { $0 + Files.allocated(layout.root.appendingPathComponent($1)) }
      let free = Files.available(transfer)
      guard free >= used + Self.gigabyte else {
        throw StepError(
          "VMXFER has \(free / Self.gigabyte) GB free; the VM needs up to \(used / Self.gigabyte + 1) GB"
        )
      }
      let expected = max(UInt64(Double(used) * 0.6), 1)
      let status = try await Subprocess.run(
        "/usr/bin/tar",
        [
          "--no-mac-metadata", "--no-xattrs", "--format", "pax", "-czf", archive.path, "-C",
          work.path, MacOSVMPin.bundleName,
        ], environment: ["COPYFILE_DISABLE": "1"]
      ) {
        let now = Files.size(archive)
        Reporter.emit(
          MacOSVMProgress(
            stage: .packing, fraction: min(0.99, Double(now) / Double(expected)),
            detail: "\(now / Self.gigabyte) GB written"))
      }
      guard status == 0 else {
        throw StepError("packing the VM onto VMXFER failed (tar \(status))")
      }
      try Files.write(Data((hardwareModel.rawValue + "\n").utf8), to: archiveDone)
    }

    guard
      let romName = Self.bootROMFileName(
        among: try FileManager.default.contentsOfDirectory(atPath: layout.extras.path))
    else { throw StepError("the bundle has no boot ROM") }
    for name in try FileManager.default.contentsOfDirectory(atPath: transfer.path)
    where MacOSVMTransfer.isBootROMFileName(name) && name != romName {
      try MacOSVMTransfer.removeFile(at: transfer.appendingPathComponent(name))
    }
    try Files.write(
      try Data(contentsOf: layout.extras.appendingPathComponent(romName)),
      to: transfer.appendingPathComponent(romName))
    try Files.write(
      try Data(contentsOf: layout.extras.appendingPathComponent("host-sw_vers.txt")),
      to: transfer.appendingPathComponent(MacOSVMTransfer.hostVersionFileName))
    try Files.write(
      Data(try Subprocess.output("/usr/sbin/sysctl", ["-n", "hw.model"]).utf8),
      to: transfer.appendingPathComponent(MacOSVMTransfer.hostModelFileName))
    try Files.write(
      Data((hardwareModel.rawValue + "\n").utf8),
      to: transfer.appendingPathComponent(MacOSVMTransfer.hardwareModelFileName))

    let checksums = try transferChecksums(in: transfer, romName: romName)
    try Files.write(Data(checksums.utf8), to: checksum)

    if !keepWork { try removeWork() }
  }

  func transferChecksums(in transfer: URL, romName: String) throws -> String {
    var checksums = ""
    let names = MacOSVMTransfer.checksummedFileNames(bootROMFileName: romName)
    let total = names.reduce(UInt64(0)) { $0 + Files.size(transfer.appendingPathComponent($1)) }
    var done: UInt64 = 0
    for name in names {
      let url = transfer.appendingPathComponent(name)
      let base = done
      let digest = try Files.digest(url, using: SHA256.self) { read in
        Reporter.emit(
          MacOSVMProgress(
            stage: .checksumming, fraction: Double(base + read) / Double(max(total, 1))))
      }
      done += Files.size(url)
      checksums += MacOSVMBundleDocuments.checksumLine(sha256: digest, path: name)
    }
    return checksums
  }

  static func removeCommitMarker(_ url: URL) throws {
    try MacOSVMTransfer.removeFile(at: url)
  }
}
