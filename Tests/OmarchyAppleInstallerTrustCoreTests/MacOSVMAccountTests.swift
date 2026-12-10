#if os(macOS)
  import Darwin
  import Foundation
  import Testing

  @testable import OmarchyAppleInstallerTrustCore

  struct MacOSVMAccountTests {
    @Test func validatesTheUsernameLikeOmvm() {
      for name in ["alex", "a", "dev-01", "user_name", "x_", String(repeating: "a", count: 20)] {
        #expect(MacOSVMAccount.usernameIssue(name) == nil, "\(name)")
      }
      for name in [
        "", "Alex", "1abc", "-abc", "_svc", "a b", "alex.r", "émile",
        String(repeating: "a", count: 21),
      ] {
        #expect(MacOSVMAccount.usernameIssue(name) != nil, "\(name)")
      }
      #expect(
        MacOSVMAccount.usernameIssue("_svc")
          == "Use lowercase letters, digits, - or _, starting with a letter.")
    }

    @Test func rejectsUsernamesMacOSAlreadyUses() {
      for name in ["root", "daemon", "nobody", "admin", "guest", "wheel", "staff"] {
        #expect(
          MacOSVMAccount.usernameIssue(name)
            == "“\(name)” is reserved by macOS. Choose another username.",
          "\(name)")
        #expect(throws: InstallConfError.invalidMacOSVMAccount) {
          try MacOSVMAccount(username: name, password: "omarchy")
        }
      }
      #expect(MacOSVMAccount.usernameIssue("rooted") == nil)
      #expect(MacOSVMAccount.usernameIssue(MacOSVMAccount.defaultUsername) == nil)
    }

    @Test func validatesThePassword() {
      for password in ["omarchy", "a", "pa ss=wo\"rd\\$`!", String(repeating: "x", count: 64)] {
        #expect(MacOSVMAccount.passwordIssue(password) == nil, "\(password)")
      }
      let invalid = [
        "", "it's", "tab\there", "new\nline", "cr\rhere", "nul\u{0}", "pässword",
        String(repeating: "x", count: 65),
      ]
      for password in invalid {
        #expect(MacOSVMAccount.passwordIssue(password) != nil, "\(password)")
      }
      #expect(throws: InstallConfError.invalidMacOSVMAccount) {
        try MacOSVMAccount(username: "alex", password: "it's")
      }
    }

    @Test func defaultsToOmarchy() throws {
      #expect(MacOSVMAccount.defaultUsername == "omarchy")
      #expect(MacOSVMAccount.defaultPassword == "omarchy")
      _ = try MacOSVMAccount(
        username: MacOSVMAccount.defaultUsername, password: MacOSVMAccount.defaultPassword)
    }

    @Test func serializesTheESPFileOmarchyFirstBootReads() throws {
      let account = try MacOSVMAccount(username: "alex", password: "pa ss=word")
      #expect(account.serialized == "macos_vm_user=alex\nmacos_vm_password=pa ss=word\n")
      #expect(try MacOSVMAccount.parse(account.serializedData) == account)
      #expect(MacOSVMAccount.relativePath == "omarchy/macos-vm-credentials")
    }

    @Test func hostileCharactersRoundTripVerbatimOnOneLine() throws {
      let hostile = [
        #"$(reboot)"#, "`id`", "a;b&&c|d", #"x" ,"guest_user":"root"#, #"back\slash\"#,
        "=leading=equals=", "#comment", "macos_vm_user=root", " spaced  out ", "${IFS}*?[]<>{}~!%^",
      ]
      for password in hostile {
        let account = try MacOSVMAccount(username: "alex", password: password)
        #expect(account.serialized == "macos_vm_user=alex\nmacos_vm_password=\(password)\n")
        #expect(account.serialized.split(separator: "\n").count == 2)
        let parsed = try MacOSVMAccount.parse(account.serializedData)
        #expect(parsed.password == password)
        #expect(parsed.username == "alex")
        let conf = try InstallConf(
          encrypt: true, lane: "stable", macOSVM: true, macOSVMAccount: account)
        #expect(try InstallConf.parseTransport(conf.transportData) == conf)
      }
    }

    @Test func rejectsNewlinesAndNonCanonicalCredentialFiles() {
      for password in ["a\nmacos_vm_user=root", "a\rb", "a\r\nb"] {
        #expect(throws: InstallConfError.invalidMacOSVMAccount) {
          try MacOSVMAccount(username: "alex", password: password)
        }
      }
      let documents = [
        "macos_vm_user=alex\nmacos_vm_password=x\nmacos_vm_user=root\n",
        "macos_vm_user=alex\n\nmacos_vm_password=x\n",
        "macos_vm_user=alex\nmacos_vm_password=x",
        "macos_vm_user=alex\r\nmacos_vm_password=x\r\n",
        "macos_vm_password=x\nmacos_vm_user=alex\n",
        "macos_vm_user=root\nmacos_vm_password=x\n",
        "macos_vm_user=alex\nmacos_vm_password=it's\n",
      ]
      for document in documents {
        #expect(throws: InstallConfError.invalidMacOSVMAccount, "\(document)") {
          try MacOSVMAccount.parse(Data(document.utf8))
        }
      }
    }

    @Test func installConfNeverCarriesThePassword() throws {
      let account = try MacOSVMAccount(username: "alex", password: "secret")
      let conf = try InstallConf(encrypt: true, lane: "rc", macOSVM: true, macOSVMAccount: account)
      #expect(conf.serialized == "format=1\nencrypt=1\nlane=rc\nmacos_vm=1\n")
      #expect(!conf.serialized.contains("secret"))
      #expect(try InstallConf.parse(conf.serializedData).macOSVMAccount == nil)
      #expect(throws: InstallConfError.invalidMacOSVMAccount) {
        try InstallConf(encrypt: true, lane: "rc", macOSVM: false, macOSVMAccount: account)
      }
    }

    @Test func theXPCTransportCarriesBothDocuments() throws {
      let account = try MacOSVMAccount(username: "alex", password: "pa=ss")
      let conf = try InstallConf(
        encrypt: false, lane: "edge", macOSVM: true, macOSVMAccount: account)
      #expect(try InstallConf.parseTransport(conf.transportData) == conf)
      let plain = try InstallConf(encrypt: true, lane: "stable")
      #expect(plain.transportData == plain.serializedData)
      #expect(try InstallConf.parseTransport(plain.transportData) == plain)
      let ticked = try InstallConf(encrypt: true, lane: "stable", macOSVM: true)
      #expect(try InstallConf.parseTransport(ticked.transportData) == ticked)
      #expect(throws: InstallConfError.invalidMacOSVMAccount) {
        try InstallConf.parseTransport(Data((plain.serialized + account.serialized).utf8))
      }
      #expect(throws: InstallConfError.invalidMacOSVMAccount) {
        try InstallConf.parseTransport(
          Data((ticked.serialized + "macos_vm_user=Bad\nmacos_vm_password=x\n").utf8))
      }
      let nonCanonicalCases: [(String, InstallConfError)] = [
        (
          ticked.serialized + "macos_vm_user=alex\n\nmacos_vm_password=pa=ss\n",
          .invalidMacOSVMAccount
        ),
        (
          ticked.serialized + "\nmacos_vm_user=alex\nmacos_vm_password=pa=ss\n",
          .invalidDocument
        ),
        (
          ticked.serialized + "macos_vm_user=alex\nmacos_vm_password=pa=ss\n\n",
          .invalidMacOSVMAccount
        ),
        (
          ticked.serialized + "macos_vm_user=alex\nmacos_vm_password=pa=ss",
          .invalidMacOSVMAccount
        ),
      ]
      for (nonCanonical, expected) in nonCanonicalCases {
        #expect(throws: expected) {
          try InstallConf.parseTransport(Data(nonCanonical.utf8))
        }
      }
    }

    @Test func theESPWriterPutsTheAccountBesideInstallConf() throws {
      let esp = FileManager.default.temporaryDirectory
        .appendingPathComponent("esp-account-\(UUID().uuidString)", isDirectory: true)
      let work = esp.appendingPathExtension("work")
      try FileManager.default.createDirectory(at: esp, withIntermediateDirectories: true)
      try FileManager.default.createDirectory(at: work, withIntermediateDirectories: true)
      defer {
        try? FileManager.default.removeItem(at: esp)
        try? FileManager.default.removeItem(at: work)
      }
      let disks = DirectoryESP(root: esp)
      let writer = InstallConfESPMountWriter(disks: disks, workingDirectory: work)
      let account = try MacOSVMAccount(username: "alex", password: "secret pw")
      let conf = try InstallConf(encrypt: true, lane: "rc", macOSVM: true, macOSVMAccount: account)
      try writer.write(conf, storeIdentifier: "disk0", offsetBytes: 50, lengthBytes: 200)

      let installConf = try Data(contentsOf: esp.appendingPathComponent(InstallConf.relativePath))
      #expect(installConf == conf.serializedData)
      let credentials = esp.appendingPathComponent(MacOSVMAccount.relativePath)
      #expect(try Data(contentsOf: credentials) == account.serializedData)

      let plainESP = esp.appendingPathComponent("plain", isDirectory: true)
      try FileManager.default.createDirectory(at: plainESP, withIntermediateDirectories: true)
      try InstallConfESPMountWriter(disks: DirectoryESP(root: plainESP), workingDirectory: work)
        .write(
          try InstallConf(encrypt: true, lane: "rc"), storeIdentifier: "disk0", offsetBytes: 50,
          lengthBytes: 200)
      #expect(
        try Data(contentsOf: plainESP.appendingPathComponent(InstallConf.relativePath))
          == (try InstallConf(encrypt: true, lane: "rc")).serializedData)
      #expect(
        !FileManager.default.fileExists(
          atPath: plainESP.appendingPathComponent(MacOSVMAccount.relativePath).path))

      try writer.write(
        try InstallConf(encrypt: false, lane: "rc", macOSVM: true), storeIdentifier: "disk0",
        offsetBytes: 50, lengthBytes: 200)
      #expect(!FileManager.default.fileExists(atPath: credentials.path))
      #expect(
        try FileManager.default.contentsOfDirectory(
          atPath: esp.appendingPathComponent(InstallConf.directoryName).path)
          == [InstallConf.fileName])
    }

    @Test func aFailedAccountWriteKeepsInstallConfAndLeavesNoCredentials() throws {
      let esp = FileManager.default.temporaryDirectory
        .appendingPathComponent("esp-account-\(UUID().uuidString)", isDirectory: true)
      let work = esp.appendingPathExtension("work")
      try FileManager.default.createDirectory(at: esp, withIntermediateDirectories: true)
      try FileManager.default.createDirectory(at: work, withIntermediateDirectories: true)
      defer {
        try? FileManager.default.removeItem(at: esp)
        try? FileManager.default.removeItem(at: work)
      }
      let stale = try MacOSVMAccount(username: "olduser", password: "old secret")
      let credentials = esp.appendingPathComponent(MacOSVMAccount.relativePath)
      try FileManager.default.createDirectory(
        at: credentials.deletingLastPathComponent(), withIntermediateDirectories: true)
      try stale.serializedData.write(to: credentials)

      let account = try MacOSVMAccount(username: "alex", password: "new secret")
      let conf = try InstallConf(
        encrypt: false, lane: "edge", macOSVM: true, macOSVMAccount: account)
      let writer = InstallConfESPMountWriter(
        disks: DirectoryESP(root: esp), workingDirectory: work,
        contentsOf: { descriptor in
          let data =
            try FileHandle(fileDescriptor: descriptor, closeOnDealloc: false)
            .read(upToCount: 1024) ?? Data()
          return data == account.serializedData ? Data(repeating: 0x20, count: data.count) : data
        })
      #expect(throws: InstallConfESPError.macOSVMAccountNotSaved) {
        try writer.write(conf, storeIdentifier: "disk0", offsetBytes: 50, lengthBytes: 200)
      }
      #expect(
        try Data(contentsOf: esp.appendingPathComponent(InstallConf.relativePath))
          == conf.serializedData)
      #expect(
        try FileManager.default.contentsOfDirectory(
          atPath: esp.appendingPathComponent(InstallConf.directoryName).path)
          == [InstallConf.fileName])
    }

    private func scratchESP() throws -> (esp: URL, work: URL) {
      let esp = FileManager.default.temporaryDirectory
        .appendingPathComponent("esp-account-\(UUID().uuidString)", isDirectory: true)
      let work = esp.appendingPathExtension("work")
      try FileManager.default.createDirectory(at: esp, withIntermediateDirectories: true)
      try FileManager.default.createDirectory(at: work, withIntermediateDirectories: true)
      return (esp, work)
    }

    @Test func anAccountThatCanNeitherBeConfirmedNorRemovedIsReportedAsLeftBehind() throws {
      let (esp, work) = try scratchESP()
      defer {
        try? FileManager.default.removeItem(at: esp)
        try? FileManager.default.removeItem(at: work)
      }
      let account = try MacOSVMAccount(username: "alex", password: "new secret")
      let conf = try InstallConf(
        encrypt: false, lane: "edge", macOSVM: true, macOSVMAccount: account)
      let removals = RemovalCounter()
      let writer = InstallConfESPMountWriter(
        disks: DirectoryESP(root: esp), workingDirectory: work,
        contentsOf: { descriptor in
          let data =
            try FileHandle(fileDescriptor: descriptor, closeOnDealloc: false)
            .read(upToCount: 1024) ?? Data()
          return data == account.serializedData ? Data(repeating: 0x20, count: data.count) : data
        },
        unlinkFile: { _, _ in
          removals.next()
          return EIO
        })
      #expect(throws: InstallConfESPError.macOSVMAccountUnconfirmed) {
        try writer.write(conf, storeIdentifier: "disk0", offsetBytes: 50, lengthBytes: 200)
      }
      #expect(
        try Data(contentsOf: esp.appendingPathComponent(InstallConf.relativePath))
          == conf.serializedData)
      #expect(removals.value == 1)
      #expect(
        InstallConfESPError.macOSVMAccountUnconfirmed.handoff(encrypt: false)
          == .macOSVMAccountUnconfirmed)
      #expect(InstallConfHandoff.macOSVMAccountUnconfirmed.recordedMacOSVM)
    }

    @Test func aStaleCredentialsFileThatWontGoAwayOnlyBlocksAVMRun() throws {
      let (esp, work) = try scratchESP()
      defer {
        try? FileManager.default.removeItem(at: esp)
        try? FileManager.default.removeItem(at: work)
      }
      let credentials = esp.appendingPathComponent(MacOSVMAccount.relativePath)
      try FileManager.default.createDirectory(
        at: credentials.deletingLastPathComponent(), withIntermediateDirectories: true)
      try (try MacOSVMAccount(username: "olduser", password: "old secret")).serializedData
        .write(to: credentials)
      let writer = InstallConfESPMountWriter(
        disks: DirectoryESP(root: esp), workingDirectory: work,
        unlinkFile: { _, _ in EACCES })

      let plain = try InstallConf(encrypt: false, lane: "rc")
      #expect(throws: Never.self) {
        try writer.write(plain, storeIdentifier: "disk0", offsetBytes: 50, lengthBytes: 200)
      }
      #expect(
        try Data(contentsOf: esp.appendingPathComponent(InstallConf.relativePath))
          == plain.serializedData)
      #expect(FileManager.default.fileExists(atPath: credentials.path))

      let ticked = try InstallConf(encrypt: true, lane: "rc", macOSVM: true)
      #expect(throws: InstallConfESPError.writeFailed) {
        try writer.write(ticked, storeIdentifier: "disk0", offsetBytes: 50, lengthBytes: 200)
      }
      #expect(
        try Data(contentsOf: esp.appendingPathComponent(InstallConf.relativePath))
          == plain.serializedData)
    }

    @Test func onlyAConfirmedConfCarriesTheMacOSVMLine() {
      #expect(InstallConfHandoff.recorded.recordedMacOSVM)
      #expect(InstallConfHandoff.macOSVMAccountNotSaved.recordedMacOSVM)
      #expect(!InstallConfHandoff.notRecorded.recordedMacOSVM)
      #expect(!InstallConfHandoff.unconfirmed(encrypt: true).recordedMacOSVM)
      #expect(!InstallConfHandoff.unconfirmed(encrypt: false).recordedMacOSVM)
    }
  }

  private final class RemovalCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0

    var value: Int { lock.withLock { count } }

    func next() {
      lock.withLock { count += 1 }
    }
  }

  private struct DirectoryESP: InstallConfESPDiskOperating {
    let root: URL

    func partitions(on storeIdentifier: String) throws -> [InstallConfESPPartition] {
      [
        .init(
          identifier: "disk0s5", storeIdentifier: "disk0", type: "EFI", name: "EFI - OMARC",
          offsetBytes: 100, lengthBytes: 50)
      ]
    }

    func mount(_ identifier: String, at mountPoint: URL) throws -> Int32 {
      let descriptor = open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
      guard descriptor >= 0 else { throw InstallConfESPError.mountFailed }
      return descriptor
    }

    func unmount(_ identifier: String) throws {}
  }
#endif
