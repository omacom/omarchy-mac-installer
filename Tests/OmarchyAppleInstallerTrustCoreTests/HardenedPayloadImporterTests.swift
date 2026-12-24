#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class HardenedPayloadImporterTests: XCTestCase {
    func testAPFSCloneImportUsesNoFollowNoOwnerCopyAndReturnsVerifiedDistinctObject() throws {
      let fixture = try makeFixture(payload: Data("apfs-clone-verified-payload".utf8))
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      final class CloneFlagCapture: @unchecked Sendable {
        private let lock = NSLock()
        private var recordedFlags: UInt32?
        private var recordedTempName: String?

        func record(flags: UInt32, name: String) {
          lock.withLock {
            recordedFlags = flags
            recordedTempName = name
          }
        }

        var flags: UInt32? { lock.withLock { recordedFlags } }
        var tempName: String? { lock.withLock { recordedTempName } }
      }

      let capture = CloneFlagCapture()
      let importer = HardenedPayloadImporter(
        cloneFile: { srcFD, destDirFD, name, flags in
          capture.record(flags: flags, name: name)
          return HardenedPayloadImporter.defaultCloneFile(
            srcFD: srcFD,
            destDirFD: destDirFD,
            name: name,
            flags: flags
          )
        }
      )

      let srcFD = Darwin.open(fixture.sourceFile.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
      XCTAssertGreaterThanOrEqual(srcFD, 0)
      defer { Darwin.close(srcFD) }

      var srcStat = stat()
      XCTAssertEqual(fstat(srcFD, &srcStat), 0)

      let imported = try importer.importArtifact(
        from: srcFD,
        into: fixture.destinationDir,
        fileName: "payload.zip",
        role: "payload",
        expectedSizeBytes: UInt64(fixture.payload.count),
        expectedDigest: fixture.digest
      )
      defer { try? imported.verifiedFileHandle.close() }

      XCTAssertEqual(imported.strategy, .apfsClone)
      XCTAssertEqual(capture.flags, UInt32(CLONE_NOFOLLOW | CLONE_NOOWNERCOPY))
      let tempName = try XCTUnwrap(capture.tempName)
      XCTAssertTrue(tempName.hasPrefix(".import-"))
      XCTAssertFalse(tempName.contains("/"))

      // Distinct private inode, owner-only 0400, single link, readable directly via handle.
      XCTAssertFalse(imported.deviceID == srcStat.st_dev && imported.inode == srcStat.st_ino)
      var verifiedStat = stat()
      XCTAssertEqual(fstat(imported.verifiedFileHandle.fileDescriptor, &verifiedStat), 0)
      XCTAssertEqual(verifiedStat.st_dev, imported.deviceID)
      XCTAssertEqual(verifiedStat.st_ino, imported.inode)
      XCTAssertEqual(verifiedStat.st_mode & S_IFMT, S_IFREG)
      XCTAssertEqual(verifiedStat.st_mode & 0o777, 0o400)
      XCTAssertEqual(verifiedStat.st_nlink, 1)
      XCTAssertEqual(verifiedStat.st_uid, geteuid())

      // Modifying or deleting the source file after clone cannot affect the private clone.
      try FileManager.default.removeItem(at: fixture.sourceFile)
      let readFromVerifiedHandle = try XCTUnwrap(imported.verifiedFileHandle.readToEnd())
      XCTAssertEqual(readFromVerifiedHandle, fixture.payload)
    }

    func testHardlinkedSourceIsRejected() throws {
      let fixture = try makeFixture(payload: Data("hardlink-payload".utf8))
      defer { try? FileManager.default.removeItem(at: fixture.root) }
      let hardlink = fixture.sourceDir.appendingPathComponent("hardlink-alias")
      XCTAssertEqual(Darwin.link(fixture.sourceFile.path, hardlink.path), 0)

      let srcFD = Darwin.open(fixture.sourceFile.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
      XCTAssertGreaterThanOrEqual(srcFD, 0)
      defer { Darwin.close(srcFD) }

      XCTAssertThrowsError(
        try HardenedPayloadImporter().importArtifact(
          from: srcFD,
          into: fixture.destinationDir,
          fileName: "payload.zip",
          role: "payload",
          expectedSizeBytes: UInt64(fixture.payload.count),
          expectedDigest: fixture.digest
        )
      ) { error in
        XCTAssertEqual(error as? HardenedPayloadImportError, .hardlinkedSource("payload"))
      }
      XCTAssertTrue(try entries(in: fixture.destinationDir).isEmpty)
    }

    func testNonRegularSourceFDsAreRejected() throws {
      let fixture = try makeFixture(payload: Data("non-regular".utf8))
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      // Directory FD
      let dirFD = Darwin.open(fixture.sourceDir.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
      XCTAssertGreaterThanOrEqual(dirFD, 0)
      defer { Darwin.close(dirFD) }
      XCTAssertThrowsError(
        try HardenedPayloadImporter().importArtifact(
          from: dirFD,
          into: fixture.destinationDir,
          fileName: "payload.zip",
          role: "payload",
          expectedSizeBytes: UInt64(fixture.payload.count),
          expectedDigest: fixture.digest
        )
      ) { error in
        XCTAssertEqual(error as? HardenedPayloadImportError, .nonRegularSource("payload"))
      }

      // FIFO FD (opened O_NONBLOCK so test never blocks)
      let fifo = fixture.sourceDir.appendingPathComponent("named-pipe")
      XCTAssertEqual(mkfifo(fifo.path, 0o600), 0)
      let fifoFD = Darwin.open(fifo.path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW)
      XCTAssertGreaterThanOrEqual(fifoFD, 0)
      defer { Darwin.close(fifoFD) }
      XCTAssertThrowsError(
        try HardenedPayloadImporter().importArtifact(
          from: fifoFD,
          into: fixture.destinationDir,
          fileName: "payload.zip",
          role: "payload",
          expectedSizeBytes: UInt64(fixture.payload.count),
          expectedDigest: fixture.digest
        )
      ) { error in
        XCTAssertEqual(error as? HardenedPayloadImportError, .nonRegularSource("payload"))
      }

      // Pipe FD
      var pipeFDs: [Int32] = [-1, -1]
      XCTAssertEqual(pipe(&pipeFDs), 0)
      defer {
        Darwin.close(pipeFDs[0])
        Darwin.close(pipeFDs[1])
      }
      XCTAssertThrowsError(
        try HardenedPayloadImporter().importArtifact(
          from: pipeFDs[0],
          into: fixture.destinationDir,
          fileName: "payload.zip",
          role: "payload",
          expectedSizeBytes: UInt64(fixture.payload.count),
          expectedDigest: fixture.digest
        )
      ) { error in
        XCTAssertEqual(error as? HardenedPayloadImportError, .nonRegularSource("payload"))
      }

      XCTAssertTrue(try entries(in: fixture.destinationDir).isEmpty)
    }

    func testStripsXattrsResourceForkQuarantineBSDFlagsAndExtendedACLsOnClone() throws {
      let fixture = try makeFixture(payload: Data("payload-with-hostile-metadata".utf8))
      defer {
        _ = chflags(fixture.sourceFile.path, 0)
        try? FileManager.default.removeItem(at: fixture.root)
      }

      // Attach xattrs (quarantine, ResourceFork, custom) and BSD flags (UF_HIDDEN | UF_IMMUTABLE)
      let rwFD = Darwin.open(fixture.sourceFile.path, O_RDWR | O_CLOEXEC | O_NOFOLLOW)
      XCTAssertGreaterThanOrEqual(rwFD, 0)
      let quarantine = "0081;00000000;Safari;"
      XCTAssertEqual(
        fsetxattr(rwFD, "com.apple.quarantine", quarantine, quarantine.utf8.count, 0, 0), 0)
      let rsrc = "resource-fork-bytes"
      XCTAssertEqual(
        fsetxattr(rwFD, "com.apple.ResourceFork", rsrc, rsrc.utf8.count, 0, 0), 0)
      let custom = "untrusted"
      XCTAssertEqual(
        fsetxattr(rwFD, "user.omarchy.untrusted", custom, custom.utf8.count, 0, 0), 0)
      XCTAssertEqual(fchflags(rwFD, UInt32(UF_HIDDEN | UF_IMMUTABLE)), 0)
      Darwin.close(rwFD)

      // Also inject an extended ACL onto the clone right before hardening so we
      // prove ACL stripping works even if CLONE_NOOWNERCOPY already dropped source ACLs.
      final class ACLObservation: @unchecked Sendable {
        private let lock = NSLock()
        private var countBefore = 0
        func set(_ value: Int) { lock.withLock { countBefore = value } }
        var value: Int { lock.withLock { countBefore } }
      }
      let aclObservation = ACLObservation()
      let importer = HardenedPayloadImporter(
        beforeHardeningHook: { cloneFD, _ in
          // Temporarily clear uchg so we can attach an extended ACL to verify removal.
          _ = fchflags(cloneFD, 0)
          if let acl = acl_init(1) {
            defer { acl_free(UnsafeMutableRawPointer(acl)) }
            var entry: acl_entry_t?
            var mutableACL: acl_t? = acl
            if acl_create_entry(&mutableACL, &entry) == 0, let entry {
              var permset: acl_permset_t?
              if acl_get_permset(entry, &permset) == 0, let permset {
                _ = acl_add_perm(permset, ACL_READ_DATA)
                _ = acl_set_tag_type(entry, ACL_EXTENDED_ALLOW)
                // Well-known macOS "everyone" group UUID.
                let everyoneUUID: [UInt8] = [
                  0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD,
                  0xEF, 0xAB, 0xCD, 0xEF, 0x00, 0x00, 0x00, 0x0C,
                ]
                _ = everyoneUUID.withUnsafeBytes { raw in
                  acl_set_qualifier(entry, raw.baseAddress)
                }
                if let validACL = mutableACL {
                  _ = acl_set_fd_np(cloneFD, validACL, ACL_TYPE_EXTENDED)
                }
              }
            }
          }
          if let observed = acl_get_fd_np(cloneFD, ACL_TYPE_EXTENDED) {
            defer { acl_free(UnsafeMutableRawPointer(observed)) }
            var entry: acl_entry_t?
            var count = 0
            var tag = ACL_FIRST_ENTRY.rawValue
            while acl_get_entry(observed, tag, &entry) == 0 {
              count += 1
              tag = ACL_NEXT_ENTRY.rawValue
            }
            aclObservation.set(count)
          }
          // Re-apply UF_HIDDEN | UF_IMMUTABLE to verify flag clearing runs before ACL/xattr strip.
          _ = fchflags(cloneFD, UInt32(UF_HIDDEN | UF_IMMUTABLE))
        }
      )

      let srcFD = Darwin.open(fixture.sourceFile.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
      XCTAssertGreaterThanOrEqual(srcFD, 0)
      defer { Darwin.close(srcFD) }

      let imported = try importer.importArtifact(
        from: srcFD,
        into: fixture.destinationDir,
        fileName: "clean-payload.zip",
        role: "payload",
        expectedSizeBytes: UInt64(fixture.payload.count),
        expectedDigest: fixture.digest
      )
      defer { try? imported.verifiedFileHandle.close() }

      XCTAssertEqual(aclObservation.value, 1)

      let destFD = imported.verifiedFileHandle.fileDescriptor
      var destStat = stat()
      XCTAssertEqual(fstat(destFD, &destStat), 0)
      XCTAssertEqual(destStat.st_flags & ~UInt32(UF_COMPRESSED), 0)
      XCTAssertEqual(destStat.st_mode & 0o777, 0o400)

      // Confirm quarantine, ResourceFork, and custom xattr are all stripped.
      XCTAssertEqual(fgetxattr(destFD, "com.apple.quarantine", nil, 0, 0, 0), -1)
      XCTAssertEqual(fgetxattr(destFD, "com.apple.ResourceFork", nil, 0, 0, 0), -1)
      XCTAssertEqual(fgetxattr(destFD, "user.omarchy.untrusted", nil, 0, 0, 0), -1)

      // Confirm zero extended ACL entries remain.
      if let acl = acl_get_fd_np(destFD, ACL_TYPE_EXTENDED) {
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        var entry: acl_entry_t?
        XCTAssertNotEqual(acl_get_entry(acl, ACL_FIRST_ENTRY.rawValue, &entry), 0)
      }
    }

    func testEXDEVAndENOTSUPFallBackToBounded1MiBStreamingCopy() throws {
      // Multi-chunk (> 2 MiB) non-repeating payload to verify chunking & SHA-256 parity.
      let payloadSize = 2 * 1_048_576 + 311
      var payload = Data(count: payloadSize)
      payload.withUnsafeMutableBytes { raw in
        guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
        for index in 0..<payloadSize {
          base[index] = UInt8(truncatingIfNeeded: (index &* 31) ^ (index >> 8) ^ (index >> 16))
        }
      }

      for injectedErrno in [EXDEV, ENOTSUP] {
        let fixture = try makeFixture(payload: payload)
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        final class ChunkTracker: @unchecked Sendable {
          private let lock = NSLock()
          private var limits = [Int]()
          func record(_ limit: Int) { lock.withLock { limits.append(limit) } }
          var recorded: [Int] { lock.withLock { limits } }
        }
        let tracker = ChunkTracker()
        let importer = HardenedPayloadImporter(
          cloneFile: { _, _, _, _ in injectedErrno },
          readChunk: { _, handle, limit in
            tracker.record(limit)
            return try handle.read(upToCount: limit)
          }
        )

        let srcFD = Darwin.open(fixture.sourceFile.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
        XCTAssertGreaterThanOrEqual(srcFD, 0)
        defer { Darwin.close(srcFD) }

        let imported = try importer.importArtifact(
          from: srcFD,
          into: fixture.destinationDir,
          fileName: "streamed.zip",
          role: "payload",
          expectedSizeBytes: UInt64(payload.count),
          expectedDigest: fixture.digest
        )
        defer { try? imported.verifiedFileHandle.close() }

        XCTAssertEqual(imported.strategy, .streamingCopyFallback)
        XCTAssertGreaterThanOrEqual(tracker.recorded.count, 3)
        XCTAssertTrue(
          tracker.recorded.allSatisfy { $0 == HardenedPayloadImporter.streamingChunkBytes })
        let readBack = try XCTUnwrap(imported.verifiedFileHandle.readToEnd())
        XCTAssertEqual(readBack, payload)
      }
    }

    func testENOSPCOnStreamingFallbackCleansUpPartialDestinationFile() throws {
      let payload = Data(repeating: 0xAB, count: 2 * 1_048_576 + 17)
      let fixture = try makeFixture(payload: payload)
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      final class WriteCounter: @unchecked Sendable {
        private let lock = NSLock()
        private var writes = 0
        func next() -> Int {
          lock.withLock {
            writes += 1
            return writes
          }
        }
      }
      let counter = WriteCounter()
      let importer = HardenedPayloadImporter(
        cloneFile: { _, _, _, _ in EXDEV },
        writeChunk: { fd, chunk in
          if counter.next() == 2 {
            return ENOSPC
          }
          return HardenedPayloadImporter.defaultWriteChunk(destFD: fd, chunk: chunk)
        }
      )

      let srcFD = Darwin.open(fixture.sourceFile.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
      XCTAssertGreaterThanOrEqual(srcFD, 0)
      defer { Darwin.close(srcFD) }

      XCTAssertThrowsError(
        try importer.importArtifact(
          from: srcFD,
          into: fixture.destinationDir,
          fileName: "payload.zip",
          role: "payload",
          expectedSizeBytes: UInt64(payload.count),
          expectedDigest: fixture.digest
        )
      ) { error in
        XCTAssertEqual(error as? HardenedPayloadImportError, .insufficientDiskSpace("payload"))
      }

      // Zero partial temp files or destination files may remain after ENOSPC.
      XCTAssertTrue(try entries(in: fixture.destinationDir).isEmpty)
    }

    func testDigestMismatchOnPrivateCloneRemovesTempFileAndLeavesDestinationEmpty() throws {
      let fixture = try makeFixture(payload: Data("actual-bytes".utf8))
      defer { try? FileManager.default.removeItem(at: fixture.root) }
      let wrongDigest = SHA256Digest(hashing: Data("different-by".utf8)).rawValue

      let srcFD = Darwin.open(fixture.sourceFile.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
      XCTAssertGreaterThanOrEqual(srcFD, 0)
      defer { Darwin.close(srcFD) }

      XCTAssertThrowsError(
        try HardenedPayloadImporter().importArtifact(
          from: srcFD,
          into: fixture.destinationDir,
          fileName: "payload.zip",
          role: "payload",
          expectedSizeBytes: UInt64(fixture.payload.count),
          expectedDigest: wrongDigest
        )
      ) { error in
        XCTAssertEqual(error as? HardenedPayloadImportError, .digestMismatch("payload"))
      }

      XCTAssertTrue(try entries(in: fixture.destinationDir).isEmpty)
    }

    func testUnsafeDestinationDirectoryAndPathTraversalFileNamesAreRejected() throws {
      let fixture = try makeFixture(payload: Data("valid".utf8))
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      let srcFD = Darwin.open(fixture.sourceFile.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
      XCTAssertGreaterThanOrEqual(srcFD, 0)
      defer { Darwin.close(srcFD) }

      for badName in ["", ".", "..", "../escape", "sub/file", "a\\b", "bad\u{0}name"] {
        XCTAssertThrowsError(
          try HardenedPayloadImporter().importArtifact(
            from: srcFD,
            into: fixture.destinationDir,
            fileName: badName,
            role: "payload",
            expectedSizeBytes: UInt64(fixture.payload.count),
            expectedDigest: fixture.digest
          )
        ) { error in
          XCTAssertEqual(error as? HardenedPayloadImportError, .invalidFileName("payload"))
        }
      }

      // Group-readable destination directory must fail closed.
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o750],
        ofItemAtPath: fixture.destinationDir.path
      )
      XCTAssertThrowsError(
        try HardenedPayloadImporter().importArtifact(
          from: srcFD,
          into: fixture.destinationDir,
          fileName: "payload.zip",
          role: "payload",
          expectedSizeBytes: UInt64(fixture.payload.count),
          expectedDigest: fixture.digest
        )
      ) { error in
        XCTAssertEqual(error as? HardenedPayloadImportError, .unsafeDestinationDirectory)
      }
    }

    func testRejectsWritableSourceFileDescriptor() throws {
      let fixture = try makeFixture(payload: Data("strict-read-only-source".utf8))
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      let rwFD = Darwin.open(fixture.sourceFile.path, O_RDWR | O_CLOEXEC | O_NOFOLLOW)
      XCTAssertGreaterThanOrEqual(rwFD, 0)
      defer { Darwin.close(rwFD) }

      XCTAssertThrowsError(
        try HardenedPayloadImporter().importArtifact(
          from: rwFD,
          into: fixture.destinationDir,
          fileName: "payload.zip",
          role: "payload",
          expectedSizeBytes: UInt64(fixture.payload.count),
          expectedDigest: fixture.digest
        )
      ) { error in
        XCTAssertEqual(error as? HardenedPayloadImportError, .unsafeSourceFile("payload"))
      }
      XCTAssertTrue(try entries(in: fixture.destinationDir).isEmpty)
    }

    func testVerifiedEngineFDExtractsThroughPinnedExecutorAndDetectsPathSubstitution() async throws
    {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(
        "omarchy-verified-fd-exec-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      defer { try? FileManager.default.removeItem(at: root) }
      let sourceDir = root.appendingPathComponent("source", isDirectory: true)
      let workDir = root.appendingPathComponent("work", isDirectory: true)
      let archiveSrc = root.appendingPathComponent("archive-src", isDirectory: true)
      for dir in [root, sourceDir, workDir, archiveSrc] {
        try FileManager.default.createDirectory(
          at: dir,
          withIntermediateDirectories: true,
          attributes: [.posixPermissions: 0o700]
        )
      }

      // Build a minimal real gzipped tar bundle with fake python3.13 executable + main.py.
      let pythonBinDir = archiveSrc.appendingPathComponent(
        "Frameworks/Python.framework/Versions/3.13/bin",
        isDirectory: true
      )
      try FileManager.default.createDirectory(
        at: pythonBinDir,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      let fakePython = pythonBinDir.appendingPathComponent("python3.13")
      let transcriptScript = """
        #!/bin/sh
        cat <<'EOF' > "$OMARCHY_ENGINE_JOURNAL"
        {"schema_version":1,"sequence":1,"type":"inspection","payload":{"device_identifier":"apple,j314s","support":"supported"}}
        EOF
        """
      try Data(transcriptScript.utf8).write(to: fakePython, options: .withoutOverwriting)
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o700],
        ofItemAtPath: fakePython.path
      )
      let mainPy = archiveSrc.appendingPathComponent("main.py")
      try Data("# stub\n".utf8).write(to: mainPy, options: .withoutOverwriting)
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o600],
        ofItemAtPath: mainPy.path
      )

      let engineArchiveURL = sourceDir.appendingPathComponent("engine.tar.gz")
      let tar = Process()
      tar.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
      tar.arguments = ["-czf", engineArchiveURL.path, "-C", archiveSrc.path, "."]
      try tar.run()
      tar.waitUntilExit()
      XCTAssertEqual(tar.terminationStatus, 0)
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o400],
        ofItemAtPath: engineArchiveURL.path
      )

      let engineData = try Data(contentsOf: engineArchiveURL)
      let metadataData = Data(
        #"{"os_list":[{"omarchy_target":"apple-silicon-full-os"}]}"#.utf8
      )
      let payloadData = Data("payload-bytes".utf8)
      let decoderData = Data("decoder-bytes".utf8)
      let metadataURL = sourceDir.appendingPathComponent("installer_data.json")
      let payloadURL = sourceDir.appendingPathComponent("omarchy.zip")
      let decoderURL = sourceDir.appendingPathComponent(RestoreImageHelper.fileName)
      for (data, url, mode) in [
        (metadataData, metadataURL, 0o400),
        (payloadData, payloadURL, 0o400),
        (decoderData, decoderURL, 0o500),
      ] {
        try data.write(to: url, options: .withoutOverwriting)
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
      }

      let engineDigest = SHA256Digest(hashing: engineData).rawValue
      let metadataDigest = SHA256Digest(hashing: metadataData).rawValue
      let payloadDigest = SHA256Digest(hashing: payloadData).rawValue
      let decoderDigest = SHA256Digest(hashing: decoderData).rawValue
      let layoutDigest = SHA256Digest(hashing: Data("layout".utf8)).rawValue
      let planDigest = HelperCatalogAuthenticator.reconstructPlanDigest(
        deviceIdentifier: "apple,j314s",
        storeIdentifier: "disk0",
        layoutDigest: layoutDigest,
        candidateKind: "free",
        sourceIdentifier: "disk0s3",
        offsetBytes: 2_000,
        lengthBytes: 1_000,
        engineVersion: "v0.9.0-omarchy.29",
        engineDigest: engineDigest,
        metadataDigest: metadataDigest,
        payloadDigest: payloadDigest,
        repairManifestDigest: nil,
        requiredHumanSteps: ["enterOneTrueRecovery", "authenticateMachineOwner"]
      )
      let bindingDigest = SHA256Digest(hashing: Data("binding-verified-fd".utf8)).rawValue
      let manifestJSON = """
        {"format":1,"binding_digest":"\(bindingDigest)","request_file":"request.json","identity_file":"identity.json","engine":{"file_name":"engine.tar.gz","digest":"\(engineDigest)","size_bytes":\(engineData.count)},"metadata":{"file_name":"installer_data.json","digest":"\(metadataDigest)","size_bytes":\(metadataData.count)},"payload":{"file_name":"omarchy.zip","digest":"\(payloadDigest)","size_bytes":\(payloadData.count)},"restore_image":{"file_name":"\(RestoreImageHelper.fileName)","digest":"\(decoderDigest)","size_bytes":\(decoderData.count)}}
        """
      let requestJSON = """
        {"format":1,"operation":"install","plan_digest":"\(planDigest)","device_identifier":"apple,j314s","store_identifier":"disk0","layout_digest":"\(layoutDigest)","candidate_kind":"free","source_identifier":"disk0s3","offset_bytes":2000,"length_bytes":1000,"engine_version":"v0.9.0-omarchy.29","required_human_steps":["enterOneTrueRecovery","authenticateMachineOwner"]}
        """
      let identityJSON = """
        {"format":1,"binding_digest":"\(bindingDigest)","trust_root_fingerprint":"\(SHA256Digest(hashing: Data("key".utf8)).rawValue)","catalog_sequence":1,"catalog_payload_digest":"\(SHA256Digest(hashing: Data("cat".utf8)).rawValue)","plan_digest":"\(planDigest)","engine_digest":"\(engineDigest)","metadata_digest":"\(metadataDigest)","payload_digest":"\(payloadDigest)"}
        """
      for (name, content) in [
        ("manifest.json", manifestJSON),
        ("request.json", requestJSON),
        ("identity.json", identityJSON),
      ] {
        let url = sourceDir.appendingPathComponent(name)
        try Data(content.utf8).write(to: url, options: .withoutOverwriting)
        try FileManager.default.setAttributes([.posixPermissions: 0o400], ofItemAtPath: url.path)
      }

      let srcDirFD = Darwin.open(sourceDir.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
      XCTAssertGreaterThanOrEqual(srcDirFD, 0)
      let srcDirHandle = FileHandle(fileDescriptor: srcDirFD, closeOnDealloc: true)
      defer { try? srcDirHandle.close() }

      let imported = try EngineHandoffPackageImporter().prepare(from: srcDirHandle, in: workDir)
      defer {
        imported.verifiedArtifactHandles?.closeAll()
        try? FileManager.default.removeItem(at: imported.packageURL)
      }

      // Verified handles must be retained and open on ImportedEngineHandoffPackage.
      let retained = try XCTUnwrap(imported.verifiedArtifactHandles)
      XCTAssertGreaterThanOrEqual(retained.engine.fileHandle.fileDescriptor, 0)
      var engineStat = stat()
      XCTAssertEqual(lstat(imported.engineURL.path, &engineStat), 0)
      XCTAssertEqual(retained.engine.deviceID, engineStat.st_dev)
      XCTAssertEqual(retained.engine.inode, engineStat.st_ino)

      let executor = PinnedAsahiEngineExecutor(
        effectiveUserID: { 0 },
        expectedFileOwnerID: { geteuid() },
        restoreImageRequirement: #"identifier "com.example.decoder""#,
        verifyRestoreImage: { _, _ in }
      )
      let auth = try MachineOwnerAuthorization(username: "owner", password: Data("secret".utf8))
      let output = try await executor.execute(imported, authorization: auth, operation: .install)
      XCTAssertTrue(String(decoding: output, as: UTF8.self).contains("apple,j314s"))

      // Replacing engineURL on disk with a new inode breaks verified-object continuity
      // and must be rejected immediately before extraction.
      let replacement = imported.packageURL.appendingPathComponent("engine-swap.tar.gz")
      try engineData.write(to: replacement, options: .withoutOverwriting)
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o400],
        ofItemAtPath: replacement.path
      )
      XCTAssertEqual(Darwin.rename(replacement.path, imported.engineURL.path), 0)
      do {
        _ = try await executor.execute(imported, authorization: auth, operation: .install)
        XCTFail("Expected unsafeArchive when engine inode changed after import")
      } catch let error as PinnedAsahiEngineExecutionError {
        XCTAssertEqual(error, .unsafeArchive)
      }
    }

    // MARK: Fixture

    private struct Fixture {
      let root: URL
      let sourceDir: URL
      let destinationDir: URL
      let sourceFile: URL
      let payload: Data
      let digest: String
    }

    private func makeFixture(payload: Data) throws -> Fixture {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(
        "omarchy-hardened-import-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      let sourceDir = root.appendingPathComponent("source", isDirectory: true)
      let destinationDir = root.appendingPathComponent("dest", isDirectory: true)
      try FileManager.default.createDirectory(
        at: sourceDir,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      try FileManager.default.createDirectory(
        at: destinationDir,
        withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o700]
      )
      let sourceFile = sourceDir.appendingPathComponent("artifact.bin")
      try payload.write(to: sourceFile, options: .withoutOverwriting)
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o600],
        ofItemAtPath: sourceFile.path
      )
      return Fixture(
        root: root,
        sourceDir: sourceDir,
        destinationDir: destinationDir,
        sourceFile: sourceFile,
        payload: payload,
        digest: SHA256Digest(hashing: payload).rawValue
      )
    }

    private func entries(in directory: URL) throws -> [URL] {
      try FileManager.default.contentsOfDirectory(
        at: directory,
        includingPropertiesForKeys: nil
      )
    }
  }
#endif
