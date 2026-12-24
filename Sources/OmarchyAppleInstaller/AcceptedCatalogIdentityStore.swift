#if os(macOS)
  import Darwin
  import Foundation
  import OmarchyInstallerSystem

  public enum AcceptedCatalogIdentityStoreError:
    Error, Equatable, Sendable
  {
    case unsafeDirectory
    case unsafeState
    case writeFailed
  }

  public enum AcceptedCatalogStoreTransition: Equatable, Sendable {
    /// No prior store file existed (for example, first run after upgrading
    /// from `v2.4.2` to a helper with a root-owned acceptance store).
    case initializedFirstRun(sequence: UInt64)
    /// The incoming catalog matched the already-accepted sequence and digest.
    case unchanged(sequence: UInt64)
    /// The accepted sequence floor advanced monotonically.
    case advanced(from: UInt64, to: UInt64)
  }

  public struct AcceptedCatalogIdentityStore: Sendable {
    /// State files of the MX Mac installer, which shared this workspace while
    /// both used the same app identifier. They hold another stream's floors,
    /// so this stream never reads, writes or removes them.
    public static let mxMacFileNames = [
      "accepted-catalog.json",
      "accepted-catalog-stable.json",
      "accepted-catalog-rc.json",
      "accepted-catalog-rc-aurora.json",
    ]
    private static let maximumBytes: Int64 = 4_096

    private let directory: URL
    private let fileName: String
    private let expectedOwner: uid_t

    public init(
      directory: URL,
      channel: ReleaseChannel,
      expectedOwner: uid_t = geteuid()
    ) {
      self.directory = directory
      fileName = Self.fileName(for: channel)
      self.expectedOwner = expectedOwner
    }

    private init(directory: URL, fileName: String, expectedOwner: uid_t) {
      self.directory = directory
      self.fileName = fileName
      self.expectedOwner = expectedOwner
    }

    /// Dedicated store namespace for sealed catalogs that declare no
    /// channel (kept isolated from `stable`, `rc`, and `edge` rollback floors).
    public static func sealed(
      directory: URL,
      expectedOwner: uid_t = geteuid()
    ) -> AcceptedCatalogIdentityStore {
      AcceptedCatalogIdentityStore(
        directory: directory,
        fileName: "accepted-catalog-\(InstallerBuildConfiguration.streamPath)-sealed.json",
        expectedOwner: expectedOwner
      )
    }

    /// Shared rollback-store routing used by both the unprivileged app and the
    /// privileged root helper:
    /// 1. A cryptographically verified `channel` inside the signed catalog
    ///    always binds to that channel's store.
    /// 2. A verified channel-less sealed catalog (`verifiedChannel == nil &&
    ///    isSealedCatalog`) always binds to the isolated `"sealed"` store —
    ///    keeping offline/developer/private sealed catalogs isolated from live
    ///    channel floors even when the UI also carries an expected channel.
    /// 3. Legacy non-sealed channel-less catalogs bind to `expectedChannel`.
    public static func resolveStore(
      directory: URL,
      verifiedChannel: String?,
      expectedChannel: ReleaseChannel?,
      isSealedCatalog: Bool,
      expectedOwner: uid_t = geteuid()
    ) throws -> (store: AcceptedCatalogIdentityStore, namespace: String) {
      if let declared = verifiedChannel {
        guard let channel = ReleaseChannel(rawValue: declared) else {
          throw AcceptedCatalogIdentityStoreError.unsafeState
        }
        if let expectedChannel, expectedChannel != channel {
          throw AcceptedCatalogIdentityStoreError.unsafeState
        }
        return (
          AcceptedCatalogIdentityStore(
            directory: directory,
            channel: channel,
            expectedOwner: expectedOwner
          ),
          channel.rawValue
        )
      }
      if isSealedCatalog {
        return (
          AcceptedCatalogIdentityStore.sealed(
            directory: directory,
            expectedOwner: expectedOwner
          ),
          "sealed"
        )
      }
      guard let expectedChannel else {
        throw AcceptedCatalogIdentityStoreError.unsafeState
      }
      return (
        AcceptedCatalogIdentityStore(
          directory: directory,
          channel: expectedChannel,
          expectedOwner: expectedOwner
        ),
        expectedChannel.rawValue
      )
    }

    /// Resolves the app-side rollback store for `configuration` and `channel`.
    /// For sealed catalogs, verifies the Ed25519 signature and preamble first
    /// (without touching any store) so signed-channel sealed catalogs route to
    /// their signed channel's store while channel-less sealed catalogs route to
    /// the isolated `"sealed"` store — matching `HelperCatalogAuthenticator`.
    public static func resolveStoreForRelease(
      directory: URL,
      configuration: InstallerReleaseConfiguration,
      channel: ReleaseChannel,
      validationTime: Date,
      expectedOwner: uid_t = geteuid()
    ) throws -> AcceptedCatalogIdentityStore {
      _ = validationTime
      guard let sealed = configuration.sealedCatalogDocuments else {
        return AcceptedCatalogIdentityStore(
          directory: directory,
          channel: channel,
          expectedOwner: expectedOwner
        )
      }
      // Authenticate ONLY the Ed25519 signature and frozen compatibility
      // preamble channel so future-schema (6+) or breaking-manifest sealed
      // catalogs still reach full validation and emit typed `installerOutdated`
      // upgrade actions without touching any store.
      let declaredChannel = try SignedSupportCatalogVerifier().authenticatePreambleChannel(
        payload: sealed.payload,
        signature: sealed.signature,
        publicKey: configuration.trustRoot.rawRepresentation,
        expectedChannel: channel.rawValue,
        isSealedCatalog: true
      )
      return try resolveStore(
        directory: directory,
        verifiedChannel: declaredChannel,
        expectedChannel: channel,
        isSealedCatalog: true,
        expectedOwner: expectedOwner
      ).store
    }

    /// Each channel of this release stream keeps its own accepted sequence.
    /// Without this, a tester who accepted a rc catalog could never go back to
    /// stable: the older stable sequence would look like a rollback. The
    /// stream name keeps the MX Mac installer's floors, should they share a
    /// workspace, from blocking this stream's first catalogs and the other way
    /// round.
    public static func fileName(for channel: ReleaseChannel) -> String {
      "accepted-catalog-\(InstallerBuildConfiguration.streamPath)-\(channel.rawValue).json"
    }

    public func load() throws -> AcceptedCatalogIdentity? {
      let dirFD = try openValidatedDirectory()
      defer { Darwin.close(dirFD) }
      return try read(fileName: fileName, inDirectoryFD: dirFD)
    }

    private func read(
      fileName: String,
      inDirectoryFD dirFD: Int32
    ) throws -> AcceptedCatalogIdentity? {
      let descriptor = openat(
        dirFD,
        fileName,
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK
      )
      if descriptor < 0, errno == ENOENT {
        return nil
      }
      guard descriptor >= 0 else {
        throw AcceptedCatalogIdentityStoreError.unsafeState
      }
      defer { Darwin.close(descriptor) }

      var status = stat()
      guard fstat(descriptor, &status) == 0,
        (status.st_mode & S_IFMT) == S_IFREG,
        status.st_mode & 0o077 == 0,
        status.st_uid == expectedOwner,
        status.st_nlink == 1,
        status.st_size > 0,
        status.st_size <= Self.maximumBytes
      else {
        throw AcceptedCatalogIdentityStoreError.unsafeState
      }
      let handle = FileHandle(
        fileDescriptor: descriptor,
        closeOnDealloc: false
      )
      guard let data = try handle.readToEnd(),
        data.count == Int(status.st_size),
        let object = try? JSONSerialization.jsonObject(with: data),
        let dictionary = object as? [String: Any],
        Set(dictionary.keys) == [
          "schema_version",
          "sequence",
          "payload_digest",
        ],
        let record = try? JSONDecoder().decode(
          StoredCatalogIdentity.self,
          from: data
        ),
        record.schemaVersion == 1,
        let identity = try? AcceptedCatalogIdentity(
          sequence: record.sequence,
          payloadDigest: record.payloadDigest
        )
      else {
        throw AcceptedCatalogIdentityStoreError.unsafeState
      }
      return identity
    }

    public func store(_ identity: AcceptedCatalogIdentity) throws {
      _ = try storeReturningTransition(identity)
    }

    @discardableResult
    public func storeReturningTransition(
      _ identity: AcceptedCatalogIdentity
    ) throws -> AcceptedCatalogStoreTransition {
      let dirFD = try openValidatedDirectory()
      defer { Darwin.close(dirFD) }

      while omarchy_installer_flock(dirFD, LOCK_EX) != 0 {
        if errno == EINTR { continue }
        throw AcceptedCatalogIdentityStoreError.writeFailed
      }
      defer { _ = omarchy_installer_flock(dirFD, LOCK_UN) }

      let existing = try read(fileName: fileName, inDirectoryFD: dirFD)
      let transition: AcceptedCatalogStoreTransition
      if let existing {
        guard identity.sequence >= existing.sequence else {
          throw SupportCatalogSequenceError.rollback(
            stored: existing.sequence,
            candidate: identity.sequence
          )
        }
        guard
          identity.sequence != existing.sequence
            || identity.payloadDigest == existing.payloadDigest
        else {
          throw SupportCatalogSequenceError.sequenceReuse(identity.sequence)
        }
        if identity == existing {
          return .unchanged(sequence: existing.sequence)
        }
        transition = .advanced(from: existing.sequence, to: identity.sequence)
      } else {
        transition = .initializedFirstRun(sequence: identity.sequence)
      }

      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      let data = try encoder.encode(StoredCatalogIdentity(identity))
      guard data.count <= Self.maximumBytes else {
        throw AcceptedCatalogIdentityStoreError.writeFailed
      }

      let pendingName = ".\(fileName)-\(UUID().uuidString.lowercased()).tmp"
      let descriptor = openat(
        dirFD,
        pendingName,
        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
        S_IRUSR | S_IWUSR
      )
      guard descriptor >= 0 else {
        throw AcceptedCatalogIdentityStoreError.writeFailed
      }
      var isOpen = true
      var pendingLinked = true
      defer {
        if isOpen {
          Darwin.close(descriptor)
        }
        if pendingLinked {
          _ = unlinkat(dirFD, pendingName, 0)
        }
      }

      guard fchmod(descriptor, S_IRUSR | S_IWUSR) == 0 else {
        throw AcceptedCatalogIdentityStoreError.writeFailed
      }
      do {
        try data.withUnsafeBytes { raw in
          guard let base = raw.baseAddress else { return }
          var written = 0
          while written < raw.count {
            let count = Darwin.write(
              descriptor,
              base.advanced(by: written),
              raw.count - written
            )
            if count < 0 {
              if errno == EINTR { continue }
              throw AcceptedCatalogIdentityStoreError.writeFailed
            }
            if count == 0 {
              throw AcceptedCatalogIdentityStoreError.writeFailed
            }
            written += count
          }
        }
        guard fsync(descriptor) == 0 else {
          throw AcceptedCatalogIdentityStoreError.writeFailed
        }
        isOpen = false
        guard Darwin.close(descriptor) == 0 else {
          throw AcceptedCatalogIdentityStoreError.writeFailed
        }
      } catch {
        throw AcceptedCatalogIdentityStoreError.writeFailed
      }

      guard renameat(dirFD, pendingName, dirFD, fileName) == 0 else {
        throw AcceptedCatalogIdentityStoreError.writeFailed
      }
      pendingLinked = false
      guard fsync(dirFD) == 0 else {
        throw AcceptedCatalogIdentityStoreError.writeFailed
      }
      return transition
    }

    private func openValidatedDirectory() throws -> Int32 {
      let descriptor = Darwin.open(
        directory.path,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW
      )
      guard descriptor >= 0 else {
        throw AcceptedCatalogIdentityStoreError.unsafeDirectory
      }
      var status = stat()
      guard fstat(descriptor, &status) == 0,
        (status.st_mode & S_IFMT) == S_IFDIR,
        status.st_mode & 0o077 == 0,
        status.st_uid == expectedOwner
      else {
        Darwin.close(descriptor)
        throw AcceptedCatalogIdentityStoreError.unsafeDirectory
      }
      return descriptor
    }
  }

  private struct StoredCatalogIdentity: Codable {
    let schemaVersion: Int
    let sequence: UInt64
    let payloadDigest: String

    init(_ identity: AcceptedCatalogIdentity) {
      schemaVersion = 1
      sequence = identity.sequence
      payloadDigest = identity.payloadDigest
    }

    enum CodingKeys: String, CodingKey {
      case schemaVersion = "schema_version"
      case sequence
      case payloadDigest = "payload_digest"
    }
  }
#endif
