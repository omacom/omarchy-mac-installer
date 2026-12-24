#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation

  /// Open read-only descriptors for staged artifacts passed directly from the
  /// app to the privileged helper so the helper can `fclonefileat` them once
  /// into its private `0700` directory without an intermediate 3.5 GB app copy.
  public struct DirectHandoffArtifactDescriptors: Sendable {
    public let engine: FileHandle
    public let metadata: FileHandle
    public let payload: FileHandle
    public let repairManifest: FileHandle?

    public init(
      engine: FileHandle,
      metadata: FileHandle,
      payload: FileHandle,
      repairManifest: FileHandle? = nil
    ) {
      self.engine = engine
      self.metadata = metadata
      self.payload = payload
      self.repairManifest = repairManifest
    }

    public func closeAll() {
      try? engine.close()
      try? metadata.close()
      try? payload.close()
      try? repairManifest?.close()
    }
  }

  /// A retained, verified read-only file descriptor and inode identity for a
  /// privately imported artifact so downstream consumers (such as
  /// `PinnedAsahiEngineExecutor`) can verify `(st_dev, st_ino)` continuity and
  /// consume the exact verified object without relying purely on pathname reopens.
  public struct VerifiedImportedArtifactHandle: Sendable {
    public let role: String
    public let fileName: String
    public let fileURL: URL
    public let fileHandle: FileHandle
    public let deviceID: dev_t
    public let inode: ino_t
    public let sizeBytes: UInt64
    public let digest: String

    public init(_ artifact: HardenedImportedArtifact) {
      role = artifact.role
      fileName = artifact.fileName
      fileURL = artifact.fileURL
      fileHandle = artifact.verifiedFileHandle
      deviceID = artifact.deviceID
      inode = artifact.inode
      sizeBytes = artifact.sizeBytes
      digest = artifact.digest
    }

    public func close() {
      try? fileHandle.close()
    }
  }

  public struct VerifiedImportedArtifactHandles: Sendable {
    public let engine: VerifiedImportedArtifactHandle
    public let metadata: VerifiedImportedArtifactHandle
    public let payload: VerifiedImportedArtifactHandle
    public let restoreImage: VerifiedImportedArtifactHandle
    public let repairManifest: VerifiedImportedArtifactHandle?
    public let recoveryTemplate: VerifiedImportedArtifactHandle?

    public init(
      engine: VerifiedImportedArtifactHandle,
      metadata: VerifiedImportedArtifactHandle,
      payload: VerifiedImportedArtifactHandle,
      restoreImage: VerifiedImportedArtifactHandle,
      repairManifest: VerifiedImportedArtifactHandle? = nil,
      recoveryTemplate: VerifiedImportedArtifactHandle? = nil
    ) {
      self.engine = engine
      self.metadata = metadata
      self.payload = payload
      self.restoreImage = restoreImage
      self.repairManifest = repairManifest
      self.recoveryTemplate = recoveryTemplate
    }

    public var allHandles: [VerifiedImportedArtifactHandle] {
      [engine, metadata, payload, restoreImage]
        + (repairManifest.map { [$0] } ?? [])
        + (recoveryTemplate.map { [$0] } ?? [])
    }

    public func closeAll() {
      for item in allHandles {
        item.close()
      }
    }
  }

  /// Small bounded control documents (`manifest.json`, `request.json`,
  /// `identity.json`) parsed before multi-gigabyte artifact import so the
  /// helper can fail closed on catalog/device/version/ceiling/declared-digest
  /// mismatches before cloning or streaming any payload bytes, and then pass
  /// the exact prechecked snapshot directly into `prepare(precheckedControl:...)`
  /// without re-reading untrusted control files from disk.
  public struct ParsedHandoffControlPackage: Equatable, Sendable {
    public let bindingDigest: String
    public let planDigest: String
    public let parsedRequest: HelperExecutionRequest
    public let parsedIdentity: HelperExecutionIdentity
    public let declaredArtifacts: VerifiedImportedArtifacts
    fileprivate let manifestData: Data
    fileprivate let requestData: Data
    fileprivate let identityData: Data
    fileprivate let manifest: ImportedManifest
    fileprivate let request: ImportedRequest
    fileprivate let identity: ImportedIdentity
  }

  public struct ImportedEngineHandoffPackage: Sendable {
    public let packageURL: URL
    public let manifestURL: URL
    public let requestURL: URL
    public let identityURL: URL
    public let engineURL: URL
    public let metadataURL: URL
    public let payloadURL: URL
    public let repairManifestURL: URL?
    /// The app's signed decoder, imported into the package directory. Nil
    /// only for packages that never came from an app (the lab canary); an
    /// install then has no decoder and is refused.
    public let restoreImageURL: URL?
    public let recoveryTemplateURL: URL?
    public let bindingDigest: String
    public let planDigest: String
    public let deviceIdentifier: String
    public let storeIdentifier: String
    /// Digests and sizes verified on the helper's private imported clones.
    public let verifiedArtifacts: VerifiedImportedArtifacts?
    /// Retained verified `O_RDONLY` descriptors and `(st_dev, st_ino)`
    /// identities for privately imported artifacts.
    public let verifiedArtifactHandles: VerifiedImportedArtifactHandles?
    public let parsedRequest: HelperExecutionRequest?
    public let parsedIdentity: HelperExecutionIdentity?
    public let resolvedHardwareProfile: ResolvedBoardHardwareProfile?

    public init(
      packageURL: URL,
      manifestURL: URL,
      requestURL: URL,
      identityURL: URL,
      engineURL: URL,
      metadataURL: URL,
      payloadURL: URL,
      repairManifestURL: URL? = nil,
      restoreImageURL: URL? = nil,
      recoveryTemplateURL: URL? = nil,
      bindingDigest: String,
      planDigest: String,
      deviceIdentifier: String,
      storeIdentifier: String,
      verifiedArtifacts: VerifiedImportedArtifacts? = nil,
      verifiedArtifactHandles: VerifiedImportedArtifactHandles? = nil,
      parsedRequest: HelperExecutionRequest? = nil,
      parsedIdentity: HelperExecutionIdentity? = nil,
      resolvedHardwareProfile: ResolvedBoardHardwareProfile? = nil
    ) {
      self.packageURL = packageURL
      self.manifestURL = manifestURL
      self.requestURL = requestURL
      self.identityURL = identityURL
      self.engineURL = engineURL
      self.metadataURL = metadataURL
      self.payloadURL = payloadURL
      self.repairManifestURL = repairManifestURL
      self.restoreImageURL = restoreImageURL
      self.recoveryTemplateURL = recoveryTemplateURL
      self.bindingDigest = bindingDigest
      self.planDigest = planDigest
      self.deviceIdentifier = deviceIdentifier
      self.storeIdentifier = storeIdentifier
      self.verifiedArtifacts = verifiedArtifacts
      self.verifiedArtifactHandles = verifiedArtifactHandles
      self.parsedRequest = parsedRequest
      self.parsedIdentity = parsedIdentity
      self.resolvedHardwareProfile = resolvedHardwareProfile
    }

    public func withResolvedHardwareProfile(
      _ profile: ResolvedBoardHardwareProfile?
    ) -> ImportedEngineHandoffPackage {
      ImportedEngineHandoffPackage(
        packageURL: packageURL,
        manifestURL: manifestURL,
        requestURL: requestURL,
        identityURL: identityURL,
        engineURL: engineURL,
        metadataURL: metadataURL,
        payloadURL: payloadURL,
        repairManifestURL: repairManifestURL,
        restoreImageURL: restoreImageURL,
        recoveryTemplateURL: recoveryTemplateURL,
        bindingDigest: bindingDigest,
        planDigest: planDigest,
        deviceIdentifier: deviceIdentifier,
        storeIdentifier: storeIdentifier,
        verifiedArtifacts: verifiedArtifacts,
        verifiedArtifactHandles: verifiedArtifactHandles,
        parsedRequest: parsedRequest,
        parsedIdentity: parsedIdentity,
        resolvedHardwareProfile: profile
      )
    }
  }

  public enum EngineHandoffImportError: Error, Equatable, Sendable {
    case unsafeSourceDirectory
    case unsafeDestinationDirectory
    case invalidManifest
    case invalidRequest
    case invalidIdentity
    case bindingMismatch
    case unsafeFile(String)
    case nonRegularSource(String)
    case hardlinkedSource(String)
    case sanitizationFailed(String)
    case cloneFailed(role: String, errno: Int32)
    case sizeMismatch(String)
    case digestMismatch(String)
    case insufficientDiskSpace(String)
  }

  public struct EngineHandoffPackageImporter: Sendable {
    private static let maximumControlFileBytes = 65_536

    private let payloadImporter: HardenedPayloadImporter

    public init() {
      payloadImporter = HardenedPayloadImporter()
    }

    init(payloadImporter: HardenedPayloadImporter) {
      self.payloadImporter = payloadImporter
    }

    init(readArtifactChunk: @escaping @Sendable (String, FileHandle, Int) throws -> Data?) {
      payloadImporter = HardenedPayloadImporter(readChunk: readArtifactChunk)
    }

    /// Imports artifacts using the exact control documents already read and
    /// validated by `parseControlPackage(from:directArtifacts:)`, never
    /// re-reading `manifest.json`, `request.json`, or `identity.json` from the
    /// unprivileged `controlDirectory`.
    public func prepare(
      precheckedControl: ParsedHandoffControlPackage,
      controlDirectory: FileHandle,
      artifactDescriptors: DirectHandoffArtifactDescriptors? = nil,
      in destinationDirectory: URL
    ) throws -> ImportedEngineHandoffPackage {
      try preparePackage(
        controlDirectory: controlDirectory,
        directArtifacts: artifactDescriptors,
        precheckedControl: precheckedControl,
        in: destinationDirectory
      )
    }

    public func prepare(
      from packageDirectory: FileHandle,
      in destinationDirectory: URL
    ) throws -> ImportedEngineHandoffPackage {
      try preparePackage(
        controlDirectory: packageDirectory,
        directArtifacts: nil,
        precheckedControl: nil,
        in: destinationDirectory
      )
    }

    /// Imports a handoff whose large artifacts (`engine`, `metadata`, `payload`,
    /// optional `repairManifest`) arrive as direct readable FDs while small
    /// control documents (`manifest.json`, `request.json`, `identity.json`,
    /// `restore-image`, optional `recovery-template`) live in `controlDirectory`.
    public func prepare(
      controlDirectory: FileHandle,
      artifactDescriptors: DirectHandoffArtifactDescriptors,
      in destinationDirectory: URL
    ) throws -> ImportedEngineHandoffPackage {
      try preparePackage(
        controlDirectory: controlDirectory,
        directArtifacts: artifactDescriptors,
        precheckedControl: nil,
        in: destinationDirectory
      )
    }

    /// Parses and cross-checks only the small bounded control files
    /// (`manifest.json`, `request.json`, `identity.json`) without importing any
    /// multi-gigabyte artifacts, enabling pre-import catalog authentication.
    public func parseControlPackage(
      from controlDirectory: FileHandle,
      directArtifacts: DirectHandoffArtifactDescriptors? = nil
    ) throws -> ParsedHandoffControlPackage {
      let sourceDescriptor = controlDirectory.fileDescriptor
      try validateSourceDirectory(sourceDescriptor)

      let manifestData = try readControlFile("manifest.json", from: sourceDescriptor)
      let requestData = try readControlFile("request.json", from: sourceDescriptor)
      let identityData = try readControlFile("identity.json", from: sourceDescriptor)
      let manifest = try decodeManifest(manifestData)
      let request = try decodeRequest(requestData)
      let identity = try decodeIdentity(identityData)
      try validateBindings(manifest: manifest, request: request, identity: identity)
      if let directArtifacts {
        guard (manifest.repairManifest != nil) == (directArtifacts.repairManifest != nil) else {
          throw EngineHandoffImportError.bindingMismatch
        }
      }

      let parsedRequest = HelperExecutionRequest(
        format: request.format,
        operation: request.operation,
        planDigest: request.planDigest,
        deviceIdentifier: request.deviceIdentifier,
        storeIdentifier: request.storeIdentifier,
        layoutDigest: request.layoutDigest,
        candidateKind: request.candidateKind,
        sourceIdentifier: request.sourceIdentifier,
        offsetBytes: request.offsetBytes,
        lengthBytes: request.lengthBytes,
        engineVersion: request.engineVersion,
        requiredHumanSteps: request.requiredHumanSteps
      )
      let parsedIdentity = HelperExecutionIdentity(
        format: identity.format,
        bindingDigest: identity.bindingDigest,
        trustRootFingerprint: identity.trustRootFingerprint,
        catalogSequence: identity.catalogSequence,
        catalogPayloadDigest: identity.catalogPayloadDigest,
        planDigest: identity.planDigest,
        engineDigest: identity.engineDigest,
        metadataDigest: identity.metadataDigest,
        payloadDigest: identity.payloadDigest,
        repairManifestDigest: identity.repairManifestDigest
      )
      let declaredArtifacts = VerifiedImportedArtifacts(
        engine: VerifiedImportedArtifact(
          role: "engine",
          fileName: manifest.engine.fileName,
          digest: manifest.engine.digest,
          sizeBytes: manifest.engine.sizeBytes
        ),
        metadata: VerifiedImportedArtifact(
          role: "metadata",
          fileName: manifest.metadata.fileName,
          digest: manifest.metadata.digest,
          sizeBytes: manifest.metadata.sizeBytes
        ),
        payload: VerifiedImportedArtifact(
          role: "payload",
          fileName: manifest.payload.fileName,
          digest: manifest.payload.digest,
          sizeBytes: manifest.payload.sizeBytes
        ),
        repairManifest: manifest.repairManifest.map {
          VerifiedImportedArtifact(
            role: "repair-manifest",
            fileName: $0.fileName,
            digest: $0.digest,
            sizeBytes: $0.sizeBytes
          )
        }
      )
      return ParsedHandoffControlPackage(
        bindingDigest: identity.bindingDigest,
        planDigest: request.planDigest,
        parsedRequest: parsedRequest,
        parsedIdentity: parsedIdentity,
        declaredArtifacts: declaredArtifacts,
        manifestData: manifestData,
        requestData: requestData,
        identityData: identityData,
        manifest: manifest,
        request: request,
        identity: identity
      )
    }

    private func preparePackage(
      controlDirectory: FileHandle,
      directArtifacts: DirectHandoffArtifactDescriptors?,
      precheckedControl: ParsedHandoffControlPackage?,
      in destinationDirectory: URL
    ) throws -> ImportedEngineHandoffPackage {
      let sourceDescriptor = controlDirectory.fileDescriptor
      try validateSourceDirectory(sourceDescriptor)
      try validateDestinationDirectory(destinationDirectory)

      let control: ParsedHandoffControlPackage
      if let precheckedControl {
        control = precheckedControl
        if let directArtifacts {
          guard (control.manifest.repairManifest != nil) == (directArtifacts.repairManifest != nil)
          else {
            throw EngineHandoffImportError.bindingMismatch
          }
        }
      } else {
        control = try parseControlPackage(
          from: controlDirectory,
          directArtifacts: directArtifacts
        )
      }
      let manifestData = control.manifestData
      let requestData = control.requestData
      let identityData = control.identityData
      let manifest = control.manifest
      let request = control.request
      let identity = control.identity

      let identifier = UUID().uuidString.lowercased()
      let package = destinationDirectory.appendingPathComponent(
        "imported-handoff-\(identifier)",
        isDirectory: true
      )
      try FileManager.default.createDirectory(
        at: package,
        withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o700]
      )
      var keepPackage = false
      var retainedHandles = [FileHandle]()
      defer {
        if !keepPackage {
          for handle in retainedHandles {
            try? handle.close()
          }
          try? FileManager.default.removeItem(at: package)
        }
      }

      let packageDirFD = Darwin.open(
        package.path,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW
      )
      guard packageDirFD >= 0 else {
        throw EngineHandoffImportError.unsafeDestinationDirectory
      }
      defer { Darwin.close(packageDirFD) }

      let manifestURL = package.appendingPathComponent("manifest.json")
      let requestURL = package.appendingPathComponent("request.json")
      let identityURL = package.appendingPathComponent("identity.json")
      try writePrivate(manifestData, to: manifestURL)
      try writePrivate(requestData, to: requestURL)
      try writePrivate(identityData, to: identityURL)

      let engineImported = try importHardenedArtifact(
        manifest.engine,
        role: "engine",
        directDescriptor: directArtifacts?.engine,
        sourceDirectoryFD: sourceDescriptor,
        destinationDirectory: package,
        destinationDirectoryFD: packageDirFD,
        permissions: S_IRUSR
      )
      retainedHandles.append(engineImported.verifiedFileHandle)
      let metadataImported = try importHardenedArtifact(
        manifest.metadata,
        role: "metadata",
        directDescriptor: directArtifacts?.metadata,
        sourceDirectoryFD: sourceDescriptor,
        destinationDirectory: package,
        destinationDirectoryFD: packageDirFD,
        permissions: S_IRUSR
      )
      retainedHandles.append(metadataImported.verifiedFileHandle)
      let payloadImported = try importHardenedArtifact(
        manifest.payload,
        role: "payload",
        directDescriptor: directArtifacts?.payload,
        sourceDirectoryFD: sourceDescriptor,
        destinationDirectory: package,
        destinationDirectoryFD: packageDirFD,
        permissions: S_IRUSR
      )
      retainedHandles.append(payloadImported.verifiedFileHandle)
      let repairImported: HardenedImportedArtifact?
      if let repairManifest = manifest.repairManifest {
        let imported = try importHardenedArtifact(
          repairManifest,
          role: "repair-manifest",
          directDescriptor: directArtifacts?.repairManifest,
          sourceDirectoryFD: sourceDescriptor,
          destinationDirectory: package,
          destinationDirectoryFD: packageDirFD,
          permissions: S_IRUSR
        )
        retainedHandles.append(imported.verifiedFileHandle)
        repairImported = imported
      } else {
        repairImported = nil
      }
      // Its signature, checked by the executor before each install, is what
      // makes it trusted; this import keeps a private 0500 copy out of reach.
      let restoreImageImported = try importHardenedArtifact(
        manifest.restoreImage,
        role: "restore-image",
        directDescriptor: nil,
        sourceDirectoryFD: sourceDescriptor,
        destinationDirectory: package,
        destinationDirectoryFD: packageDirFD,
        permissions: S_IRUSR | S_IXUSR
      )
      retainedHandles.append(restoreImageImported.verifiedFileHandle)
      let recoveryImported: HardenedImportedArtifact?
      if let artifact = manifest.recoveryTemplate {
        let imported = try importHardenedArtifact(
          artifact,
          role: "recovery-template",
          directDescriptor: nil,
          sourceDirectoryFD: sourceDescriptor,
          destinationDirectory: package,
          destinationDirectoryFD: packageDirFD,
          permissions: S_IRUSR
        )
        retainedHandles.append(imported.verifiedFileHandle)
        recoveryImported = imported
      } else {
        recoveryImported = nil
      }

      let verifiedArtifacts = VerifiedImportedArtifacts(
        engine: VerifiedImportedArtifact(engineImported),
        metadata: VerifiedImportedArtifact(metadataImported),
        payload: VerifiedImportedArtifact(payloadImported),
        repairManifest: repairImported.map(VerifiedImportedArtifact.init)
      )
      // Retain the exact verified O_RDONLY descriptors and (st_dev, st_ino)
      // identities on the package so downstream consumers verify continuity
      // and consume the exact hardened objects rather than reopening by path.
      let verifiedHandles = VerifiedImportedArtifactHandles(
        engine: VerifiedImportedArtifactHandle(engineImported),
        metadata: VerifiedImportedArtifactHandle(metadataImported),
        payload: VerifiedImportedArtifactHandle(payloadImported),
        restoreImage: VerifiedImportedArtifactHandle(restoreImageImported),
        repairManifest: repairImported.map(VerifiedImportedArtifactHandle.init),
        recoveryTemplate: recoveryImported.map(VerifiedImportedArtifactHandle.init)
      )

      let parsedRequest = HelperExecutionRequest(
        format: request.format,
        operation: request.operation,
        planDigest: request.planDigest,
        deviceIdentifier: request.deviceIdentifier,
        storeIdentifier: request.storeIdentifier,
        layoutDigest: request.layoutDigest,
        candidateKind: request.candidateKind,
        sourceIdentifier: request.sourceIdentifier,
        offsetBytes: request.offsetBytes,
        lengthBytes: request.lengthBytes,
        engineVersion: request.engineVersion,
        requiredHumanSteps: request.requiredHumanSteps
      )
      let parsedIdentity = HelperExecutionIdentity(
        format: identity.format,
        bindingDigest: identity.bindingDigest,
        trustRootFingerprint: identity.trustRootFingerprint,
        catalogSequence: identity.catalogSequence,
        catalogPayloadDigest: identity.catalogPayloadDigest,
        planDigest: identity.planDigest,
        engineDigest: identity.engineDigest,
        metadataDigest: identity.metadataDigest,
        payloadDigest: identity.payloadDigest,
        repairManifestDigest: identity.repairManifestDigest
      )

      keepPackage = true
      return ImportedEngineHandoffPackage(
        packageURL: package,
        manifestURL: manifestURL,
        requestURL: requestURL,
        identityURL: identityURL,
        engineURL: engineImported.fileURL,
        metadataURL: metadataImported.fileURL,
        payloadURL: payloadImported.fileURL,
        repairManifestURL: repairImported?.fileURL,
        restoreImageURL: restoreImageImported.fileURL,
        recoveryTemplateURL: recoveryImported?.fileURL,
        bindingDigest: identity.bindingDigest,
        planDigest: request.planDigest,
        deviceIdentifier: request.deviceIdentifier,
        storeIdentifier: request.storeIdentifier,
        verifiedArtifacts: verifiedArtifacts,
        verifiedArtifactHandles: verifiedHandles,
        parsedRequest: parsedRequest,
        parsedIdentity: parsedIdentity
      )
    }

    private func importHardenedArtifact(
      _ artifact: ImportedArtifactRecord,
      role: String,
      directDescriptor: FileHandle?,
      sourceDirectoryFD: Int32,
      destinationDirectory: URL,
      destinationDirectoryFD: Int32,
      permissions: mode_t
    ) throws -> HardenedImportedArtifact {
      do {
        if let directDescriptor {
          return try payloadImporter.importArtifact(
            from: directDescriptor.fileDescriptor,
            into: destinationDirectory,
            destinationDirectoryFD: destinationDirectoryFD,
            fileName: artifact.fileName,
            role: role,
            expectedSizeBytes: artifact.sizeBytes,
            expectedDigest: artifact.digest,
            permissions: permissions
          )
        }
        return try payloadImporter.importArtifact(
          named: artifact.fileName,
          fromDirectoryFD: sourceDirectoryFD,
          into: destinationDirectory,
          destinationDirectoryFD: destinationDirectoryFD,
          finalFileName: artifact.fileName,
          role: role,
          expectedSizeBytes: artifact.sizeBytes,
          expectedDigest: artifact.digest,
          permissions: permissions
        )
      } catch let error as HardenedPayloadImportError {
        throw Self.mapHardenedImportError(error, role: role)
      }
    }

    private static func mapHardenedImportError(
      _ error: HardenedPayloadImportError,
      role: String
    ) -> EngineHandoffImportError {
      switch error {
      case .unsafeDestinationDirectory:
        return .unsafeDestinationDirectory
      case .invalidFileName, .invalidExpectedIdentity:
        return .invalidManifest
      case .nonRegularSource(let errorRole):
        return .nonRegularSource(errorRole)
      case .hardlinkedSource(let errorRole):
        return .hardlinkedSource(errorRole)
      case .flagSanitizationFailed(let errorRole),
        .xattrSanitizationFailed(let errorRole),
        .aclSanitizationFailed(let errorRole),
        .permissionEnforcementFailed(let errorRole):
        return .sanitizationFailed(errorRole)
      case .cloneFailed(let errorRole, let code):
        return .cloneFailed(role: errorRole, errno: code)
      case .sizeMismatch(let errorRole):
        return .sizeMismatch(errorRole)
      case .digestMismatch(let errorRole):
        return .digestMismatch(errorRole)
      case .insufficientDiskSpace(let errorRole):
        return .insufficientDiskSpace(errorRole)
      default:
        return .unsafeFile(role)
      }
    }

    private func validateSourceDirectory(_ descriptor: Int32) throws {
      var status = stat()
      guard fstat(descriptor, &status) == 0,
        (status.st_mode & S_IFMT) == S_IFDIR,
        status.st_mode & 0o077 == 0
      else {
        throw EngineHandoffImportError.unsafeSourceDirectory
      }
    }

    private func validateDestinationDirectory(_ directory: URL) throws {
      var status = stat()
      guard lstat(directory.path, &status) == 0,
        (status.st_mode & S_IFMT) == S_IFDIR,
        status.st_mode & 0o077 == 0
      else {
        throw EngineHandoffImportError.unsafeDestinationDirectory
      }
    }

    private func readControlFile(
      _ name: String,
      from directoryDescriptor: Int32
    ) throws -> Data {
      let descriptor = openat(
        directoryDescriptor,
        name,
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK
      )
      guard descriptor >= 0 else {
        throw EngineHandoffImportError.unsafeFile(name)
      }
      defer { Darwin.close(descriptor) }

      var status = stat()
      guard fstat(descriptor, &status) == 0,
        (status.st_mode & S_IFMT) == S_IFREG,
        status.st_mode & 0o022 == 0,
        status.st_size > 0,
        status.st_size <= Self.maximumControlFileBytes
      else {
        throw EngineHandoffImportError.unsafeFile(name)
      }
      let handle = FileHandle(
        fileDescriptor: descriptor,
        closeOnDealloc: false
      )
      var data = Data()
      data.reserveCapacity(Int(status.st_size))
      try streamChunksAutoreleased(
        readNext: { try handle.read(upToCount: Self.maximumControlFileBytes + 1) },
        body: { chunk in
          guard data.count + chunk.count <= Self.maximumControlFileBytes else {
            throw EngineHandoffImportError.unsafeFile(name)
          }
          data.append(chunk)
        }
      )
      guard data.count == Int(status.st_size) else {
        throw EngineHandoffImportError.unsafeFile(name)
      }
      return data
    }

    private func writePrivate(_ data: Data, to url: URL) throws {
      try data.write(to: url, options: .withoutOverwriting)
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o400],
        ofItemAtPath: url.path
      )
    }

    private func decodeManifest(_ data: Data) throws -> ImportedManifest {
      do {
        guard
          let rawObject = try JSONSerialization.jsonObject(with: data)
            as? [String: Any]
        else {
          throw EngineHandoffImportError.invalidManifest
        }
        var manifestKeys: Set<String> = [
          "format", "binding_digest", "request_file", "identity_file",
          "engine", "metadata", "payload", "restore_image",
        ]
        if rawObject["recovery_template"] != nil { manifestKeys.insert("recovery_template") }
        if rawObject["repair_manifest"] != nil {
          manifestKeys.insert("repair_manifest")
        }
        let object = try exactObject(
          data,
          keys: manifestKeys,
          error: .invalidManifest
        )
        for key in [
          "engine", "metadata", "payload", "repair_manifest", "restore_image", "recovery_template",
        ]
        where object[key] != nil {
          guard let artifact = object[key] as? [String: Any],
            Set(artifact.keys) == ["file_name", "digest", "size_bytes"]
          else {
            throw EngineHandoffImportError.invalidManifest
          }
        }
        let manifest = try JSONDecoder().decode(
          ImportedManifest.self,
          from: data
        )
        let fileNames =
          [
            manifest.engine.fileName,
            manifest.metadata.fileName,
            manifest.payload.fileName,
            manifest.restoreImage.fileName,
          ] + (manifest.repairManifest.map { [$0.fileName] } ?? [])
          + (manifest.recoveryTemplate.map { [$0.fileName] } ?? [])
        guard manifest.format == 1,
          manifest.requestFile == "request.json",
          manifest.identityFile == "identity.json",
          Set(fileNames).count == fileNames.count,
          Set(fileNames).isDisjoint(
            with: ["manifest.json", "request.json", "identity.json"]
          ),
          ([manifest.engine, manifest.metadata, manifest.payload, manifest.restoreImage]
            + (manifest.repairManifest.map { [$0] } ?? [])
            + (manifest.recoveryTemplate.map { [$0] } ?? []))
            .allSatisfy(validArtifact),
          manifest.restoreImage.fileName == RestoreImageHelper.fileName,
          manifest.restoreImage.sizeBytes <= RestoreImageHelper.maximumBytes,
          manifest.recoveryTemplate == nil
            || (manifest.recoveryTemplate?.fileName == NativeRecoveryTemplate.archiveFileName
              && manifest.recoveryTemplate!.sizeBytes <= NativeRecoveryTemplate.maximumArchiveBytes)
        else {
          throw EngineHandoffImportError.invalidManifest
        }
        return manifest
      } catch let error as EngineHandoffImportError {
        throw error
      } catch {
        throw EngineHandoffImportError.invalidManifest
      }
    }

    private func decodeRequest(_ data: Data) throws -> ImportedRequest {
      do {
        _ = try exactObject(
          data,
          keys: [
            "format", "operation", "plan_digest", "device_identifier",
            "store_identifier", "layout_digest", "candidate_kind",
            "source_identifier", "offset_bytes", "length_bytes",
            "engine_version", "required_human_steps",
          ],
          error: .invalidRequest
        )
        let request = try JSONDecoder().decode(ImportedRequest.self, from: data)
        guard request.format == 1,
          (request.operation == "install"
            && ["free", "resize", "replace"].contains(request.candidateKind))
            || (request.operation == "repair-installed-system"
              && request.candidateKind == "repair"),
          isHexDigest(request.planDigest),
          request.deviceIdentifier.range(
            of: #"^apple,[a-z0-9]+$"#,
            options: .regularExpression
          ) != nil,
          request.storeIdentifier.range(
            of: #"^disk[0-9]+$"#,
            options: .regularExpression
          ) != nil,
          isSHA256Digest(request.layoutDigest),
          request.sourceIdentifier.range(
            of: #"^disk[0-9]+(?:s[0-9]+)?$"#,
            options: .regularExpression
          ) != nil,
          request.lengthBytes > 0,
          !request.engineVersion.isEmpty,
          request.engineVersion.utf8.count <= 128,
          !request.offsetBytes.addingReportingOverflow(
            request.lengthBytes
          ).overflow,
          !request.requiredHumanSteps.isEmpty,
          request.requiredHumanSteps.allSatisfy({
            !$0.isEmpty && $0.utf8.count <= 128
          })
        else {
          throw EngineHandoffImportError.invalidRequest
        }
        return request
      } catch let error as EngineHandoffImportError {
        throw error
      } catch {
        throw EngineHandoffImportError.invalidRequest
      }
    }

    private func decodeIdentity(_ data: Data) throws -> ImportedIdentity {
      do {
        guard
          let rawObject = try JSONSerialization.jsonObject(with: data)
            as? [String: Any]
        else {
          throw EngineHandoffImportError.invalidIdentity
        }
        var identityKeys: Set<String> = [
          "format", "binding_digest", "trust_root_fingerprint",
          "catalog_sequence", "catalog_payload_digest", "plan_digest",
          "engine_digest", "metadata_digest", "payload_digest",
        ]
        if rawObject["repair_manifest_digest"] != nil {
          identityKeys.insert("repair_manifest_digest")
        }
        _ = try exactObject(
          data,
          keys: identityKeys,
          error: .invalidIdentity
        )
        let identity = try JSONDecoder().decode(
          ImportedIdentity.self,
          from: data
        )
        guard identity.format == 1,
          isSHA256Digest(identity.bindingDigest),
          isSHA256Digest(identity.trustRootFingerprint),
          identity.catalogSequence > 0,
          isSHA256Digest(identity.catalogPayloadDigest),
          isHexDigest(identity.planDigest),
          isSHA256Digest(identity.engineDigest),
          isSHA256Digest(identity.metadataDigest),
          isSHA256Digest(identity.payloadDigest)
            && (identity.repairManifestDigest == nil
              || isSHA256Digest(identity.repairManifestDigest!))
        else {
          throw EngineHandoffImportError.invalidIdentity
        }
        return identity
      } catch let error as EngineHandoffImportError {
        throw error
      } catch {
        throw EngineHandoffImportError.invalidIdentity
      }
    }

    private func validateBindings(
      manifest: ImportedManifest,
      request: ImportedRequest,
      identity: ImportedIdentity
    ) throws {
      var planFields = [
        request.deviceIdentifier,
        request.storeIdentifier,
        request.layoutDigest,
        request.candidateKind,
        request.sourceIdentifier,
        String(request.offsetBytes),
        String(request.lengthBytes),
        request.engineVersion,
        identity.engineDigest,
        identity.metadataDigest,
        identity.payloadDigest,
      ]
      if let repairManifestDigest = identity.repairManifestDigest {
        planFields.append(repairManifestDigest)
      }
      planFields.append(request.requiredHumanSteps.joined(separator: ","))
      guard manifest.bindingDigest == identity.bindingDigest,
        request.planDigest == identity.planDigest,
        request.planDigest == lengthPrefixedDigest(planFields),
        manifest.engine.digest == identity.engineDigest,
        manifest.metadata.digest == identity.metadataDigest,
        manifest.payload.digest == identity.payloadDigest,
        manifest.repairManifest?.digest == identity.repairManifestDigest,
        (request.operation == "repair-installed-system"
          && identity.repairManifestDigest != nil)
          || (request.operation == "install"
            && identity.repairManifestDigest == nil)
      else {
        throw EngineHandoffImportError.bindingMismatch
      }
    }

    private func exactObject(
      _ data: Data,
      keys: Set<String>,
      error: EngineHandoffImportError
    ) throws -> [String: Any] {
      guard
        let object = try JSONSerialization.jsonObject(with: data)
          as? [String: Any],
        Set(object.keys) == keys
      else {
        throw error
      }
      return object
    }

    private func validArtifact(_ artifact: ImportedArtifactRecord) -> Bool {
      isSafeFileName(artifact.fileName)
        && isSHA256Digest(artifact.digest)
        && artifact.sizeBytes > 0
    }

    private func isSafeFileName(_ value: String) -> Bool {
      !value.isEmpty
        && value != "."
        && value != ".."
        && value.utf8.count <= 255
        && !value.utf8.contains(0)
        && !value.contains("/")
        && !value.contains("\\")
        && (value as NSString).lastPathComponent == value
    }

    private func isSHA256Digest(_ value: String) -> Bool {
      SHA256Digest(rawValue: value) != nil
    }

    private func isHexDigest(_ value: String) -> Bool {
      SHA256Digest(hexadecimal: value) != nil
    }

    private func lengthPrefixedDigest(_ fields: [String]) -> String {
      InstallerDigest.lengthPrefixedSHA256(fields).hexadecimal
    }
  }

  private struct ImportedManifest: Decodable, Equatable, Sendable {
    let format: Int
    let bindingDigest: String
    let requestFile: String
    let identityFile: String
    let engine: ImportedArtifactRecord
    let metadata: ImportedArtifactRecord
    let payload: ImportedArtifactRecord
    let repairManifest: ImportedArtifactRecord?
    let restoreImage: ImportedArtifactRecord
    let recoveryTemplate: ImportedArtifactRecord?

    enum CodingKeys: String, CodingKey {
      case format
      case bindingDigest = "binding_digest"
      case requestFile = "request_file"
      case identityFile = "identity_file"
      case engine
      case metadata
      case payload
      case repairManifest = "repair_manifest"
      case restoreImage = "restore_image"
      case recoveryTemplate = "recovery_template"
    }
  }

  private struct ImportedArtifactRecord: Decodable, Equatable, Sendable {
    let fileName: String
    let digest: String
    let sizeBytes: UInt64

    enum CodingKeys: String, CodingKey {
      case fileName = "file_name"
      case digest
      case sizeBytes = "size_bytes"
    }
  }

  private struct ImportedRequest: Decodable, Equatable, Sendable {
    let format: Int
    let operation: String
    let planDigest: String
    let deviceIdentifier: String
    let storeIdentifier: String
    let layoutDigest: String
    let candidateKind: String
    let sourceIdentifier: String
    let offsetBytes: UInt64
    let lengthBytes: UInt64
    let engineVersion: String
    let requiredHumanSteps: [String]

    enum CodingKeys: String, CodingKey {
      case format
      case operation
      case planDigest = "plan_digest"
      case deviceIdentifier = "device_identifier"
      case storeIdentifier = "store_identifier"
      case layoutDigest = "layout_digest"
      case candidateKind = "candidate_kind"
      case sourceIdentifier = "source_identifier"
      case offsetBytes = "offset_bytes"
      case lengthBytes = "length_bytes"
      case engineVersion = "engine_version"
      case requiredHumanSteps = "required_human_steps"
    }
  }

  private struct ImportedIdentity: Decodable, Equatable, Sendable {
    let format: Int
    let bindingDigest: String
    let trustRootFingerprint: String
    let catalogSequence: UInt64
    let catalogPayloadDigest: String
    let planDigest: String
    let engineDigest: String
    let metadataDigest: String
    let payloadDigest: String
    let repairManifestDigest: String?

    enum CodingKeys: String, CodingKey {
      case format
      case bindingDigest = "binding_digest"
      case trustRootFingerprint = "trust_root_fingerprint"
      case catalogSequence = "catalog_sequence"
      case catalogPayloadDigest = "catalog_payload_digest"
      case planDigest = "plan_digest"
      case engineDigest = "engine_digest"
      case metadataDigest = "metadata_digest"
      case payloadDigest = "payload_digest"
      case repairManifestDigest = "repair_manifest_digest"
    }
  }
#endif
