#if os(macOS)
  import Darwin
  import Foundation

  public struct InstallerAssetPreparationRequest: Sendable {
    public let host: AppleSiliconHostInspection
    public let catalogPayload: Data
    public let catalogSignature: Data
    public let trustRoot: AppOwnedTrustRoot
    public let validationTime: Date
    /// The channel whose URL the catalog came from; nil only where there is no
    /// destination to check against.
    public let expectedChannel: String?
    public let previouslyAcceptedCatalog: AcceptedCatalogIdentity?
    public let installerVersion: InstallerVersion?
    public let installerVersionPolicy: InstallerVersionPolicy
    public let isSealedCatalog: Bool
    public let stagingDirectory: URL

    public init(
      host: AppleSiliconHostInspection,
      catalogPayload: Data,
      catalogSignature: Data,
      trustRoot: AppOwnedTrustRoot,
      validationTime: Date,
      expectedChannel: String?,
      previouslyAcceptedCatalog: AcceptedCatalogIdentity? = nil,
      installerVersion: InstallerVersion? = nil,
      installerVersionPolicy: InstallerVersionPolicy = .failClosed,
      isSealedCatalog: Bool = false,
      stagingDirectory: URL
    ) {
      self.host = host
      self.catalogPayload = catalogPayload
      self.catalogSignature = catalogSignature
      self.trustRoot = trustRoot
      self.validationTime = validationTime
      self.expectedChannel = expectedChannel
      self.previouslyAcceptedCatalog = previouslyAcceptedCatalog
      self.installerVersion = installerVersion
      self.installerVersionPolicy = installerVersionPolicy
      self.isSealedCatalog = isSealedCatalog
      self.stagingDirectory = stagingDirectory
    }
  }

  public struct PreparedInstallerAssets: Sendable {
    public let catalogIdentity: AcceptedCatalogIdentity
    public let installer: PinnedInstallerRecord
    public let engine: StagedInstallerArtifact
    public let metadata: StagedInstallerArtifact
    public let payload: StagedInstallerArtifact
    public let repairManifest: StagedInstallerArtifact?
    public let installerCompatibility: InstallerCompatibility?
    public let resolvedHardwareProfile: ResolvedBoardHardwareProfile?

    /// Room beyond the staged downloads for the app handoff's full-copy
    /// fallback and the helper's verified copy, both of which remain on macOS
    /// while the engine checks resize limits.
    public var additionalHandoffBytes: UInt64 {
      let artifacts = [engine, metadata, payload] + (repairManifest.map { [$0] } ?? [])
      var total: UInt64 = 0
      for staged in artifacts {
        let (copies, copyOverflow) = staged.artifact.expectedSizeBytes.multipliedReportingOverflow(
          by: 2)
        let (sum, sumOverflow) = total.addingReportingOverflow(copies)
        guard !copyOverflow, !sumOverflow else {
          return UInt64.max
        }
        total = sum
      }
      return total
    }

    /// What planning withholds from Linux. The payload downloads while the
    /// engine inspects the disk, so the part not yet on the volume is reserved
    /// too; otherwise the ceiling would depend on how far the download got.
    public func planningReserveBytes(payloadBytesOnDisk: UInt64) -> UInt64 {
      let size = payload.artifact.expectedSizeBytes
      let outstanding = size - min(size, payloadBytesOnDisk)
      let (total, overflow) = additionalHandoffBytes.addingReportingOverflow(outstanding)
      return overflow ? UInt64.max : total
    }

    public init(
      catalogIdentity: AcceptedCatalogIdentity,
      installer: PinnedInstallerRecord,
      engine: StagedInstallerArtifact,
      metadata: StagedInstallerArtifact,
      payload: StagedInstallerArtifact,
      repairManifest: StagedInstallerArtifact? = nil,
      installerCompatibility: InstallerCompatibility? = nil,
      resolvedHardwareProfile: ResolvedBoardHardwareProfile? = nil
    ) {
      self.catalogIdentity = catalogIdentity
      self.installer = installer
      self.engine = engine
      self.metadata = metadata
      self.payload = payload
      self.repairManifest = repairManifest
      self.installerCompatibility = installerCompatibility
      self.resolvedHardwareProfile = resolvedHardwareProfile
    }
  }

  public enum InstallerAssetPreparationError: Error, Equatable, Sendable {
    case hostBlocked(String)
    case unsupportedDevice(String)
    /// The channel's verified catalog admits no Mac at all: the channel has
    /// no Mac release yet, whatever this Mac is.
    case noMacRelease
    /// The signed catalog does not list this Mac. Carries the Mac's model
    /// identifier (hw.model) and the catalog's admitted device identifiers so
    /// the app can say which Macs this release supports.
    case notInCatalog(
      deviceIdentifier: String,
      modelIdentifier: String,
      supportedDeviceIdentifiers: [String]
    )
    case deliveryMetadataUnavailable
    case installerOutdated(
      current: InstallerVersion,
      minimum: InstallerVersion,
      downloadURL: URL
    )
    /// The production build did not report a valid `X.Y.Z` bundle version
    /// (fail-closed, whether or not the catalog carries an `installer` block).
    case installerVersionUnavailable(
      minimum: InstallerVersion?,
      downloadURL: URL?
    )
  }

  public struct InstallerAssetPreparer: Sendable {
    private let trustCore: AppleInstallerTrustCore
    private let stager: VerifiedArtifactStager

    public init() {
      trustCore = AppleInstallerTrustCore()
      stager = VerifiedArtifactStager()
    }

    init(stager: VerifiedArtifactStager) {
      trustCore = AppleInstallerTrustCore()
      self.stager = stager
    }

    public func prepare(
      _ request: InstallerAssetPreparationRequest,
      progress: ArtifactStagingProgressHandler? = nil,
      previouslyPrepared: PreparedInstallerAssets? = nil,
      includePayload: Bool = true,
      onCatalogValidated: (@Sendable (AcceptedCatalogIdentity) throws -> Void)? = nil
    ) async throws -> PreparedInstallerAssets {
      let deviceIdentifier = try validateHost(request.host)

      let catalog: ValidatedSupportCatalog
      do {
        catalog = try trustCore.validateSupportCatalog(
          payload: request.catalogPayload,
          signature: request.catalogSignature,
          trustRoot: request.trustRoot,
          now: request.validationTime,
          expectedChannel: request.expectedChannel,
          previouslyAccepted: request.previouslyAcceptedCatalog,
          isSealedCatalog: request.isSealedCatalog,
          currentInstallerVersion: request.installerVersion,
          installerVersionPolicy: request.installerVersionPolicy
        )
      } catch SupportCatalogError.installerOutdated(
        let current, let minimum, let downloadURL
      ) {
        throw InstallerAssetPreparationError.installerOutdated(
          current: current,
          minimum: minimum,
          downloadURL: downloadURL
        )
      } catch SupportCatalogError.installerVersionUnavailable(
        let minimum, let downloadURL
      ) {
        throw InstallerAssetPreparationError.installerVersionUnavailable(
          minimum: minimum,
          downloadURL: downloadURL
        )
      }
      try onCatalogValidated?(catalog.acceptedIdentity)
      if request.installerVersion == nil,
        request.installerVersionPolicy == .failClosed
      {
        throw InstallerAssetPreparationError.installerVersionUnavailable(
          minimum: catalog.effectiveMinimumInstallerVersion(for: deviceIdentifier)
            ?? catalog.installerCompatibility?.minimumVersion,
          downloadURL: catalog.installerCompatibility?.downloadURL
        )
      }
      if let compatibility = catalog.installerCompatibility,
        let current = request.installerVersion
      {
        let effectiveMinimum =
          catalog.effectiveMinimumInstallerVersion(for: deviceIdentifier)
          ?? compatibility.minimumVersion
        if current < effectiveMinimum {
          throw InstallerAssetPreparationError.installerOutdated(
            current: current,
            minimum: effectiveMinimum,
            downloadURL: compatibility.downloadURL
          )
        }
      }
      guard !catalog.deviceIdentifiers.isEmpty else {
        throw InstallerAssetPreparationError.noMacRelease
      }
      guard
        case .admitted(let installer) = catalog.admission(
          for: deviceIdentifier
        )
      else {
        throw InstallerAssetPreparationError.notInCatalog(
          deviceIdentifier: deviceIdentifier,
          modelIdentifier: request.host.identity.model,
          supportedDeviceIdentifiers: catalog.deviceIdentifiers
        )
      }
      guard let delivery = installer.delivery else {
        throw InstallerAssetPreparationError.deliveryMetadataUnavailable
      }
      let resolvedHardwareProfile = CompiledHardwareCapabilityCeiling.resolve(
        deviceIdentifier: deviceIdentifier,
        in: catalog
      )
      // Two releases can name an artifact identically (every channel ships an
      // installer_data.json) with different bytes. Staging by release keeps a
      // channel switch from tripping over the previous channel's download.
      let stagingDirectory = try Self.releaseStagingDirectory(
        for: installer,
        in: request.stagingDirectory
      )
      let retainedRevisions: Set<String> =
        if let previousRevision = previouslyPrepared?.installer.evidenceRevision {
          [previousRevision]
        } else {
          []
        }
      _ = Self.pruneSupersededReleaseDirectories(
        in: request.stagingDirectory,
        keeping: installer.evidenceRevision,
        additionalProtectedRevisions: retainedRevisions
      )

      if let previous = previouslyPrepared, previous.installer == installer {
        var artifacts = [previous.engine, previous.metadata]
        if includePayload {
          artifacts.append(previous.payload)
        }
        artifacts += previous.repairManifest.map { [$0] } ?? []
        let available = artifacts.allSatisfy { staged in
          guard
            staged.fileURL.deletingLastPathComponent().standardizedFileURL
              == stagingDirectory.standardizedFileURL,
            let values = try? staged.fileURL.resourceValues(forKeys: [
              .isRegularFileKey, .fileSizeKey,
            ]),
            values.isRegularFile == true,
            let size = values.fileSize, size >= 0
          else { return false }
          return UInt64(size) == staged.artifact.expectedSizeBytes
        }
        if available {
          // Reuse for planning only. Handoff and root import still verify bytes.
          return PreparedInstallerAssets(
            catalogIdentity: catalog.acceptedIdentity, installer: installer,
            engine: previous.engine, metadata: previous.metadata, payload: previous.payload,
            repairManifest: previous.repairManifest,
            installerCompatibility: catalog.installerCompatibility,
            resolvedHardwareProfile: resolvedHardwareProfile
          )
        }
      }

      async let engine = stager.stage(
        delivery.engine,
        in: stagingDirectory,
        progress: progress
      )
      async let metadata = stager.stage(
        delivery.metadata,
        in: stagingDirectory,
        progress: progress
      )
      async let repairManifest = stageRepairManifest(
        delivery.repairManifest,
        in: stagingDirectory,
        progress: progress
      )
      if includePayload {
        async let payload = stager.stage(
          delivery.payload,
          in: stagingDirectory,
          progress: progress
        )
        return PreparedInstallerAssets(
          catalogIdentity: catalog.acceptedIdentity,
          installer: installer,
          engine: try await engine,
          metadata: try await metadata,
          payload: try await payload,
          repairManifest: try await repairManifest,
          installerCompatibility: catalog.installerCompatibility,
          resolvedHardwareProfile: resolvedHardwareProfile
        )
      }

      let stagedPayload: StagedInstallerArtifact
      if let previous = previouslyPrepared, previous.installer == installer,
        payloadFileIsPresent(previous.payload)
      {
        stagedPayload = previous.payload
      } else {
        stagedPayload = StagedInstallerArtifact(
          artifact: delivery.payload,
          fileURL: stagingDirectory.appendingPathComponent(
            delivery.payload.fileName,
            isDirectory: false
          ),
          reusedExistingFile: false
        )
      }
      return PreparedInstallerAssets(
        catalogIdentity: catalog.acceptedIdentity,
        installer: installer,
        engine: try await engine,
        metadata: try await metadata,
        payload: stagedPayload,
        repairManifest: try await repairManifest,
        installerCompatibility: catalog.installerCompatibility,
        resolvedHardwareProfile: resolvedHardwareProfile
      )
    }

    static func releaseStagingDirectory(
      for installer: PinnedInstallerRecord,
      in stagingDirectory: URL
    ) throws -> URL {
      let revision = installer.evidenceRevision
      guard revision.range(of: "^[0-9a-z][0-9a-z.-]*$", options: .regularExpression) != nil,
        revision != ".", revision != ".."
      else {
        throw InstallerAssetPreparationError.deliveryMetadataUnavailable
      }
      return stagingDirectory.appendingPathComponent(revision, isDirectory: true)
    }

    /// Best-effort cleanup of superseded `omarchy-mac-*` release directories
    /// under `stagingDirectory` so hourly Edge catalog rolls do not accumulate
    /// multi-gigabyte stale payloads on smaller internal SSDs ahead of the
    /// `NativeStubStagingRequirement` free-space preflight.
    @discardableResult
    public static func pruneSupersededReleaseDirectories(
      in stagingDirectory: URL,
      keeping activeRevision: String,
      additionalProtectedRevisions: Set<String> = [],
      channel: String? = nil
    ) -> [URL] {
      guard activeRevision.range(of: "^[0-9a-z][0-9a-z.-]*$", options: .regularExpression) != nil,
        activeRevision != ".", activeRevision != ".."
      else {
        return []
      }
      var rootStat = stat()
      guard Darwin.lstat(stagingDirectory.path, &rootStat) == 0,
        (rootStat.st_mode & S_IFMT) == S_IFDIR,
        rootStat.st_uid == geteuid()
      else {
        return []
      }
      let requiredPrefix: String
      if let channel {
        guard channel.range(of: "^[0-9a-z][0-9a-z.-]*$", options: .regularExpression) != nil else {
          return []
        }
        requiredPrefix = "omarchy-mac-\(channel)-"
      } else {
        requiredPrefix = "omarchy-mac-"
      }
      var protected = additionalProtectedRevisions
      protected.insert(activeRevision)

      guard
        let entries = try? FileManager.default.contentsOfDirectory(
          atPath: stagingDirectory.path
        )
      else {
        return []
      }
      var pruned: [URL] = []
      for entry in entries.sorted() {
        guard !protected.contains(entry),
          entry.hasPrefix(requiredPrefix),
          entry.range(
            of: "^omarchy-mac-[0-9a-z][0-9a-z.-]*$",
            options: .regularExpression
          ) != nil
        else {
          continue
        }
        let candidateURL = stagingDirectory.appendingPathComponent(entry, isDirectory: true)
        var entryStat = stat()
        guard Darwin.lstat(candidateURL.path, &entryStat) == 0,
          (entryStat.st_mode & S_IFMT) == S_IFDIR,
          entryStat.st_dev == rootStat.st_dev,
          entryStat.st_uid == rootStat.st_uid,
          directoryTreeStaysOnDevice(
            at: candidateURL.path,
            expectedDevice: rootStat.st_dev,
            expectedOwner: rootStat.st_uid
          )
        else {
          continue
        }
        if (try? FileManager.default.removeItem(at: candidateURL)) != nil {
          pruned.append(candidateURL)
        }
      }
      return pruned
    }

    private static func directoryTreeStaysOnDevice(
      at path: String,
      expectedDevice: dev_t,
      expectedOwner: uid_t
    ) -> Bool {
      let fd = Darwin.open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else { return false }
      var dirStat = stat()
      guard fstat(fd, &dirStat) == 0,
        (dirStat.st_mode & S_IFMT) == S_IFDIR,
        dirStat.st_dev == expectedDevice,
        dirStat.st_uid == expectedOwner
      else {
        Darwin.close(fd)
        return false
      }
      guard let dir = fdopendir(fd) else {
        Darwin.close(fd)
        return false
      }
      defer { closedir(dir) }
      while let ent = readdir(dir) {
        let name = withUnsafePointer(to: ent.pointee.d_name) {
          $0.withMemoryRebound(to: CChar.self, capacity: Int(ent.pointee.d_namlen) + 1) {
            String(cString: $0)
          }
        }
        if name == "." || name == ".." { continue }
        var childStat = stat()
        guard fstatat(dirfd(dir), name, &childStat, AT_SYMLINK_NOFOLLOW) == 0,
          childStat.st_dev == expectedDevice,
          childStat.st_uid == expectedOwner
        else {
          return false
        }
        if (childStat.st_mode & S_IFMT) == S_IFDIR {
          let childPath = (path as NSString).appendingPathComponent(name)
          if !directoryTreeStaysOnDevice(
            at: childPath,
            expectedDevice: expectedDevice,
            expectedOwner: expectedOwner
          ) {
            return false
          }
        }
      }
      return true
    }

    private func stageRepairManifest(
      _ artifact: PinnedInstallerArtifact?,
      in stagingDirectory: URL,
      progress: ArtifactStagingProgressHandler?
    ) async throws -> StagedInstallerArtifact? {
      guard let artifact else {
        return nil
      }
      return try await stager.stage(
        artifact,
        in: stagingDirectory,
        progress: progress
      )
    }

    public func stagePayload(
      _ artifact: PinnedInstallerArtifact,
      in stagingDirectory: URL,
      progress: ArtifactStagingProgressHandler? = nil
    ) async throws -> StagedInstallerArtifact {
      try await stager.stage(
        artifact,
        in: stagingDirectory,
        progress: progress
      )
    }

    private func payloadFileIsPresent(_ staged: StagedInstallerArtifact) -> Bool {
      guard
        let values = try? staged.fileURL.resourceValues(forKeys: [
          .isRegularFileKey, .fileSizeKey,
        ]),
        values.isRegularFile == true,
        let size = values.fileSize, size >= 0
      else {
        return false
      }
      return UInt64(size) == staged.artifact.expectedSizeBytes
    }

    func validateHost(
      _ host: AppleSiliconHostInspection
    ) throws -> String {
      if case .blocked(let reason) = host.eligibility {
        throw InstallerAssetPreparationError.hostBlocked(reason)
      }
      return host.identity.deviceIdentifier
    }
  }
#endif
