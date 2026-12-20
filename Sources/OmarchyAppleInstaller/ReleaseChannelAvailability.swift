#if os(macOS)
  import Foundation

  /// What one release channel offers this Mac, as the channel menu shows it.
  ///
  /// Only a verified catalog can say "no release" or "not for this Mac": a
  /// channel whose catalog cannot be fetched or verified is `checkFailed`,
  /// never mistaken for an empty one.
  public enum ReleaseChannelAvailability: Equatable, Sendable {
    /// The verified catalog admits this Mac.
    case available
    /// The verified catalog admits no Mac at all.
    case noRelease
    /// The verified catalog admits other Macs but not this one.
    case modelUnavailable(supportedDeviceIdentifiers: [String])
    /// The verified catalog requires a newer installer version (globally, via
    /// the frozen compatibility preamble on a newer schema, or for this Mac's
    /// per-board minimum).
    case installerOutdated(minimumVersion: InstallerVersion, downloadURL: URL)
    case checkFailed(ReleaseChannelCheckFailure)

    public init(admittedDeviceIdentifiers: [String], deviceIdentifier: String) {
      if admittedDeviceIdentifiers.isEmpty {
        self = .noRelease
      } else if admittedDeviceIdentifiers.contains(deviceIdentifier) {
        self = .available
      } else {
        self = .modelUnavailable(supportedDeviceIdentifiers: admittedDeviceIdentifiers)
      }
    }

    public init(
      catalog: ValidatedSupportCatalog,
      deviceIdentifier: String,
      installerVersion: InstallerVersion? = nil,
      installerVersionPolicy: InstallerVersionPolicy = .skipWhenUnknown
    ) {
      if installerVersion == nil, installerVersionPolicy == .failClosed {
        if let compatibility = catalog.installerCompatibility {
          let effectiveMinimum =
            catalog.effectiveMinimumInstallerVersion(for: deviceIdentifier)
            ?? compatibility.minimumVersion
          self = .installerOutdated(
            minimumVersion: effectiveMinimum,
            downloadURL: compatibility.downloadURL
          )
        } else {
          self = .checkFailed(.verification)
        }
        return
      }
      if let compatibility = catalog.installerCompatibility,
        let current = installerVersion
      {
        let effectiveMinimum =
          catalog.effectiveMinimumInstallerVersion(for: deviceIdentifier)
          ?? compatibility.minimumVersion
        if current < effectiveMinimum {
          self = .installerOutdated(
            minimumVersion: effectiveMinimum,
            downloadURL: compatibility.downloadURL
          )
          return
        }
      }
      self.init(
        admittedDeviceIdentifiers: catalog.deviceIdentifiers,
        deviceIdentifier: deviceIdentifier
      )
    }

    public init(checkError error: any Error) {
      self = .checkFailed(ReleaseChannelCheckFailure(error))
    }

    /// Whether choosing this channel can lead anywhere. A channel that could
    /// not be checked stays selectable, so choosing it retries; an outdated
    /// channel stays selectable so continuing offers the download link.
    public var isSelectable: Bool {
      switch self {
      case .available, .installerOutdated, .checkFailed: true
      case .noRelease, .modelUnavailable: false
      }
    }
  }

  public enum ReleaseChannelCheckFailure: Equatable, Sendable {
    /// The catalog could not be downloaded.
    case network
    /// A catalog arrived but failed its signature, format, or rollback check,
    /// or this app's own release configuration could not be read.
    case verification

    public init(_ error: any Error) {
      if error is URLError {
        self = .network
        return
      }
      switch error as? InstallerReleaseConfigurationError {
      case .unexpectedHTTPStatus:
        self = .network
      default:
        self = .verification
      }
    }
  }

  extension InstallerReleaseAssetCoordinator {
    /// Reads one channel's signed catalog and says what it offers this Mac.
    /// Read-only: it checks the rollback floor and installer-version floor
    /// (including per-board `minimumInstallerVersion` and frozen preamble
    /// upgrade prompts) without recording rollback state.
    public func availability(
      configuration: InstallerReleaseConfiguration,
      channel: ReleaseChannel,
      deviceIdentifier: String,
      validationTime: Date,
      previouslyAcceptedCatalog: AcceptedCatalogIdentity?,
      installerVersion: InstallerVersion? = nil,
      installerVersionPolicy: InstallerVersionPolicy = .skipWhenUnknown
    ) async -> ReleaseChannelAvailability {
      do {
        let catalog = try await validatedCatalog(
          configuration: configuration,
          channel: channel,
          validationTime: validationTime,
          previouslyAcceptedCatalog: previouslyAcceptedCatalog,
          installerVersion: installerVersion,
          installerVersionPolicy: installerVersionPolicy
        )
        return ReleaseChannelAvailability(
          catalog: catalog,
          deviceIdentifier: deviceIdentifier,
          installerVersion: installerVersion,
          installerVersionPolicy: installerVersionPolicy
        )
      } catch SupportCatalogError.installerOutdated(_, let minimum, let downloadURL) {
        return .installerOutdated(
          minimumVersion: minimum,
          downloadURL: downloadURL
        )
      } catch SupportCatalogError.installerVersionUnavailable(let minimum, let downloadURL) {
        return .installerOutdated(
          minimumVersion: minimum,
          downloadURL: downloadURL
        )
      } catch {
        return ReleaseChannelAvailability(checkError: error)
      }
    }
  }
#endif
