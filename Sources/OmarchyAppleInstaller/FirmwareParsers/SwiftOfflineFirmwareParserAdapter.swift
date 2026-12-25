#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation

  /// Adapter B implementing `OfflineFirmwareParsing` purely in Swift (zero Python
  /// subprocesses, zero live host probes, zero raw `/dev/rdisk` handles, and zero
  /// `MSRk-*` device-private root-key reads or outputs).
  ///
  /// Consumes the exact same validated, allowlisted, symlink-free
  /// `AcquiredFirmwareBundle` contract as Adapter A
  /// (`PythonOfflineFirmwareParserAdapter`), stages verified bytes once from pinned
  /// descriptors into an isolated `0700` scratch directory, runs Phase 6's pure-Swift
  /// peripheral parsers in deterministic parity order, verifies all 5 output contract
  /// artifacts through `FirmwareOutputContractVerifier`, enforces shared
  /// required-vs-optional peripheral rules, and atomically publishes `vendorfw/` and
  /// `asahi/` into `outputDirectory`.
  public struct SwiftOfflineFirmwareParserAdapter: OfflineFirmwareParsing, Sendable {
    public let expectedOwner: uid_t
    public let limits: FirmwareCaptureLimits
    public let pinned25G83RadioPins: [String: PinnedRadio25G83Pin]
    public let policyPinConfiguration: SwiftMT7932PolicyPinConfiguration

    public init(
      expectedOwner: uid_t = geteuid(),
      limits: FirmwareCaptureLimits = .default,
      pinned25G83RadioPins: [String: PinnedRadio25G83Pin] = FirmwareAcquisitionManifest
        .authoritative25G83RadioPins,
      policyPinConfiguration: SwiftMT7932PolicyPinConfiguration = .pinned25G83
    ) {
      self.expectedOwner = expectedOwner
      self.limits = limits
      self.pinned25G83RadioPins = pinned25G83RadioPins
      self.policyPinConfiguration = policyPinConfiguration
    }

    public func parse(
      bundle: AcquiredFirmwareBundle,
      outputDirectory: URL
    ) throws -> ParsedFirmwareArtifacts {
      // 1. Re-validate bundle on disk and retain the single validated rootFD
      // across both verified file loading and post-parse peripheral checks so
      // bundleDirectoryURL is never reopened by path.
      let (revalidatedBundle, bundleRootFD) =
        try OfflineFirmwareAdapterSupport.revalidateBundleWithPinnedRoot(
          bundle,
          expectedOwner: expectedOwner,
          limits: limits,
          pinned25G83RadioPins: pinned25G83RadioPins
        )
      defer { Darwin.close(bundleRootFD) }

      // 2. Validate outputDirectory is an existing, empty, private 0700 directory
      // disjoint from bundleDirectoryURL.
      let (canonicalOutput, outputFD, outputDev) =
        try OfflineFirmwareAdapterSupport.openValidatedEmptyOutputDirectory(
          outputDirectory,
          bundleDirectoryURL: revalidatedBundle.bundleDirectoryURL,
          expectedOwner: expectedOwner
        )
      defer { Darwin.close(outputFD) }

      // 3. Read all manifest-declared bundle files once via the pinned rootFD,
      // re-checking regular/single-link/owner/device/0600 metadata and exact SHA-256
      // digests to eliminate any post-validation TOCTOU window.
      let verifiedFiles = try readVerifiedBundleFiles(revalidatedBundle, rootFD: bundleRootFD)

      // 4. Create isolated 0700 sibling scratch directory alongside outputDirectory
      // so atomic publish stays on the same volume and cleanup runs unconditionally.
      let (scratchParentFD, scratchName, scratchURL, scratchFD) =
        try OfflineFirmwareAdapterSupport.createPrivateScratchDirectory(
          alongside: canonicalOutput,
          expectedOwner: expectedOwner,
          expectedDev: outputDev
        )
      defer {
        Darwin.close(scratchFD)
        FirmwareBundlePOSIX.removeTreeDescriptorRelative(
          parentFD: scratchParentFD,
          name: scratchName
        )
        Darwin.close(scratchParentFD)
      }

      let workURL = try OfflineFirmwareAdapterSupport.createPrivateSubdir(
        parentFD: scratchFD,
        parentURL: scratchURL,
        name: "work"
      )
      let stageOutputURL = try OfflineFirmwareAdapterSupport.createPrivateSubdir(
        parentFD: scratchFD,
        parentURL: scratchURL,
        name: "stage-output"
      )

      let workFD = open(workURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard workFD >= 0 else {
        throw OfflineFirmwareParserError.processSetupFailed
      }
      defer { Darwin.close(workFD) }

      // 5. Run pure-Swift offline collectors in exact parity order with Adapter A.
      let parseOutcome = try runPureSwiftCollectors(
        manifest: revalidatedBundle.manifest,
        verifiedFiles: verifiedFiles,
        workFD: workFD,
        workURL: workURL
      )

      // 6. Stage all 5 output artifacts into private 0700 stageOutputURL with
      // strict 0600 permissions and checked fsync.
      try writeStagedOutputContract(
        vendorArtifacts: parseOutcome.vendorArtifacts,
        fallbackTarGz: parseOutcome.fallbackTarGz,
        stageOutputURL: stageOutputURL
      )

      // 7. Independently verify all 5 artifacts in memory BEFORE publishing.
      let verifiedContract: VerifiedFirmwareOutputContract
      do {
        verifiedContract = try FirmwareOutputContractVerifier.verify(
          outputDirectory: stageOutputURL,
          expectedOwner: expectedOwner
        )
      } catch let error as FirmwareOutputContractError {
        throw OfflineFirmwareParserError.outputContractViolation(error)
      }

      // 8. Enforce shared required-vs-optional peripheral contract using our
      // already-pinned bundleRootFD and preloaded verified arm-io/spi2 snapshot.
      let preloadedSPI2 = revalidatedBundle.manifest.ioregSnapshots.armIOSPI2Plist.flatMap {
        verifiedFiles[$0.relativePath]
      }
      try OfflineFirmwareAdapterSupport.enforcePeripheralRequirements(
        bundle: revalidatedBundle,
        snapshot: verifiedContract.paritySnapshot,
        pinnedBundleRootFD: bundleRootFD,
        preloadedVerifiedSPI2Data: preloadedSPI2,
        expectedOwner: expectedOwner,
        limits: limits
      )

      // 9. Atomically publish verified vendorfw/ and asahi/ into outputDirectory.
      try OfflineFirmwareAdapterSupport.publishStagedOutput(
        from: stageOutputURL,
        toOutputFD: outputFD
      )

      return ParsedFirmwareArtifacts(
        outputDirectoryURL: canonicalOutput,
        deviceClass: revalidatedBundle.manifest.host.deviceClass,
        firmwareTar: verifiedContract.firmwareTar,
        firmwareCPIO: verifiedContract.firmwareCPIO,
        manifestTxt: verifiedContract.manifestTxt,
        optionalASMediaBinary: verifiedContract.optionalASMediaBinary,
        fallbackArchiveTarGz: verifiedContract.fallbackArchiveTarGz,
        manifestEntryCount: verifiedContract.manifestEntryCount,
        warnings: parseOutcome.warnings,
        paritySnapshot: verifiedContract.paritySnapshot,
        selectedWiFiFromSystem: parseOutcome.selectedWiFiFromSystem
      )
    }

    // MARK: - Core Pure-Swift Collection Pipeline

    private struct PureSwiftParseOutcome {
      let vendorArtifacts: SwiftVendorFirmwareArtifacts
      let fallbackTarGz: Data
      let warnings: [OfflineFirmwareWarning]
      let selectedWiFiFromSystem: Bool?
    }

    private func runPureSwiftCollectors(
      manifest: FirmwareAcquisitionManifest,
      verifiedFiles: [String: Data],
      workFD: Int32,
      workURL: URL
    ) throws -> PureSwiftParseOutcome {
      let host = manifest.host
      let deviceClass = host.deviceClass
      let machine = deviceClass.hasSuffix("ap") ? String(deviceClass.dropLast(2)) : deviceClass
      let isNeo = deviceClass == "j700ap"
      let required = Set(host.requiredPeripherals)

      var warnings: [OfflineFirmwareWarning] = []
      var fallbackMembers: [String: Data] = [:]
      var builder = SwiftFirmwareArchiveBuilder()

      // Stage verified inputs into isolated symlink-free work subdirectories.
      var recoveryWiFiDir: URL?
      if !manifest.recoveryInputs.wifiFiles.isEmpty || !manifest.recoveryInputs.wifiAliases.isEmpty
      {
        for entry in manifest.recoveryInputs.wifiFiles {
          let sub = try strippingPrefix("recovery_inputs/wifi/", from: entry.relativePath)
          try writeStagedFile(
            workFD: workFD,
            relativePath: "recovery/usr/share/firmware/wifi/\(sub)",
            data: try requireVerifiedData(entry.relativePath, from: verifiedFiles)
          )
        }
        let recoveryWiFiRelative = "recovery/usr/share/firmware/wifi"
        recoveryWiFiDir = workURL.appendingPathComponent(recoveryWiFiRelative, isDirectory: true)
        if manifest.recoveryInputs.wifiFiles.isEmpty {
          try FileManager.default.createDirectory(
            at: recoveryWiFiDir!,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
          )
        }
      }

      var recoveryBTDir: URL?
      if !manifest.recoveryInputs.bluetoothFiles.isEmpty {
        for entry in manifest.recoveryInputs.bluetoothFiles {
          let sub = try strippingPrefix("recovery_inputs/bluetooth/", from: entry.relativePath)
          let data = try requireVerifiedData(entry.relativePath, from: verifiedFiles)
          try writeStagedFile(
            workFD: workFD,
            relativePath: "recovery/usr/share/firmware/bluetooth/\(sub)",
            data: data
          )
          fallbackMembers["firmware/bluetooth/\(sub)"] = data
        }
        recoveryBTDir =
          workURL
          .appendingPathComponent("recovery", isDirectory: true)
          .appendingPathComponent("usr", isDirectory: true)
          .appendingPathComponent("share", isDirectory: true)
          .appendingPathComponent("firmware", isDirectory: true)
          .appendingPathComponent("bluetooth", isDirectory: true)
      }

      var recoveryUsrDir: URL?
      if !manifest.recoveryInputs.cameraDaemons.isEmpty {
        for entry in manifest.recoveryInputs.cameraDaemons {
          let sub = try strippingPrefix("recovery_inputs/", from: entry.relativePath)
          try writeStagedFile(
            workFD: workFD,
            relativePath: "recovery/\(sub)",
            data: try requireVerifiedData(entry.relativePath, from: verifiedFiles)
          )
        }
        recoveryUsrDir =
          workURL
          .appendingPathComponent("recovery", isDirectory: true)
          .appendingPathComponent("usr", isDirectory: true)
      }

      var systemWiFiDir: URL?
      if (!manifest.installedSystemWiFi.files.isEmpty
        || !manifest.installedSystemWiFi.wifiAliases.isEmpty)
        && manifest.installedSystemWiFi.sourceVolumeReadOnly
      {
        for entry in manifest.installedSystemWiFi.files {
          let sub = try strippingPrefix("installed_system_wifi/", from: entry.relativePath)
          try writeStagedFile(
            workFD: workFD,
            relativePath: "system_wifi/\(sub)",
            data: try requireVerifiedData(entry.relativePath, from: verifiedFiles)
          )
        }
        systemWiFiDir = workURL.appendingPathComponent("system_wifi", isDirectory: true)
        if manifest.installedSystemWiFi.files.isEmpty {
          try FileManager.default.createDirectory(
            at: systemWiFiDir!,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
          )
        }
      }

      var fudDir: URL?
      if !manifest.ipswInputs.fudFirmwareFiles.isEmpty {
        for entry in manifest.ipswInputs.fudFirmwareFiles {
          let sub = try strippingPrefix("ipsw_inputs/fud_firmware/", from: entry.relativePath)
          let data = try requireVerifiedData(entry.relativePath, from: verifiedFiles)
          try writeStagedFile(
            workFD: workFD,
            relativePath: "fud_firmware/\(sub)",
            data: data
          )
          fallbackMembers["fud_firmware/\(sub)"] = data
        }
        fudDir = workURL.appendingPathComponent("fud_firmware", isDirectory: true)
      }

      var recoveryMtDir: URL?
      if !manifest.recoveryInputs.multitouchFiles.isEmpty {
        for entry in manifest.recoveryInputs.multitouchFiles {
          let sub = try strippingPrefix("recovery_inputs/multitouch/", from: entry.relativePath)
          let data = try requireVerifiedData(entry.relativePath, from: verifiedFiles)
          try writeStagedFile(
            workFD: workFD,
            relativePath: "recovery_multitouch/\(sub)",
            data: data
          )
          fallbackMembers["firmware/multitouch/\(sub)"] = data
        }
        recoveryMtDir = workURL.appendingPathComponent("recovery_multitouch", isDirectory: true)
      }

      var kernelcachePath: URL?
      var kernelcacheBytes: Data?
      if let ipswKernel = manifest.ipswInputs.kernelcache {
        let kcName = basename(of: ipswKernel.relativePath)
        let data = try requireVerifiedData(ipswKernel.relativePath, from: verifiedFiles)
        try writeStagedFile(
          workFD: workFD,
          relativePath: "kernel/\(kcName)",
          data: data
        )
        kernelcacheBytes = data
        kernelcachePath =
          workURL
          .appendingPathComponent("kernel", isDirectory: true)
          .appendingPathComponent(kcName, isDirectory: false)
      } else if let firstKernel = manifest.recoveryInputs.kernelFiles.first {
        let kcName = basename(of: firstKernel.relativePath)
        let data = try requireVerifiedData(firstKernel.relativePath, from: verifiedFiles)
        try writeStagedFile(
          workFD: workFD,
          relativePath: "kernel/\(kcName)",
          data: data
        )
        kernelcacheBytes = data
        kernelcachePath =
          workURL
          .appendingPathComponent("kernel", isDirectory: true)
          .appendingPathComponent(kcName, isDirectory: false)
      }

      // 1. Wi-Fi (Recovery + sealed read-only installed-macOS fallback)
      var recoveryWiFiFiles: [(String, SwiftFirmwareFile)] = []
      var recoveryWiFiMap: [String: Data] = [:]
      if let recoveryWiFiDir {
        do {
          recoveryWiFiFiles = try SwiftWiFiFirmwareParser.collect(
            from: recoveryWiFiDir,
            skipUpstreamC2: false,
            aliases: manifest.recoveryInputs.wifiAliases,
            maxFiles: limits.maxFileCount,
            maxAliases: limits.maxWiFiAliasCount
          )
        } catch {
          throw parserFailure(
            code: "wifi_firmware_failed",
            message: "Recovery Wi-Fi firmware collection failed: \(error)"
          )
        }
        recoveryWiFiMap = try uniqueDataMap(recoveryWiFiFiles, errorCode: "wifi_firmware_failed")
      }

      // Prepare optional Apple N1 (Centauri) Wi-Fi/Bluetooth firmware early so
      // Broadcom-only wlan_plist / radio checks can be bypassed iff Centauri
      // personalization succeeds.
      var centauriPrepared: (package: [String: Data], fallback: [String: Data])?
      if !manifest.ipswInputs.centauriFiles.isEmpty {
        let ticketRel = "ipsw_inputs/centauri/centauri.\(deviceClass).im4m"
        let imageBytes = try requireVerifiedData(
          "ipsw_inputs/centauri/ftab.bin", from: verifiedFiles)
        let ticketBytes = try requireVerifiedData(ticketRel, from: verifiedFiles)
        do {
          let personalized = try CentauriFirmware.personalize(
            image: imageBytes, ticket: ticketBytes)
          centauriPrepared = (
            package: [CentauriFirmware.firmwareName(machine: machine): personalized],
            fallback: CentauriFirmware.fallback(
              machine: machine,
              image: imageBytes,
              ticket: ticketBytes
            )
          )
        } catch {
          warnings.append(
            OfflineFirmwareWarning(
              code: "centauri_firmware_skipped",
              message: NativeCentauriFirmware.warningLine(String(describing: error))
            )
          )
        }
      }

      var broadcomBoard: String?
      var wlanBoardError: String?
      if !isNeo && centauriPrepared == nil, let wlanEntry = manifest.ioregSnapshots.wlanPlist {
        let wlanData = try requireVerifiedData(wlanEntry.relativePath, from: verifiedFiles)
        do {
          broadcomBoard = try SwiftWiFiFirmwareParser.parseBroadcomBoard(fromIORegPlist: wlanData)
        } catch {
          wlanBoardError = "\(machine): \(error)"
        }
      } else if !isNeo && centauriPrepared == nil {
        throw parserFailure(
          code: "wifi_firmware_failed",
          message: "required Broadcom wlan ioreg snapshot (wlan_plist) is missing"
        )
      }

      var wifiSources: [[String: Data]] = [recoveryWiFiMap]
      var selectedWiFiFiles = recoveryWiFiFiles
      var selectedWiFiMap = recoveryWiFiMap
      var selectedWiFiFromSystem = false

      let isAuthoritativeSealedWiFi =
        !isNeo && centauriPrepared == nil && recoveryWiFiDir == nil && systemWiFiDir != nil
      if isAuthoritativeSealedWiFi && (wlanBoardError != nil || broadcomBoard == nil) {
        let detail = wlanBoardError ?? "no Broadcom wlan board detected from wlan_plist"
        throw parserFailure(
          code: "wifi_firmware_failed",
          message: "Sealed IPSW Wi-Fi firmware requires a valid Broadcom board: \(detail)"
        )
      }

      if wlanBoardError == nil, let board = broadcomBoard, let systemWiFiDir {
        if isAuthoritativeSealedWiFi {
          let systemFiles: [(String, SwiftFirmwareFile)]
          do {
            systemFiles = try SwiftWiFiFirmwareParser.collect(
              from: systemWiFiDir,
              skipUpstreamC2: false,
              aliases: manifest.installedSystemWiFi.wifiAliases,
              maxFiles: limits.maxFileCount,
              maxAliases: limits.maxWiFiAliasCount
            )
          } catch {
            throw parserFailure(
              code: "wifi_firmware_failed",
              message: "Sealed IPSW Wi-Fi firmware collection failed: \(error)"
            )
          }
          let systemMap = try uniqueDataMap(systemFiles, errorCode: "wifi_firmware_failed")
          guard !systemFiles.isEmpty,
            SwiftWiFiFirmwareParser.carriesWiFi(outputs: systemMap, board: board)
          else {
            throw parserFailure(
              code: "wifi_firmware_failed",
              message: "Sealed IPSW Wi-Fi firmware carried no usable files for board \(board)"
            )
          }
          if let required = NativeSystemWiFiFirmware.m4ProMaxWiFi[machine] {
            let missing = SwiftWiFiFirmwareParser.missingWiFi(
              outputs: systemMap,
              chip: required.chip,
              board: board
            )
            guard missing.isEmpty else {
              throw parserFailure(
                code: "wifi_firmware_failed",
                message: "Sealed IPSW Wi-Fi firmware incomplete for \(machine) (\(board)): "
                  + missing.joined(separator: ", ")
              )
            }
          }
          wifiSources = [systemMap]
          selectedWiFiFiles = systemFiles
          selectedWiFiMap = systemMap
          selectedWiFiFromSystem = true
        } else {
          do {
            let systemFiles = try SwiftWiFiFirmwareParser.collect(
              from: systemWiFiDir,
              skipUpstreamC2: false,
              aliases: manifest.installedSystemWiFi.wifiAliases,
              maxFiles: limits.maxFileCount,
              maxAliases: limits.maxWiFiAliasCount
            )
            let systemMap = try uniqueDataMap(systemFiles, errorCode: "wifi_firmware_failed")
            wifiSources.append(systemMap)
            if SwiftWiFiFirmwareParser.selectWiFiSource(
              board: board,
              system: systemMap,
              recovery: recoveryWiFiMap
            ) == .system {
              selectedWiFiFiles = systemFiles
              selectedWiFiMap = systemMap
              selectedWiFiFromSystem = true
            }
          } catch {
            recordWarning(
              &warnings,
              code: "installed_wifi_unreadable",
              message: "Installed macOS Wi-Fi firmware unreadable: \(error)"
            )
          }
        }
      }

      if !selectedWiFiFiles.isEmpty {
        try addSortedToBuilder(&builder, files: selectedWiFiFiles)
      }
      func addWiFiFallbackMembers(
        prefix: String,
        files: [FirmwareCapturedFile],
        aliases: [String: String]
      ) throws {
        for entry in files {
          let sub = try strippingPrefix(prefix, from: entry.relativePath)
          fallbackMembers["firmware/wifi/\(sub)"] = try requireVerifiedData(
            entry.relativePath, from: verifiedFiles)
        }
        for alias in aliases.keys.sorted() {
          guard
            let resolvedSub = try resolveWiFiAliasSubpath(
              start: alias,
              aliases: aliases
            )
          else { continue }
          if let targetData = verifiedFiles["\(prefix)\(resolvedSub)"] {
            fallbackMembers["firmware/wifi/\(alias)"] = targetData
          }
        }
      }
      if selectedWiFiFromSystem {
        try addWiFiFallbackMembers(
          prefix: "installed_system_wifi/",
          files: manifest.installedSystemWiFi.files,
          aliases: manifest.installedSystemWiFi.wifiAliases
        )
      } else {
        try addWiFiFallbackMembers(
          prefix: "recovery_inputs/wifi/",
          files: manifest.recoveryInputs.wifiFiles,
          aliases: manifest.recoveryInputs.wifiAliases
        )
      }

      // 2. Bluetooth (Broadcom Recovery tree)
      var bluetoothMap: [String: Data] = [:]
      if let recoveryBTDir {
        let btFiles: [(String, SwiftFirmwareFile)]
        do {
          btFiles = try SwiftBluetoothFirmwareParser.collect(from: recoveryBTDir)
        } catch {
          throw parserFailure(
            code: "bluetooth_firmware_failed",
            message: "Bluetooth firmware collection failed: \(error)"
          )
        }
        bluetoothMap = try uniqueDataMap(btFiles, errorCode: "bluetooth_firmware_failed")
        try addSortedToBuilder(&builder, files: btFiles)
      }

      // Enforce Broadcom Wi-Fi/BT requirement when ADT declares a Broadcom board.
      if !isNeo && centauriPrepared == nil {
        if let wlanBoardError {
          throw parserFailure(
            code: "wifi_firmware_failed",
            message: "Wi-Fi firmware collection failed: \(wlanBoardError)"
          )
        }
        do {
          try SwiftWiFiFirmwareParser.validateBroadcomRadios(
            machine: machine,
            board: broadcomBoard,
            sources: wifiSources,
            selectedWiFi: selectedWiFiMap,
            bluetooth: bluetoothMap
          )
        } catch {
          throw parserFailure(
            code: "wifi_firmware_failed",
            message: "Wi-Fi firmware collection failed: \(error)"
          )
        }
        if required.contains(.wifi) && selectedWiFiMap.isEmpty {
          throw parserFailure(
            code: "wifi_firmware_failed",
            message: "required Wi-Fi firmware is missing"
          )
        }
        if required.contains(.bluetooth) && bluetoothMap.isEmpty {
          throw parserFailure(
            code: "bluetooth_firmware_failed",
            message: "required Bluetooth firmware is missing"
          )
        }
      }

      // 3. Multitouch (FUD IM4P + Recovery multitouch + raw tpmtfw/dfrmtfw .bin)
      var mtByName: [String: SwiftFirmwareFile] = [:]
      if let fudDir {
        let fudFiles: [(String, SwiftFirmwareFile)]
        do {
          fudFiles = try SwiftMultitouchFirmwareParser.collect(from: fudDir)
        } catch {
          throw parserFailure(
            code: "multitouch_firmware_failed",
            message: "Multitouch firmware collection failed: \(error)"
          )
        }
        for (name, file) in fudFiles.sorted(by: { $0.0 < $1.0 }) {
          mtByName[name] = file
        }
      }
      if let recoveryMtDir {
        let recFiles: [(String, SwiftFirmwareFile)]
        do {
          recFiles = try SwiftMultitouchFirmwareParser.collect(from: recoveryMtDir)
        } catch {
          throw parserFailure(
            code: "multitouch_firmware_failed",
            message: "Multitouch firmware collection failed: \(error)"
          )
        }
        for (name, file) in recFiles.sorted(by: { $0.0 < $1.0 }) {
          if mtByName[name] == nil {
            mtByName[name] = file
          }
        }
      }
      for entry in manifest.recoveryInputs.multitouchFiles {
        let base = basename(of: entry.relativePath)
        if (base.hasPrefix("tpmtfw-") || base.hasPrefix("dfrmtfw-")) && base.hasSuffix(".bin") {
          let fwName = "apple/\(base)"
          if mtByName[fwName] == nil {
            let data = try requireVerifiedData(entry.relativePath, from: verifiedFiles)
            mtByName[fwName] = SwiftFirmwareFile(name: fwName, data: data)
          }
        }
      }
      let mtSorted = mtByName.keys.sorted().compactMap { key in
        mtByName[key].map { (key, $0) }
      }
      if !mtSorted.isEmpty {
        try addSortedToBuilder(&builder, files: mtSorted)
      }
      if required.contains(.multitouch) && mtSorted.isEmpty {
        throw parserFailure(
          code: "multitouch_firmware_failed",
          message: "required multitouch firmware is missing"
        )
      }

      // 4. ISP Camera (both appleh13camerad and appleh16camerad across usr/sbin & usr/libexec,
      //    Phase 0 IMX958 + IMX558 decoupled from j700ap)
      var ispFiles: [(String, SwiftFirmwareFile)] = []
      if let recoveryUsrDir {
        do {
          ispFiles = try SwiftISPFirmwareParser.collect(from: recoveryUsrDir)
          try addSortedToBuilder(&builder, files: ispFiles)
          let daemons = try SwiftISPFirmwareParser.collectDaemons(
            recoveryRoot: workURL.appendingPathComponent("recovery", isDirectory: true)
          )
          for daemon in daemons {
            fallbackMembers[daemon.name] = daemon.data
          }
        } catch let error as OfflineFirmwareParserError {
          throw error
        } catch {
          throw parserFailure(
            code: "camera_firmware_failed",
            message: "Camera firmware collection failed: \(error)"
          )
        }
      }
      if isNeo {
        let ispNames = Set(ispFiles.map(\.0))
        let requiredNeoISP = Set(
          SwiftISPFirmwareParser.neoRequiredSensors.map { "apple/isp_\($0).dat" }
        )
        let missingNeoISP = requiredNeoISP.subtracting(ispNames).sorted()
        if !missingNeoISP.isEmpty {
          throw parserFailure(
            code: "neo_camera_firmware_missing",
            message: "MacBook Neo camera firmware is missing: "
              + missingNeoISP.joined(separator: ", ")
          )
        }
      } else if required.contains(.camera) && ispFiles.isEmpty {
        throw parserFailure(
          code: "camera_firmware_failed",
          message: "required ISP camera firmware is missing"
        )
      }

      // 5. Kernel / ASMedia (IPSW/Recovery kernelcache with recovery_asmedia fallback)
      var asmediaCollected = false
      var kernelError: Error?
      if let kernelcachePath {
        do {
          let kernFiles = try SwiftKernelFirmwareParser.collect(from: kernelcachePath)
          try addSortedToBuilder(&builder, files: kernFiles)
          asmediaCollected = kernFiles.contains {
            $0.0 == FirmwareOutputContractVerifier.asmediaManifestKey
          }
        } catch let error as OfflineFirmwareParserError {
          throw error
        } catch {
          kernelError = error
        }
      }
      // 5b. ProRes init rows from stub kernelcache (independent of ASMedia extraction):
      // T6031, T6032, T6040, T6041, T6050, T8132, T8142, T8152, incl. standalone tables.
      if let rawKC = kernelcacheBytes,
        host.chipID.hasPrefix("0x"),
        let chipID = UInt64(host.chipID.dropFirst(2), radix: 16),
        ProResInitFirmware.applies(toChipID: chipID)
      {
        do {
          let decoded = try IMG4PayloadExtractor.extract(from: rawKC)
          if decoded.type == "krnl" {
            for standalone in [false, true] {
              if let outName = ProResInitFirmware.name(
                forChipID: chipID, standalone: standalone)
              {
                if let rows = try ProResInitFirmware.extract(
                  from: decoded.data, chipID: chipID, standalone: standalone)
                {
                  try addFileToBuilder(
                    &builder,
                    name: outName,
                    file: SwiftFirmwareFile(name: outName, data: rows)
                  )
                }
              }
            }
          }
        } catch is CancellationError {
          throw CancellationError()
        } catch {
          warnings.append(
            OfflineFirmwareWarning(
              code: "prores_init_skipped",
              message: "ProRes initialization rows not collected: \(error)"
            )
          )
        }
      }
      if !asmediaCollected && !manifest.recoveryInputs.asmediaFiles.isEmpty {
        for entry in manifest.recoveryInputs.asmediaFiles {
          if basename(of: entry.relativePath) == "asm2214a-apple.bin" {
            let blob = try requireVerifiedData(entry.relativePath, from: verifiedFiles)
            let fwName = FirmwareOutputContractVerifier.asmediaManifestKey
            try addFileToBuilder(
              &builder, name: fwName, file: SwiftFirmwareFile(name: fwName, data: blob))
            fallbackMembers[fwName] = blob
            asmediaCollected = true
            break
          }
        }
      }
      if let kernelError {
        if !asmediaCollected && (required.contains(.kernel) || required.contains(.asmedia)) {
          throw parserFailure(
            code: "kernel_firmware_failed",
            message: "Kernel/ASMedia firmware extraction failed: \(kernelError)"
          )
        }
        recordWarning(
          &warnings,
          code: "kernel_firmware_optional_unavailable",
          message: "Kernel/ASMedia extraction unavailable: \(kernelError)"
        )
      }
      if (required.contains(.kernel) || required.contains(.asmedia)) && !asmediaCollected {
        throw parserFailure(
          code: "asmedia_firmware_failed",
          message: "required ASMedia firmware is missing"
        )
      }

      // 6. ALS (Neo exbright/LSCI vs non-Neo als plist + recovery_als + allowlisted HmCA*)
      var alsCollected: [String: Data] = [:]
      if isNeo {
        guard let exbrightEntry = manifest.ioregSnapshots.exbrightLSCIPlist else {
          throw parserFailure(
            code: "neo_als_failed",
            message: "MacBook Neo ALS calibration snapshot (exbright_lsci_plist) is missing"
          )
        }
        let exbrightBytes = try requireVerifiedData(exbrightEntry.relativePath, from: verifiedFiles)
        let collected: (file: SwiftFirmwareFile, rawLSCI: Data)
        do {
          collected = try SwiftALSFirmwareParser.collectNeo(fromExbrightIORegPlist: exbrightBytes)
        } catch {
          throw parserFailure(
            code: "neo_als_failed",
            message: "MacBook Neo ALS calibration collection failed: \(error)"
          )
        }
        try addFileToBuilder(&builder, name: collected.file.name, file: collected.file)
        alsCollected[collected.file.name] = collected.file.data
        fallbackMembers[collected.file.name] = collected.file.data
        fallbackMembers["j700-exbright-LSCI.bin"] = collected.rawLSCI
      } else {
        if let alsEntry = manifest.ioregSnapshots.alsPlist {
          let alsBytes = try requireVerifiedData(alsEntry.relativePath, from: verifiedFiles)
          if let legacy = try? SwiftALSFirmwareParser.collectLegacy(
            fromALSIORegPlist: alsBytes,
            factoryDataDirectory: nil
          ) {
            for (name, file) in legacy where !file.data.isEmpty {
              try addFileToBuilder(&builder, name: name, file: file)
              alsCollected[name] = file.data
              fallbackMembers[name] = file.data
            }
          }
        }
        for entry in manifest.recoveryInputs.alsFiles {
          let base = basename(of: entry.relativePath)
          if base == "aop-als-cal.bin" || Self.isAllowlistedHmCA(base) {
            let fwName = "apple/\(base)"
            if alsCollected[fwName] == nil {
              let blob = try requireVerifiedData(entry.relativePath, from: verifiedFiles)
              try addFileToBuilder(
                &builder, name: fwName, file: SwiftFirmwareFile(name: fwName, data: blob))
              alsCollected[fwName] = blob
              fallbackMembers[fwName] = blob
            }
          }
        }
        for hmca in manifest.iscFactory.hmcaRecords {
          let base = basename(of: hmca.relativePath)
          let fwName = "apple/\(base)"
          if alsCollected[fwName] == nil {
            let hmcaBytes = try requireVerifiedData(hmca.relativePath, from: verifiedFiles)
            try addFileToBuilder(
              &builder, name: fwName, file: SwiftFirmwareFile(name: fwName, data: hmcaBytes))
            alsCollected[fwName] = hmcaBytes
            fallbackMembers[fwName] = hmcaBytes
          }
        }
        if required.contains(.als) && alsCollected[SwiftALSFirmwareParser.legacyFirmwareName] == nil
        {
          throw parserFailure(
            code: "als_firmware_failed",
            message: "required ALS calibration firmware (apple/aop-als-cal.bin) is missing"
          )
        }
      }

      // 7. Neo MT7932 Radios (strictly offline, symlink-free)
      if isNeo {
        let radioRequired = !required.isDisjoint(with: [.radio, .wifi, .bluetooth])
        try collectNeoRadiosOffline(
          manifest: manifest,
          verifiedFiles: verifiedFiles,
          workFD: workFD,
          workURL: workURL,
          required: radioRequired,
          builder: &builder,
          warnings: &warnings
        )
      }

      // 7b. SpeakerGuard speaker tuning (from pinned 27.2 restore images via sealed recipes)
      if !manifest.ipswInputs.audioTuningFiles.isEmpty {
        let sortedAudio = manifest.ipswInputs.audioTuningFiles.sorted {
          $0.relativePath < $1.relativePath
        }
        var audioBundle = [String: Data]()
        audioBundle.reserveCapacity(sortedAudio.count)
        for entry in sortedAudio {
          let sub = try strippingPrefix("ipsw_inputs/audio_tuning/", from: entry.relativePath)
          audioBundle[sub] = try requireVerifiedData(entry.relativePath, from: verifiedFiles)
        }
        do {
          try NativeAudioTuningInputs.validateBundle(audioBundle)
        } catch {
          throw parserFailure(
            code: "audio_tuning_failed",
            message: "Speaker tuning bundle validation failed: \(error)"
          )
        }
        for sub in audioBundle.keys.sorted(by: NativePythonEncoding.precedes) {
          let data = audioBundle[sub]!
          let packagePath = "\(NativeAudioTuningInputs.packagePrefix)\(sub)"
          try addFileToBuilder(
            &builder,
            name: packagePath,
            file: SwiftFirmwareFile(name: packagePath, data: data)
          )
          fallbackMembers["\(NativeAudioTuningInputs.fallbackPrefix)\(sub)"] = data
        }
      }

      // 7c. Built-in display calibration (stub IPSW tables, dven, factory ADCL/dCfg)
      for entry in manifest.ipswInputs.displayCalibrationFiles.sorted(by: {
        $0.relativePath < $1.relativePath
      }) {
        let base = try strippingPrefix("ipsw_inputs/display_calibration/", from: entry.relativePath)
        let data = try requireVerifiedData(entry.relativePath, from: verifiedFiles)
        guard data.count >= 12, data.prefix(4) == DisplayCalibrationFirmware.lcdaMagic else {
          warnings.append(
            OfflineFirmwareWarning(
              code: "display_calibration_skipped",
              message: "Display calibration table \(base) lacks LCDA header."
            )
          )
          continue
        }
        let pkgName = "apple/display/\(machine)/\(base)"
        try addFileToBuilder(
          &builder, name: pkgName, file: SwiftFirmwareFile(name: pkgName, data: data))
        fallbackMembers["display/\(machine)/\(base)"] = data
      }
      if let dvenEntry = manifest.ipswInputs.displayVendorCalibration {
        let raw = try requireVerifiedData(dvenEntry.relativePath, from: verifiedFiles)
        do {
          let payload = try DisplayCalibrationFirmware.extractVendorCalibration(raw)
          let pkgName = DisplayCalibrationFirmware.dvenPackageName(machine: machine)
          try addFileToBuilder(
            &builder, name: pkgName, file: SwiftFirmwareFile(name: pkgName, data: payload))
          fallbackMembers[DisplayCalibrationFirmware.dvenFallbackName(machine: machine)] = raw
        } catch {
          warnings.append(
            OfflineFirmwareWarning(
              code: "display_vendor_calibration_skipped",
              message: "Display vendor calibration not collected: \(error)"
            )
          )
        }
      }
      if let adclEntry = manifest.iscFactory.adclRecord {
        let raw = try requireVerifiedData(adclEntry.relativePath, from: verifiedFiles)
        fallbackMembers["com.apple.factorydata/\(basename(of: adclEntry.relativePath))"] = raw
        do {
          let payload = try DisplayCalibrationFirmware.extractADCL(raw)
          let pkgName = DisplayCalibrationFirmware.adclPackageName
          try addFileToBuilder(
            &builder, name: pkgName, file: SwiftFirmwareFile(name: pkgName, data: payload))
        } catch {
          warnings.append(
            OfflineFirmwareWarning(
              code: "display_adcl_skipped",
              message: "Display ADCL calibration not collected: \(error)"
            )
          )
        }
      }
      if let dcfgEntry = manifest.iscFactory.dcfgRecord {
        let raw = try requireVerifiedData(dcfgEntry.relativePath, from: verifiedFiles)
        fallbackMembers["com.apple.factorydata/\(basename(of: dcfgEntry.relativePath))"] = raw
        do {
          let payload = try DisplayCalibrationFirmware.extractDCfg(raw)
          let pkgName = DisplayCalibrationFirmware.dcfgPackageName
          try addFileToBuilder(
            &builder, name: pkgName, file: SwiftFirmwareFile(name: pkgName, data: payload))
        } catch {
          warnings.append(
            OfflineFirmwareWarning(
              code: "display_dcfg_skipped",
              message: "Display dCfg calibration not collected: \(error)"
            )
          )
        }
      }

      // 7d. M3/M4 Bluetooth Taurus calibration (BWCl-* factory record)
      if !isNeo, let bwclEntry = manifest.iscFactory.bwclRecord {
        let raw = try requireVerifiedData(bwclEntry.relativePath, from: verifiedFiles)
        let name = basename(of: bwclEntry.relativePath)
        fallbackMembers["com.apple.factorydata/\(name)"] = raw
        for (pkgName, data) in NativeBluetoothCalibrationInputs.files(factory: [name: raw]) {
          try addFileToBuilder(
            &builder, name: pkgName, file: SwiftFirmwareFile(name: pkgName, data: data))
        }
      }

      // 7e. Camera ISP/ANE networks (`ispane.afpp`)
      if let ispEntry = manifest.ipswInputs.ispANEFile {
        let data = try requireVerifiedData(ispEntry.relativePath, from: verifiedFiles)
        let pkgName = "apple/ispane-\(machine).afpp"
        try addFileToBuilder(
          &builder, name: pkgName, file: SwiftFirmwareFile(name: pkgName, data: data))
        fallbackMembers["isp/afpp/\(machine)/\(ISPANESource.fileName)"] = data
      }

      // 7f. Apple N1 (Centauri) Wi-Fi/Bluetooth personalized FTAB
      if let centauriPrepared {
        for (pkgName, data) in centauriPrepared.package.sorted(by: { $0.key < $1.key }) {
          try addFileToBuilder(
            &builder, name: pkgName, file: SwiftFirmwareFile(name: pkgName, data: data))
        }
        for (fbName, data) in centauriPrepared.fallback {
          fallbackMembers[fbName] = data
        }
      }

      // 7g. Optional Kiwi touchscreen firmware (`Ap,TouchASICFW` + optional `GpCD-*`)
      if let touchEntry = manifest.ipswInputs.touchscreenFirmware {
        let raw = try requireVerifiedData(touchEntry.relativePath, from: verifiedFiles)
        var factoryMap = [String: Data]()
        if let gpcdEntry = manifest.iscFactory.gpcdRecord {
          let gpcdRaw = try requireVerifiedData(gpcdEntry.relativePath, from: verifiedFiles)
          let gpcdName = basename(of: gpcdEntry.relativePath)
          factoryMap[gpcdName] = gpcdRaw
          fallbackMembers["com.apple.factorydata/\(gpcdName)"] = gpcdRaw
        }
        do {
          let converted = try KiwiFirmware.convert(raw, machine: machine, factory: factoryMap)
          for (pkgName, data) in converted.files.sorted(by: { $0.key < $1.key }) {
            try addFileToBuilder(
              &builder, name: pkgName, file: SwiftFirmwareFile(name: pkgName, data: data))
          }
        } catch is CancellationError {
          throw CancellationError()
        } catch {
          warnings.append(
            OfflineFirmwareWarning(
              code: "kiwi_touchscreen_skipped",
              message: "Touch screen firmware not converted: \(error)"
            )
          )
        }
      }

      // 8. Neo Touch ID / Mesa (strictly offline, ZERO MSRk-* root-key reads or outputs)
      if isNeo {
        let touchIDRequired = required.contains(.touchID)
        try collectNeoTouchIDOffline(
          manifest: manifest,
          verifiedFiles: verifiedFiles,
          workFD: workFD,
          workURL: workURL,
          required: touchIDRequired,
          builder: &builder,
          warnings: &warnings
        )
      }

      // 9. Neo completeness gate
      if isNeo {
        var names = Set<String>()
        for line in builder.manifestLines {
          let parts = line.split(separator: " ")
          if parts.count >= 2 {
            names.insert(String(parts[1]))
          }
        }
        var requiredNeo: Set<String> = [
          "apple/tpmtfw-j700.bin",
          SwiftALSFirmwareParser.neoFirmwareName,
        ]
        for sensor in SwiftISPFirmwareParser.neoRequiredSensors {
          requiredNeo.insert("apple/isp_\(sensor).dat")
        }
        let missingNeo = requiredNeo.subtracting(names).sorted()
        if !missingNeo.isEmpty {
          throw parserFailure(
            code: "neo_firmware_incomplete",
            message: "MacBook Neo firmware package is incomplete: "
              + missingNeo.joined(separator: ", ")
          )
        }
      }

      // 10. Build vendorfw artifacts + deterministic regular-file-only fallback tar.gz
      // matching Adapter A's exact fallback archive contract.
      let vendorArtifacts: SwiftVendorFirmwareArtifacts
      do {
        vendorArtifacts = try builder.buildVendorArtifacts()
      } catch {
        throw parserFailure(
          code: "invalid_firmware_output",
          message: "failed to assemble vendorfw artifacts: \(error)"
        )
      }

      if fallbackMembers.isEmpty {
        fallbackMembers["apple/vendorfw-manifest.txt"] = vendorArtifacts.manifestText
      }
      let fallbackTarGz = try buildDeterministicFallbackTarGz(members: fallbackMembers)

      return PureSwiftParseOutcome(
        vendorArtifacts: vendorArtifacts,
        fallbackTarGz: fallbackTarGz,
        warnings: warnings,
        selectedWiFiFromSystem: selectedWiFiFromSystem
      )
    }

    // MARK: - Neo Collectors

    private func collectNeoRadiosOffline(
      manifest: FirmwareAcquisitionManifest,
      verifiedFiles: [String: Data],
      workFD: Int32,
      workURL: URL,
      required: Bool,
      builder: inout SwiftFirmwareArchiveBuilder,
      warnings: inout [OfflineFirmwareWarning]
    ) throws {
      do {
        guard !manifest.ipswInputs.pinnedRadio25G83Files.isEmpty else {
          throw SwiftMT7932Error.missingInput(
            "pinned 25G83 Neo radio inputs are missing from bundle")
        }
        guard let bwc2Entry = manifest.ioregSnapshots.bwc2Record else {
          throw SwiftMT7932Error.missingInput("factory BWC2 record is missing from bundle")
        }
        guard let chosenEntry = manifest.ioregSnapshots.chosenPlist else {
          throw SwiftMT7932Error.invalidBluetoothAddress(
            "device-tree /chosen snapshot is missing from bundle"
          )
        }

        let neoRootRel = "neo_radio_root"
        for entry in manifest.ipswInputs.pinnedRadio25G83Files {
          let parts = entry.relativePath.split(separator: "/").map(String.init)
          guard parts.count == 4, parts[0] == "ipsw_inputs", parts[1] == "radio_25g83" else {
            throw SwiftMT7932Error.missingInput(
              "unexpected 25G83 radio path: \(entry.relativePath)")
          }
          let group = parts[2]
          let fname = parts[3]
          let dst: String
          if group == "sunrise" {
            dst = "\(neoRootRel)/\(SwiftMT7932FirmwareParser.izubaSubpath)/\(fname)"
          } else {
            dst = "\(neoRootRel)/\(SwiftMT7932FirmwareParser.bluetoothSubpath)/\(fname)"
          }
          try writeStagedFile(
            workFD: workFD,
            relativePath: dst,
            data: try requireVerifiedData(entry.relativePath, from: verifiedFiles)
          )
        }

        let bwc2Name = basename(of: bwc2Entry.relativePath)
        try writeStagedFile(
          workFD: workFD,
          relativePath: "\(neoRootRel)/\(SwiftMT7932FirmwareParser.factoryDataSubpath)/\(bwc2Name)",
          data: try requireVerifiedData(bwc2Entry.relativePath, from: verifiedFiles)
        )

        let chosenData = try requireVerifiedData(chosenEntry.relativePath, from: verifiedFiles)
        let neoRootURL = workURL.appendingPathComponent(neoRootRel, isDirectory: true)
        let is26B123 = manifest.ipswInputs.pinnedRadio25G83Files.contains {
          $0.relativePath == "ipsw_inputs/radio_25g83/sunrise/IZUBA_TxPwrLimit6G_MT79x1.dat"
            || $0.relativePath
              == "ipsw_inputs/radio_25g83/bluetooth/MT7932B1_OS_TypeB_2.0.177.0_260706180356.bin"
        }
        let btNames =
          is26B123
          ? SwiftMT7932FirmwareParser.btFirmware26B123
          : SwiftMT7932FirmwareParser.btFirmware

        let baseFiles = try SwiftMT7932FirmwareParser.collect(
          fromRoot: neoRootURL,
          factoryDataDirectory: nil,
          chosenPlistData: chosenData,
          includePolicy: false,
          policyPins: policyPinConfiguration,
          btFirmwareNames: btNames
        )

        var policyFiles: [String: Data] = [:]
        var policyError: Error?
        do {
          let derived: [String: Data]
          if is26B123 {
            var tableInputs = [String: Data]()
            for name in Neo26B123RegulatoryPolicy.inputSHA256.keys {
              let bundlePath = "ipsw_inputs/radio_25g83/sunrise/\(name)"
              tableInputs[name] = try requireVerifiedData(bundlePath, from: verifiedFiles)
            }
            derived = try Neo26B123RegulatoryPolicy.derive(tableInputs)
          } else {
            derived = try SwiftMT7932FirmwareParser.deriveCountryPolicy(
              fromRoot: neoRootURL,
              pins: policyPinConfiguration
            )
          }
          let missingBaseline = SwiftMT7932PolicyCompiler.requiredBaselinePolicies
            .map(\.path)
            .filter { derived[$0]?.isEmpty ?? true }
            .sorted()
          if !missingBaseline.isEmpty {
            throw SwiftMT7932Error.policyError(
              "missing required files: " + missingBaseline.joined(separator: ", ")
            )
          }
          policyFiles = derived
        } catch is CancellationError {
          throw CancellationError()
        } catch {
          try Task.checkCancellation()
          policyError = error
        }

        var requiredNames = SwiftMT7932FirmwareParser.requiredBaseFirmwareNames(
          btFirmwareNames: btNames)
        if required {
          if let policyError {
            throw SwiftMT7932Error.policyError("Wi-Fi country policy: \(policyError)")
          }
          for item in SwiftMT7932PolicyCompiler.requiredBaselinePolicies {
            requiredNames.insert(item.path)
          }
        }

        var combined = baseFiles
        for (path, data) in policyFiles {
          combined[path] = data
        }
        let missing = requiredNames.filter { combined[$0]?.isEmpty ?? true }.sorted()
        if !missing.isEmpty {
          throw SwiftMT7932Error.missingInput(
            "missing required files: " + missing.joined(separator: ", ")
          )
        }

        if let policyError {
          recordWarning(
            &warnings,
            code: "neo_wifi_policy_optional_unavailable",
            message: "MacBook Neo Wi-Fi country policy unavailable: \(policyError)"
          )
        }

        let sortedEntries = combined.keys.sorted().map { name in
          (name, SwiftFirmwareFile(name: name, data: combined[name]!))
        }
        try addSortedToBuilder(&builder, files: sortedEntries)
        // Infrastructure/staging setup errors (`OfflineFirmwareParserError`) always
        // fail closed even when Neo radio is optional; only parser/missing-input errors
        // downgrade to an optional warning.
      } catch let error as OfflineFirmwareParserError {
        throw error
      } catch is CancellationError {
        throw CancellationError()
      } catch {
        try Task.checkCancellation()
        if required {
          throw parserFailure(
            code: "neo_radio_firmware_failed",
            message: "MacBook Neo radio firmware collection failed: \(error)"
          )
        }
        recordWarning(
          &warnings,
          code: "neo_radio_optional_unavailable",
          message: "MacBook Neo radio firmware unavailable: \(error)"
        )
      }
    }

    private func collectNeoTouchIDOffline(
      manifest: FirmwareAcquisitionManifest,
      verifiedFiles: [String: Data],
      workFD: Int32,
      workURL: URL,
      required: Bool,
      builder: inout SwiftFirmwareArchiveBuilder,
      warnings: inout [OfflineFirmwareWarning]
    ) throws {
      do {
        guard let spi2Entry = manifest.ioregSnapshots.armIOSPI2Plist else {
          throw SwiftMesaError.invalidHardwareQuery("arm-io spi2 snapshot is missing from bundle")
        }
        let spi2Bytes = try requireVerifiedData(spi2Entry.relativePath, from: verifiedFiles)
        let hasSensor = try SwiftMesaFirmwareParser.hasBuiltinSensor(fromArmIOIORegPlist: spi2Bytes)
        if !hasSensor {
          return
        }
        guard let mesaEntry = manifest.iscFactory.mesaCalibrationRecord else {
          throw SwiftMesaError.invalidCalibration(
            "carved Mesa FSCl/FSC2 calibration record is missing from bundle"
          )
        }
        let calBytes = try requireVerifiedData(mesaEntry.relativePath, from: verifiedFiles)
        let found = try SwiftMesaFirmwareParser.extractSingleCalibration(from: calBytes)
        guard found == calBytes else {
          throw SwiftMesaError.invalidCalibration(
            "mesa_calibration.der must contain only a single carved FSCl/FSC2 calibration blob"
          )
        }

        // Stage ONLY allowlisted seal-* and validated trustobject-* records (NEVER MSRk-*).
        let mesaFactoryRel = "mesa_factory"
        let mesaFactoryURL = try OfflineFirmwareAdapterSupport.createPrivateSubdir(
          parentFD: workFD,
          parentURL: workURL,
          name: mesaFactoryRel
        )
        let allowlistedRecords: [FirmwareCapturedFile?] = [
          manifest.iscFactory.sealRecord,
          manifest.iscFactory.trustObject,
          manifest.iscFactory.trustObjectCurrent,
        ]
        for case let record? in allowlistedRecords {
          let fname = basename(of: record.relativePath)
          try writeStagedFile(
            workFD: workFD,
            relativePath: "\(mesaFactoryRel)/\(fname)",
            data: try requireVerifiedData(record.relativePath, from: verifiedFiles)
          )
        }

        let sealed = try SwiftMesaFirmwareParser.loadableCalibration(
          found: found,
          factoryDirectory: mesaFactoryURL
        )
        guard !sealed.isEmpty else {
          throw SwiftMesaError.invalidCalibration("sensor is present but calibration is missing")
        }
        try addFileToBuilder(
          &builder,
          name: SwiftMesaFirmwareParser.firmwareName,
          file: SwiftFirmwareFile(name: SwiftMesaFirmwareParser.firmwareName, data: sealed)
        )
        // Infrastructure/staging setup errors (`OfflineFirmwareParserError`) always
        // fail closed even when Neo Touch ID is optional; only parser/missing-input errors
        // downgrade to an optional warning.
      } catch let error as OfflineFirmwareParserError {
        throw error
      } catch is CancellationError {
        throw CancellationError()
      } catch {
        try Task.checkCancellation()
        if required {
          throw parserFailure(
            code: "neo_touch_id_failed",
            message: "MacBook Neo Touch ID collection failed: \(error)"
          )
        }
        recordWarning(
          &warnings,
          code: "neo_touch_id_optional_unavailable",
          message: "MacBook Neo Touch ID calibration unavailable: \(error)"
        )
      }
    }

    // MARK: - Deterministic Fallback Archive & Staged Output Emission

    private func buildDeterministicFallbackTarGz(members: [String: Data]) throws -> Data {
      guard !members.isEmpty else {
        throw parserFailure(
          code: "invalid_firmware_output",
          message: "fallback archive has no members"
        )
      }
      var writer = SwiftTarArchiveWriter()
      var seenNames = Set<String>()
      var canonicalPathBySHA256: [String: String] = [:]
      var totalBytes: UInt64 = 0
      let maxFallbackBytes = UInt64(SwiftFirmwareArchiveBuilder.defaultMaxFallbackBytes)

      for rawName in members.keys.sorted() {
        let normalized: String
        do {
          normalized = try SwiftArchivePathValidator.validateMemberPath(rawName)
        } catch {
          throw parserFailure(
            code: "invalid_firmware_output",
            message: "unsafe member path in fallback archive: \(rawName)"
          )
        }
        if FirmwareAcquisitionManifest.isForbiddenKeyPath(normalized) {
          throw OfflineFirmwareParserError.outputContractViolation(
            .forbiddenKeyInOutputArchive(normalized)
          )
        }
        guard seenNames.insert(normalized).inserted else {
          throw parserFailure(
            code: "invalid_firmware_output",
            message: "duplicate normalized member in fallback archive: \(normalized)"
          )
        }
        guard let payload = members[rawName] else { continue }
        let digest = SHA256.hash(data: payload).map { String(format: "%02x", $0) }.joined()
        if let canonicalTarget = canonicalPathBySHA256[digest] {
          do {
            try writer.addHardlink(path: normalized, target: canonicalTarget, mode: 0o644)
          } catch {
            throw parserFailure(
              code: "invalid_firmware_output",
              message: "failed to add fallback tar hardlink \(normalized): \(error)"
            )
          }
          continue
        }
        let payloadLen = UInt64(payload.count)
        guard payloadLen <= maxFallbackBytes - totalBytes else {
          throw parserFailure(
            code: "invalid_firmware_output",
            message: "fallback archive size limit exceeded"
          )
        }
        totalBytes += payloadLen
        do {
          try writer.addRegularFile(path: normalized, data: payload, mode: 0o644)
        } catch {
          throw parserFailure(
            code: "invalid_firmware_output",
            message: "failed to add fallback tar entry \(normalized): \(error)"
          )
        }
        canonicalPathBySHA256[digest] = normalized
      }

      let tarData = writer.finalize()
      guard UInt64(tarData.count) <= maxFallbackBytes else {
        throw parserFailure(
          code: "invalid_firmware_output",
          message: "fallback archive size limit exceeded"
        )
      }
      do {
        return try SwiftDeterministicGzip.compress(tarData)
      } catch {
        throw parserFailure(
          code: "invalid_firmware_output",
          message: "failed to compress fallback archive: \(error)"
        )
      }
    }

    private func writeStagedOutputContract(
      vendorArtifacts: SwiftVendorFirmwareArtifacts,
      fallbackTarGz: Data,
      stageOutputURL: URL
    ) throws {
      let stageFD = open(stageOutputURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard stageFD >= 0 else {
        throw OfflineFirmwareParserError.publishFailed("cannot open stage output directory")
      }
      defer { Darwin.close(stageFD) }

      let vendorFD = try openOrCreatePrivateSubdir(parentFD: stageFD, name: "vendorfw")
      defer { Darwin.close(vendorFD) }
      let asahiFD = try openOrCreatePrivateSubdir(parentFD: stageFD, name: "asahi")
      defer { Darwin.close(asahiFD) }

      try writePrivateFileExclusive(
        dirFD: vendorFD, name: "firmware.tar", data: vendorArtifacts.firmwareTar)
      try writePrivateFileExclusive(
        dirFD: vendorFD, name: "firmware.cpio", data: vendorArtifacts.firmwareCpio)
      try writePrivateFileExclusive(
        dirFD: vendorFD, name: "manifest.txt", data: vendorArtifacts.manifestText)

      if let asmediaBytes = vendorArtifacts.ubootFiles[
        FirmwareOutputContractVerifier.asmediaManifestKey]
      {
        let ubootFD = try openOrCreatePrivateSubdir(parentFD: vendorFD, name: "u-boot")
        defer { Darwin.close(ubootFD) }
        let asmediaFD = try openOrCreatePrivateSubdir(parentFD: ubootFD, name: "asmedia")
        defer { Darwin.close(asmediaFD) }
        try writePrivateFileExclusive(
          dirFD: asmediaFD, name: "asm2214a-apple.bin", data: asmediaBytes)
        try checkedFsync(asmediaFD, label: "vendorfw/u-boot/asmedia")
        try checkedFsync(ubootFD, label: "vendorfw/u-boot")
      }

      try writePrivateFileExclusive(
        dirFD: asahiFD, name: "all_firmware.tar.gz", data: fallbackTarGz)

      try checkedFsync(vendorFD, label: "vendorfw")
      try checkedFsync(asahiFD, label: "asahi")
      try checkedFsync(stageFD, label: "stage-output")
    }

    // MARK: - FD-Confined Verified Bundle Reader & Staging Helpers

    private struct FileIdentity: Hashable {
      let dev: dev_t
      let ino: ino_t
    }

    private func resolveWiFiAliasSubpath(
      start: String,
      aliases: [String: String],
      maxHops: Int = 16
    ) throws -> String? {
      var current = start
      var visited = Set<String>()
      var hops = 0
      while true {
        guard visited.insert(current).inserted else {
          throw parserFailure(
            code: "wifi_firmware_failed",
            message: "Wi-Fi alias cycle detected at \(start)"
          )
        }
        guard let target = aliases[current] else {
          return current
        }
        hops += 1
        guard hops <= maxHops else {
          throw parserFailure(
            code: "wifi_firmware_failed",
            message: "Wi-Fi alias hop limit exceeded: \(start)"
          )
        }
        var stack = current.split(separator: "/").dropLast().map(String.init)
        for comp in target.split(separator: "/", omittingEmptySubsequences: false) {
          if comp.isEmpty || comp == "." { continue }
          if comp == ".." {
            guard !stack.isEmpty else {
              throw parserFailure(
                code: "wifi_firmware_failed",
                message: "Wi-Fi alias escapes root: \(start)"
              )
            }
            stack.removeLast()
          } else {
            stack.append(String(comp))
          }
        }
        guard !stack.isEmpty else {
          throw parserFailure(
            code: "wifi_firmware_failed",
            message: "Wi-Fi alias resolves to root: \(start)"
          )
        }
        current = stack.joined(separator: "/")
      }
    }

    private func readVerifiedBundleFiles(
      _ bundle: AcquiredFirmwareBundle,
      rootFD: Int32
    ) throws -> [String: Data] {
      var rootStat = stat()
      guard fstat(rootFD, &rootStat) == 0 else {
        throw OfflineFirmwareParserError.bundleDigestChanged
      }

      let files = bundle.manifest.allCapturedFiles
      guard files.count <= limits.maxFileCount else {
        throw OfflineFirmwareParserError.bundleValidationFailed(
          .fileCountExceeded(count: files.count, limit: limits.maxFileCount)
        )
      }

      var verified: [String: Data] = [:]
      verified.reserveCapacity(files.count)
      var seenInodes = Set<FileIdentity>()
      var totalBytes: UInt64 = 0

      for entry in files {
        let parts = entry.relativePath.split(separator: "/", omittingEmptySubsequences: false).map(
          String.init)
        guard !parts.isEmpty,
          parts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." && !$0.contains("\\") })
        else {
          throw OfflineFirmwareParserError.bundleDigestChanged
        }

        var dirFD = dup(rootFD)
        guard dirFD >= 0 else { throw OfflineFirmwareParserError.bundleDigestChanged }
        defer { Darwin.close(dirFD) }

        for comp in parts.dropLast() {
          let nextFD = openat(dirFD, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
          guard nextFD >= 0 else { throw OfflineFirmwareParserError.bundleDigestChanged }
          var dirStat = stat()
          guard fstat(nextFD, &dirStat) == 0,
            (dirStat.st_mode & S_IFMT) == S_IFDIR,
            dirStat.st_uid == expectedOwner,
            dirStat.st_dev == rootStat.st_dev,
            (dirStat.st_mode & 0o7777) == 0o700
          else {
            Darwin.close(nextFD)
            throw OfflineFirmwareParserError.bundleDigestChanged
          }
          Darwin.close(dirFD)
          dirFD = nextFD
        }

        let leafName = parts.last ?? ""
        let fileFD = openat(dirFD, leafName, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fileFD >= 0 else { throw OfflineFirmwareParserError.bundleDigestChanged }
        defer { Darwin.close(fileFD) }

        var st = stat()
        guard fstat(fileFD, &st) == 0,
          (st.st_mode & S_IFMT) == S_IFREG,
          st.st_nlink == 1,
          st.st_uid == expectedOwner,
          st.st_dev == rootStat.st_dev,
          (st.st_mode & 0o7777) == 0o600,
          st.st_size > 0,
          UInt64(st.st_size) == entry.sizeBytes
        else {
          throw OfflineFirmwareParserError.bundleDigestChanged
        }
        guard seenInodes.insert(FileIdentity(dev: st.st_dev, ino: st.st_ino)).inserted else {
          throw OfflineFirmwareParserError.bundleDigestChanged
        }

        let (newTotal, overflow) = totalBytes.addingReportingOverflow(entry.sizeBytes)
        guard !overflow, newTotal <= limits.maxTotalBundleBytes else {
          throw OfflineFirmwareParserError.bundleValidationFailed(
            .totalByteLimitExceeded(bytes: newTotal, limit: limits.maxTotalBundleBytes)
          )
        }
        totalBytes = newTotal

        let data: Data
        let actualSHA: String
        do {
          (data, actualSHA) = try FirmwareBundlePOSIX.readBoundedFileAndHash(
            fd: fileFD,
            relativePath: entry.relativePath,
            maxBytes: entry.sizeBytes
          )
        } catch {
          throw OfflineFirmwareParserError.bundleDigestChanged
        }
        guard UInt64(data.count) == entry.sizeBytes, actualSHA == entry.sha256 else {
          throw OfflineFirmwareParserError.bundleDigestChanged
        }
        verified[entry.relativePath] = data
      }

      return verified
    }

    private func writeStagedFile(
      workFD: Int32,
      relativePath: String,
      data: Data
    ) throws {
      let parts = relativePath.split(separator: "/", omittingEmptySubsequences: false).map(
        String.init)
      guard !parts.isEmpty,
        parts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." && !$0.contains("\\") }),
        !FirmwareAcquisitionManifest.isForbiddenKeyPath(relativePath)
      else {
        throw OfflineFirmwareParserError.processSetupFailed
      }

      var dirFD = dup(workFD)
      guard dirFD >= 0 else { throw OfflineFirmwareParserError.processSetupFailed }
      defer { Darwin.close(dirFD) }

      for comp in parts.dropLast() {
        let nextFD = try openOrCreatePrivateSubdir(parentFD: dirFD, name: comp)
        Darwin.close(dirFD)
        dirFD = nextFD
      }

      let leaf = parts.last ?? ""
      let fd = openat(dirFD, leaf, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
      guard fd >= 0 else {
        throw OfflineFirmwareParserError.processSetupFailed
      }
      defer { Darwin.close(fd) }
      guard fchmod(fd, 0o600) == 0 else {
        throw OfflineFirmwareParserError.processSetupFailed
      }
      try writeAllBytes(data, toFD: fd, failure: .processSetupFailed)
    }

    private func openOrCreatePrivateSubdir(parentFD: Int32, name: String) throws -> Int32 {
      if mkdirat(parentFD, name, 0o700) != 0 && errno != EEXIST {
        throw OfflineFirmwareParserError.processSetupFailed
      }
      let fd = openat(parentFD, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw OfflineFirmwareParserError.processSetupFailed
      }
      guard fchmod(fd, 0o700) == 0 else {
        Darwin.close(fd)
        throw OfflineFirmwareParserError.processSetupFailed
      }
      return fd
    }

    private func writePrivateFileExclusive(dirFD: Int32, name: String, data: Data) throws {
      let fd = openat(dirFD, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
      guard fd >= 0 else {
        throw OfflineFirmwareParserError.publishFailed(
          "cannot create staged output \(name) (errno=\(errno))"
        )
      }
      defer { Darwin.close(fd) }
      guard fchmod(fd, 0o600) == 0 else {
        throw OfflineFirmwareParserError.publishFailed("fchmod 0600 failed for \(name)")
      }
      try writeAllBytes(
        data,
        toFD: fd,
        failure: .publishFailed("write failed for staged output \(name)")
      )
      try checkedFsync(fd, label: name)
    }

    private func writeAllBytes(
      _ data: Data,
      toFD fd: Int32,
      failure: OfflineFirmwareParserError
    ) throws {
      try data.withUnsafeBytes { rawBuffer in
        guard let base = rawBuffer.baseAddress else { return }
        var written = 0
        while written < rawBuffer.count {
          let step = Darwin.write(fd, base.advanced(by: written), rawBuffer.count - written)
          if step < 0 {
            if errno == EINTR { continue }
            throw failure
          }
          if step == 0 {
            throw failure
          }
          written += step
        }
      }
    }

    private func checkedFsync(_ fd: Int32, label: String) throws {
      guard fsync(fd) == 0 else {
        throw OfflineFirmwareParserError.publishFailed(
          "fsync failed for \(label) (errno=\(errno))"
        )
      }
    }

    // MARK: - Utility Helpers

    private func requireVerifiedData(
      _ relativePath: String,
      from verifiedFiles: [String: Data]
    ) throws -> Data {
      guard let data = verifiedFiles[relativePath] else {
        throw OfflineFirmwareParserError.bundleDigestChanged
      }
      return data
    }

    private func strippingPrefix(_ prefix: String, from path: String) throws -> String {
      guard path.hasPrefix(prefix), path.count > prefix.count else {
        throw OfflineFirmwareParserError.bundleDigestChanged
      }
      return String(path.dropFirst(prefix.count))
    }

    private func basename(of relativePath: String) -> String {
      if let slash = relativePath.lastIndex(of: "/") {
        return String(relativePath[relativePath.index(after: slash)...])
      }
      return relativePath
    }

    private func uniqueDataMap(
      _ entries: [(String, SwiftFirmwareFile)],
      errorCode: String
    ) throws -> [String: Data] {
      var map: [String: Data] = [:]
      map.reserveCapacity(entries.count)
      for (name, file) in entries {
        guard map[name] == nil else {
          throw parserFailure(
            code: errorCode,
            message: "duplicate normalized firmware path: \(name)"
          )
        }
        map[name] = file.data
      }
      return map
    }

    private func addFileToBuilder(
      _ builder: inout SwiftFirmwareArchiveBuilder,
      name: String,
      file: SwiftFirmwareFile
    ) throws {
      do {
        try builder.addFile(name: name, file: file)
      } catch {
        throw parserFailure(
          code: "invalid_firmware_output",
          message: "failed to add firmware entry \(name): \(error)"
        )
      }
    }

    private func addSortedToBuilder(
      _ builder: inout SwiftFirmwareArchiveBuilder,
      files: [(String, SwiftFirmwareFile)]
    ) throws {
      do {
        try builder.addFilesSorted(files)
      } catch {
        throw parserFailure(
          code: "invalid_firmware_output",
          message: "failed to add firmware entries: \(error)"
        )
      }
    }

    private func parserFailure(code: String, message: String) -> OfflineFirmwareParserError {
      .nativeParserFailed(
        code: OfflineFirmwareAdapterSupport.sanitizeDiagnosticMessage(code, limit: 128),
        message: OfflineFirmwareAdapterSupport.sanitizeDiagnosticMessage(message, limit: 512)
      )
    }

    private func recordWarning(
      _ warnings: inout [OfflineFirmwareWarning],
      code: String,
      message: String
    ) {
      guard warnings.count < 32 else { return }
      warnings.append(
        OfflineFirmwareWarning(
          code: OfflineFirmwareAdapterSupport.sanitizeDiagnosticMessage(code, limit: 128),
          message: OfflineFirmwareAdapterSupport.sanitizeDiagnosticMessage(message, limit: 256)
        )
      )
    }

    private static func isAllowlistedHmCA(_ name: String) -> Bool {
      guard name.hasPrefix("HmCA"), name.count > 4, name.count <= 128,
        !FirmwareAcquisitionManifest.isForbiddenKeyPath(name)
      else {
        return false
      }
      return name.utf8.allSatisfy { b in
        (b >= UInt8(ascii: "A") && b <= UInt8(ascii: "Z"))
          || (b >= UInt8(ascii: "a") && b <= UInt8(ascii: "z"))
          || (b >= UInt8(ascii: "0") && b <= UInt8(ascii: "9"))
          || b == UInt8(ascii: ".") || b == UInt8(ascii: "_") || b == UInt8(ascii: "-")
      }
    }
  }
#endif
