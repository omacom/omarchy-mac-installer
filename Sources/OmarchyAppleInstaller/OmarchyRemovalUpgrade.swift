#if os(macOS)
  import Foundation

  /// The added 27.2 firmware-upgrade startup area sitting in front of the
  /// original installation (or remaining after `linux-272.sh finish` removed the
  /// old startup container and, in `own-esp` mode, old ESP1).
  struct RemovalUpgradeArea: Codable, Equatable, Sendable {
    /// The 6 GB 27.2 APFS startup container (`Omarchy 27.2`), or `nil` when
    /// removal stopped right after deleting it, leaving only `esp` in front of
    /// a 6 GB gap and the original installation.
    let stub: RemovalPartition?
    /// The System volume of `stub` (present iff `stub != nil`).
    let system: RemovalVolume?
    /// The APFS container UUID of `stub` (present iff `stub != nil`).
    let containerUUID: String?
    /// The dedicated upgrade EFI partition (`EFI-272` on T6034 `own-esp`), or
    /// `nil` in `shared-esp` mode.
    let esp: RemovalPartition?

    var name: String? { system?.name }

    /// Restartable deletion order for the upgrade area: delete the APFS startup
    /// container first (a busy volume refuses before any partition is erased and
    /// leaves `esp` and its on-disk proof intact), then erase `esp` if present.
    var deletionMembers: [RemovalPartition] {
      [stub, esp].compactMap { $0 }
    }

    func live(in snapshot: RemovalSnapshot) -> RemovalUpgradeArea? {
      let liveStub: RemovalPartition?
      let liveSystem: RemovalVolume?
      let liveContainerUUID: String?
      if let stub, let containerUUID {
        guard let currentStub = snapshot.partitions.first(where: { $0 == stub }),
          let container = snapshot.containers.first(where: {
            $0.storeUUID == currentStub.uuid && $0.uuid == containerUUID
          })
        else { return nil }
        if let system {
          guard let currentSystem = container.volumes.first(where: { $0 == system }) else {
            return nil
          }
          liveSystem = currentSystem
        } else {
          liveSystem = nil
        }
        liveStub = currentStub
        liveContainerUUID = container.uuid
      } else {
        guard stub == nil, system == nil, containerUUID == nil else { return nil }
        liveStub = nil
        liveSystem = nil
        liveContainerUUID = nil
      }
      let liveESP: RemovalPartition?
      if let esp {
        guard let currentESP = snapshot.partitions.first(where: { $0 == esp }) else { return nil }
        liveESP = currentESP
      } else {
        liveESP = nil
      }
      return RemovalUpgradeArea(
        stub: liveStub, system: liveSystem, containerUUID: liveContainerUUID, esp: liveESP)
    }
  }

  /// What remains behind the 27.2 upgrade area.
  enum RemovalUpgradeTail: Codable, Equatable, Sendable {
    /// Original `[Stub1, ESP1, Linux...]` is still intact behind the upgrade area.
    case bothAreas(RemovalInstallation)
    /// Old `Stub1` was deleted (leaving a stub-sized gap before `ESP1`), while
    /// `ESP1` and `Linux...` remain behind the upgrade area.
    case oldStubRemoved(esp: RemovalPartition, linux: [RemovalPartition])
    /// Both old `Stub1` and old `ESP1` were deleted in `own-esp` mode (leaving a
    /// stub+ESP gap before `Linux...`), while `upgrade` holds `[ESP2, Stub2]`.
    case oldAreaRemoved(linux: [RemovalPartition])

    var deletionMembers: [RemovalPartition] {
      switch self {
      case .bothAreas(let original): return original.members
      case .oldStubRemoved(let esp, let linux): return [esp] + linux
      case .oldAreaRemoved(let linux): return linux
      }
    }

    func live(in snapshot: RemovalSnapshot) -> RemovalUpgradeTail? {
      func current(_ part: RemovalPartition) -> RemovalPartition? {
        snapshot.partitions.first { $0 == part }
      }
      switch self {
      case .bothAreas(let original):
        return original.live(in: snapshot).map(Self.bothAreas)
      case .oldStubRemoved(let esp, let linux):
        guard let liveESP = current(esp) else { return nil }
        let liveLinux = linux.compactMap(current)
        guard liveLinux.count == linux.count else { return nil }
        return .oldStubRemoved(esp: liveESP, linux: liveLinux)
      case .oldAreaRemoved(let linux):
        let liveLinux = linux.compactMap(current)
        guard liveLinux.count == linux.count else { return nil }
        return .oldAreaRemoved(linux: liveLinux)
      }
    }
  }

  /// A recognized in-progress or completed 27.2 firmware-upgrade disk layout.
  struct RemovalUpgradeInstallation: Codable, Equatable, Sendable {
    let upgrade: RemovalUpgradeArea
    let tail: RemovalUpgradeTail
    /// Gap (in bytes) between the end of `upgrade` and the start of `tail`.
    let bridgeGapBytes: UInt64

    var originalInstallation: RemovalInstallation? {
      if case .bothAreas(let original) = tail { return original }
      return nil
    }

    var displayName: String {
      originalInstallation?.name ?? upgrade.name ?? "Omarchy"
    }

    /// Restartable deletion order: remove the upgrade startup container first,
    /// then the upgrade EFI (if any), then the remaining installation members
    /// (original startup container first when present, then ESP1, then Linux).
    var deletionMembers: [RemovalPartition] {
      upgrade.deletionMembers + tail.deletionMembers
    }

    func live(in snapshot: RemovalSnapshot) -> RemovalUpgradeInstallation? {
      guard let liveUpgrade = upgrade.live(in: snapshot),
        let liveTail = tail.live(in: snapshot)
      else { return nil }
      return RemovalUpgradeInstallation(
        upgrade: liveUpgrade, tail: liveTail, bridgeGapBytes: bridgeGapBytes)
    }
  }

  /// Parsed `handoff.env` written by `macos-272.sh prepare --commit`.
  /// Strictly accepts `KEY='VALUE'` lines only and normalizes all UUIDs.
  struct RemovalUpgradeHandoff: Codable, Equatable, Sendable {
    let digest: SHA256Digest
    let stubName: String
    let oldName: String
    let stubContainerUUID: String
    let stubVGID: String
    let stubPartUUID: String
    let oldContainerUUID: String
    let oldVGID: String
    let oldStubPartUUID: String
    let macOSContainerUUID: String
    let macOSPartUUID: String
    let isT6034: Bool
    let esp1PartUUID: String?
    let esp2PartUUID: String?

    static func parse(_ data: Data) -> RemovalUpgradeHandoff? {
      guard let text = String(data: data, encoding: .utf8), !text.isEmpty else { return nil }
      guard
        let linePattern = try? NSRegularExpression(
          pattern: #"^([A-Z0-9_]+)='([^']*)'$"#)
      else { return nil }
      var values = [String: String]()
      for rawLine in text.split(whereSeparator: \.isNewline) {
        let line = String(rawLine)
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
        let range = NSRange(line.startIndex..., in: line)
        guard let match = linePattern.firstMatch(in: line, range: range),
          let keyRange = Range(match.range(at: 1), in: line),
          let valRange = Range(match.range(at: 2), in: line)
        else { return nil }
        let key = String(line[keyRange])
        guard values.updateValue(String(line[valRange]), forKey: key) == nil else { return nil }
      }
      func canonicalUUID(_ key: String) -> String? {
        guard let raw = values[key], !raw.isEmpty, let uuid = UUID(uuidString: raw),
          uuid.uuidString != "00000000-0000-0000-0000-000000000000"
        else { return nil }
        return uuid.uuidString
      }
      func optionalCanonicalUUID(_ key: String) -> String?? {
        guard let raw = values[key], !raw.isEmpty else { return .some(nil) }
        guard let uuid = UUID(uuidString: raw),
          uuid.uuidString != "00000000-0000-0000-0000-000000000000"
        else { return nil }
        return .some(uuid.uuidString)
      }
      guard let stubName = values["STUB_NAME"], !stubName.isEmpty,
        let oldName = values["OLD_NAME"], !oldName.isEmpty,
        let stubContainerUUID = canonicalUUID("STUB_CONTAINER_UUID"),
        let stubVGID = canonicalUUID("STUB_VGID"),
        let stubPartUUID = canonicalUUID("STUB_PARTUUID"),
        let oldContainerUUID = canonicalUUID("OLD_CONTAINER_UUID"),
        let oldVGID = canonicalUUID("OLD_VGID"),
        let oldStubPartUUID = canonicalUUID("OLD_STUB_PARTUUID"),
        let macOSContainerUUID = canonicalUUID("MACOS_CONT_UUID"),
        let macOSPartUUID = canonicalUUID("MACOS_PARTUUID"),
        let rawT6034 = values["IS_T6034"], rawT6034 == "0" || rawT6034 == "1",
        let esp1Opt = optionalCanonicalUUID("ESP1_PARTUUID"),
        let esp2Opt = optionalCanonicalUUID("ESP2_PARTUUID")
      else { return nil }
      let isT6034 = rawT6034 == "1"
      if isT6034 {
        guard esp2Opt != nil else { return nil }
      } else {
        guard esp1Opt != nil, esp2Opt == nil else { return nil }
      }
      return RemovalUpgradeHandoff(
        digest: SHA256Digest(hashing: data),
        stubName: stubName,
        oldName: oldName,
        stubContainerUUID: stubContainerUUID,
        stubVGID: stubVGID,
        stubPartUUID: stubPartUUID,
        oldContainerUUID: oldContainerUUID,
        oldVGID: oldVGID,
        oldStubPartUUID: oldStubPartUUID,
        macOSContainerUUID: macOSContainerUUID,
        macOSPartUUID: macOSPartUUID,
        isT6034: isT6034,
        esp1PartUUID: esp1Opt,
        esp2PartUUID: esp2Opt
      )
    }

    func matches(
      upgrade: RemovalUpgradeArea,
      original: RemovalInstallation,
      macOS: RemovalPartition,
      macOSContainerUUID: String,
      originalStubContainerUUID: String?
    ) -> Bool {
      guard self.macOSPartUUID == canonical(macOS.uuid),
        self.macOSContainerUUID == canonical(macOSContainerUUID),
        oldStubPartUUID == canonical(original.stub.uuid),
        let originalGroup = original.system.group.flatMap(canonical),
        oldVGID == originalGroup,
        let originalStubContainerUUID = originalStubContainerUUID.flatMap(canonical),
        oldContainerUUID == originalStubContainerUUID,
        oldName == original.name
      else { return false }
      if let esp1PartUUID, esp1PartUUID != canonical(original.esp.uuid) {
        return false
      }
      if isT6034 {
        guard let upgradeESP = upgrade.esp, esp2PartUUID == canonical(upgradeESP.uuid) else {
          return false
        }
        if let upgradeStub = upgrade.stub {
          guard stubPartUUID == canonical(upgradeStub.uuid),
            let containerUUID = upgrade.containerUUID.flatMap(canonical),
            stubContainerUUID == containerUUID,
            let group = upgrade.system?.group.flatMap(canonical),
            stubVGID == group,
            stubName == upgrade.system?.name
          else { return false }
        }
        return true
      } else {
        guard upgrade.esp == nil, let upgradeStub = upgrade.stub,
          esp1PartUUID == canonical(original.esp.uuid),
          stubPartUUID == canonical(upgradeStub.uuid),
          let containerUUID = upgrade.containerUUID.flatMap(canonical),
          stubContainerUUID == containerUUID,
          let group = upgrade.system?.group.flatMap(canonical),
          stubVGID == group,
          stubName == upgrade.system?.name
        else { return false }
        return true
      }
    }

    private func canonical(_ raw: String) -> String? {
      UUID(uuidString: raw)?.uuidString
    }
  }

  /// Parsed `omarchy/upgrade-272.json` (schema 1) written by the 27.2 upgrade.
  /// Records the exact UUIDs of both areas, Linux partitions, and macOS store
  /// so interrupted layouts remain verifiable.
  struct RemovalUpgradeRecord: Codable, Equatable, Sendable {
    let digest: SHA256Digest
    let mode: String
    let macOSStoreUUID: String
    let macOSContainerUUID: String
    let upgradeStubName: String
    let upgradeStubUUID: String
    let upgradeStubContainerUUID: String
    let upgradeStubVGID: String
    let upgradeESPUUID: String?
    let oldStubName: String
    let oldStubUUID: String
    let oldStubContainerUUID: String
    let oldStubVGID: String
    let oldESPUUID: String
    let linuxPartUUIDs: [String]

    static let requiredKeys: Set<String> = [
      "schema", "kind", "mode",
      "macOSStoreUUID", "macOSContainerUUID",
      "upgradeStubName", "upgradeStubUUID", "upgradeStubContainerUUID", "upgradeStubVGID",
      "upgradeESPUUID",
      "oldStubName", "oldStubUUID", "oldStubContainerUUID", "oldStubVGID",
      "oldESPUUID", "linuxPartUUIDs",
    ]
    /// Optional keys written by the macOS app's earlier 20-key `upgrade-272.json`
    /// format; every present optional key is strictly type-validated.
    static let optionalAppKeys: Set<String> = [
      "state", "priorDefaultGroupUUID", "upgradeStubSystemUUID", "upgradeStubPrebootUUID",
    ]
    static let allowedKeys: Set<String> = requiredKeys.union(optionalAppKeys)

    static func parse(_ data: Data) -> RemovalUpgradeRecord? {
      func canonicalUUID(_ value: Any?) -> String? {
        guard let raw = value as? String,
          let uuid = UUID(uuidString: raw),
          uuid.uuidString != "00000000-0000-0000-0000-000000000000"
        else { return nil }
        return uuid.uuidString
      }
      func validOptionalUUIDOrNull(_ value: Any?) -> Bool {
        guard let value else { return true }
        if value is NSNull { return true }
        return canonicalUUID(value) != nil
      }
      guard
        let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        requiredKeys.isSubset(of: Set(object.keys)),
        Set(object.keys).isSubset(of: allowedKeys),
        (object["state"] == nil
          || ((object["state"] as? String).map { !$0.isEmpty } ?? false)),
        validOptionalUUIDOrNull(object["priorDefaultGroupUUID"]),
        validOptionalUUIDOrNull(object["upgradeStubSystemUUID"]),
        validOptionalUUIDOrNull(object["upgradeStubPrebootUUID"]),
        let schema = object["schema"] as? NSNumber,
        CFGetTypeID(schema as CFTypeRef) != CFBooleanGetTypeID(),
        !CFNumberIsFloatType(schema),
        schema.int64Value == 1,
        object["kind"] as? String == "omarchy-272-upgrade",
        let mode = object["mode"] as? String,
        mode == "shared-esp" || mode == "own-esp",
        let macOSStoreUUID = canonicalUUID(object["macOSStoreUUID"]),
        let macOSContainerUUID = canonicalUUID(object["macOSContainerUUID"]),
        let upgradeStubName = object["upgradeStubName"] as? String, !upgradeStubName.isEmpty,
        let upgradeStubUUID = canonicalUUID(object["upgradeStubUUID"]),
        let upgradeStubContainerUUID = canonicalUUID(object["upgradeStubContainerUUID"]),
        let upgradeStubVGID = canonicalUUID(object["upgradeStubVGID"]),
        let oldStubName = object["oldStubName"] as? String, !oldStubName.isEmpty,
        let oldStubUUID = canonicalUUID(object["oldStubUUID"]),
        let oldStubContainerUUID = canonicalUUID(object["oldStubContainerUUID"]),
        let oldStubVGID = canonicalUUID(object["oldStubVGID"]),
        let oldESPUUID = canonicalUUID(object["oldESPUUID"]),
        let rawLinux = object["linuxPartUUIDs"] as? [String],
        rawLinux.count <= 2
      else { return nil }
      let upgradeESPUUID: String?
      if object["upgradeESPUUID"] is NSNull {
        guard mode == "shared-esp" else { return nil }
        upgradeESPUUID = nil
      } else {
        guard mode == "own-esp", let parsed = canonicalUUID(object["upgradeESPUUID"]) else {
          return nil
        }
        upgradeESPUUID = parsed
      }
      var linuxUUIDs = [String]()
      for raw in rawLinux {
        guard let parsed = canonicalUUID(raw), !linuxUUIDs.contains(parsed) else { return nil }
        linuxUUIDs.append(parsed)
      }
      guard upgradeStubUUID != oldStubUUID,
        upgradeStubUUID != macOSStoreUUID,
        oldStubUUID != macOSStoreUUID,
        upgradeStubContainerUUID != oldStubContainerUUID,
        upgradeStubContainerUUID != macOSContainerUUID,
        oldStubContainerUUID != macOSContainerUUID,
        upgradeStubVGID != oldStubVGID,
        upgradeESPUUID != oldESPUUID
      else { return nil }
      return RemovalUpgradeRecord(
        digest: SHA256Digest(hashing: data),
        mode: mode,
        macOSStoreUUID: macOSStoreUUID,
        macOSContainerUUID: macOSContainerUUID,
        upgradeStubName: upgradeStubName,
        upgradeStubUUID: upgradeStubUUID,
        upgradeStubContainerUUID: upgradeStubContainerUUID,
        upgradeStubVGID: upgradeStubVGID,
        upgradeESPUUID: upgradeESPUUID,
        oldStubName: oldStubName,
        oldStubUUID: oldStubUUID,
        oldStubContainerUUID: oldStubContainerUUID,
        oldStubVGID: oldStubVGID,
        oldESPUUID: oldESPUUID,
        linuxPartUUIDs: linuxUUIDs
      )
    }

    func matches(
      _ found: RemovalUpgradeInstallation,
      macOS: RemovalPartition,
      macOSContainerUUID: String,
      snapshot: RemovalSnapshot
    ) -> Bool {
      func canonical(_ raw: String) -> String? { UUID(uuidString: raw)?.uuidString }
      guard self.macOSStoreUUID == canonical(macOS.uuid),
        self.macOSContainerUUID == canonical(macOSContainerUUID)
      else { return false }

      if mode == "own-esp" {
        guard let upgradeESP = found.upgrade.esp,
          upgradeESPUUID == canonical(upgradeESP.uuid)
        else { return false }
      } else {
        guard found.upgrade.esp == nil, upgradeESPUUID == nil else { return false }
      }

      if let upgradeStub = found.upgrade.stub {
        guard upgradeStubUUID == canonical(upgradeStub.uuid),
          let containerUUID = found.upgrade.containerUUID.flatMap(canonical),
          upgradeStubContainerUUID == containerUUID,
          let group = found.upgrade.system?.group.flatMap(canonical),
          upgradeStubVGID == group,
          upgradeStubName == found.upgrade.system?.name
        else { return false }
      }

      switch found.tail {
      case .bothAreas(let original):
        let oldContainerUUID = snapshot.containers.first { $0.storeUUID == original.stub.uuid }?
          .uuid
        guard oldStubUUID == canonical(original.stub.uuid),
          let oldContainer = oldContainerUUID.flatMap(canonical),
          oldStubContainerUUID == oldContainer,
          let oldGroup = original.system.group.flatMap(canonical),
          oldStubVGID == oldGroup,
          oldStubName == original.name,
          oldESPUUID == canonical(original.esp.uuid),
          linuxPartUUIDs == original.linux.compactMap({ canonical($0.uuid) })
        else { return false }
        return true
      case .oldStubRemoved(let esp1, let linux):
        guard oldESPUUID == canonical(esp1.uuid),
          linuxPartUUIDs == linux.compactMap({ canonical($0.uuid) })
        else { return false }
        return true
      case .oldAreaRemoved(let linux):
        guard mode == "own-esp",
          found.upgrade.stub != nil,
          found.upgrade.esp != nil,
          !linux.isEmpty,
          linuxPartUUIDs == linux.compactMap({ canonical($0.uuid) })
        else { return false }
        return true
      }
    }
  }

  /// Linux root-filesystem target extracted from `limine.conf` on an ESP.
  /// Used to cross-bind `ESP2` (`EFI-272`) to `ESP1` (`EFI - OMARC`) after
  /// `linux-272.sh prepare --commit` deletes `handoff.env`.
  struct RemovalLimineTarget: Codable, Equatable, Sendable {
    let digest: SHA256Digest
    let rootUUIDs: [String]
    let machineID: String?

    static func parse(_ data: Data) -> RemovalLimineTarget? {
      guard let text = String(data: data, encoding: .utf8), !text.isEmpty else { return nil }
      guard
        let rootPattern = try? NSRegularExpression(
          pattern:
            #"(?:rd\.luks\.name=|root=UUID=|root=PARTUUID=|cryptdevice=UUID=)([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})"#
        ),
        let machinePattern = try? NSRegularExpression(
          pattern: #"^\s*comment:\s*machine-id=([0-9A-Fa-f]{32})\s*$"#)
      else { return nil }
      var roots = Set<String>()
      var machineIDs = Set<String>()
      for rawLine in text.split(whereSeparator: \.isNewline) {
        let line = String(rawLine)
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("cmdline:") {
          let nsRange = NSRange(line.startIndex..., in: line)
          for match in rootPattern.matches(in: line, range: nsRange) {
            if let uuidRange = Range(match.range(at: 1), in: line),
              let uuid = UUID(uuidString: String(line[uuidRange]))
            {
              roots.insert(uuid.uuidString)
            }
          }
        } else if let match = machinePattern.firstMatch(
          in: line, range: NSRange(line.startIndex..., in: line)),
          let idRange = Range(match.range(at: 1), in: line)
        {
          machineIDs.insert(String(line[idRange]).lowercased())
        }
      }
      guard !roots.isEmpty, machineIDs.count <= 1 else { return nil }
      return RemovalLimineTarget(
        digest: SHA256Digest(hashing: data),
        rootUUIDs: roots.sorted(),
        machineID: machineIDs.first
      )
    }

    /// True when `self` (ESP2) boots strictly the same Linux root target(s) as
    /// `other` (ESP1), and agrees on `machine-id` whenever both specify one.
    func matches(_ other: RemovalLimineTarget) -> Bool {
      guard !rootUUIDs.isEmpty, !other.rootUUIDs.isEmpty else { return false }
      let otherRoots = Set(other.rootUUIDs)
      guard Set(rootUUIDs).isSubset(of: otherRoots) else { return false }
      if let mine = machineID, let theirs = other.machineID {
        return mine == theirs
      }
      return true
    }
  }

  /// Raw files read from the upgrade area and remaining installation partitions.
  struct RemovalUpgradeFiles: Sendable {
    /// Standard evidence for the original installation when `.bothAreas`.
    var originalEvidence: RemovalEvidence?
    /// Files read from `Stub2` (when `upgrade.stub != nil`).
    var upgradeStubHasLibrary: Bool = false
    var upgradeStubBootObject: Data? = nil
    var upgradeStubUpgradeConfig: Data? = nil
    var upgradeStubStep2Script: Data? = nil
    var upgradeStubHasVisit1Script: Bool = false
    var upgradeStubUnexpectedEntries: [String] = []
    var upgradeStubUnpopulatedDigest: SHA256Digest? = nil
    /// Root-owned `/var/db/<appIdentifier>/firmware-upgrade-272.json` written by
    /// `OmarchyFirmwareUpgradeExecutor` (shared `FirmwareUpgradeJournal` type).
    var upgradeJournal: FirmwareUpgradeJournal? = nil
    /// Files read from `ESP2` (when `upgrade.esp != nil`).
    var upgradeESPBootObject: Data? = nil
    var upgradeESPHandoffEnv: Data? = nil
    var upgradeESPLimineConf: Data? = nil
    var upgradeESPUpgradeRecord: Data? = nil
    var upgradeESPHasAsahiStubInfo: Bool = false
    var upgradeESPHasAsahiInstallerLog: Bool = false
    /// Files read from `ESP1` (always read for `.bothAreas` and `.oldStubRemoved`).
    var esp1BootObject: Data? = nil
    var esp1StubInfo: Data? = nil
    var esp1InstallerLog: Data? = nil
    var esp1HandoffEnv: Data? = nil
    var esp1LimineConf: Data? = nil
    var esp1UpgradeRecord: Data? = nil
    var completedInstallReceipts: [RemovalCompletedInstallReceipt] = []
  }

  /// Digested, codable verification evidence for an upgrade-area removal plan.
  struct RemovalUpgradeEvidence: Codable, Equatable, Sendable {
    let originalEvidence: RemovalEvidence?
    let upgradeStubHasLibrary: Bool
    let upgradeStubBootObject: SHA256Digest?
    let upgradeStubHasOmarchyStage1: Bool
    let upgradeStubEFIPartitions: [String]?
    let upgradeStubUpgradeConfig: FirmwareUpgradeRecoveryConfig?
    let upgradeStubUpgradeConfigRawDigest: SHA256Digest?
    let upgradeJournal: FirmwareUpgradeJournal?
    let upgradeStubStep2Digest: SHA256Digest?
    let upgradeStubStep2VGID: String?
    let upgradeStubHasVisit1Script: Bool
    let upgradeStubUnexpectedEntries: [String]
    let upgradeStubUnpopulatedDigest: SHA256Digest?
    let upgradeESPBootObject: SHA256Digest?
    let upgradeESPHandoff: RemovalUpgradeHandoff?
    let upgradeESPHandoffRawDigest: SHA256Digest?
    let upgradeESPLimine: RemovalLimineTarget?
    let upgradeESPRecord: RemovalUpgradeRecord?
    let upgradeESPRecordRawDigest: SHA256Digest?
    let upgradeESPHasAsahiStubInfo: Bool
    let upgradeESPHasAsahiInstallerLog: Bool
    let esp1BootObject: SHA256Digest?
    let esp1StubInfo: SHA256Digest?
    let esp1StubVolumeGroup: String?
    let esp1InstallerLog: SHA256Digest?
    let esp1InstallerRecord: RemovalInstallerRecord
    let esp1InstallerLogShowsAffectedWrapper: Bool
    let esp1Handoff: RemovalUpgradeHandoff?
    let esp1HandoffRawDigest: SHA256Digest?
    let esp1Limine: RemovalLimineTarget?
    let esp1Record: RemovalUpgradeRecord?
    let esp1RecordRawDigest: SHA256Digest?
    let completedInstallReceipts: [RemovalCompletedInstallReceipt]

    init(files: RemovalUpgradeFiles) {
      originalEvidence = files.originalEvidence
      upgradeStubHasLibrary = files.upgradeStubHasLibrary
      upgradeStubBootObject = files.upgradeStubBootObject.map(SHA256Digest.init(hashing:))
      upgradeStubHasOmarchyStage1 =
        files.upgradeStubBootObject.map(RemovalEvidence.isOmarchyStage1(bootObject:)) ?? false
      upgradeStubEFIPartitions = files.upgradeStubBootObject.flatMap(
        RemovalEvidence.efiPartitions(bootObject:))
      upgradeStubUpgradeConfig = files.upgradeStubUpgradeConfig.flatMap { raw in
        guard
          let obj = try? JSONSerialization.jsonObject(with: raw) as? [String: Any],
          Set(obj.keys) == FirmwareUpgradeRecoveryConfig.expectedKeys,
          let parsed = try? JSONDecoder().decode(FirmwareUpgradeRecoveryConfig.self, from: raw),
          (try? parsed.validate()) != nil
        else { return nil }
        return parsed
      }
      upgradeStubUpgradeConfigRawDigest = files.upgradeStubUpgradeConfig.map(
        SHA256Digest.init(hashing:))
      upgradeJournal = files.upgradeJournal
      upgradeStubStep2Digest = files.upgradeStubStep2Script.map(SHA256Digest.init(hashing:))
      upgradeStubStep2VGID = files.upgradeStubStep2Script.flatMap(Self.parseStep2VGID)
      upgradeStubHasVisit1Script = files.upgradeStubHasVisit1Script
      upgradeStubUnexpectedEntries = files.upgradeStubUnexpectedEntries.sorted()
      upgradeStubUnpopulatedDigest = files.upgradeStubUnpopulatedDigest
      upgradeESPBootObject = files.upgradeESPBootObject.map(SHA256Digest.init(hashing:))
      upgradeESPHandoff = files.upgradeESPHandoffEnv.flatMap(RemovalUpgradeHandoff.parse)
      upgradeESPHandoffRawDigest = files.upgradeESPHandoffEnv.map(SHA256Digest.init(hashing:))
      upgradeESPLimine = files.upgradeESPLimineConf.flatMap(RemovalLimineTarget.parse)
      upgradeESPRecord = files.upgradeESPUpgradeRecord.flatMap(RemovalUpgradeRecord.parse)
      upgradeESPRecordRawDigest = files.upgradeESPUpgradeRecord.map(SHA256Digest.init(hashing:))
      upgradeESPHasAsahiStubInfo = files.upgradeESPHasAsahiStubInfo
      upgradeESPHasAsahiInstallerLog = files.upgradeESPHasAsahiInstallerLog
      esp1BootObject = files.esp1BootObject.map(SHA256Digest.init(hashing:))
      esp1StubInfo = files.esp1StubInfo.map(SHA256Digest.init(hashing:))
      esp1StubVolumeGroup = files.esp1StubInfo.flatMap(RemovalEvidence.volumeGroup(stubInfo:))
      esp1InstallerLog = files.esp1InstallerLog.map(SHA256Digest.init(hashing:))
      esp1InstallerRecord =
        files.esp1InstallerLog.map {
          RemovalEvidence.createdPartitions(log: $0).map { .partitions($0) } ?? .unreadable
        }
        ?? .missing
      esp1InstallerLogShowsAffectedWrapper =
        files.esp1InstallerLog.map(RemovalEvidence.isAffectedOmittedPartitionLog) == true
      esp1Handoff = files.esp1HandoffEnv.flatMap(RemovalUpgradeHandoff.parse)
      esp1HandoffRawDigest = files.esp1HandoffEnv.map(SHA256Digest.init(hashing:))
      esp1Limine = files.esp1LimineConf.flatMap(RemovalLimineTarget.parse)
      esp1Record = files.esp1UpgradeRecord.flatMap(RemovalUpgradeRecord.parse)
      esp1RecordRawDigest = files.esp1UpgradeRecord.map(SHA256Digest.init(hashing:))
      completedInstallReceipts = files.completedInstallReceipts.sorted {
        if $0.journal.rawValue != $1.journal.rawValue {
          return $0.journal.rawValue < $1.journal.rawValue
        }
        return $0.stubUUID < $1.stubUUID
      }
    }

    /// Parses `VGID="<uuid>"` from `aurora-stub`'s `step2.sh` if present.
    static func parseStep2VGID(_ data: Data) -> String? {
      guard let text = String(data: data, encoding: .utf8) else { return nil }
      guard
        let pattern = try? NSRegularExpression(
          pattern: #"^VGID="([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})"$"#
        )
      else { return nil }
      var matches = [String]()
      for rawLine in text.split(whereSeparator: \.isNewline) {
        let line = String(rawLine)
        if let match = pattern.firstMatch(
          in: line, range: NSRange(line.startIndex..., in: line)),
          let range = Range(match.range(at: 1), in: line),
          let uuid = UUID(uuidString: String(line[range]))
        {
          matches.append(uuid.uuidString)
        }
      }
      return matches.count == 1 ? matches[0] : nil
    }

    private static func recordsAgree(_ lhs: RemovalUpgradeRecord, _ rhs: RemovalUpgradeRecord)
      -> Bool
    {
      lhs.mode == rhs.mode
        && lhs.macOSStoreUUID == rhs.macOSStoreUUID
        && lhs.macOSContainerUUID == rhs.macOSContainerUUID
        && lhs.upgradeStubName == rhs.upgradeStubName
        && lhs.upgradeStubUUID == rhs.upgradeStubUUID
        && lhs.upgradeStubContainerUUID == rhs.upgradeStubContainerUUID
        && lhs.upgradeStubVGID == rhs.upgradeStubVGID
        && lhs.upgradeESPUUID == rhs.upgradeESPUUID
        && lhs.oldStubName == rhs.oldStubName
        && lhs.oldStubUUID == rhs.oldStubUUID
        && lhs.oldStubContainerUUID == rhs.oldStubContainerUUID
        && lhs.oldStubVGID == rhs.oldStubVGID
        && lhs.oldESPUUID == rhs.oldESPUUID
        && lhs.linuxPartUUIDs == rhs.linuxPartUUIDs
    }

    /// nil when every proof check passes; otherwise a plain-language reason.
    func problem(
      for found: RemovalUpgradeInstallation,
      macOS: RemovalPartition,
      macOSContainerUUID: String,
      snapshot: RemovalSnapshot
    ) -> String? {
      // Any present upgrade record on either ESP must parse cleanly and match
      // the live disk; a corrupt or contradictory record always fails closed.
      if upgradeESPRecordRawDigest != nil {
        guard let record = upgradeESPRecord,
          record.matches(
            found, macOS: macOS, macOSContainerUUID: macOSContainerUUID, snapshot: snapshot)
        else {
          return
            "the upgrade record on its upgrade EFI partition doesn’t match this disk"
        }
      }
      if esp1RecordRawDigest != nil {
        guard let record = esp1Record,
          record.matches(
            found, macOS: macOS, macOSContainerUUID: macOSContainerUUID, snapshot: snapshot)
        else {
          return
            "the upgrade record on its EFI partition doesn’t match this disk"
        }
      }
      if let r1 = esp1Record, let r2 = upgradeESPRecord, !Self.recordsAgree(r1, r2) {
        return
          "the upgrade records on its two EFI partitions disagree"
      }
      let verifiedRecord: RemovalUpgradeRecord? = upgradeESPRecord ?? esp1Record

      // Any present Aurora/Recovery/InstallData/upgrade-config.json must parse
      // under schema 1 and match the live disk (fail closed).
      if upgradeStubUpgradeConfigRawDigest != nil {
        guard let cfg = upgradeStubUpgradeConfig,
          upgradeConfigMatches(
            cfg, found: found, macOS: macOS, macOSContainerUUID: macOSContainerUUID,
            snapshot: snapshot)
        else {
          return
            "the upgrade configuration (upgrade-config.json) on its upgrade startup container doesn’t match this disk"
        }
      }
      let journalProven = upgradeJournalMatches(
        found: found, macOS: macOS, macOSContainerUUID: macOSContainerUUID, snapshot: snapshot)

      switch found.tail {
      case .bothAreas(let original):
        guard let originalEvidence else {
          return "the original installation’s files couldn’t be read"
        }
        if let reason = originalEvidence.problem(for: original) {
          return reason
        }
        let originalStubContainerUUID = snapshot.containers.first {
          $0.storeUUID == original.stub.uuid
        }?.uuid

        if let upgradeESP = found.upgrade.esp {
          // own-esp (T6034): States S4b, S5b, S6b, and S6r (after Stub2 deleted).
          guard !upgradeESPHasAsahiStubInfo && !upgradeESPHasAsahiInstallerLog else {
            return
              "its upgrade EFI partition (\(upgradeESP.identifier)) carries standalone installer records, so it looks like a separate installation"
          }
          let validHandoff: Bool
          if upgradeESPHandoffRawDigest != nil {
            guard let handoff = upgradeESPHandoff,
              handoff.matches(
                upgrade: found.upgrade, original: original, macOS: macOS,
                macOSContainerUUID: macOSContainerUUID,
                originalStubContainerUUID: originalStubContainerUUID)
            else {
              return
                "the upgrade handoff record on \(upgradeESP.identifier) doesn’t match this disk"
            }
            validHandoff = true
          } else {
            validHandoff = false
          }

          if let upgradeStub = found.upgrade.stub {
            guard !upgradeStubHasLibrary else { return RemovalEvidence.fullSystem }
            if upgradeStubBootObject != nil {
              if let reason = populatedUpgradeStubProblem(
                upgrade: found.upgrade, expectedESPUUID: upgradeESP.uuid)
              {
                return reason
              }
              guard upgradeESPBootObject != nil else {
                return
                  "its upgrade EFI partition (\(upgradeESP.identifier)) has no m1n1 boot object"
              }
              let limineBound =
                upgradeESPLimine.flatMap { esp2 in esp1Limine.map { esp2.matches($0) } } == true
              guard verifiedRecord != nil || validHandoff || limineBound else {
                return
                  "the upgrade EFI partition (\(upgradeESP.identifier)) can’t be proven to boot the same Linux system as \(original.esp.identifier)"
              }
            } else if journalProven {
              // Bare or partly built "Omarchy 27.2" proven by the app's own
              // root-owned firmware-upgrade-272.json journal UUIDs (and !hasLibrary above).
              return nil
            } else {
              // Unpopulated upgrade stub (State S4b): must be proven by handoff.env
              // or upgrade-272.json AND have an empty System volume.
              guard validHandoff || verifiedRecord != nil else {
                return
                  "no upgrade record confirms the empty startup container (\(upgradeStub.identifier)) belongs to an Omarchy firmware upgrade"
              }
              if let reason = unpopulatedUpgradeStubProblem(upgradeStub) {
                return reason
              }
            }
          } else {
            // State S6r: upgrade Stub2 already removed; upgrade ESP2 sits before
            // a 6 GB gap and the intact original installation.
            let limineBound =
              upgradeESPBootObject != nil
              && upgradeESPLimine.flatMap { esp2 in esp1Limine.map { esp2.matches($0) } } == true
            guard validHandoff || verifiedRecord != nil || limineBound else {
              return
                "the leftover EFI partition (\(upgradeESP.identifier)) can’t be proven to belong to an Omarchy firmware upgrade"
            }
          }
          return nil
        } else {
          // shared-esp (M3 / M4): States S4a, S5a, S6a.
          guard let upgradeStub = found.upgrade.stub else {
            return "no upgrade startup container was found"
          }
          guard !upgradeStubHasLibrary else { return RemovalEvidence.fullSystem }
          let validHandoff: Bool
          if esp1HandoffRawDigest != nil {
            guard let handoff = esp1Handoff,
              handoff.matches(
                upgrade: found.upgrade, original: original, macOS: macOS,
                macOSContainerUUID: macOSContainerUUID,
                originalStubContainerUUID: originalStubContainerUUID)
            else {
              return
                "the upgrade handoff record on \(original.esp.identifier) doesn’t match this disk"
            }
            validHandoff = true
          } else {
            validHandoff = false
          }

          if upgradeStubBootObject != nil {
            return populatedUpgradeStubProblem(
              upgrade: found.upgrade, expectedESPUUID: original.esp.uuid)
          } else if journalProven {
            // Bare or partly built "Omarchy 27.2" proven by the app's own
            // root-owned firmware-upgrade-272.json journal UUIDs (and !hasLibrary above).
            return nil
          } else {
            guard validHandoff || verifiedRecord != nil else {
              return
                "no upgrade record confirms the empty startup container (\(upgradeStub.identifier)) belongs to an Omarchy firmware upgrade"
            }
            return unpopulatedUpgradeStubProblem(upgradeStub)
          }
        }

      case .oldStubRemoved(let esp1, let linux):
        // States S7a (shared-esp after finish) and S7b-mid (own-esp with old stub gone).
        guard found.upgrade.stub != nil else {
          return "the upgrade startup container is missing"
        }
        guard !upgradeStubHasLibrary else { return RemovalEvidence.fullSystem }
        let expectedESP = found.upgrade.esp?.uuid ?? esp1.uuid
        if let reason = populatedUpgradeStubProblem(
          upgrade: found.upgrade, expectedESPUUID: expectedESP)
        {
          return reason
        }
        guard esp1BootObject != nil else {
          return
            "its EFI partition (\(esp1.identifier)) has no m1n1 boot object (m1n1/boot.bin or m1n1/boot-ctxr.bin)"
        }
        guard esp1StubInfo != nil, let oldVGID = esp1StubVolumeGroup,
          oldVGID != found.upgrade.system?.group.flatMap({ UUID(uuidString: $0)?.uuidString })
        else {
          return
            "its EFI partition (\(esp1.identifier)) has no readable asahi/stub_info.json for the removed startup container"
        }
        if let reason = esp1DeletedStubRecordProblem(
          esp1: esp1, linux: linux, oldVGID: oldVGID, verifiedRecord: verifiedRecord)
        {
          return reason
        }
        if let upgradeESP = found.upgrade.esp {
          guard !upgradeESPHasAsahiStubInfo && !upgradeESPHasAsahiInstallerLog else {
            return
              "its upgrade EFI partition (\(upgradeESP.identifier)) carries standalone installer records, so it looks like a separate installation"
          }
          guard upgradeESPBootObject != nil else {
            return
              "its upgrade EFI partition (\(upgradeESP.identifier)) has no m1n1 boot object"
          }
          let limineBound =
            upgradeESPLimine.flatMap { esp2 in esp1Limine.map { esp2.matches($0) } } == true
          guard verifiedRecord != nil || limineBound else {
            return
              "the upgrade EFI partition (\(upgradeESP.identifier)) can’t be proven to boot the same Linux system as \(esp1.identifier)"
          }
        }
        return nil

      case .oldAreaRemoved:
        // State S7b (own-esp after finish deleted both old Stub1 and old ESP1),
        // or interrupted S7b-r (after Stub2 was already deleted, leaving ESP2 + Linux).
        guard let upgradeESP = found.upgrade.esp else {
          return "the upgrade startup area is incomplete"
        }
        if found.upgrade.stub != nil {
          guard !upgradeStubHasLibrary else { return RemovalEvidence.fullSystem }
          if let reason = populatedUpgradeStubProblem(
            upgrade: found.upgrade, expectedESPUUID: upgradeESP.uuid)
          {
            return reason
          }
        }
        guard upgradeESPBootObject != nil else {
          return
            "its upgrade EFI partition (\(upgradeESP.identifier)) has no m1n1 boot object"
        }
        guard verifiedRecord != nil else {
          return
            "its original EFI partition was already removed and no upgrade record (omarchy/upgrade-272.json) on \(upgradeESP.identifier) confirms the Linux partitions belong to this installation"
        }
        return nil
      }
    }

    private func upgradeConfigMatches(
      _ cfg: FirmwareUpgradeRecoveryConfig,
      found: RemovalUpgradeInstallation,
      macOS: RemovalPartition,
      macOSContainerUUID: String,
      snapshot: RemovalSnapshot
    ) -> Bool {
      let macSystem = snapshot.containers.first(where: {
        $0.storeUUID == macOS.uuid && $0.uuid == macOSContainerUUID
      })?.volumes.first(where: { $0.roles == ["System"] })
      guard (try? cfg.validate(macOSSystemUUID: macSystem?.uuid, macOSGroupUUID: macSystem?.group))
        != nil
      else { return false }
      guard let stub = found.upgrade.stub,
        let system = found.upgrade.system,
        let containerUUID = found.upgrade.containerUUID,
        let group = system.group,
        cfg.targetVolumeName == system.name,
        cfg.targetSystemUUID == UUID(uuidString: system.uuid)?.uuidString,
        cfg.targetGroupUUID == UUID(uuidString: group)?.uuidString,
        cfg.targetContainerUUID == UUID(uuidString: containerUUID)?.uuidString
      else { return false }
      let prebootUUID = snapshot.containers.first(where: {
        $0.storeUUID == stub.uuid && $0.uuid == containerUUID
      })?.volumes.first(where: { $0.roles == ["Preboot"] })?.uuid
      if let prebootUUID, cfg.targetPrebootUUID != UUID(uuidString: prebootUUID)?.uuidString {
        return false
      }
      switch found.tail {
      case .bothAreas(let original):
        let origContainer = snapshot.containers.first(where: { $0.storeUUID == original.stub.uuid })
        guard found.upgrade.esp == nil,
          cfg.sharedESP,
          cfg.targetESPUUID == UUID(uuidString: original.esp.uuid)?.uuidString,
          cfg.oldESPUUID == UUID(uuidString: original.esp.uuid)?.uuidString,
          cfg.oldVolumeName == original.name,
          cfg.oldSystemUUID == UUID(uuidString: original.system.uuid)?.uuidString,
          cfg.oldGroupUUID == original.system.group.flatMap({ UUID(uuidString: $0)?.uuidString }),
          cfg.oldContainerUUID == origContainer.flatMap({ UUID(uuidString: $0.uuid)?.uuidString })
        else { return false }
        return true
      case .oldStubRemoved(let esp1, _):
        guard found.upgrade.esp == nil,
          cfg.sharedESP,
          cfg.targetESPUUID == UUID(uuidString: esp1.uuid)?.uuidString,
          cfg.oldESPUUID == UUID(uuidString: esp1.uuid)?.uuidString
        else { return false }
        return true
      case .oldAreaRemoved:
        return false
      }
    }

    private func upgradeJournalMatches(
      found: RemovalUpgradeInstallation,
      macOS: RemovalPartition,
      macOSContainerUUID: String,
      snapshot: RemovalSnapshot
    ) -> Bool {
      guard let journal = upgradeJournal,
        journal.schema == 1,
        journal.macOSStoreUUID == UUID(uuidString: macOS.uuid)?.uuidString,
        journal.macOSContainerUUID == UUID(uuidString: macOSContainerUUID)?.uuidString,
        let upgradeStub = found.upgrade.stub,
        let upgradeContainerUUID = found.upgrade.containerUUID,
        journal.stubPartUUID == UUID(uuidString: upgradeStub.uuid)?.uuidString,
        journal.stubContainerUUID == UUID(uuidString: upgradeContainerUUID)?.uuidString
      else { return false }
      switch found.tail {
      case .bothAreas(let original):
        let origContainer = snapshot.containers.first(where: { $0.storeUUID == original.stub.uuid })
        return journal.oldStubPartUUID == UUID(uuidString: original.stub.uuid)?.uuidString
          && journal.oldStubContainerUUID
            == origContainer.flatMap({ UUID(uuidString: $0.uuid)?.uuidString })
          && journal.oldStubVGID
            == original.system.group.flatMap({ UUID(uuidString: $0)?.uuidString })
          && journal.oldESPUUID == UUID(uuidString: original.esp.uuid)?.uuidString
          && journal.linuxPartUUIDs == original.linux.compactMap { UUID(uuidString: $0.uuid)?.uuidString }
      case .oldStubRemoved(let esp1, let linux):
        return journal.oldESPUUID == UUID(uuidString: esp1.uuid)?.uuidString
          && journal.linuxPartUUIDs == linux.compactMap { UUID(uuidString: $0.uuid)?.uuidString }
      case .oldAreaRemoved:
        return false
      }
    }

    private func populatedUpgradeStubProblem(
      upgrade: RemovalUpgradeArea, expectedESPUUID: String
    ) -> String? {
      guard upgradeStubBootObject != nil else {
        return "its upgrade startup container has no m1n1 or aura boot object"
      }
      guard upgradeStubHasOmarchyStage1 else {
        return
          "the boot object in its upgrade startup container isn’t m1n1 or aura’s Mach-O boot object"
      }
      guard let links = upgradeStubEFIPartitions, links.count == 1,
        let link = UUID(uuidString: links[0]),
        let expected = UUID(uuidString: expectedESPUUID),
        link.uuidString == expected.uuidString
      else {
        return
          "the boot object in its upgrade startup container doesn’t point to the expected EFI partition"
      }
      if let step2VGID = upgradeStubStep2VGID,
        let rawGroup = upgrade.system?.group,
        let group = UUID(uuidString: rawGroup)?.uuidString,
        step2VGID != group
      {
        return
          "the upgrade script in its upgrade startup container names a different volume group"
      }
      return nil
    }

    private func unpopulatedUpgradeStubProblem(_ stub: RemovalPartition) -> String? {
      guard upgradeStubUnexpectedEntries.isEmpty else {
        let sample = upgradeStubUnexpectedEntries.prefix(3).map { "“\($0)”" }.joined(
          separator: ", ")
        return
          "its unpopulated upgrade startup container (\(stub.identifier)) isn’t empty (contains \(sample))"
      }
      return nil
    }

    private func esp1DeletedStubRecordProblem(
      esp1: RemovalPartition,
      linux: [RemovalPartition],
      oldVGID: String,
      verifiedRecord: RemovalUpgradeRecord?
    ) -> String? {
      let surviving = [esp1] + linux
      switch esp1InstallerRecord {
      case .missing:
        return "its EFI partition (\(esp1.identifier)) has no installer record (asahi/installer.log)"
      case .unreadable:
        return
          "the installer record on its EFI partition (asahi/installer.log) has entries that couldn’t be read"
      case .partitions(let created):
        if created.isEmpty, esp1InstallerLogShowsAffectedWrapper {
          let matches = completedInstallReceipts.filter {
            $0.apfsVGID == oldVGID
              && $0.efiPartitionUUID == UUID(uuidString: esp1.uuid)?.uuidString
          }
          guard matches.count == 1, let receipt = matches.first else {
            return
              "the installer record on its EFI partition omitted its partitions and no unique verified install receipt matches it"
          }
          let foundTail = surviving.map {
            RemovalRecordedPartition(
              uuid: UUID(uuidString: $0.uuid)?.uuidString ?? $0.uuid,
              offset: $0.offset,
              size: $0.size)
          }
          guard Array(receipt.partitions.dropFirst()) == foundTail else {
            return "the installer’s verified record of this installation doesn’t match the disk"
          }
          if let verifiedRecord, verifiedRecord.oldStubUUID != receipt.stubUUID {
            return "the upgrade record disagrees with the installer’s verified record"
          }
          return nil
        }
        let found = surviving.map { RemovalCreatedPartition(uuid: $0.uuid, type: $0.type) }
        let extra = surviving.filter {
          !created.contains(RemovalCreatedPartition(uuid: $0.uuid, type: $0.type))
        }
        let missing = created.filter { !found.contains($0) }
        guard extra.isEmpty, missing.count == 1, missing[0].type == "Apple_APFS" else {
          return
            "the installer record on \(esp1.identifier) doesn’t match the remaining partitions after removing the old startup container"
        }
        if let verifiedRecord,
          verifiedRecord.oldStubUUID != UUID(uuidString: missing[0].uuid)?.uuidString
        {
          return
            "the upgrade record names a different removed startup container than \(esp1.identifier)’s installer log"
        }
        return nil
      }
    }
  }

  extension RemovalLayout {
    /// A 27.2 upgrade startup container is always at least 6 GB (`macos-272.sh --size-gb >= 6`).
    static let upgradeStubSize: ClosedRange<UInt64> = 5_800_000_000...6_200_000_000
    /// Gap left when a single stub (2.5 GB M3 or 6.0 GB M4/27.2) was deleted.
    static let deletedStubGaps: [ClosedRange<UInt64>] = [
      2_300_000_000...2_750_000_000, 5_800_000_000...6_250_000_000,
    ]
    /// Gap left when a 6 GB upgrade stub was deleted between `ESP2` and `Stub1`.
    static let deletedUpgradeStubGap: ClosedRange<UInt64> = 5_800_000_000...6_250_000_000
    /// Gap left when `linux-272.sh finish` deletes both old Stub1 (2.5 or 6.0 GB)
    /// and old ESP1 (~524 MB) in `own-esp` mode.
    static let deletedOldAreaGap: ClosedRange<UInt64> = 2_700_000_000...7_300_000_000

    /// Gap left when `Stub2` (6 GB) AND old `[Stub1, ESP1]` were all removed
    /// (interrupted `S7b` removal leaving `[ESP2, <gap>, Linux{1..2}]`).
    static let deletedStub2AndOldAreaGap: ClosedRange<UInt64> = 8_500_000_000...13_500_000_000

    /// Recognizes layouts produced by the 27.2 firmware upgrade (single-ESP,
    /// legacy `own-esp`, and mid-removal states). Never matches a single
    /// install or two independent installations.
    static func recognizeUpgrade(
      middle: [RemovalPartition],
      kinds: [Kind],
      snapshot: RemovalSnapshot,
      upgradeJournal: FirmwareUpgradeJournal? = nil
    ) -> RemovalUpgradeInstallation? {
      func adjacent(_ parts: [RemovalPartition]) -> Bool {
        zip(parts, parts.dropFirst()).allSatisfy { $1.offset - $0.end < memberGap }
      }
      func stubIdentity(_ part: RemovalPartition) -> (volume: RemovalVolume, containerUUID: String)?
      {
        guard let container = snapshot.containers.first(where: { $0.storeUUID == part.uuid }),
          let system = container.volumes.first(where: { $0.roles == ["System"] })
        else { return nil }
        return (system, container.uuid)
      }
      func upgradeStubIdentity(_ part: RemovalPartition, kind: Kind) -> (
        volume: RemovalVolume?, containerUUID: String
      )? {
        guard let container = snapshot.containers.first(where: { $0.storeUUID == part.uuid })
        else { return nil }
        if kind == .stub {
          guard let system = container.volumes.first(where: { $0.roles == ["System"] }) else {
            return nil
          }
          return (system, container.uuid)
        }
        guard kind == .journaledUpgradeStub,
          let journal = upgradeJournal,
          journal.stubPartUUID == part.uuid,
          journal.stubContainerUUID == container.uuid
        else { return nil }
        let system = container.volumes.first(where: { $0.roles == ["System"] })
        return (system, container.uuid)
      }
      func parseOriginal(_ slice: ArraySlice<RemovalPartition>, _ sliceKinds: ArraySlice<Kind>)
        -> RemovalInstallation?
      {
        let parts = Array(slice)
        let k = Array(sliceKinds)
        guard parts.count >= 2, parts.count <= 4,
          k[0] == .stub, k[1] == .esp,
          k.dropFirst(2).allSatisfy({ $0 == .linux }),
          parts[1].size <= maximumESP,
          adjacent(parts),
          let (system, _) = stubIdentity(parts[0])
        else { return nil }
        return RemovalInstallation(
          name: system.name, stub: parts[0], system: system, esp: parts[1],
          linux: Array(parts.dropFirst(2)))
      }

      // Shape A: shared-esp, both areas: [Stub2(6 GB, 4-role OR bare/partial journaled), Stub1, ESP1, Linux{0..2}]
      if middle.count >= 3, middle.count <= 5,
        (kinds[0] == .stub || kinds[0] == .journaledUpgradeStub),
        upgradeStubSize.contains(middle[0].size),
        middle[1].offset - middle[0].end < memberGap,
        let upgradeID = upgradeStubIdentity(middle[0], kind: kinds[0]),
        let original = parseOriginal(middle.dropFirst(1), kinds.dropFirst(1))
      {
        return RemovalUpgradeInstallation(
          upgrade: RemovalUpgradeArea(
            stub: middle[0], system: upgradeID.volume, containerUUID: upgradeID.containerUUID,
            esp: nil),
          tail: .bothAreas(original),
          bridgeGapBytes: middle[1].offset - middle[0].end)
      }

      // Shape B: own-esp, both areas: [ESP2, Stub2(6 GB, 4-role OR bare/partial journaled), Stub1, ESP1, Linux{0..2}]
      if middle.count >= 4, middle.count <= 6,
        kinds[0] == .esp, middle[0].size <= maximumESP,
        (kinds[1] == .stub || kinds[1] == .journaledUpgradeStub),
        upgradeStubSize.contains(middle[1].size),
        middle[1].offset - middle[0].end < memberGap,
        middle[2].offset - middle[1].end < memberGap,
        let upgradeID = upgradeStubIdentity(middle[1], kind: kinds[1]),
        let original = parseOriginal(middle.dropFirst(2), kinds.dropFirst(2))
      {
        return RemovalUpgradeInstallation(
          upgrade: RemovalUpgradeArea(
            stub: middle[1], system: upgradeID.volume, containerUUID: upgradeID.containerUUID,
            esp: middle[0]),
          tail: .bothAreas(original),
          bridgeGapBytes: middle[2].offset - middle[1].end)
      }

      // Shape C: own-esp, interrupted after Stub2 deleted: [ESP2, <6 GB gap>, Stub1, ESP1, Linux{0..2}]
      if middle.count >= 3, middle.count <= 5,
        kinds[0] == .esp, middle[0].size <= maximumESP,
        deletedUpgradeStubGap.contains(middle[1].offset - middle[0].end),
        let original = parseOriginal(middle.dropFirst(1), kinds.dropFirst(1))
      {
        return RemovalUpgradeInstallation(
          upgrade: RemovalUpgradeArea(stub: nil, system: nil, containerUUID: nil, esp: middle[0]),
          tail: .bothAreas(original),
          bridgeGapBytes: middle[1].offset - middle[0].end)
      }

      // Shape D1: shared-esp after finish (old Stub1 removed): [Stub2(6 GB), <stub gap>, ESP1, Linux{0..2}]
      if middle.count >= 2, middle.count <= 4,
        kinds[0] == .stub, upgradeStubSize.contains(middle[0].size),
        kinds[1] == .esp, middle[1].size <= maximumESP,
        kinds.dropFirst(2).allSatisfy({ $0 == .linux }),
        deletedStubGaps.contains(where: { $0.contains(middle[1].offset - middle[0].end) }),
        adjacent(Array(middle.dropFirst(1))),
        let upgradeID = stubIdentity(middle[0])
      {
        return RemovalUpgradeInstallation(
          upgrade: RemovalUpgradeArea(
            stub: middle[0], system: upgradeID.volume, containerUUID: upgradeID.containerUUID,
            esp: nil),
          tail: .oldStubRemoved(esp: middle[1], linux: Array(middle.dropFirst(2))),
          bridgeGapBytes: middle[1].offset - middle[0].end)
      }

      // Shape D2: own-esp with old Stub1 removed but ESP1 still present:
      // [ESP2, Stub2(6 GB), <stub gap>, ESP1, Linux{0..2}]
      if middle.count >= 3, middle.count <= 5,
        kinds[0] == .esp, middle[0].size <= maximumESP,
        kinds[1] == .stub, upgradeStubSize.contains(middle[1].size),
        middle[1].offset - middle[0].end < memberGap,
        kinds[2] == .esp, middle[2].size <= maximumESP,
        kinds.dropFirst(3).allSatisfy({ $0 == .linux }),
        deletedStubGaps.contains(where: { $0.contains(middle[2].offset - middle[1].end) }),
        adjacent(Array(middle.dropFirst(2))),
        let upgradeID = stubIdentity(middle[1])
      {
        return RemovalUpgradeInstallation(
          upgrade: RemovalUpgradeArea(
            stub: middle[1], system: upgradeID.volume, containerUUID: upgradeID.containerUUID,
            esp: middle[0]),
          tail: .oldStubRemoved(esp: middle[2], linux: Array(middle.dropFirst(3))),
          bridgeGapBytes: middle[2].offset - middle[1].end)
      }

      // Shape E: own-esp after finish (both old Stub1 and old ESP1 removed):
      // [ESP2, Stub2(6 GB), <old-area gap>, Linux{1..2}]
      if middle.count >= 3, middle.count <= 4,
        kinds[0] == .esp, middle[0].size <= maximumESP,
        kinds[1] == .stub, upgradeStubSize.contains(middle[1].size),
        middle[1].offset - middle[0].end < memberGap,
        kinds.dropFirst(2).allSatisfy({ $0 == .linux }),
        deletedOldAreaGap.contains(middle[2].offset - middle[1].end),
        adjacent(Array(middle.dropFirst(2))),
        let upgradeID = stubIdentity(middle[1])
      {
        return RemovalUpgradeInstallation(
          upgrade: RemovalUpgradeArea(
            stub: middle[1], system: upgradeID.volume, containerUUID: upgradeID.containerUUID,
            esp: middle[0]),
          tail: .oldAreaRemoved(linux: Array(middle.dropFirst(2))),
          bridgeGapBytes: middle[2].offset - middle[1].end)
      }

      // Shape F: own-esp interrupted S7b removal after Stub2 deleted:
      // [ESP2, <stub2+old-area gap>, Linux{1..2}] (must be proven by omarchy/upgrade-272.json)
      if middle.count >= 2, middle.count <= 3,
        kinds[0] == .esp, middle[0].size <= maximumESP,
        kinds.dropFirst(1).allSatisfy({ $0 == .linux }),
        deletedStub2AndOldAreaGap.contains(middle[1].offset - middle[0].end),
        adjacent(Array(middle.dropFirst(1)))
      {
        return RemovalUpgradeInstallation(
          upgrade: RemovalUpgradeArea(stub: nil, system: nil, containerUUID: nil, esp: middle[0]),
          tail: .oldAreaRemoved(linux: Array(middle.dropFirst(1))),
          bridgeGapBytes: middle[1].offset - middle[0].end)
      }

      return nil
    }
  }

  extension RemovalText {
    static func unconfirmedUpgrade(_ found: RemovalUpgradeInstallation, reason: String) -> String {
      let ids = found.deletionMembers.map(\.identifier).joined(separator: ", ")
      return
        "Found “\(found.displayName)” with a firmware-upgrade area (\(ids)), but \(reason). It can’t be confirmed as one installation and its upgrade area, so nothing was changed."
    }

    static func unreadableUpgrade(_ found: RemovalUpgradeInstallation, detail: String) -> String {
      let ids = found.deletionMembers.map(\.identifier).joined(separator: ", ")
      return
        "Found “\(found.displayName)” with a firmware-upgrade area (\(ids)), but its files couldn’t be checked: \(detail) Nothing was changed."
    }
  }
#endif
