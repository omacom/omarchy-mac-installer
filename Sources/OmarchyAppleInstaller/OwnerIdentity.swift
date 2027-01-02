#if os(macOS)
  import CoreFoundation
  import Darwin
  import Foundation
  import OpenDirectory

  public enum OwnerIdentityError: Error, Equatable, Sendable {
    case invalidUsername
    case credentialsRejected
    case notLocalAdministrator
    case invalidUUID(String)
    case sourceSystemVolumeUnavailable
    case sourceGroupIdentityChanged
    case sourcePrebootIdentityChanged
    case prebootAdminMetadataUnavailable
    case absentFromPrebootAdminMetadata
    case notAPFSVolumeOwner
    case noEligibleVolumeOwner
    case ambiguousVolumeOwner
    case ownerChanged
    case invalidBootstrapRecord
    case ownershipProbeFailed(String)
  }

  /// High-level classification of the operation being authorized, preserving
  /// Apple's separation between OpenDirectory authentication, local `admin`
  /// group membership, and APFS `VolumeOwner` + Preboot recovery metadata.
  public enum OwnerAuthorizationScope: String, Equatable, Sendable {
    case helperInstallation
    case removal
    case installConfWrite
    case installExecution
    case recoveryBootstrap
  }

  /// Live source-macOS identity inputs required to validate APFS `VolumeOwner`
  /// and Preboot `AdminUserRecoveryInfo.plist` ownership, matching
  /// `Engine/overlay/src/omarchy_recovery.py:source_bootstrap`.
  public struct SourceOwnerBootstrapContext: Equatable, Sendable {
    public let sourceSystemUUID: String
    public let sourceGroupUUID: String
    public let expectedSourceGroupUUID: String
    public let targetGroupUUID: String?
    public let sourcePrebootUUID: String
    public let expectedSourcePrebootUUID: String
    public let sourcePrebootMountPath: String

    public init(
      sourceSystemUUID: String,
      sourceGroupUUID: String,
      expectedSourceGroupUUID: String,
      targetGroupUUID: String? = nil,
      sourcePrebootUUID: String,
      expectedSourcePrebootUUID: String,
      sourcePrebootMountPath: String = "/System/Volumes/Preboot"
    ) {
      self.sourceSystemUUID = sourceSystemUUID
      self.sourceGroupUUID = sourceGroupUUID
      self.expectedSourceGroupUUID = expectedSourceGroupUUID
      self.targetGroupUUID = targetGroupUUID
      self.sourcePrebootUUID = sourcePrebootUUID
      self.expectedSourcePrebootUUID = expectedSourcePrebootUUID
      self.sourcePrebootMountPath = sourcePrebootMountPath
    }
  }

  /// Operation-specific authorization policy request.
  public enum OwnerIdentityOperation: Equatable, Sendable {
    /// Installing or updating the privileged helper (`SMJobBless` / ad-hoc).
    /// Requires OpenDirectory auth + local `admin` group membership.
    case helperInstallation
    /// Removing Omarchy or reclaiming space.
    /// Requires OpenDirectory auth + local `admin` group membership.
    case removal
    /// Writing `omarchy/install.conf` to the ESP.
    /// Requires OpenDirectory auth only.
    case installConfWrite
    /// Executing an Omarchy installation bound to the source macOS volume.
    /// Requires OpenDirectory auth + APFS `VolumeOwner` + Preboot admin
    /// metadata (distinct from local `admin` group membership), cross-checked
    /// against live `diskutil` source resolution.
    case installExecution(SourceOwnerBootstrapContext)
    /// Executing an Omarchy installation resolving the live source macOS
    /// System volume (behind any mounted boot snapshot), volume group, and
    /// Preboot volume directly from `diskutil` without trusting caller inputs.
    case liveInstallExecution(targetGroupUUID: String? = nil)
    /// Authorizing RecoveryOS bootstrap enrollment.
    /// Requires OpenDirectory auth + APFS `VolumeOwner` + Preboot admin
    /// metadata and produces a validated `SourceBootstrapOwnerRecord`.
    case recoveryBootstrap(SourceOwnerBootstrapContext)
    /// Authorizing RecoveryOS bootstrap enrollment using independently
    /// resolved live `diskutil` source macOS identity.
    case liveRecoveryBootstrap(targetGroupUUID: String? = nil)

    public var scope: OwnerAuthorizationScope {
      switch self {
      case .helperInstallation:
        .helperInstallation
      case .removal:
        .removal
      case .installConfWrite:
        .installConfWrite
      case .installExecution, .liveInstallExecution:
        .installExecution
      case .recoveryBootstrap, .liveRecoveryBootstrap:
        .recoveryBootstrap
      }
    }
  }

  /// One resolved APFS volume owner bound to a Preboot account name and UUID.
  public struct ResolvedOwnerIdentity: Equatable, Sendable {
    public let username: String
    public let generatedUID: UUID
    public let isAPFSVolumeOwner: Bool
    /// Explicitly optional and distinct from `isAPFSVolumeOwner`: being a local
    /// macOS administrator does not imply APFS volume ownership, and vice versa.
    public let isLocalAdministrator: Bool?

    public init(
      username: String,
      generatedUID: UUID,
      isAPFSVolumeOwner: Bool,
      isLocalAdministrator: Bool? = nil
    ) {
      self.username = username
      self.generatedUID = generatedUID
      self.isAPFSVolumeOwner = isAPFSVolumeOwner
      self.isLocalAdministrator = isLocalAdministrator
    }
  }

  /// Exact Swift schema matching `omarchy_recovery.py:242-243` and
  /// `Recovery/Sources/RecoveryOwner.swift:BootstrapAuthorization`.
  public struct SourceBootstrapOwnerRecord: Codable, Equatable, Sendable {
    public static let expectedMode = "source-volume-owner"
    public static let zeroUUID = "00000000-0000-0000-0000-000000000000"

    public let mode: String
    public let sourceSystemUUID: String
    public let sourceGroupUUID: String
    public let ownerUUIDs: [String]

    public init(
      mode: String = Self.expectedMode,
      sourceSystemUUID: String,
      sourceGroupUUID: String,
      ownerUUIDs: [String]
    ) {
      self.mode = mode
      self.sourceSystemUUID = sourceSystemUUID
      self.sourceGroupUUID = sourceGroupUUID
      self.ownerUUIDs = ownerUUIDs
    }

    public func validate() throws {
      guard mode == Self.expectedMode,
        !ownerUUIDs.isEmpty,
        ownerUUIDs.count <= 32,
        Set(ownerUUIDs).count == ownerUUIDs.count
      else {
        throw OwnerIdentityError.invalidBootstrapRecord
      }
      for raw in [sourceSystemUUID, sourceGroupUUID] + ownerUUIDs {
        guard let parsed = UUID(uuidString: raw),
          parsed.uuidString == raw,
          raw != Self.zeroUUID
        else {
          throw OwnerIdentityError.invalidBootstrapRecord
        }
      }
    }
  }

  /// Proof returned after fresh operation-specific authorization succeeds.
  public struct OwnerAuthorizationReceipt: Equatable, Sendable {
    public let username: String
    public let scope: OwnerAuthorizationScope
    public let verifiedLocalAdministrator: Bool
    public let verifiedAPFSVolumeOwner: Bool
    public let bootstrapRecord: SourceBootstrapOwnerRecord?

    public init(
      username: String,
      scope: OwnerAuthorizationScope,
      verifiedLocalAdministrator: Bool,
      verifiedAPFSVolumeOwner: Bool,
      bootstrapRecord: SourceBootstrapOwnerRecord? = nil
    ) {
      self.username = username
      self.scope = scope
      self.verifiedLocalAdministrator = verifiedLocalAdministrator
      self.verifiedAPFSVolumeOwner = verifiedAPFSVolumeOwner
      self.bootstrapRecord = bootstrapRecord
    }
  }

  /// Pure, deterministic APFS `VolumeOwner` and Preboot
  /// `AdminUserRecoveryInfo.plist` resolution matching both
  /// `Engine/overlay/src/omarchy_recovery.py:215-243` and
  /// `Recovery/Sources/RecoveryOwner.swift`.
  public enum APFSVolumeOwnershipResolver {
    public static func isValidUsername(_ username: String) -> Bool {
      guard (1...255).contains(username.utf8.count) else {
        return false
      }
      return username.utf8.allSatisfy { byte in
        (byte >= 48 && byte <= 57)
          || (byte >= 65 && byte <= 90)
          || (byte >= 97 && byte <= 122)
          || byte == 45
          || byte == 46
          || byte == 95
      }
    }

    public static func canonicalUUID(_ raw: String?, role: String) throws -> UUID {
      guard let raw,
        let parsed = UUID(uuidString: raw),
        parsed.uuidString != SourceBootstrapOwnerRecord.zeroUUID
      else {
        throw OwnerIdentityError.invalidUUID(role)
      }
      return parsed
    }

    /// Extracts every non-zero `APFSCryptoUserUUID` where `VolumeOwner` is
    /// strictly a boolean `true` from `diskutil apfs listUsers <vol> -plist`.
    public static func parseVolumeOwnerUUIDs(listUsersPlist data: Data) throws -> Set<UUID> {
      guard
        let plist = try? PropertyListSerialization.propertyList(
          from: data, options: [], format: nil
        ) as? [String: Any]
      else {
        throw OwnerIdentityError.ownershipProbeFailed("invalid-listUsers-plist")
      }
      let users = (plist["Users"] as? [[String: Any]]) ?? []
      var owners = Set<UUID>()
      for user in users {
        guard let flag = user["VolumeOwner"] as? NSNumber,
          CFGetTypeID(flag) == CFBooleanGetTypeID(),
          flag.boolValue
        else {
          continue
        }
        // Fail closed on any malformed or all-zero `APFSCryptoUserUUID` marked
        // `VolumeOwner = true`, matching `omarchy_recovery.py:48-54,225-226`.
        let uuid = try canonicalUUID(
          user["APFSCryptoUserUUID"] as? String,
          role: "APFSCryptoUserUUID"
        )
        owners.insert(uuid)
      }
      return owners
    }

    /// Parses `<preboot>/<groupUUID>/var/db/AdminUserRecoveryInfo.plist` into a
    /// map of safe account names to canonical non-zero `GeneratedUID`s.
    public static func parsePrebootAdmins(
      adminUserRecoveryInfoPlist data: Data
    ) throws -> [String: UUID] {
      guard
        let plist = try? PropertyListSerialization.propertyList(
          from: data, options: [], format: nil
        ) as? [String: Any]
      else {
        throw OwnerIdentityError.prebootAdminMetadataUnavailable
      }
      var result = [String: UUID]()
      for (name, value) in plist {
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
          !name.contains("\0"), !name.contains("\n"), !name.contains("\r"),
          let entry = value as? [String: Any],
          let rawUID = entry["GeneratedUID"] as? String,
          let uid = UUID(uuidString: rawUID),
          uid.uuidString != SourceBootstrapOwnerRecord.zeroUUID
        else {
          continue
        }
        result[name] = uid
      }
      return result
    }

    /// Resolves the single eligible APFS volume owner from Preboot metadata and
    /// APFS crypto users (exact parity with `RecoveryOwnerResolver.resolve`).
    /// Never falls back to host login, root, or local `admin` membership.
    public static func resolveUniqueVolumeOwner(
      prebootAdmins: [String: UUID],
      apfsVolumeOwners: Set<UUID>
    ) throws -> ResolvedOwnerIdentity {
      let candidates = prebootAdmins.compactMap { name, uid -> ResolvedOwnerIdentity? in
        guard apfsVolumeOwners.contains(uid) else { return nil }
        return ResolvedOwnerIdentity(
          username: name,
          generatedUID: uid,
          isAPFSVolumeOwner: true
        )
      }
      guard !candidates.isEmpty else {
        throw OwnerIdentityError.noEligibleVolumeOwner
      }
      guard candidates.count == 1 else {
        throw OwnerIdentityError.ambiguousVolumeOwner
      }
      return candidates[0]
    }

    /// Validates an explicitly authorized account against live APFS
    /// `VolumeOwner` status and Preboot `AdminUserRecoveryInfo.plist`,
    /// matching `Engine/overlay/src/omarchy_recovery.py:215-243` verbatim.
    public static func resolveAuthorizedBootstrapOwner(
      username: String,
      context: SourceOwnerBootstrapContext,
      prebootAdminPlist: Data,
      listUsersPlist: Data
    ) throws -> SourceBootstrapOwnerRecord {
      let sourceSystem = try canonicalUUID(context.sourceSystemUUID, role: "sourceSystemUUID")
      let sourceGroup = try canonicalUUID(context.sourceGroupUUID, role: "sourceGroupUUID")
      let expectedGroup = try canonicalUUID(
        context.expectedSourceGroupUUID,
        role: "expectedSourceGroupUUID"
      )
      let targetGroup: UUID?
      if let rawTarget = context.targetGroupUUID {
        targetGroup = try canonicalUUID(rawTarget, role: "targetGroupUUID")
      } else {
        targetGroup = nil
      }
      guard sourceGroup == expectedGroup, sourceGroup != targetGroup else {
        throw OwnerIdentityError.sourceGroupIdentityChanged
      }

      guard isValidUsername(username) else {
        throw OwnerIdentityError.invalidUsername
      }

      let sourcePreboot = try canonicalUUID(context.sourcePrebootUUID, role: "sourcePrebootUUID")
      let expectedPreboot = try canonicalUUID(
        context.expectedSourcePrebootUUID,
        role: "expectedSourcePrebootUUID"
      )
      guard sourcePreboot == expectedPreboot else {
        throw OwnerIdentityError.sourcePrebootIdentityChanged
      }

      let admins = try parsePrebootAdmins(adminUserRecoveryInfoPlist: prebootAdminPlist)
      guard let selectedUID = admins[username] else {
        throw OwnerIdentityError.absentFromPrebootAdminMetadata
      }

      let owners = try parseVolumeOwnerUUIDs(listUsersPlist: listUsersPlist)
      guard owners.contains(selectedUID) else {
        throw OwnerIdentityError.notAPFSVolumeOwner
      }

      let record = SourceBootstrapOwnerRecord(
        mode: SourceBootstrapOwnerRecord.expectedMode,
        sourceSystemUUID: sourceSystem.uuidString,
        sourceGroupUUID: sourceGroup.uuidString,
        ownerUUIDs: [selectedUID.uuidString]
      )
      try record.validate()
      return record
    }

    /// Resolves a target volume owner with optional bootstrap fallback bound to
    /// the original source OS (matching `RecoveryOwnerResolver.resolve` with
    /// `pendingAccount` and `bootstrap` semantics).
    public static func resolveTargetOrBootstrapOwner(
      prebootAdmins: [String: UUID],
      targetVolumeOwners: Set<UUID>,
      bootstrap: SourceBootstrapOwnerRecord?,
      pendingOwner: ResolvedOwnerIdentity? = nil,
      sourceSystemUUID: String? = nil,
      sourceGroupUUID: String? = nil,
      sourceSnapshotUUIDs: Set<String> = [],
      sourceVolumeOwners: Set<UUID>? = nil
    ) throws -> ResolvedOwnerIdentity {
      if let pendingOwner, targetVolumeOwners.contains(pendingOwner.generatedUID) {
        return ResolvedOwnerIdentity(
          username: pendingOwner.username,
          generatedUID: pendingOwner.generatedUID,
          isAPFSVolumeOwner: true,
          isLocalAdministrator: pendingOwner.isLocalAdministrator
        )
      }
      if pendingOwner == nil {
        do {
          return try resolveUniqueVolumeOwner(
            prebootAdmins: prebootAdmins,
            apfsVolumeOwners: targetVolumeOwners
          )
        } catch OwnerIdentityError.noEligibleVolumeOwner {
          // Fall through to explicitly bound bootstrap owner below.
        }
      }
      guard let bootstrap else {
        throw OwnerIdentityError.noEligibleVolumeOwner
      }
      try bootstrap.validate()
      guard let rawSourceSystem = sourceSystemUUID?.uppercased(),
        UUID(uuidString: rawSourceSystem) != nil,
        rawSourceSystem == bootstrap.sourceSystemUUID
          || sourceSnapshotUUIDs.contains(bootstrap.sourceSystemUUID),
        let rawSourceGroup = sourceGroupUUID?.uppercased(),
        rawSourceGroup == bootstrap.sourceGroupUUID,
        let sourceVolumeOwners
      else {
        throw OwnerIdentityError.noEligibleVolumeOwner
      }
      let allowed = Set(bootstrap.ownerUUIDs.compactMap(UUID.init(uuidString:)))
      let intersection = sourceVolumeOwners.intersection(allowed)
      return try resolveUniqueVolumeOwner(
        prebootAdmins: prebootAdmins,
        apfsVolumeOwners: intersection
      )
    }

    public static func verifyOwnerUnchanged(
      expected: ResolvedOwnerIdentity,
      current: ResolvedOwnerIdentity
    ) throws {
      guard expected.username == current.username,
        expected.generatedUID == current.generatedUID
      else {
        throw OwnerIdentityError.ownerChanged
      }
    }
  }

  /// Injectable read-only `diskutil` querier for resolving the live booted
  /// macOS System volume (behind any mounted APFS boot snapshot), volume group,
  /// and mounted Preboot volume without trusting caller-supplied UUIDs or paths.
  protocol SourceOwnerSystemQuerying: Sendable {
    func diskutilInfoPlist(target: String) throws -> Data
    func apfsListPlist() throws -> Data
    func apfsListUsersPlist(volumeUUID: UUID) throws -> Data
  }

  struct DiskutilSourceOwnerSystemQuerier: SourceOwnerSystemQuerying {
    let timeout: TimeInterval

    func diskutilInfoPlist(target: String) throws -> Data {
      do {
        return try BoundedProcessRunner.run(
          executable: "/usr/sbin/diskutil",
          arguments: ["info", "-plist", target],
          timeout: timeout
        )
      } catch {
        throw OwnerIdentityError.ownershipProbeFailed("diskutil-info")
      }
    }

    func apfsListPlist() throws -> Data {
      do {
        return try BoundedProcessRunner.run(
          executable: "/usr/sbin/diskutil",
          arguments: ["apfs", "list", "-plist"],
          timeout: timeout
        )
      } catch {
        throw OwnerIdentityError.ownershipProbeFailed("diskutil-apfs-list")
      }
    }

    func apfsListUsersPlist(volumeUUID: UUID) throws -> Data {
      do {
        return try BoundedProcessRunner.run(
          executable: "/usr/sbin/diskutil",
          arguments: ["apfs", "listUsers", volumeUUID.uuidString, "-plist"],
          timeout: timeout
        )
      } catch {
        throw OwnerIdentityError.ownershipProbeFailed("diskutil-apfs-listUsers")
      }
    }
  }

  /// Injectable read-only source of live source-OS resolution, APFS `listUsers`,
  /// and Preboot `AdminUserRecoveryInfo.plist` bytes for `OwnerIdentityAuthorizer`.
  public protocol SourceOwnerBootstrapReading: Sendable {
    func resolveLiveSourceContext(
      expectedSourceGroupUUID: String?,
      targetGroupUUID: String?
    ) throws -> SourceOwnerBootstrapContext
    func readListUsersPlist(volumeUUID: UUID) throws -> Data
    func readPrebootAdminRecoveryInfoPlist(
      prebootMountPath: String,
      sourceGroupUUID: UUID
    ) throws -> Data
  }

  /// Live macOS read-only reader resolving the real APFS System volume (never
  /// the mounted boot snapshot), enforcing volume-group uniqueness and Preboot
  /// UUID identity (`omarchy_recovery.py:57-78,215-243`), and reading
  /// `AdminUserRecoveryInfo.plist` with root-owned, symlink-free ancestor
  /// traversal from `/`.
  public struct LiveSourceOwnerBootstrapReader: SourceOwnerBootstrapReading {
    public static let maximumAdminPlistBytes = 4 * 1024 * 1024
    private static let csrAllowUnrestrictedFS: UInt32 = 1 << 1
    private let querier: any SourceOwnerSystemQuerying
    private let rootMountPath: String
    private let allowedOwnerUIDs: Set<uid_t>
    private let isPrebootSIPWriteProtected: @Sendable (String, dev_t) -> Bool

    public init(timeout: TimeInterval = 30) {
      self.querier = DiskutilSourceOwnerSystemQuerier(timeout: timeout)
      self.rootMountPath = "/"
      self.allowedOwnerUIDs = [0]
      self.isPrebootSIPWriteProtected = Self.livePrebootMountIsSIPWriteProtected
    }

    init(
      querier: any SourceOwnerSystemQuerying,
      rootMountPath: String = "/",
      allowedOwnerUIDs: Set<uid_t> = [0],
      isPrebootSIPWriteProtected: @escaping @Sendable (String, dev_t) -> Bool =
        LiveSourceOwnerBootstrapReader.livePrebootMountIsSIPWriteProtected
    ) {
      self.querier = querier
      self.rootMountPath = rootMountPath
      self.allowedOwnerUIDs = allowedOwnerUIDs
      self.isPrebootSIPWriteProtected = isPrebootSIPWriteProtected
    }

    private static func livePrebootMountIsSIPWriteProtected(
      prebootMountPath: String,
      expectedDevice: dev_t
    ) -> Bool {
      guard prebootMountPath == "/System/Volumes/Preboot" else {
        return false
      }
      typealias CSRCheckFn = @convention(c) (UInt32) -> Int32
      guard let symbol = Darwin.dlsym(UnsafeMutableRawPointer(bitPattern: -2), "csr_check") else {
        return false
      }
      let csrCheck = unsafeBitCast(symbol, to: CSRCheckFn.self)
      // `csr_check(CSR_ALLOW_UNRESTRICTED_FS)` returns 0 when unrestricted FS
      // access is allowed (SIP disabled) and non-zero when SIP is active.
      guard csrCheck(csrAllowUnrestrictedFS) != 0 else {
        return false
      }
      var mountStat = stat()
      var fsStat = statfs()
      guard Darwin.lstat(prebootMountPath, &mountStat) == 0,
        (mountStat.st_mode & S_IFMT) == S_IFDIR,
        mountStat.st_dev == expectedDevice,
        mountStat.st_uid == 0,
        statfs(prebootMountPath, &fsStat) == 0,
        fsStat.f_owner == 0
      else {
        return false
      }
      let fsType = withUnsafePointer(to: fsStat.f_fstypename) {
        $0.withMemoryRebound(
          to: CChar.self,
          capacity: MemoryLayout.size(ofValue: fsStat.f_fstypename)
        ) {
          String(cString: $0)
        }
      }
      let mountedOn = withUnsafePointer(to: fsStat.f_mntonname) {
        $0.withMemoryRebound(
          to: CChar.self,
          capacity: MemoryLayout.size(ofValue: fsStat.f_mntonname)
        ) {
          String(cString: $0)
        }
      }
      return fsType == "apfs" && mountedOn == "/System/Volumes/Preboot"
    }

    /// Resolves the live source macOS System volume behind any mounted APFS
    /// boot snapshot, enforces volume-group uniqueness, and verifies the live
    /// mounted Preboot volume UUID (`omarchy_recovery.py:57-78,215-243`).
    public func resolveLiveSourceContext(
      expectedSourceGroupUUID: String? = nil,
      targetGroupUUID: String? = nil
    ) throws -> SourceOwnerBootstrapContext {
      let root = try parsePlist(
        try querier.diskutilInfoPlist(target: rootMountPath),
        role: "diskutil-info-root"
      )
      let sourceGroup = try APFSVolumeOwnershipResolver.canonicalUUID(
        root["APFSVolumeGroupID"] as? String,
        role: "sourceGroupUUID"
      )
      if let expectedSourceGroupUUID {
        let expectedGroup = try APFSVolumeOwnershipResolver.canonicalUUID(
          expectedSourceGroupUUID,
          role: "expectedSourceGroupUUID"
        )
        guard sourceGroup == expectedGroup else {
          throw OwnerIdentityError.sourceGroupIdentityChanged
        }
      }
      if let targetGroupUUID {
        let targetGroup = try APFSVolumeOwnershipResolver.canonicalUUID(
          targetGroupUUID,
          role: "targetGroupUUID"
        )
        guard sourceGroup != targetGroup else {
          throw OwnerIdentityError.sourceGroupIdentityChanged
        }
      }
      guard let booterDevice = root["BooterDeviceIdentifier"] as? String,
        APFSVolumeIdentifier(booterDevice) != nil
      else {
        throw OwnerIdentityError.sourcePrebootIdentityChanged
      }
      guard let rootContainerReference = root["APFSContainerReference"] as? String,
        APFSContainerIdentifier(rootContainerReference) != nil
      else {
        throw OwnerIdentityError.sourceGroupIdentityChanged
      }

      // Resolve the unique real APFS System volume for `sourceGroup` (never the
      // mounted boot snapshot, e.g. `disk4s1s1`), matching `source_system_volume`.
      let apfsList = try parsePlist(
        try querier.apfsListPlist(),
        role: "diskutil-apfs-list"
      )
      guard let containers = apfsList["Containers"] as? [[String: Any]] else {
        throw OwnerIdentityError.ownershipProbeFailed("diskutil-apfs-list-containers")
      }
      var matchedSystems = [(uuid: UUID, container: [String: Any], info: [String: Any])]()
      for container in containers {
        let volumes = (container["Volumes"] as? [[String: Any]]) ?? []
        for volume in volumes {
          let roles = (volume["Roles"] as? [String]) ?? []
          guard roles.contains("System") else { continue }
          let volumeUUID = try APFSVolumeOwnershipResolver.canonicalUUID(
            volume["APFSVolumeUUID"] as? String,
            role: "sourceSystemUUID"
          )
          let info = try parsePlist(
            try querier.diskutilInfoPlist(target: volumeUUID.uuidString),
            role: "diskutil-info-system"
          )
          guard
            let rawGroup = info["APFSVolumeGroupID"] as? String,
            rawGroup.uppercased() == sourceGroup.uuidString
          else {
            continue
          }
          let observedUUID = try APFSVolumeOwnershipResolver.canonicalUUID(
            info["VolumeUUID"] as? String,
            role: "sourceSystemUUID"
          )
          guard observedUUID == volumeUUID else {
            throw OwnerIdentityError.sourceGroupIdentityChanged
          }
          matchedSystems.append((uuid: volumeUUID, container: container, info: info))
        }
      }
      guard matchedSystems.count == 1 else {
        throw OwnerIdentityError.sourceSystemVolumeUnavailable
      }
      let sourceSystemUUID = matchedSystems[0].uuid
      let sourceContainer = matchedSystems[0].container
      let sourceSystemInfo = matchedSystems[0].info
      guard let sourceContainerReference = sourceContainer["ContainerReference"] as? String,
        APFSContainerIdentifier(sourceContainerReference) != nil,
        sourceContainerReference == rootContainerReference,
        let sourceSystemContainerRef = sourceSystemInfo["APFSContainerReference"] as? String,
        sourceSystemContainerRef == sourceContainerReference
      else {
        throw OwnerIdentityError.sourceGroupIdentityChanged
      }

      // Independently locate the unique `Preboot`-role volume inside the source
      // APFS container (matching `.28/osenum.py:144-152,199-216`) and verify its
      // UUID, device identifier, and container reference unconditionally across
      // `apfs list`, `BooterDeviceIdentifier`, and the live mounted Preboot
      // volume (`omarchy_recovery.py:231-233`).
      let sourceContainerVolumes = (sourceContainer["Volumes"] as? [[String: Any]]) ?? []
      let prebootVolumes = sourceContainerVolumes.filter { volume in
        let roles = (volume["Roles"] as? [String]) ?? []
        return roles == ["Preboot"]
      }
      guard prebootVolumes.count == 1 else {
        throw OwnerIdentityError.sourcePrebootIdentityChanged
      }
      let containerPrebootUUID = try APFSVolumeOwnershipResolver.canonicalUUID(
        prebootVolumes[0]["APFSVolumeUUID"] as? String,
        role: "expectedSourcePrebootUUID"
      )
      guard let containerPrebootDevice = prebootVolumes[0]["DeviceIdentifier"] as? String,
        containerPrebootDevice == booterDevice
      else {
        throw OwnerIdentityError.sourcePrebootIdentityChanged
      }

      let booterInfo = try parsePlist(
        try querier.diskutilInfoPlist(target: booterDevice),
        role: "diskutil-info-preboot-device"
      )
      guard let booterContainer = booterInfo["APFSContainerReference"] as? String,
        booterContainer == sourceContainerReference,
        let booterDeviceID = booterInfo["DeviceIdentifier"] as? String,
        booterDeviceID == booterDevice
      else {
        throw OwnerIdentityError.sourcePrebootIdentityChanged
      }
      let expectedPrebootUUID = try APFSVolumeOwnershipResolver.canonicalUUID(
        booterInfo["VolumeUUID"] as? String,
        role: "expectedSourcePrebootUUID"
      )
      guard expectedPrebootUUID == containerPrebootUUID else {
        throw OwnerIdentityError.sourcePrebootIdentityChanged
      }
      guard let prebootMountPoint = booterInfo["MountPoint"] as? String,
        prebootMountPoint.hasPrefix("/"),
        !prebootMountPoint.contains("\0")
      else {
        throw OwnerIdentityError.sourcePrebootIdentityChanged
      }
      let mountedPrebootInfo = try parsePlist(
        try querier.diskutilInfoPlist(target: prebootMountPoint),
        role: "diskutil-info-preboot-mount"
      )
      guard let mountedPrebootDevice = mountedPrebootInfo["DeviceIdentifier"] as? String,
        mountedPrebootDevice == booterDevice,
        let mountedPrebootContainer = mountedPrebootInfo["APFSContainerReference"] as? String,
        mountedPrebootContainer == sourceContainerReference
      else {
        throw OwnerIdentityError.sourcePrebootIdentityChanged
      }
      let observedPrebootUUID = try APFSVolumeOwnershipResolver.canonicalUUID(
        mountedPrebootInfo["VolumeUUID"] as? String,
        role: "sourcePrebootUUID"
      )
      guard observedPrebootUUID == containerPrebootUUID else {
        throw OwnerIdentityError.sourcePrebootIdentityChanged
      }

      return SourceOwnerBootstrapContext(
        sourceSystemUUID: sourceSystemUUID.uuidString,
        sourceGroupUUID: sourceGroup.uuidString,
        expectedSourceGroupUUID: sourceGroup.uuidString,
        targetGroupUUID: targetGroupUUID,
        sourcePrebootUUID: observedPrebootUUID.uuidString,
        expectedSourcePrebootUUID: containerPrebootUUID.uuidString,
        sourcePrebootMountPath: prebootMountPoint
      )
    }

    public func readListUsersPlist(volumeUUID: UUID) throws -> Data {
      try querier.apfsListUsersPlist(volumeUUID: volumeUUID)
    }

    public func readPrebootAdminRecoveryInfoPlist(
      prebootMountPath: String,
      sourceGroupUUID: UUID
    ) throws -> Data {
      guard prebootMountPath.hasPrefix("/"),
        !prebootMountPath.contains("\0")
      else {
        throw OwnerIdentityError.prebootAdminMetadataUnavailable
      }
      let mountComponents = prebootMountPath.split(
        separator: "/",
        omittingEmptySubsequences: true
      ).map(String.init)
      guard !mountComponents.isEmpty,
        mountComponents.allSatisfy({ $0 != "." && $0 != ".." })
      else {
        throw OwnerIdentityError.prebootAdminMetadataUnavailable
      }

      var currentFD = Darwin.open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard currentFD >= 0 else {
        throw OwnerIdentityError.prebootAdminMetadataUnavailable
      }
      do {
        var rootStat = stat()
        guard fstat(currentFD, &rootStat) == 0,
          (rootStat.st_mode & S_IFMT) == S_IFDIR,
          allowedOwnerUIDs.contains(rootStat.st_uid),
          rootStat.st_mode & 0o022 == 0
        else {
          Darwin.close(currentFD)
          throw OwnerIdentityError.prebootAdminMetadataUnavailable
        }

        // Walk every ancestor component of `prebootMountPath` from `/` with
        // `O_NOFOLLOW`, rejecting symlinks, non-root ownership, and writable dirs.
        var mountDevice = rootStat.st_dev
        for component in mountComponents {
          let nextFD = Darwin.openat(
            currentFD,
            component,
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
          )
          Darwin.close(currentFD)
          guard nextFD >= 0 else {
            throw OwnerIdentityError.prebootAdminMetadataUnavailable
          }
          var dirStat = stat()
          guard fstat(nextFD, &dirStat) == 0,
            (dirStat.st_mode & S_IFMT) == S_IFDIR,
            allowedOwnerUIDs.contains(dirStat.st_uid),
            dirStat.st_mode & 0o022 == 0
          else {
            Darwin.close(nextFD)
            throw OwnerIdentityError.prebootAdminMetadataUnavailable
          }
          currentFD = nextFD
          mountDevice = dirStat.st_dev
        }

        // Walk `<sourceGroupUUID>/var/db` staying strictly on `mountDevice`.
        // Stock Apple Silicon macOS creates `/System/Volumes/Preboot/<VG>` with
        // mode 0777 owned by `root:wheel`, and macOS 26.7.5+ can also leave `var`
        // and `var/db` at exact mode 0777 while SIP `early_boot_mount` blocks
        // writes on `/System/Volumes/Preboot`. Accept 0777 on `var` and `db`
        // only when SIP write-protection on the APFS Preboot mount is verified.
        let sipProtectedPreboot = isPrebootSIPWriteProtected(prebootMountPath, mountDevice)
        let innerDirectories: [(name: String, allowSIPProtected0777: Bool)] = [
          (sourceGroupUUID.uuidString, false),
          ("var", true),
          ("db", true),
        ]
        for (index, entry) in innerDirectories.enumerated() {
          let nextFD = Darwin.openat(
            currentFD,
            entry.name,
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
          )
          Darwin.close(currentFD)
          guard nextFD >= 0 else {
            throw OwnerIdentityError.prebootAdminMetadataUnavailable
          }
          var dirStat = stat()
          let modeAccepted: Bool
          if fstat(nextFD, &dirStat) == 0 {
            if index == 0 {
              modeAccepted = true
            } else if (dirStat.st_mode & 0o022) == 0 {
              modeAccepted = true
            } else if entry.allowSIPProtected0777,
              sipProtectedPreboot,
              (dirStat.st_mode & 0o7777) == 0o0777
            {
              modeAccepted = true
            } else {
              modeAccepted = false
            }
          } else {
            modeAccepted = false
          }
          guard modeAccepted,
            (dirStat.st_mode & S_IFMT) == S_IFDIR,
            dirStat.st_dev == mountDevice,
            allowedOwnerUIDs.contains(dirStat.st_uid)
          else {
            Darwin.close(nextFD)
            throw OwnerIdentityError.prebootAdminMetadataUnavailable
          }
          currentFD = nextFD
        }

        let fd = Darwin.openat(
          currentFD,
          "AdminUserRecoveryInfo.plist",
          O_RDONLY | O_NOFOLLOW | O_CLOEXEC
        )
        Darwin.close(currentFD)
        guard fd >= 0 else {
          throw OwnerIdentityError.prebootAdminMetadataUnavailable
        }
        defer { Darwin.close(fd) }
        var status = stat()
        guard fstat(fd, &status) == 0,
          (status.st_mode & S_IFMT) == S_IFREG,
          status.st_dev == mountDevice,
          allowedOwnerUIDs.contains(status.st_uid),
          status.st_mode & 0o022 == 0,
          status.st_size > 0,
          status.st_size <= Self.maximumAdminPlistBytes
        else {
          throw OwnerIdentityError.prebootAdminMetadataUnavailable
        }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        guard let data = try? handle.read(upToCount: Self.maximumAdminPlistBytes + 1),
          data.count == Int(status.st_size)
        else {
          throw OwnerIdentityError.prebootAdminMetadataUnavailable
        }
        return data
      }
    }

    private func parsePlist(_ data: Data, role: String) throws -> [String: Any] {
      guard
        let plist = try? PropertyListSerialization.propertyList(
          from: data, options: [], format: nil
        ) as? [String: Any]
      else {
        throw OwnerIdentityError.ownershipProbeFailed(role)
      }
      return plist
    }
  }

  /// Centralized operation-specific machine-owner authorization policy engine.
  ///
  /// Always performs fresh credential and authority checks without caching
  /// passwords or collapsing local `admin` membership into APFS `VolumeOwner`.
  public struct OwnerIdentityAuthorizer: Sendable {
    private let credentialValidator: any MachineOwnerCredentialValidating
    private let administratorChecker: any HelperAdministratorChecking
    private let bootstrapReader: any SourceOwnerBootstrapReading

    public init(
      credentialValidator: any MachineOwnerCredentialValidating =
        OpenDirectoryMachineOwnerCredentialValidator(),
      administratorChecker: any HelperAdministratorChecking =
        OpenDirectoryAdministratorMembership(),
      bootstrapReader: any SourceOwnerBootstrapReading = LiveSourceOwnerBootstrapReader()
    ) {
      self.credentialValidator = credentialValidator
      self.administratorChecker = administratorChecker
      self.bootstrapReader = bootstrapReader
    }

    /// Authorizes `authorization` for `operation`, verifying OpenDirectory
    /// credentials first and then applying operation-specific authority rules.
    public func authorize(
      _ authorization: MachineOwnerAuthorization,
      for operation: OwnerIdentityOperation
    ) throws -> OwnerAuthorizationReceipt {
      do {
        try credentialValidator.validate(authorization)
      } catch {
        throw OwnerIdentityError.credentialsRejected
      }

      switch operation {
      case .helperInstallation, .removal:
        guard administratorChecker.isAdministrator(authorization.username) else {
          throw OwnerIdentityError.notLocalAdministrator
        }
        return OwnerAuthorizationReceipt(
          username: authorization.username,
          scope: operation.scope,
          verifiedLocalAdministrator: true,
          verifiedAPFSVolumeOwner: false,
          bootstrapRecord: nil
        )

      case .installConfWrite:
        return OwnerAuthorizationReceipt(
          username: authorization.username,
          scope: .installConfWrite,
          verifiedLocalAdministrator: false,
          verifiedAPFSVolumeOwner: false,
          bootstrapRecord: nil
        )

      case .installExecution(let context), .recoveryBootstrap(let context):
        let record = try verifySourceVolumeOwner(
          username: authorization.username,
          context: context
        )
        return OwnerAuthorizationReceipt(
          username: authorization.username,
          scope: operation.scope,
          verifiedLocalAdministrator: false,
          verifiedAPFSVolumeOwner: true,
          bootstrapRecord: record
        )

      case .liveInstallExecution(let targetGroupUUID),
        .liveRecoveryBootstrap(let targetGroupUUID):
        let record = try verifyLiveSourceVolumeOwner(
          username: authorization.username,
          targetGroupUUID: targetGroupUUID
        )
        return OwnerAuthorizationReceipt(
          username: authorization.username,
          scope: operation.scope,
          verifiedLocalAdministrator: false,
          verifiedAPFSVolumeOwner: true,
          bootstrapRecord: record
        )
      }
    }

    /// Read-only precheck that independently resolves the live source macOS
    /// System volume (behind any mounted boot snapshot), volume group, and
    /// Preboot volume UUID, then verifies `username` is a live APFS
    /// `VolumeOwner` present in Preboot `AdminUserRecoveryInfo.plist`.
    public func verifyLiveSourceVolumeOwner(
      username: String,
      targetGroupUUID: String? = nil
    ) throws -> SourceBootstrapOwnerRecord {
      let liveContext = try bootstrapReader.resolveLiveSourceContext(
        expectedSourceGroupUUID: nil,
        targetGroupUUID: targetGroupUUID
      )
      return try verifyResolvedSourceVolumeOwner(
        username: username,
        context: liveContext
      )
    }

    /// Read-only precheck verifying `username` against `context` after
    /// independently re-resolving the live source System volume, volume group,
    /// and mounted Preboot identity (never trusting caller-supplied UUIDs or
    /// mount paths alone).
    public func verifySourceVolumeOwner(
      username: String,
      context: SourceOwnerBootstrapContext
    ) throws -> SourceBootstrapOwnerRecord {
      let expectedSystem = try APFSVolumeOwnershipResolver.canonicalUUID(
        context.sourceSystemUUID,
        role: "sourceSystemUUID"
      )
      let expectedGroup = try APFSVolumeOwnershipResolver.canonicalUUID(
        context.sourceGroupUUID,
        role: "sourceGroupUUID"
      )
      let expectedContextGroup = try APFSVolumeOwnershipResolver.canonicalUUID(
        context.expectedSourceGroupUUID,
        role: "expectedSourceGroupUUID"
      )
      guard expectedGroup == expectedContextGroup else {
        throw OwnerIdentityError.sourceGroupIdentityChanged
      }
      let expectedPreboot = try APFSVolumeOwnershipResolver.canonicalUUID(
        context.sourcePrebootUUID,
        role: "sourcePrebootUUID"
      )
      let expectedContextPreboot = try APFSVolumeOwnershipResolver.canonicalUUID(
        context.expectedSourcePrebootUUID,
        role: "expectedSourcePrebootUUID"
      )
      guard expectedPreboot == expectedContextPreboot else {
        throw OwnerIdentityError.sourcePrebootIdentityChanged
      }

      let liveContext = try bootstrapReader.resolveLiveSourceContext(
        expectedSourceGroupUUID: expectedContextGroup.uuidString,
        targetGroupUUID: context.targetGroupUUID
      )
      let liveSystem = try APFSVolumeOwnershipResolver.canonicalUUID(
        liveContext.sourceSystemUUID,
        role: "sourceSystemUUID"
      )
      let liveGroup = try APFSVolumeOwnershipResolver.canonicalUUID(
        liveContext.sourceGroupUUID,
        role: "sourceGroupUUID"
      )
      let livePreboot = try APFSVolumeOwnershipResolver.canonicalUUID(
        liveContext.sourcePrebootUUID,
        role: "sourcePrebootUUID"
      )
      guard liveSystem == expectedSystem, liveGroup == expectedGroup else {
        throw OwnerIdentityError.sourceGroupIdentityChanged
      }
      guard livePreboot == expectedPreboot,
        liveContext.sourcePrebootMountPath == context.sourcePrebootMountPath
      else {
        throw OwnerIdentityError.sourcePrebootIdentityChanged
      }

      return try verifyResolvedSourceVolumeOwner(
        username: username,
        context: liveContext
      )
    }

    private func verifyResolvedSourceVolumeOwner(
      username: String,
      context: SourceOwnerBootstrapContext
    ) throws -> SourceBootstrapOwnerRecord {
      let sourceSystemUUID = try APFSVolumeOwnershipResolver.canonicalUUID(
        context.sourceSystemUUID,
        role: "sourceSystemUUID"
      )
      let sourceGroupUUID = try APFSVolumeOwnershipResolver.canonicalUUID(
        context.sourceGroupUUID,
        role: "sourceGroupUUID"
      )
      let prebootPlist = try bootstrapReader.readPrebootAdminRecoveryInfoPlist(
        prebootMountPath: context.sourcePrebootMountPath,
        sourceGroupUUID: sourceGroupUUID
      )
      let listUsersPlist = try bootstrapReader.readListUsersPlist(
        volumeUUID: sourceSystemUUID
      )
      return try APFSVolumeOwnershipResolver.resolveAuthorizedBootstrapOwner(
        username: username,
        context: context,
        prebootAdminPlist: prebootPlist,
        listUsersPlist: listUsersPlist
      )
    }

    /// Resolves the local OpenDirectory user's `GeneratedUID` if present on
    /// this Mac, distinct from both `admin` membership and APFS ownership.
    public static func localOpenDirectoryGeneratedUID(for username: String) -> UUID? {
      guard APFSVolumeOwnershipResolver.isValidUsername(username) else {
        return nil
      }
      do {
        let node = try ODNode(
          session: ODSession.default(),
          type: ODNodeType(kODNodeTypeLocalNodes)
        )
        let record = try node.record(
          withRecordType: kODRecordTypeUsers,
          name: username,
          attributes: [kODAttributeTypeGUID]
        )
        guard let values = try record.values(forAttribute: kODAttributeTypeGUID) as? [String],
          let raw = values.first,
          let uuid = UUID(uuidString: raw),
          uuid.uuidString != SourceBootstrapOwnerRecord.zeroUUID
        else {
          return nil
        }
        return uuid
      } catch {
        return nil
      }
    }
  }
#endif
