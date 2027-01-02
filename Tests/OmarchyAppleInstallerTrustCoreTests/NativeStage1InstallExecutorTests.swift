#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import RecoveryAccountCore
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class NativeStage1InstallExecutorTests: XCTestCase {
    // MARK: - Constants & Shared Test Harness

    private let testRequirement =
      #"cdhash H"0123456789abcdef0123456789abcdef01234567""#
    private let macOSPartUUID = "99999999-9999-4999-8999-999999999999"
    private let stubPartUUID = "11111111-1111-4111-8111-111111111111"
    private let efiPartUUID = "22222222-2222-4222-8222-222222222222"
    private let bootPartUUID = "33333333-3333-4333-8333-333333333333"
    private let rootPartUUID = "44444444-4444-4444-8444-444444444444"
    private let stubVGID = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"
    private let stubSystemUUID = "BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBBBB"
    private let stubDataUUID = "CCCCCCCC-CCCC-4CCC-8CCC-CCCCCCCCCCCC"
    private let stubPrebootUUID = "DDDDDDDD-DDDD-4DDD-8DDD-DDDDDDDDDDDD"
    private let stubRecoveryUUID = "EEEEEEEE-EEEE-4EEE-8EEE-EEEEEEEEEEEE"
    private let sourceGroupUUID = "77777777-7777-4777-8777-777777777777"
    private let testPassword = "SuperSecretOwnerPassword!42"

    private struct StaticFirmwareReader: HostFirmwareReading {
      let profile: HostFirmwareProfile
      func read() throws -> HostFirmwareProfile { profile }
    }

    private struct AlwaysPassSignatureVerifier: BundleCodeSigningVerifying {
      func verifyBundle(at url: URL, requirement: String) throws {
        _ = url
        _ = requirement
      }
    }

    private final class RecordingFallbackExecutor: ImportedEngineHandoffExecuting,
      @unchecked Sendable
    {
      var callCount = 0
      var lastOperation: EngineHandoffOperation?
      let returnData: Data
      init(returnData: Data = Data("fallback-ok".utf8)) { self.returnData = returnData }
      func execute(
        _ package: ImportedEngineHandoffPackage,
        authorization: MachineOwnerAuthorization,
        operation: EngineHandoffOperation
      ) async throws -> Data {
        callCount += 1
        lastOperation = operation
        return returnData
      }
    }

    private final class MockRawDeviceHandle: RawPartitionDeviceHandle {
      private let url: URL
      private var handle: FileHandle?
      init(url: URL, writable: Bool) throws {
        self.url = url
        if writable && !FileManager.default.fileExists(atPath: url.path) {
          FileManager.default.createFile(atPath: url.path, contents: Data())
        }
        self.handle =
          writable
          ? try FileHandle(forWritingTo: url) : try FileHandle(forReadingFrom: url)
      }
      func writeChunk(_ buffer: UnsafeRawBufferPointer) throws -> Int {
        guard let handle else { throw NativeRawPartitionWriterError.writeFailed(EBADF) }
        try handle.write(contentsOf: Data(buffer))
        return buffer.count
      }
      func readChunk(into buffer: UnsafeMutableRawBufferPointer) throws -> Int {
        guard let handle else { throw NativeRawPartitionWriterError.readFailed(EBADF) }
        guard let chunk = try handle.read(upToCount: buffer.count), !chunk.isEmpty else { return 0 }
        chunk.copyBytes(to: buffer)
        return chunk.count
      }
      func synchronize() throws { try handle?.synchronize() }
      func close() throws {
        try handle?.close()
        handle = nil
      }
    }

    private final class StatefulDiskMock: TargetPartitionCommandRunning,
      LivePartitionIdentityVerifying, Stage3DiskInspecting, RawPartitionPrefixReading,
      RawPartitionDeviceOpening, @unchecked Sendable
    {
      let tempRoot: URL
      let espMountURL: URL
      let stubSystemMountURL: URL
      let bootRawFile: URL
      let rootRawFile: URL

      var diskSizeBytes: UInt64 = 500_000_000_000
      var partitions: [StoragePartition]
      var containers: [StorageAPFSContainer]
      var resizeLimits: APFSResizeLimits
      var readResizeLimitsCalls = 0
      var failResizeOnCallNumber: Int = 1
      var failResizeError: Error?
      var addPartitionCalls = 0
      var failAddPartitionOnCallNumber: Int = 1
      var failAddPartitionError: Error?

      var systemInitiallyMounted: Bool = true
      var systemInitiallyReadOnly: Bool = false
      var systemCurrentlyMounted: Bool = true
      var systemCurrentlyWritable: Bool = true
      var mountReadWriteCalls = 0
      var mountReadOnlySystemCalls = 0
      var unmountSystemCalls = 0
      var espMountCalls = 0
      var espUnmountCalls = 0

      let stubUUID: String
      let efiUUID: String
      let bootUUID: String
      let rootUUID: String
      let stubVGID: String
      let stubSystemUUID: String
      let stubDataUUID: String
      let stubPrebootUUID: String
      let sourceGroupUUID: String

      init(
        tempRoot: URL,
        macOSPartUUID: String,
        stubUUID: String,
        efiUUID: String,
        bootUUID: String,
        rootUUID: String,
        stubVGID: String,
        stubSystemUUID: String,
        stubDataUUID: String,
        stubPrebootUUID: String,
        sourceGroupUUID: String,
        macOSSizeBytes: UInt64 = 200 * 1_073_741_824,
        freeTrailing: Bool = true,
        extraDummyPartitionCount: Int = 0
      ) throws {
        self.tempRoot = tempRoot
        self.espMountURL = tempRoot.appendingPathComponent("mnt-esp", isDirectory: true)
        self.stubSystemMountURL = tempRoot.appendingPathComponent("mnt-stub-sys", isDirectory: true)
        self.bootRawFile = tempRoot.appendingPathComponent("raw-boot.bin", isDirectory: false)
        self.rootRawFile = tempRoot.appendingPathComponent("raw-root.bin", isDirectory: false)
        try FileManager.default.createDirectory(at: espMountURL, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(
          at: stubSystemMountURL, withIntermediateDirectories: true)

        self.stubUUID = stubUUID
        self.efiUUID = efiUUID
        self.bootUUID = bootUUID
        self.rootUUID = rootUUID
        self.stubVGID = stubVGID
        self.stubSystemUUID = stubSystemUUID
        self.stubDataUUID = stubDataUUID
        self.stubPrebootUUID = stubPrebootUUID
        self.sourceGroupUUID = sourceGroupUUID

        let iscPart = StoragePartition(
          identifier: "disk0s1",
          uuid: "00000000-0000-4000-8000-000000000001",
          contentType: "Apple_APFS_ISC",
          offsetBytes: 1_048_576,
          sizeBytes: 512 * 1_048_576
        )
        let macOSStart: UInt64 = 513 * 1_048_576
        let macOSPart = StoragePartition(
          identifier: "disk0s2",
          uuid: macOSPartUUID,
          contentType: "Apple_APFS",
          offsetBytes: macOSStart,
          sizeBytes: macOSSizeBytes
        )
        let recStart: UInt64 =
          freeTrailing
          ? (macOSStart + macOSSizeBytes + 120 * 1_073_741_824) : (macOSStart + macOSSizeBytes)
        let recPart = StoragePartition(
          identifier: "disk0s3",
          uuid: "00000000-0000-4000-8000-000000000003",
          contentType: "Apple_APFS_Recovery",
          offsetBytes: recStart,
          sizeBytes: 5 * 1_073_741_824
        )
        self.diskSizeBytes = 500 * 1_073_741_824

        var parts = [iscPart, macOSPart]
        if extraDummyPartitionCount > 0 {
          var cursor = recStart + recPart.sizeBytes + 4_096
          for idx in 0..<extraDummyPartitionCount {
            let pNum = 10 + idx
            parts.append(
              StoragePartition(
                identifier: "disk0s\(pNum)",
                uuid: String(format: "00000000-0000-4000-8000-%012d", pNum),
                contentType: "Microsoft Basic Data",
                offsetBytes: cursor,
                sizeBytes: 1_048_576
              )
            )
            cursor += 1_048_576
          }
        }
        parts.append(recPart)
        parts.sort { $0.offsetBytes < $1.offsetBytes }
        self.partitions = parts

        self.resizeLimits = APFSResizeLimits(
          minimumPreferredSizeBytes: 120 * 1_073_741_824,
          minimumNoGuardSizeBytes: 110 * 1_073_741_824,
          currentSizeBytes: macOSSizeBytes,
          containerCurrentSizeBytes: macOSSizeBytes,
          maximumSizeBytes: macOSSizeBytes
        )
        self.containers = [
          StorageAPFSContainer(
            containerReference: "disk1",
            containerUUID: "66666666-6666-4666-8666-666666666666",
            physicalStoreIdentifier: "disk0s2",
            physicalStoreUUID: macOSPartUUID,
            capacityCeilingBytes: macOSSizeBytes,
            capacityFreeBytes: macOSSizeBytes - 80_000_000_000,
            volumes: [
              StorageAPFSVolume(
                identifier: "disk1s1",
                uuid: "88888888-8888-4888-8888-888888888888",
                name: "Macintosh HD",
                roles: ["System"],
                mountPoint: "/",
                volumeGroupUUID: sourceGroupUUID
              ),
              StorageAPFSVolume(
                identifier: "disk1s5",
                uuid: "88888888-8888-4888-8888-888888888885",
                name: "Data",
                roles: ["Data"],
                mountPoint: "/System/Volumes/Data",
                volumeGroupUUID: sourceGroupUUID
              ),
            ],
            volumeGroups: [
              StorageAPFSVolumeGroup(
                uuid: sourceGroupUUID,
                systemVolumeIdentifier: "disk1s1",
                dataVolumeIdentifier: "disk1s5"
              )
            ],
            osInstallations: [
              StorageAPFSOSInstallation(
                volumeGroupUUID: sourceGroupUUID,
                label: "Macintosh HD",
                isStub: false,
                version: "15.4",
                systemVolumeIdentifier: "disk1s1",
                dataVolumeIdentifier: "disk1s5"
              )
            ],
            resizeLimits: resizeLimits
          )
        ]
      }

      func currentTopology() -> StorageTopology {
        let macPart = partitions.first { $0.identifier == "disk0s2" }!
        let macContainer = containers.first { $0.physicalStoreIdentifier == "disk0s2" }!
        return StorageTopology(
          diskIdentifier: "disk0",
          diskSizeBytes: diskSizeBytes,
          isInternal: true,
          fileVaultEnabled: false,
          macOSContainerIdentifier: macContainer.containerReference,
          macOSContainerUUID: macContainer.containerUUID,
          macOSPhysicalStoreIdentifier: macPart.identifier,
          macOSPhysicalStoreUUID: macPart.uuid,
          macOSContainerSizeBytes: macPart.sizeBytes,
          macOSContainerCeilingBytes: macContainer.capacityCeilingBytes,
          macOSContainerFreeBytes: macContainer.capacityFreeBytes,
          macOSPhysicalStoreSizeBytes: macPart.sizeBytes,
          macOSResizeLimits: resizeLimits,
          partitions: partitions.sorted { $0.offsetBytes < $1.offsetBytes },
          containers: containers
        )
      }

      func probeTopology() throws -> StorageTopology { currentTopology() }

      func readLiveDiskState(storeIdentifier: String) throws -> LiveTargetDiskState {
        let topo = currentTopology()
        return LiveTargetDiskState(
          storeIdentifier: topo.diskIdentifier,
          diskSizeBytes: topo.diskSizeBytes,
          partitions: topo.partitions,
          containers: topo.containers
        )
      }

      func readResizeLimits(partitionIdentifier: String) throws -> APFSResizeLimits {
        readResizeLimitsCalls += 1
        if let err = failResizeError, readResizeLimitsCalls >= failResizeOnCallNumber {
          throw err
        }
        return resizeLimits
      }

      func resizeAPFSContainer(partitionIdentifier: String, newSizeBytes: UInt64) throws {
        if let err = failResizeError { throw err }
        guard let idx = partitions.firstIndex(where: { $0.identifier == partitionIdentifier })
        else {
          throw NativeStage1LiveAdapterError.partitionNotFound(partitionIdentifier)
        }
        let old = partitions[idx]
        partitions[idx] = StoragePartition(
          identifier: old.identifier,
          uuid: old.uuid,
          contentType: old.contentType,
          offsetBytes: old.offsetBytes,
          sizeBytes: newSizeBytes
        )
        resizeLimits = APFSResizeLimits(
          minimumPreferredSizeBytes: resizeLimits.minimumPreferredSizeBytes,
          minimumNoGuardSizeBytes: resizeLimits.minimumNoGuardSizeBytes,
          currentSizeBytes: newSizeBytes,
          containerCurrentSizeBytes: newSizeBytes,
          maximumSizeBytes: newSizeBytes
        )
        if let cIdx = containers.firstIndex(where: {
          $0.physicalStoreIdentifier == partitionIdentifier
        }) {
          let c = containers[cIdx]
          containers[cIdx] = StorageAPFSContainer(
            containerReference: c.containerReference,
            containerUUID: c.containerUUID,
            physicalStoreIdentifier: c.physicalStoreIdentifier,
            physicalStoreUUID: c.physicalStoreUUID,
            capacityCeilingBytes: newSizeBytes,
            capacityFreeBytes: c.capacityFreeBytes,
            volumes: c.volumes,
            volumeGroups: c.volumeGroups,
            osInstallations: c.osInstallations,
            resizeLimits: resizeLimits
          )
        }
      }

      func addPartition(
        afterIdentifier: String,
        filesystem: String,
        label: String,
        sizeBytes: UInt64
      ) throws {
        addPartitionCalls += 1
        if let err = failAddPartitionError, addPartitionCalls >= failAddPartitionOnCallNumber {
          throw err
        }
        guard let pred = partitions.first(where: { $0.identifier == afterIdentifier }) else {
          throw NativeStage1LiveAdapterError.partitionNotFound(afterIdentifier)
        }
        let nextOffset = pred.offsetBytes + pred.sizeBytes
        let newPart: StoragePartition
        switch filesystem.lowercased() {
        case "apfs", "%apple_apfs%":
          newPart = StoragePartition(
            identifier: "disk0s4",
            uuid: stubUUID,
            contentType: "Apple_APFS",
            offsetBytes: nextOffset,
            sizeBytes: sizeBytes
          )
          containers.append(
            StorageAPFSContainer(
              containerReference: "disk3",
              containerUUID: "55555555-5555-4555-8555-555555555555",
              physicalStoreIdentifier: "disk0s4",
              physicalStoreUUID: stubUUID,
              capacityCeilingBytes: sizeBytes,
              capacityFreeBytes: sizeBytes,
              volumes: [
                StorageAPFSVolume(
                  identifier: "disk3s1", uuid: stubSystemUUID, name: "Omarchy",
                  roles: ["System"], mountPoint: stubSystemMountURL.path,
                  volumeGroupUUID: stubVGID),
                StorageAPFSVolume(
                  identifier: "disk3s2", uuid: stubDataUUID, name: "Data",
                  roles: ["Data"], mountPoint: nil, volumeGroupUUID: stubVGID),
                StorageAPFSVolume(
                  identifier: "disk3s3", uuid: stubPrebootUUID, name: "Preboot",
                  roles: ["Preboot"], mountPoint: nil, volumeGroupUUID: nil),
              ]
            )
          )
        case "efi", "%efi%", "%c12a7328-f81f-11d2-ba4b-00a0c93ec93b%":
          newPart = StoragePartition(
            identifier: "disk0s5",
            uuid: efiUUID,
            contentType: "EFI",
            offsetBytes: nextOffset,
            sizeBytes: sizeBytes,
            volumeName: "EFI - OMARC"
          )
        default:
          if !partitions.contains(where: { $0.identifier == "disk0s6" }) {
            newPart = StoragePartition(
              identifier: "disk0s6",
              uuid: bootUUID,
              contentType: "Linux Filesystem",
              offsetBytes: nextOffset,
              sizeBytes: sizeBytes
            )
          } else {
            newPart = StoragePartition(
              identifier: "disk0s7",
              uuid: rootUUID,
              contentType: "Linux Filesystem",
              offsetBytes: nextOffset,
              sizeBytes: sizeBytes
            )
          }
        }
        partitions.append(newPart)
        partitions.sort { $0.offsetBytes < $1.offsetBytes }
      }

      func formatFAT32(partitionIdentifier: String, volumeLabel: String, volumeID: String?) throws {
      }

      func verifyLivePartition(partitionIdentifier: String) throws -> StoragePartition {
        guard let part = partitions.first(where: { $0.identifier == partitionIdentifier }) else {
          throw NativeStage1LiveAdapterError.partitionNotFound(partitionIdentifier)
        }
        return part
      }

      func openRawDevice(partitionIdentifier: String, writable: Bool) throws
        -> any RawPartitionDeviceHandle
      {
        switch partitionIdentifier {
        case "disk0s6":
          return try MockRawDeviceHandle(url: bootRawFile, writable: writable)
        case "disk0s7":
          return try MockRawDeviceHandle(url: rootRawFile, writable: writable)
        default:
          throw NativeRawPartitionWriterError.openFailed(partitionIdentifier, ENOENT)
        }
      }

      func readPrefixSHA256(partitionIdentifier: String, byteCount: UInt64) throws -> String {
        let url = partitionIdentifier == "disk0s6" ? bootRawFile : rootRawFile
        let data = try Data(contentsOf: url)
        guard UInt64(data.count) >= byteCount else {
          throw NativeStage1LiveAdapterError.reconstructionFailed("raw image truncated")
        }
        return SHA256.hash(data: data.prefix(Int(byteCount))).map { String(format: "%02x", $0) }
          .joined()
      }

      func apfsListPlist() throws -> [String: Any] {
        [
          "Containers": [
            [
              "ContainerReference": "disk3",
              "PhysicalStores": [["DeviceIdentifier": "disk0s4"]],
              "Volumes": [
                ["APFSVolumeUUID": stubSystemUUID, "Roles": ["System"]],
                ["APFSVolumeUUID": stubDataUUID, "Roles": ["Data"]],
                ["APFSVolumeUUID": stubPrebootUUID, "Roles": ["Preboot"]],
              ],
            ]
          ]
        ]
      }

      func diskInfoPlist(identifier: String) throws -> [String: Any] {
        if identifier == "disk3s1" || identifier == stubSystemUUID {
          var dict: [String: Any] = [
            "VolumeUUID": stubSystemUUID,
            "APFSVolumeGroupID": stubVGID,
            "APFSContainerReference": "disk3",
            "VolumeName": "Omarchy",
          ]
          if !omitSystemWritableKeyInDiskInfo {
            dict["WritableVolume"] = systemCurrentlyWritable
          }
          if systemCurrentlyMounted {
            dict["MountPoint"] = stubSystemMountURL.path
          } else {
            dict["MountPoint"] = ""
          }
          return dict
        }
        if identifier == stubDataUUID {
          return [
            "VolumeUUID": stubDataUUID,
            "APFSVolumeGroupID": stubVGID,
            "APFSContainerReference": "disk3",
          ]
        }
        if identifier == stubPrebootUUID {
          return [
            "VolumeUUID": stubPrebootUUID,
            "APFSContainerReference": "disk3",
          ]
        }
        if identifier == "disk0s5" {
          return [
            "DiskUUID": efiUUID,
            "Content": "EFI",
            "MountPoint": "",
          ]
        }
        throw NativeStage1LiveAdapterError.partitionNotFound(identifier)
      }

      func mountVolumeReadWrite(identifier: String) throws -> ScopedReadWriteMount {
        if identifier == "disk0s5" {
          espMountCalls += 1
          return ScopedReadWriteMount(
            mountURL: espMountURL, disposition: .newlyMountedWritable)
        }
        if identifier == "disk3s1" {
          onBeforeMountSystemReadWrite?()
          mountReadWriteCalls += 1
          if failSystemMountReadWriteAfterMutatingToUnmounted {
            systemCurrentlyMounted = false
            systemCurrentlyWritable = false
            throw NativeStage1LiveAdapterError.mountFailed(
              "injected partial-mutation mount failure")
          }
          if failSystemMountReadWrite {
            throw NativeStage1LiveAdapterError.mountFailed("injected read-write mount failure")
          }
          let disposition: ReadWriteMountDisposition
          if systemCurrentlyMounted && systemCurrentlyWritable {
            disposition = .alreadyWritable
          } else if systemCurrentlyMounted && !systemCurrentlyWritable {
            disposition = .remountedWritableFromReadOnly
          } else {
            disposition = .newlyMountedWritable
          }
          systemCurrentlyMounted = true
          systemCurrentlyWritable = true
          return ScopedReadWriteMount(mountURL: stubSystemMountURL, disposition: disposition)
        }
        throw NativeStage1LiveAdapterError.mountFailed(identifier)
      }

      var onBeforeMountSystemReadWrite: (() -> Void)?
      var omitSystemWritableKeyInDiskInfo = false
      var failSystemMountReadWrite = false
      var failSystemMountReadWriteAfterMutatingToUnmounted = false
      var failSystemUnmount = false
      var failSystemMountReadOnly = false
      var leaveSystemMountedAfterUnmount = false

      func mountPartitionReadOnly(identifier: String) throws -> URL {
        if identifier == "disk0s5" {
          espMountCalls += 1
          return espMountURL
        }
        if identifier == "disk3s1" {
          mountReadOnlySystemCalls += 1
          if failSystemMountReadOnly {
            throw NativeStage1LiveAdapterError.mountFailed("simulated read-only remount failure")
          }
          systemCurrentlyMounted = true
          systemCurrentlyWritable = false
          return stubSystemMountURL
        }
        throw NativeStage1LiveAdapterError.mountFailed(identifier)
      }

      func unmount(identifier: String) throws {
        if identifier == "disk0s5" {
          espUnmountCalls += 1
        } else if identifier == "disk3s1" {
          unmountSystemCalls += 1
          if failSystemUnmount {
            throw NativeStage1LiveAdapterError.mountFailed("simulated busy unmount failure")
          }
          if !leaveSystemMountedAfterUnmount {
            systemCurrentlyMounted = false
            systemCurrentlyWritable = false
          }
        }
      }
    }

    private final class MockStubBuilder: StubBuilding, @unchecked Sendable {
      let disk: StatefulDiskMock
      let stubVGID: String
      let stubSystemUUID: String
      let stubDataUUID: String
      let stubPrebootUUID: String
      let stubRecoveryUUID: String
      var lastRequest: StubBuildRequest?
      var failWithError: Error?
      var manifestAssets: [StubManifestAsset] = []

      init(
        disk: StatefulDiskMock,
        stubVGID: String,
        stubSystemUUID: String,
        stubDataUUID: String,
        stubPrebootUUID: String,
        stubRecoveryUUID: String
      ) {
        self.disk = disk
        self.stubVGID = stubVGID
        self.stubSystemUUID = stubSystemUUID
        self.stubDataUUID = stubDataUUID
        self.stubPrebootUUID = stubPrebootUUID
        self.stubRecoveryUUID = stubRecoveryUUID
      }

      func buildStub(_ request: StubBuildRequest) async throws -> AppleStubBuildResult {
        lastRequest = request
        if let err = failWithError { throw err }
        let fm = FileManager.default
        let sys = disk.stubSystemMountURL
        let coreServices = sys.appendingPathComponent(
          "System/Library/CoreServices", isDirectory: true)
        let resources = sys.appendingPathComponent(
          "Finish Installation.app/Contents/Resources", isDirectory: true)
        try fm.createDirectory(at: coreServices, withIntermediateDirectories: true)
        try fm.createDirectory(at: resources, withIntermediateDirectories: true)
        _ = Darwin.chmod(coreServices.path, 0o755)
        try Data("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict/></plist>".utf8).write(
          to: coreServices.appendingPathComponent("PlatformSupport.plist"))
        let sysVerURL = coreServices.appendingPathComponent("SystemVersion.plist")
        try PropertyListSerialization.data(
          fromPropertyList: ["ProductVersion": request.ipsw.version], format: .xml, options: 0
        ).write(to: sysVerURL)
        _ = Darwin.chmod(sysVerURL.path, 0o644)

        let iconURL = sys.appendingPathComponent(".VolumeIcon.icns")
        try (request.logoIconData ?? Data()).write(to: iconURL)
        _ = Darwin.chmod(iconURL.path, 0o644)

        let step2URL = resources.appendingPathComponent("step2.sh")
        try Data("#!/bin/sh\n".utf8).write(to: step2URL)
        _ = Darwin.chmod(step2URL.path, 0o755)

        let bootObjURL = resources.appendingPathComponent("boot.bin")
        try Data("placeholder".utf8).write(to: bootObjURL)

        let iaMediaURL = sys.appendingPathComponent(".IAPhysicalMedia")
        try PropertyListSerialization.data(
          fromPropertyList: ["AppName": "Finish Installation.app"], format: .xml, options: 0
        ).write(to: iaMediaURL)
        _ = Darwin.chmod(iaMediaURL.path, 0o644)

        let dmgURL = disk.tempRoot.appendingPathComponent("fake-basesystem.dmg")
        try Data("dmg".utf8).write(to: dmgURL)

        let receipt = AppleStubOwnershipReceipt(
          vgid: stubVGID,
          systemUUID: stubSystemUUID,
          dataUUID: stubDataUUID,
          prebootUUID: stubPrebootUUID,
          recoveryUUID: stubRecoveryUUID,
          systemVolumeUUID: stubSystemUUID,
          prebootVGID: stubPrebootUUID,
          bootObjPath: bootObjURL.path,
          osVersion: request.ipsw.version,
          ipswVersion: request.ipsw.version,
          systemVersion: ["ProductVersion": request.ipsw.version],
          manifestInfo: .init(
            buildNumber: "22G120", variant: "macOS", deviceClass: request.host.deviceClass,
            boardID: String(format: "0x%x", request.host.boardID),
            chipID: String(format: "0x%x", request.host.chipID)),
          adminUsers: [:]
        )

        return AppleStubBuildResult(
          targetPartition: request.targetPartition,
          containerReference: "disk3",
          volumeGroupUUID: stubVGID,
          systemVolumeIdentifier: "disk3s1",
          dataVolumeIdentifier: "disk3s2",
          prebootVolumeIdentifier: "disk3s3",
          recoveryVolumeIdentifier: "disk3s4",
          systemVolumeUUID: stubSystemUUID,
          dataVolumeUUID: stubDataUUID,
          prebootVolumeUUID: stubPrebootUUID,
          recoveryVolumeUUID: stubRecoveryUUID,
          systemMountURL: sys,
          dataMountURL: sys,
          prebootMountURL: sys,
          recoveryMountURL: sys,
          restoreBundleURL: sys,
          bootObjectURL: bootObjURL,
          step2ScriptURL: step2URL,
          iaPhysicalMediaURL: iaMediaURL,
          volumeIconURL: iconURL,
          recoveryBaseSystemURL: dmgURL,
          kernelcacheURL: nil,
          selectedIdentity: StubBuildIdentity(
            buildNumber: "22G120", variant: "macOS", restoreBehavior: "Erase",
            deviceClass: request.host.deviceClass,
            boardID: String(format: "0x%x", request.host.boardID),
            chipID: String(format: "0x%x", request.host.chipID),
            baseSystemPath: "000-000.dmg", restoreBundlePath: "000-000",
            manifestAssets: manifestAssets, filteredBuildManifestPlistData: Data()),
          adminUsers: [:],
          installerDataItems: [
            StubInstallerDataItem(sourceURL: sysVerURL, archiveFileName: "SystemVersion.plist")
          ],
          receipt: receipt,
          receiptURL: nil,
          warnings: []
        )
      }
    }

    private struct MockFirmwareReader: LiveFirmwareInputReading {
      let centauriFiles: [LiveCapturedFileSource]
      init(centauriFiles: [LiveCapturedFileSource] = []) {
        self.centauriFiles = centauriFiles
      }
      func readISCPartitionImage(maxBytes: UInt64) throws -> Data? { nil }
      func listFactoryDataEntries() throws -> [LiveFactoryEntryDescriptor] { [] }
      func readFactoryDataEntry(named name: String, maxBytes: UInt64) throws -> Data { Data() }
      func readIORegSnapshot(_ kind: IORegSnapshotKind, maxBytes: UInt64) throws -> Data? { nil }
      func readRecoveryInputs(maxBytes: UInt64) throws -> LiveRecoveryInputTree {
        LiveRecoveryInputTree()
      }
      func readIPSWInputs(maxBytes: UInt64) throws -> LiveIPSWInputTree {
        LiveIPSWInputTree(centauriFiles: centauriFiles)
      }
      func readInstalledSystemWiFi(maxBytes: UInt64) throws -> LiveInstalledSystemWiFiTree? { nil }
    }

    private struct MockOfflineFirmwareParser: OfflineFirmwareParsing {
      let warnings: [OfflineFirmwareWarning]
      init(warnings: [OfflineFirmwareWarning] = []) {
        self.warnings = warnings
      }
      func parse(bundle: AcquiredFirmwareBundle, outputDirectory: URL) throws
        -> ParsedFirmwareArtifacts
      {
        let fm = FileManager.default
        let vfwDir = outputDirectory.appendingPathComponent("vendorfw", isDirectory: true)
        let asahiDir = outputDirectory.appendingPathComponent("asahi", isDirectory: true)
        try fm.createDirectory(at: vfwDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: asahiDir, withIntermediateDirectories: true)

        let tarBytes = Data("tar-content".utf8)
        let cpioBytes = Data("cpio-content".utf8)
        let manifestBytes = Data("FILE firmware.bin 0000\n".utf8)
        let fallbackBytes = Data("gz-content".utf8)
        try tarBytes.write(to: vfwDir.appendingPathComponent("firmware.tar"))
        try cpioBytes.write(to: vfwDir.appendingPathComponent("firmware.cpio"))
        try manifestBytes.write(to: vfwDir.appendingPathComponent("manifest.txt"))
        try fallbackBytes.write(to: asahiDir.appendingPathComponent("all_firmware.tar.gz"))

        func artifact(_ rel: String, _ bytes: Data) -> VerifiedOutputArtifact {
          VerifiedOutputArtifact(
            relativePath: rel,
            sizeBytes: UInt64(bytes.count),
            sha256: SHA256Digest(hashing: bytes).hexadecimal
          )
        }
        return ParsedFirmwareArtifacts(
          outputDirectoryURL: outputDirectory,
          deviceClass: bundle.manifest.host.deviceClass,
          firmwareTar: artifact("vendorfw/firmware.tar", tarBytes),
          firmwareCPIO: artifact("vendorfw/firmware.cpio", cpioBytes),
          manifestTxt: artifact("vendorfw/manifest.txt", manifestBytes),
          optionalASMediaBinary: nil,
          fallbackArchiveTarGz: artifact("asahi/all_firmware.tar.gz", fallbackBytes),
          manifestEntryCount: 1,
          warnings: warnings,
          paritySnapshot: FirmwareOutputParitySnapshot(
            manifestEntries: [:], tarEntries: [:], cpioEntries: [:],
            asmediaSHA256: nil, fallbackArchiveEntries: [:]
          )
        )
      }
    }

    private final class MockBlessMountController: StubMountControlling, @unchecked Sendable {
      var bootableCalls: [(path: String, bootable: Bool)] = []

      func setAPFSVolumeBootable(mountPath: URL, bootable: Bool) throws {
        bootableCalls.append((mountPath.path, bootable))
      }

      func isAPFSVolumeBootable(mountPath: URL) throws -> Bool {
        bootableCalls.last { $0.path == mountPath.path }?.bootable ?? false
      }

      func setImmutableFlag(at url: URL, immutable: Bool) throws {}
      func setFinderCustomIconFlag(at directoryURL: URL) throws {}
      func attachDiskImage(
        imageURL: URL, mountPoint: URL, readOnly: Bool
      ) throws -> StubAttachedDiskImage { fatalError("unused") }
      func detachDiskImage(mountPoint: URL, force: Bool) throws {}
      func statDeviceIdentity(at url: URL) throws -> StubPathDeviceIdentity? {
        fatalError("unused")
      }
      func statMountedVolumeIdentity(atFD fd: Int32) throws -> StubMountedVolumeIdentity {
        fatalError("unused")
      }
    }

    private final class MockStartupDiskBlesser: StartupDiskBlessing, @unchecked Sendable {
      let disk: StatefulDiskMock
      let mountController = MockBlessMountController()
      var callCount = 0
      var shouldFail = false
      var observedMountedWritableDuringBless = false

      init(disk: StatefulDiskMock) { self.disk = disk }

      func blessAndPrepareForStep2(
        systemVolumeIdentifier: String,
        systemMountURL: URL,
        recoveryTarget: RecoveryAccountTarget,
        authorization: MachineOwnerAuthorization
      ) throws {
        callCount += 1
        observedMountedWritableDuringBless =
          disk.systemCurrentlyMounted && disk.systemCurrentlyWritable
        if shouldFail {
          throw NativeStage1LiveAdapterError.blessFailed(status: 77)
        }
        try AppleStubBuilder.prepareForBless(
          systemMount: systemMountURL, mountController: mountController)
        try AppleStubBuilder.prepareForStep2(
          systemMount: systemMountURL, mountController: mountController)
      }
    }

    private func makeBlankAuroraRawStage1() -> Data {
      var data = Data(repeating: 0, count: 0x820)
      data.replaceSubrange(0x808..<0x810, with: Data("AURALOAD".utf8))
      var memSize = UInt64(1 << 20).littleEndian
      withUnsafeBytes(of: &memSize) { data.replaceSubrange(0x818..<0x820, with: $0) }
      data.append(Data("AURORA-S1-CFG01\0".utf8))
      var verLE = UInt32(1).littleEndian
      withUnsafeBytes(of: &verLE) { data.append(contentsOf: $0) }
      data.append(Data(repeating: 0, count: 240))
      data.append(Data("##aura_ver##1.0.0\0".utf8))
      data.append(Data("STACKBOT".utf8))
      return data
    }

    private func makeValidMachOStage1() -> Data {
      let rawStage1 = makeBlankAuroraRawStage1()
      let pageSize = 0x4000
      let baseVM: UInt64 = 0xFFFF_FE00_0700_4000
      let textSize = UInt64(pageSize)
      let textExecOff = textSize
      let textExecSize = UInt64(((rawStage1.count + pageSize - 1) / pageSize) * pageSize)
      let prelinkOff = textExecOff + textExecSize
      let prelinkSize = UInt64(pageSize)
      let linkeditOff = prelinkOff + prelinkSize
      let linkeditSize = UInt64(pageSize)
      let totalSize = Int(linkeditOff + linkeditSize)

      func appendU32(_ d: inout Data, _ v: UInt32) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { d.append(contentsOf: $0) }
      }
      func appendU64(_ d: inout Data, _ v: UInt64) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { d.append(contentsOf: $0) }
      }
      func segmentCmd(
        name: String, vmaddr: UInt64, vmsize: UInt64, fileoff: UInt64, filesize: UInt64
      ) -> Data {
        var cmd = Data()
        appendU32(&cmd, 0x19)
        appendU32(&cmd, 72)
        var nb = Array(name.utf8.prefix(16))
        nb.append(contentsOf: [UInt8](repeating: 0, count: 16 - nb.count))
        cmd.append(contentsOf: nb)
        appendU64(&cmd, vmaddr)
        appendU64(&cmd, vmsize)
        appendU64(&cmd, fileoff)
        appendU64(&cmd, filesize)
        appendU32(&cmd, 7)
        appendU32(&cmd, 5)
        appendU32(&cmd, 0)
        appendU32(&cmd, 0)
        return cmd
      }
      var unixThread = Data()
      appendU32(&unixThread, 0x5)
      appendU32(&unixThread, UInt32(16 + 34 * 8))
      appendU32(&unixThread, 6)
      appendU32(&unixThread, 68)
      for reg in 0..<34 {
        appendU64(&unixThread, reg == 32 ? (baseVM + textExecOff + 0x800) : 0)
      }
      var loadCommands = Data()
      loadCommands.append(
        segmentCmd(name: "__TEXT", vmaddr: baseVM, vmsize: textSize, fileoff: 0, filesize: textSize)
      )
      loadCommands.append(
        segmentCmd(
          name: "__TEXT_EXEC", vmaddr: baseVM + textExecOff, vmsize: textExecSize,
          fileoff: textExecOff, filesize: textExecSize))
      loadCommands.append(
        segmentCmd(
          name: "__PRELINK_INFO", vmaddr: baseVM + prelinkOff, vmsize: prelinkSize,
          fileoff: prelinkOff, filesize: prelinkSize))
      loadCommands.append(
        segmentCmd(
          name: "__LINKEDIT", vmaddr: baseVM + linkeditOff, vmsize: linkeditSize,
          fileoff: linkeditOff, filesize: linkeditSize))
      loadCommands.append(unixThread)

      var header = Data()
      appendU32(&header, 0xFEED_FACF)
      appendU32(&header, 0x0100_000C)
      appendU32(&header, 0)
      appendU32(&header, 12)
      appendU32(&header, 5)
      appendU32(&header, UInt32(loadCommands.count))
      appendU32(&header, 0)
      appendU32(&header, 0)

      var image = Data(repeating: 0, count: totalSize)
      image.replaceSubrange(0..<header.count, with: header)
      image.replaceSubrange(header.count..<(header.count + loadCommands.count), with: loadCommands)
      image.replaceSubrange(
        Int(textExecOff)..<(Int(textExecOff) + rawStage1.count), with: rawStage1)
      return image
    }

    private static func buildRecoveryBundleZIPEntries(
      supportedBootModes: [String]? = nil
    ) throws -> [PayloadZIPArchiveTests.SyntheticZIPEntry] {
      let tmp = FileManager.default.temporaryDirectory
        .appendingPathComponent("rec-tpl-build-\(UUID().uuidString)", isDirectory: true)
      guard Darwin.mkdir(tmp.path, 0o700) == 0 else {
        throw POSIXError(.EIO)
      }
      defer { try? FileManager.default.removeItem(at: tmp) }
      let recoveryAppName = InstallerProductIdentity.recoveryAppBundleName
      let appDir = tmp.appendingPathComponent(recoveryAppName, isDirectory: true)
      let contentsDir = appDir.appendingPathComponent("Contents", isDirectory: true)
      let macOSDir = contentsDir.appendingPathComponent("MacOS", isDirectory: true)
      guard Darwin.mkdir(appDir.path, 0o700) == 0,
        Darwin.mkdir(contentsDir.path, 0o700) == 0,
        Darwin.mkdir(macOSDir.path, 0o700) == 0
      else {
        throw POSIXError(.EIO)
      }
      var infoDict: [String: Any] = [
        "CFBundleExecutable": "OmarchyRecovery",
        "CFBundleIdentifier": RecoveryTemplateIdentity.identifier,
        "CFBundleShortVersionString": "1.0",
        "CFBundleDisplayName": InstallerProductIdentity.appName,
        "OmarchyRecoveryBuildMode": "recovery",
        "OmarchyRecoveryDataLayout": "external-install-data-v1",
      ]
      if let supportedBootModes {
        infoDict[RecoveryBundleInventory.bootModesInfoPlistKey] = supportedBootModes
      }
      let infoPlistData = try PropertyListSerialization.data(
        fromPropertyList: infoDict,
        format: .xml,
        options: 0
      )
      let execData = Data("#!/bin/sh\necho omarchy-recovery\n".utf8)
      let infoURL = contentsDir.appendingPathComponent("Info.plist")
      let execURL = macOSDir.appendingPathComponent("OmarchyRecovery")
      try infoPlistData.write(to: infoURL)
      _ = Darwin.chmod(infoURL.path, 0o400)
      try execData.write(to: execURL)
      _ = Darwin.chmod(execURL.path, 0o700)

      let audit = try RecoveryBundleInventory.computeAudit(
        for: appDir,
        options: .init(
          requiredOwner: geteuid(),
          rejectGroupOrWorldWritable: true,
          requireExecutableBit: true,
          ignoreAppleDoubleSidecars: false,
          requireLocalizedLaunchName: false,
          allowMacOSQuarantineXattr: false
        )
      )
      let manifestEncoder = JSONEncoder()
      manifestEncoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      let manifestData = try manifestEncoder.encode(audit.inventory)

      return [
        .init(
          path: "esp/aurora/recovery/\(recoveryAppName)/Contents/Info.plist",
          data: infoPlistData, externalMode: 0o100400),
        .init(
          path: "esp/aurora/recovery/\(recoveryAppName)/Contents/MacOS/OmarchyRecovery",
          data: execData, externalMode: 0o100700),
        .init(
          path: "esp/aurora/recovery/omarchy-recovery-app.json",
          data: manifestData, externalMode: 0o100600),
      ]
    }

    /// Builds a real single-arch arm64 Mach-O ad-hoc-signed Recovery app bundle
    /// (matching `Recovery/build-app.sh`) so tests can exercise the real
    /// `LiveCodesignBundleVerifier` and `resolvePayloadRecoveryRequirement`.
    private static func buildAdHocSignedRecoveryBundleZIPEntries(
      bundleIdentifier: String = RecoveryTemplateIdentity.identifier,
      tamperAfterSigning: Bool = false
    ) throws -> [PayloadZIPArchiveTests.SyntheticZIPEntry] {
      let tmp = FileManager.default.temporaryDirectory
        .appendingPathComponent("adhoc-rec-tpl-\(UUID().uuidString)", isDirectory: true)
      guard Darwin.mkdir(tmp.path, 0o700) == 0 else {
        throw POSIXError(.EIO)
      }
      defer { try? FileManager.default.removeItem(at: tmp) }

      let recoveryAppName = InstallerProductIdentity.recoveryAppBundleName
      let appDir = tmp.appendingPathComponent(recoveryAppName, isDirectory: true)
      let contentsDir = appDir.appendingPathComponent("Contents", isDirectory: true)
      let macOSDir = contentsDir.appendingPathComponent("MacOS", isDirectory: true)
      let resourcesDir = contentsDir.appendingPathComponent("Resources", isDirectory: true)
      let enLprojDir = resourcesDir.appendingPathComponent("en.lproj", isDirectory: true)
      try FileManager.default.createDirectory(
        at: macOSDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      try FileManager.default.createDirectory(
        at: enLprojDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])

      let infoPlistData = try PropertyListSerialization.data(
        fromPropertyList: [
          "CFBundleExecutable": "OmarchyRecovery",
          "CFBundleIdentifier": bundleIdentifier,
          "CFBundlePackageType": "APPL",
          "CFBundleShortVersionString": "1.0",
          "CFBundleDisplayName": InstallerProductIdentity.appName,
          "OmarchyRecoveryBuildMode": "recovery",
          "OmarchyRecoveryDataLayout": "external-install-data-v1",
        ],
        format: .xml,
        options: 0
      )
      try infoPlistData.write(to: contentsDir.appendingPathComponent("Info.plist"))
      let localizedStrings = Data(
        "\"CFBundleDisplayName\" = \"\(InstallerProductIdentity.appName)\";\n".utf8)
      try localizedStrings.write(to: enLprojDir.appendingPathComponent("InfoPlist.strings"))

      let execURL = macOSDir.appendingPathComponent("OmarchyRecovery")
      // Extract a single arm64e slice from /bin/echo (matching Recovery/build-app.sh single-arch arm64).
      _ = try BoundedProcessRunner.run(
        executable: "/usr/bin/lipo",
        arguments: ["-thin", "arm64e", "/bin/echo", "-output", execURL.path],
        timeout: 30,
        outputLimit: 1_048_576
      )
      _ = Darwin.chmod(execURL.path, 0o700)

      _ = try BoundedProcessRunner.run(
        executable: "/usr/bin/codesign",
        arguments: ["--force", "--sign", "-", appDir.path],
        timeout: 30,
        outputLimit: 1_048_576
      )
      if tamperAfterSigning {
        // Append trailing whitespace to InfoPlist.strings after signing so the
        // manifest matches the tampered files while the sealed code signature fails!
        var broken = localizedStrings
        broken.append(Data("/* tampered */\n".utf8))
        try broken.write(to: enLprojDir.appendingPathComponent("InfoPlist.strings"))
      }

      // Normalize permissions and strip any macOS provenance xattrs before computing manifest.
      let resolvedAppDir = appDir.resolvingSymlinksInPath()
      let enumerator = try XCTUnwrap(
        FileManager.default.enumerator(
          at: resolvedAppDir, includingPropertiesForKeys: [.isRegularFileKey], options: []))
      var zipEntries = [PayloadZIPArchiveTests.SyntheticZIPEntry]()
      let rootPath =
        resolvedAppDir.path.hasSuffix("/") ? resolvedAppDir.path : resolvedAppDir.path + "/"
      while let itemURL = enumerator.nextObject() as? URL {
        let resolvedItem = itemURL.resolvingSymlinksInPath()
        _ = removexattr(resolvedItem.path, "com.apple.provenance", XATTR_NOFOLLOW)
        let values = try resolvedItem.resourceValues(forKeys: [.isRegularFileKey])
        guard values.isRegularFile == true else { continue }
        let rel = String(resolvedItem.path.dropFirst(rootPath.count))
        let isExec = rel == "Contents/MacOS/OmarchyRecovery"
        _ = Darwin.chmod(resolvedItem.path, isExec ? 0o700 : 0o400)
        let bytes = try Data(contentsOf: resolvedItem)
        zipEntries.append(
          .init(
            path: "esp/aurora/recovery/\(recoveryAppName)/\(rel)",
            data: bytes,
            externalMode: isExec ? 0o100700 : 0o100400
          )
        )
      }
      _ = removexattr(resolvedAppDir.path, "com.apple.provenance", XATTR_NOFOLLOW)

      let audit = try RecoveryBundleInventory.computeAudit(
        for: appDir,
        options: .init(
          requiredOwner: geteuid(),
          rejectGroupOrWorldWritable: true,
          requireExecutableBit: true,
          ignoreAppleDoubleSidecars: false,
          requireLocalizedLaunchName: false,
          allowMacOSQuarantineXattr: false
        )
      )
      let manifestEncoder = JSONEncoder()
      manifestEncoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      let manifestData = try manifestEncoder.encode(audit.inventory)
      zipEntries.append(
        .init(
          path: "esp/aurora/recovery/omarchy-recovery-app.json",
          data: manifestData,
          externalMode: 0o100600
        )
      )
      return zipEntries
    }

    private struct Scenario {
      let workDir: URL
      let package: ImportedEngineHandoffPackage
      let request: HelperExecutionRequest
      let identity: HelperExecutionIdentity
      let authorization: MachineOwnerAuthorization
      let disk: StatefulDiskMock
      let stubBuilder: MockStubBuilder
      let blesser: MockStartupDiskBlesser
      let fallback: RecordingFallbackExecutor
      let dependencies: NativeStage1ExecutorDependencies
      let executor: NativeStage1InstallExecutor
      let bootImageData: Data
      let rootImageData: Data
      let iconData: Data
      let neoCalls: Box<Int>
      let derivedBootstrapUsers: Box<[String]>
    }

    private final class Box<T>: @unchecked Sendable {
      var value: T
      init(_ value: T) { self.value = value }
    }

    private func buildScenario(
      candidateKind: String = "free",
      operation: String = "install",
      hostFirmware: HostFirmwareProfile = HostFirmwareProfile(
        deviceClass: "j314sap",
        chipID: 0x6000,
        systemFirmwareVersion: "mBoot-18000.161.10",
        macOSVersion: "26.6.2",
        sfrRestoreVersion: "25.7.83.0.0,0",
        boardID: 0x06
      ),
      includeNativeRecoveryInPayload: Bool = true,
      customPayloadRecoveryEntries: [PayloadZIPArchiveTests.SyntheticZIPEntry]? = nil,
      useLiveCodesignForPayloadRecovery: Bool = false,
      supplyHelperRecoveryTemplate: Bool = false,
      helperTemplateSupportedBootModes: [String]? = nil,
      extraESPEntries: [PayloadZIPArchiveTests.SyntheticZIPEntry] = [],
      auroraStage1JSON: [String: Any]? = nil,
      requiredNeoPeripherals: [String]? = nil,
      extraDummyPartitionCount: Int = 0,
      authorizeOwnerOverride: (
        @Sendable (MachineOwnerAuthorization) throws -> SourceBootstrapOwnerRecord
      )? = nil,
      offlineParserOverride: (any OfflineFirmwareParsing)? = nil,
      fsyncFileOverride: (@Sendable (Int32) -> Int32)? = nil,
      rollbackFsyncDirOverride: (@Sendable (Int32) -> Int32)? = nil,
      neoWarningsToEmit: [String] = [],
      audioTuningOverride: NativeAudioTuningInputs.PreparedAudioTuning? = nil,
      displayCalibrationOverride: NativeDisplayCalibrationInputs.PreparedDisplayCalibration? =
        nil,
      ispANEOverride: NativeISPANEInputs.PreparedISPANE? = nil,
      repairManifestURL: URL? = nil,
      supportedFirmware: [String] = ["13.5", "26.6.2"],
      ukiData: Data? = nil,
      ukiCRC32: UInt32? = nil,
      stubManifestAssets: [StubManifestAsset] = [],
      mockCentauriFiles: [LiveCapturedFileSource] = [],
      onFirmwareReaderInput: (@Sendable (NativeFirmwareReaderInput) -> Void)? = nil,
      ipswPinVerifierOverride: (
        @Sendable (URL, String, FirmwarePin, StubHostIdentity, URL) throws -> Void
      )? = nil
    ) throws -> Scenario {
      let workDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("native-exec-scenario-\(UUID().uuidString)", isDirectory: true)
      guard Darwin.mkdir(workDir.path, 0o700) == 0 else { throw POSIXError(.EIO) }
      let pkgDir = workDir.appendingPathComponent("handoff", isDirectory: true)
      guard Darwin.mkdir(pkgDir.path, 0o700) == 0 else { throw POSIXError(.EIO) }

      let isResize = candidateKind == "resize"
      let disk = try StatefulDiskMock(
        tempRoot: workDir,
        macOSPartUUID: macOSPartUUID,
        stubUUID: stubPartUUID,
        efiUUID: efiPartUUID,
        bootUUID: bootPartUUID,
        rootUUID: rootPartUUID,
        stubVGID: stubVGID,
        stubSystemUUID: stubSystemUUID,
        stubDataUUID: stubDataUUID,
        stubPrebootUUID: stubPrebootUUID,
        sourceGroupUUID: sourceGroupUUID,
        macOSSizeBytes: isResize ? 320 * 1_073_741_824 : 200 * 1_073_741_824,
        freeTrailing: !isResize,
        extraDummyPartitionCount: extraDummyPartitionCount
      )

      let bootImage = Data((0..<16_384).map { UInt8(($0 * 7 + 1) & 0xFF) })
      let rootImage = Data((0..<24_576).map { UInt8(($0 * 13 + 3) & 0xFF) })
      let iconData = Data("ICNS_FAKE_VOLUME_ICON_DATA".utf8)

      var zipEntries: [PayloadZIPArchiveTests.SyntheticZIPEntry] = [
        .init(path: "boot.img", data: bootImage, method: 8),
        .init(path: "root.img", data: rootImage, method: 8),
        .init(path: "omarchy-volume.icns", data: iconData, method: 0),
        .init(path: "esp/EFI/BOOT/BOOTAA64.EFI", data: Data("EFI_LOADER".utf8), method: 0),
        .init(path: "esp/m1n1/boot.bin", data: Data("STAGE2_STANDARD".utf8), method: 0),
      ]
      if let ukiData {
        zipEntries.append(
          .init(
            path: PayloadZIPArchive.auroraUKIMember, data: ukiData, method: 8,
            overrideCRC32: ukiCRC32)
        )
      }
      if includeNativeRecoveryInPayload {
        zipEntries.append(
          contentsOf: try customPayloadRecoveryEntries ?? Self.buildRecoveryBundleZIPEntries())
      }
      zipEntries.append(contentsOf: extraESPEntries)

      let payloadData = try PayloadZIPArchiveTests.buildZIP(zipEntries)
      let payloadURL = pkgDir.appendingPathComponent("omarchy-test.zip")
      try payloadData.write(to: payloadURL)

      var osEntry: [String: Any] = [
        "omarchy_target": "apple-silicon-full-os",
        "default_os_name": "Omarchy",
        "boot_object": "m1n1.bin",
        "next_object": "m1n1/boot.bin",
        "icon": "omarchy-volume.icns",
        "package": "omarchy-test.zip",
        "supported_fw": supportedFirmware,
        "partitions": [
          [
            "name": "EFI", "type": "EFI", "size": "500MB", "format": "fat",
            "source": "esp", "copy_firmware": true, "copy_installer_data": true,
          ],
          ["name": "Boot", "type": "Linux", "size": "1GB", "image": "boot.img"],
          ["name": "Root", "type": "Linux", "size": "10GB", "image": "root.img", "expand": true],
        ],
      ]
      if includeNativeRecoveryInPayload {
        osEntry["recovery_gui"] = "omarchy-native-v1"
      }
      if let auroraStage1JSON {
        osEntry["aurora_stage1"] = auroraStage1JSON
      }
      if let requiredNeoPeripherals {
        osEntry["required_neo_peripherals"] = requiredNeoPeripherals
      }
      let metadataData = try JSONSerialization.data(
        withJSONObject: ["os_list": [osEntry]], options: [.sortedKeys])
      let metadataURL = pkgDir.appendingPathComponent("installer_data.json")
      try metadataData.write(to: metadataURL)

      let engineTarGz = try PayloadZIPArchiveTests.makeGzipTar(entries: [
        (
          path: "./boot/m1n1.bin",
          data: Data("LEGACY_M1N1_IMAGE".utf8) + Data(repeating: 0x41, count: 4096), usePAX: false
        )
      ])
      let engineURL = pkgDir.appendingPathComponent("engine.tar.gz")
      try engineTarGz.write(to: engineURL)

      let engineDigest = SHA256Digest(hashing: engineTarGz).rawValue
      let metadataDigest = SHA256Digest(hashing: metadataData).rawValue
      let payloadDigest = SHA256Digest(hashing: payloadData).rawValue

      // Use real NativeInstallPlanner to compute exact layout_digest & plan_digest!
      let planner = NativeInstallPlanner()
      let deviceID = try hostFirmware.normalizedDeviceIdentifier()
      let (layoutDigest, sourceID, offsetBytes, lengthBytes, planDigest, requiredHumanSteps):
        (String, String, UInt64, UInt64, String, [String])
      if candidateKind == "free" || candidateKind == "resize" {
        let parsedMeta = try NativeFullOSPackageMetadata.parse(from: metadataData)
        let insp = try planner.inspect(
          topology: disk.currentTopology(),
          firmware: hostFirmware,
          metadata: parsedMeta.toPlannerMetadata(),
          requireFirmwareEligibility: false
        )
        let inv = try XCTUnwrap(insp.validated.inventory)
        let cand = try XCTUnwrap(inv.candidates.first { $0.kind == candidateKind })
        let reqLen = cand.recommendedInstallBytes ?? cand.lengthBytes
        let planReq = try PinnedAsahiPlanRequest(
          inventory: inv, candidate: cand, requestedLengthBytes: reqLen)
        let planId = try PinnedAsahiPlanIdentity(
          engineVersion: "0.9.2",
          engineDigest: engineDigest,
          metadataDigest: metadataDigest,
          payloadDigest: payloadDigest,
          repairManifestDigest: nil
        )
        let planTranscript = try planner.plan(
          inspectionTranscript: insp.transcript,
          request: planReq,
          identity: planId,
          deviceIdentifier: deviceID
        )
        let validatedPlan = try XCTUnwrap(
          try AppleInstallerTrustCore().validateEngineTranscript(planTranscript).plan)
        layoutDigest = validatedPlan.layoutDigest
        sourceID = validatedPlan.sourceIdentifier
        offsetBytes = validatedPlan.offsetBytes
        lengthBytes = validatedPlan.lengthBytes
        planDigest = validatedPlan.planDigest
        requiredHumanSteps = validatedPlan.requiredHumanSteps
      } else {
        layoutDigest = "sha256:" + String(repeating: "a", count: 64)
        sourceID = "disk0s2"
        offsetBytes = 100_000_000_000
        lengthBytes = 60_000_000_000
        planDigest = String(repeating: "f", count: 64)
        requiredHumanSteps = NativeInstallPlanner.requiredHumanSteps
      }

      let bindingDigest = SHA256Digest(hashing: Data("binding:\(planDigest):\(UUID())".utf8))
        .rawValue
      let request = HelperExecutionRequest(
        operation: operation,
        planDigest: planDigest,
        deviceIdentifier: deviceID,
        storeIdentifier: "disk0",
        layoutDigest: layoutDigest,
        candidateKind: candidateKind,
        sourceIdentifier: sourceID,
        offsetBytes: offsetBytes,
        lengthBytes: lengthBytes,
        engineVersion: "0.9.2",
        requiredHumanSteps: requiredHumanSteps
      )
      let identity = HelperExecutionIdentity(
        bindingDigest: bindingDigest,
        trustRootFingerprint: "sha256:" + String(repeating: "7", count: 64),
        catalogSequence: 1,
        catalogPayloadDigest: "sha256:" + String(repeating: "8", count: 64),
        planDigest: planDigest,
        engineDigest: engineDigest,
        metadataDigest: metadataDigest,
        payloadDigest: payloadDigest,
        repairManifestDigest: nil
      )

      let reqURL = pkgDir.appendingPathComponent("request.json")
      let idURL = pkgDir.appendingPathComponent("identity.json")
      let manifestURL = pkgDir.appendingPathComponent("manifest.json")
      let enc = JSONEncoder()
      enc.outputFormatting = [.sortedKeys]
      try enc.encode(request).write(to: reqURL)
      try enc.encode(identity).write(to: idURL)
      try Data("{}".utf8).write(to: manifestURL)

      var helperTemplateURL: URL?
      if supplyHelperRecoveryTemplate {
        let tplDir = pkgDir.appendingPathComponent("helper-recovery-template", isDirectory: true)
        try FileManager.default.createDirectory(at: tplDir, withIntermediateDirectories: true)
        helperTemplateURL = tplDir
      }

      let package = ImportedEngineHandoffPackage(
        packageURL: pkgDir,
        manifestURL: manifestURL,
        requestURL: reqURL,
        identityURL: idURL,
        engineURL: engineURL,
        metadataURL: metadataURL,
        payloadURL: payloadURL,
        repairManifestURL: repairManifestURL,
        recoveryTemplateURL: helperTemplateURL,
        bindingDigest: bindingDigest,
        planDigest: planDigest,
        deviceIdentifier: deviceID,
        storeIdentifier: "disk0",
        parsedRequest: request,
        parsedIdentity: identity
      )

      let stubBuilder = MockStubBuilder(
        disk: disk,
        stubVGID: stubVGID,
        stubSystemUUID: stubSystemUUID,
        stubDataUUID: stubDataUUID,
        stubPrebootUUID: stubPrebootUUID,
        stubRecoveryUUID: stubRecoveryUUID
      )
      stubBuilder.manifestAssets = stubManifestAssets
      let blesser = MockStartupDiskBlesser(disk: disk)
      let fallback = RecordingFallbackExecutor()
      let neoCalls = Box(0)
      let derivedUsers = Box([String]())

      let fakeBootstrap = RecoverySourceBootstrap(
        sourceSystemUUID: "88888888-8888-4888-8888-888888888888",
        sourceGroupUUID: sourceGroupUUID,
        ownerUUIDs: ["12345678-1234-4123-8123-1234567890AB"]
      )
      let ownerRec = SourceBootstrapOwnerRecord(
        sourceSystemUUID: "88888888-8888-4888-8888-888888888888",
        sourceGroupUUID: sourceGroupUUID,
        ownerUUIDs: ["12345678-1234-4123-8123-1234567890AB"]
      )

      let capturedRequirement = testRequirement
      let capturedStubSystemUUID = stubSystemUUID
      let capturedStubVGID = stubVGID
      let capturedStubPrebootUUID = stubPrebootUUID
      let capturedEFIPartUUID = efiPartUUID

      let deps = NativeStage1ExecutorDependencies(
        firmwareReader: StaticFirmwareReader(profile: hostFirmware),
        topologyProbe: { disk.currentTopology() },
        authorizeOwner: authorizeOwnerOverride ?? { _ in ownerRec },
        readPrebootAdminUsers: { ["maralc"] },
        deriveRecoveryBootstrap: { username, _ in
          derivedUsers.value.append(username)
          return fakeBootstrap
        },
        partitionCommandRunner: disk,
        livePartitionVerifier: disk,
        stubBuilderFactory: { stubBuilder },
        prepareNeo25G83Radio: { _, _ in
          neoCalls.value += 1
          return PreparedNeo25G83RadioResult(files: [], warnings: neoWarningsToEmit)
        },
        prepareNeo26B123Radio: { _, _ in
          neoCalls.value += 1
          return PreparedNeo25G83RadioResult(files: [], warnings: neoWarningsToEmit)
        },
        prepareStubWiFi: { _, machine, board, _ in
          NativeSystemWiFiFirmware.ExtractedBoardWiFi(
            build: "25G83",
            board: board ?? "mock-\(machine)",
            files: [
              LiveCapturedFileSource(
                relativePath: "C-4388__s-C2/P-mock.trx",
                data: Data("mock-wifi".utf8)
              )
            ]
          )
        },
        prepareAudioTuning: { _ in
          audioTuningOverride
            ?? NativeAudioTuningInputs.PreparedAudioTuning(
              build: nil,
              files: [],
              skippedReason: "test fixture"
            )
        },
        prepareDisplayCalibration: { _, _, _ in
          displayCalibrationOverride
            ?? NativeDisplayCalibrationInputs.PreparedDisplayCalibration(
              build: nil,
              files: [],
              skippedReason: nil
            )
        },
        prepareISPANE: { _, _, _ in
          ispANEOverride
            ?? NativeISPANEInputs.PreparedISPANE(
              build: nil,
              file: nil,
              skippedReason: nil
            )
        },
        firmwareInputReaderFactory: { input in
          onFirmwareReaderInput?(input)
          return MockFirmwareReader(centauriFiles: mockCentauriFiles)
        },
        offlineFirmwareParser: offlineParserOverride ?? MockOfflineFirmwareParser(),
        rawDeviceOpener: disk,
        stage3DiskInspector: disk,
        rawPrefixReader: disk,
        payloadRecoverySigningRequirementResolver: useLiveCodesignForPayloadRecovery
          ? nil : { @Sendable _ in capturedRequirement },
        recoverySignatureVerifier: useLiveCodesignForPayloadRecovery
          ? LiveCodesignBundleVerifier() : AlwaysPassSignatureVerifier(),
        recoveryStagingVerifierFactory: { username, req in
          HelperLiveRecoveryStagingVerifier(
            hostReader: StaticFirmwareReader(profile: hostFirmware),
            diskInfo: { arg in
              if arg == disk.stubSystemMountURL.path {
                return [
                  "VolumeUUID": capturedStubSystemUUID,
                  "APFSVolumeGroupID": capturedStubVGID,
                  "APFSContainerReference": "disk3",
                  "VolumeName": "Omarchy",
                  "MountPoint": disk.stubSystemMountURL.path,
                ]
              }
              if arg == capturedStubPrebootUUID {
                return [
                  "VolumeUUID": capturedStubPrebootUUID,
                  "APFSContainerReference": "disk3",
                ]
              }
              if arg == disk.espMountURL.path {
                return [
                  "DiskUUID": capturedEFIPartUUID,
                  "Content": "EFI",
                  "MountPoint": disk.espMountURL.path,
                ]
              }
              throw BootAndRecoveryStagingError.liveTargetVerificationFailed("unexpected \(arg)")
            },
            apfsList: { try disk.apfsListPlist() },
            expectedSigningRequirementProvider: { req },
            sourceBootstrapDeriver: { _ in
              derivedUsers.value.append("verifier:\(username)")
              return fakeBootstrap
            },
            expectedJournalOwner: geteuid()
          )
        },
        prepareHelperRecoveryTemplate: { _ in
          let staging = workDir.appendingPathComponent(
            "helper-staged-\(UUID().uuidString)", isDirectory: true)
          guard Darwin.mkdir(staging.path, 0o700) == 0 else { throw POSIXError(.EIO) }
          let entries = try Self.buildRecoveryBundleZIPEntries(
            supportedBootModes: helperTemplateSupportedBootModes
          )
          let appURL = staging.appendingPathComponent(
            InstallerProductIdentity.recoveryAppBundleName, isDirectory: true)
          let contentsURL = appURL.appendingPathComponent("Contents", isDirectory: true)
          let macOSURL = contentsURL.appendingPathComponent("MacOS", isDirectory: true)
          _ = Darwin.mkdir(appURL.path, 0o700)
          _ = Darwin.mkdir(contentsURL.path, 0o700)
          _ = Darwin.mkdir(macOSURL.path, 0o700)
          let infoURL = contentsURL.appendingPathComponent("Info.plist")
          let execURL = macOSURL.appendingPathComponent("OmarchyRecovery")
          let manifestURL = staging.appendingPathComponent("omarchy-recovery-app.json")
          try entries[0].data.write(to: infoURL)
          _ = Darwin.chmod(infoURL.path, 0o400)
          try entries[1].data.write(to: execURL)
          _ = Darwin.chmod(execURL.path, 0o700)
          try entries[2].data.write(to: manifestURL)
          _ = Darwin.chmod(manifestURL.path, 0o600)
          return PreparedNativeRecoveryTemplate(
            directory: staging, app: appURL, manifest: manifestURL,
            requirement: capturedRequirement)
        },
        startupDiskBlesser: blesser,
        ipswPinVerifier: ipswPinVerifierOverride
          ?? NativeStage1ExecutorDependencies.liveVerifyPinnedIPSW,
        expectedOwner: geteuid(),
        fullReadback: false,
        fsyncFile: fsyncFileOverride ?? { Darwin.fsync($0) },
        rollbackFsyncDirectory: rollbackFsyncDirOverride ?? { Darwin.fsync($0) }
      )

      let executor = NativeStage1InstallExecutor(fallbackExecutor: fallback, dependencies: deps)
      let auth = try MachineOwnerAuthorization(
        username: "maralc", password: Data(testPassword.utf8))
      return Scenario(
        workDir: workDir, package: package, request: request, identity: identity,
        authorization: auth, disk: disk, stubBuilder: stubBuilder, blesser: blesser,
        fallback: fallback, dependencies: deps, executor: executor, bootImageData: bootImage,
        rootImageData: rootImage, iconData: iconData, neoCalls: neoCalls,
        derivedBootstrapUsers: derivedUsers
      )
    }

    // MARK: - 1. Full Native Free Install End-to-End (Zero Python, Zero Fallback)

    func testFullNativeFreeInstallEndToEndProduces10RecordsAndRemovalCompatibility() async throws {
      let s = try buildScenario(candidateKind: "free")
      defer { try? FileManager.default.removeItem(at: s.workDir) }

      let oldMask = Darwin.umask(0o077)
      defer { _ = Darwin.umask(oldMask) }

      let transcript = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .install)

      XCTAssertEqual(s.fallback.callCount, 0)
      XCTAssertEqual(s.blesser.callCount, 1)
      XCTAssertEqual(s.blesser.mountController.bootableCalls.map(\.bootable), [true, false])

      let validated = try AppleInstallerTrustCore().validateEngineTranscript(transcript)
      XCTAssertEqual(validated.completion, .awaitingRecovery)
      XCTAssertEqual(validated.checkpoints.count, 3)

      let journal = try NativeStage1ExecutionJournal(
        workingDirectory: s.workDir, bindingDigest: s.package.bindingDigest)
      XCTAssertEqual(journal.records.count, 10)
      XCTAssertEqual(try journal.classifyResumeState(), .completedAwaitingRecovery)
      XCTAssertTrue(FileManager.default.fileExists(atPath: journal.performanceLogURL.path))
      XCTAssertTrue(FileManager.default.fileExists(atPath: journal.partitionsReceiptURL.path))

      // Verify asahi/installer.log and asahi/stub_info.json are recognized by OmarchyRemovalRecognition!
      let installerLogURL = s.disk.espMountURL.appendingPathComponent("asahi/installer.log")
      let stubInfoURL = s.disk.espMountURL.appendingPathComponent("asahi/stub_info.json")
      let created = try XCTUnwrap(
        RemovalEvidence.createdPartitions(log: try Data(contentsOf: installerLogURL)))
      XCTAssertEqual(created.count, 4)
      XCTAssertEqual(
        RemovalEvidence.volumeGroup(stubInfo: try Data(contentsOf: stubInfoURL)), stubVGID)

      // Verify finalized Stage 1 boot.bin embeds lowercase EFI UUID!
      let bootBin = try Data(
        contentsOf: s.disk.stubSystemMountURL.appendingPathComponent(
          "Finish Installation.app/Contents/Resources/boot.bin"))
      XCTAssertTrue(
        String(decoding: bootBin, as: UTF8.self).contains(efiPartUUID.lowercased()),
        "legacy m1n1 boot.bin must carry chosen.asahi,efi-system-partition=<lower-uuid>"
      )

      // Verify explicit owner bootstrap ran WITHOUT relying on OMARCHY_MACHINE_OWNER env var.
      XCTAssertTrue(s.derivedBootstrapUsers.value.contains("maralc"))
      XCTAssertTrue(s.derivedBootstrapUsers.value.contains("verifier:maralc"))

      // Verify public CoreServices mode (0755) and production-written boot.bin mode (0644)
      // survived under umask(0o077).
      var csStat = stat()
      XCTAssertEqual(
        lstat(
          s.disk.stubSystemMountURL.appendingPathComponent("System/Library/CoreServices").path,
          &csStat),
        0
      )
      XCTAssertEqual(csStat.st_mode & 0o777, 0o755)
      var bootStat = stat()
      XCTAssertEqual(
        lstat(
          s.disk.stubSystemMountURL.appendingPathComponent(
            "Finish Installation.app/Contents/Resources/boot.bin"
          ).path,
          &bootStat),
        0
      )
      XCTAssertEqual(bootStat.st_mode & 0o777, 0o644)

      // Verify independent `image_write`, `image_flush`, and `image_readback` timings
      // are recorded in `<journal>.performance.jsonl` (`omarchy_image.py:71, 89, 104`),
      // with `image_readback` carrying `"partition"` (not `"image"`).
      let perfText = try String(contentsOf: journal.performanceLogURL, encoding: .utf8)
      XCTAssertTrue(perfText.contains("\"phase\":\"image_write\""))
      XCTAssertTrue(perfText.contains("\"phase\":\"image_flush\""))
      XCTAssertTrue(perfText.contains("\"phase\":\"image_readback\""))
      XCTAssertTrue(perfText.contains("\"partition\":\"disk0s6\""))

      // Verify fresh-install `install.conf` handoff against the ESP!
      struct FreshInstallConfDisk: InstallConfESPDiskOperating {
        let espURL: URL
        let partition: InstallConfESPPartition
        func partitions(on storeIdentifier: String) throws -> [InstallConfESPPartition] {
          [partition]
        }
        func mount(_ identifier: String, at mountPoint: URL) throws -> Int32 {
          let fd = Darwin.open(espURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
          guard fd >= 0 else { throw InstallConfESPError.mountFailed }
          return fd
        }
        func unmount(_ identifier: String) throws {}
      }
      let freshEFI = try XCTUnwrap(s.disk.partitions.first { $0.identifier == "disk0s5" })
      let freshConf = try InstallConf(encrypt: true, lane: "edge")
      try InstallConfESPMountWriter(
        disks: FreshInstallConfDisk(
          espURL: s.disk.espMountURL,
          partition: InstallConfESPPartition(
            identifier: freshEFI.identifier,
            storeIdentifier: "disk0",
            type: freshEFI.contentType,
            name: freshEFI.volumeName,
            offsetBytes: freshEFI.offsetBytes,
            lengthBytes: freshEFI.sizeBytes
          )
        ),
        workingDirectory: s.workDir
      ).write(
        freshConf,
        storeIdentifier: "disk0",
        offsetBytes: s.request.offsetBytes,
        lengthBytes: s.request.lengthBytes
      )
      XCTAssertEqual(
        try Data(contentsOf: s.disk.espMountURL.appendingPathComponent("omarchy/install.conf")),
        freshConf.serializedData
      )
    }

    // MARK: - 2. Resize Happy Path + Clean 4→3 Rollback vs Non-Rollback Geometry Conflict

    func testNativeResizeInstallAndClean4To3RollbackVsGeometryConflict() async throws {
      // 1. Resize happy path.
      let happy = try buildScenario(candidateKind: "resize")
      defer { try? FileManager.default.removeItem(at: happy.workDir) }
      let transcript = try await happy.executor.execute(
        happy.package, authorization: happy.authorization, operation: .install)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(transcript).completion,
        .awaitingRecovery
      )

      // 2. Resize pre-mutation refusal AFTER Record 4 appended (prepareTarget call #2) ->
      //    clean 4->3 rollback with diskUnchanged == true!
      let rollbackS = try buildScenario(candidateKind: "resize")
      defer { try? FileManager.default.removeItem(at: rollbackS.workDir) }
      rollbackS.disk.failResizeOnCallNumber = 2
      rollbackS.disk.failResizeError = TargetPartitioningError.resizeWouldCrossLiveMinimum(
        requestedBytes: 250 * 1_073_741_824,
        minimumPreferredBytes: 280 * 1_073_741_824,
        minimumNoGuardBytes: 270 * 1_073_741_824
      )
      do {
        _ = try await rollbackS.executor.execute(
          rollbackS.package, authorization: rollbackS.authorization, operation: .install)
        XCTFail("expected resize refusal")
      } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
        XCTAssertEqual(report.notice.reason, .approvedSpaceChanged)
        XCTAssertTrue(report.notice.diskUnchanged, "clean 4->3 rollback must prove diskUnchanged")
      }
      XCTAssertGreaterThanOrEqual(rollbackS.disk.readResizeLimitsCalls, 2)
      let rbJournal = try NativeStage1ExecutionJournal(
        workingDirectory: rollbackS.workDir, bindingDigest: rollbackS.package.bindingDigest)
      XCTAssertEqual(rbJournal.records.count, 3)

      // 3. Geometry conflict AFTER Record 4 appended (prepareTarget call #2) ->
      //    MUST NOT roll back; stays 4 lines and diskUnchanged == false!
      let geoS = try buildScenario(candidateKind: "resize")
      defer { try? FileManager.default.removeItem(at: geoS.workDir) }
      geoS.disk.failResizeOnCallNumber = 2
      geoS.disk.failResizeError = TargetPartitioningError.geometryDriftBeforeMutation
      do {
        _ = try await geoS.executor.execute(
          geoS.package, authorization: geoS.authorization, operation: .install)
        XCTFail("expected geometry conflict")
      } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
        XCTAssertEqual(report.notice.reason, .diskLayoutChanged)
        XCTAssertFalse(report.notice.diskUnchanged)
      }
      let geoJournal = try NativeStage1ExecutionJournal(
        workingDirectory: geoS.workDir, bindingDigest: geoS.package.bindingDigest)
      XCTAssertEqual(geoJournal.records.count, 4)
    }

    // MARK: - 3. All 4 Stage 1 Strategies + Missing boardID Pre-Mutation Refusal

    func testAllFourStage1StrategiesAndMissingBoardIDRefusal() async throws {
      let rawAurora = makeBlankAuroraRawStage1()
      let machoStage1 = makeValidMachOStage1()

      // 1. commonAuroraRaw (M1 Pro with aurora_stage1 policy)
      let commonS = try buildScenario(
        extraESPEntries: [
          .init(path: Stage1BootObjectBuilder.commonStage1Member, data: rawAurora),
          .init(path: "esp/aurora/stage1-j700.bin", data: rawAurora),
        ],
        auroraStage1JSON: [
          "kind": "common-raw-v1",
          "qualified_machines": ["j314sap": ["13.5"]],
        ]
      )
      defer { try? FileManager.default.removeItem(at: commonS.workDir) }
      _ = try await commonS.executor.execute(
        commonS.package, authorization: commonS.authorization, operation: .install)
      // Verify #288 pruning: foreign stage1-j700.bin was removed from the fresh ESP!
      XCTAssertFalse(
        FileManager.default.fileExists(
          atPath: commonS.disk.espMountURL.appendingPathComponent("aurora/stage1-j700.bin").path)
      )

      // 2. boardAuroraRaw (j613ap)
      let boardS = try buildScenario(
        hostFirmware: HostFirmwareProfile(
          deviceClass: "j613ap", chipID: 0x8122, systemFirmwareVersion: "mBoot-18000.161.10",
          macOSVersion: "26.6.2", sfrRestoreVersion: "25.7.83.0.0,0", boardID: 0x20),
        extraESPEntries: [
          .init(path: "esp/aurora/stage1-j613.bin", data: rawAurora)
        ]
      )
      defer { try? FileManager.default.removeItem(at: boardS.workDir) }
      _ = try await boardS.executor.execute(
        boardS.package, authorization: boardS.authorization, operation: .install)

      // 3a. confinedMachO on J700 (triggers async prepareNeo25G83Radio + verifies non-empty
      //     Neo warning AND offline firmware warning both record `outcome: "completed"` with
      //     `"warning"` field in performance sidecar!)
      let neoWarningText =
        "Optional MacBook Neo 25G83 radio range extraction unavailable: simulated"
      let firmwareWarning = OfflineFirmwareWarning(
        code: "optional_touch_id_skipped",
        message: "Optional Touch ID firmware skipped: simulated"
      )
      let neoS = try buildScenario(
        hostFirmware: HostFirmwareProfile(
          deviceClass: "j700ap", chipID: 0x8140, systemFirmwareVersion: "mBoot-18000.161.10",
          macOSVersion: "26.6.2", sfrRestoreVersion: "25.7.83.0.0,0", boardID: 0x0A),
        extraESPEntries: [
          .init(path: Stage1BootObjectBuilder.machoStage1Member, data: machoStage1),
          .init(path: "esp/m1n1/boot-ctxr-j700.bin", data: Data("CONFINED_STAGE2".utf8)),
        ],
        requiredNeoPeripherals: ["radio"],
        offlineParserOverride: MockOfflineFirmwareParser(warnings: [firmwareWarning]),
        neoWarningsToEmit: [neoWarningText]
      )
      defer { try? FileManager.default.removeItem(at: neoS.workDir) }
      _ = try await neoS.executor.execute(
        neoS.package, authorization: neoS.authorization, operation: .install)
      XCTAssertEqual(neoS.neoCalls.value, 1)
      let neoJournal = try NativeStage1ExecutionJournal(
        workingDirectory: neoS.workDir, bindingDigest: neoS.package.bindingDigest)
      let neoPerfLines = String(
        decoding: try Data(contentsOf: neoJournal.performanceLogURL), as: UTF8.self
      ).split(separator: "\n")
      let neoPerfObjs: [[String: Any]] = try neoPerfLines.map { line in
        try XCTUnwrap(JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any])
      }
      let neoWarnRecord = try XCTUnwrap(
        neoPerfObjs.first { ($0["phase"] as? String) == "neo_radio_firmware" })
      XCTAssertEqual(neoWarnRecord["outcome"] as? String, "completed")
      XCTAssertEqual(neoWarnRecord["warning"] as? String, neoWarningText)
      let fwWarnRecord = try XCTUnwrap(
        neoPerfObjs.first { ($0["phase"] as? String) == "firmware_extract" })
      XCTAssertEqual(fwWarnRecord["outcome"] as? String, "completed")
      XCTAssertEqual(fwWarnRecord["warning_code"] as? String, firmwareWarning.code)
      XCTAssertEqual(fwWarnRecord["warning"] as? String, firmwareWarning.message)

      // 3b. confinedMachO on M4 Pro (j614sap, chip 0x6040 -> zero Neo radio calls!)
      let m4S = try buildScenario(
        hostFirmware: HostFirmwareProfile(
          deviceClass: "j614sap", chipID: 0x6040, systemFirmwareVersion: "mBoot-18000.161.10",
          macOSVersion: "26.6.2", sfrRestoreVersion: "25.7.83.0.0,0", boardID: 0x06),
        extraESPEntries: [
          .init(path: Stage1BootObjectBuilder.machoStage1Member, data: machoStage1),
          .init(path: "esp/m1n1/boot-ctxr.bin", data: Data("CONFINED_STAGE2_M4".utf8)),
        ]
      )
      defer { try? FileManager.default.removeItem(at: m4S.workDir) }
      _ = try await m4S.executor.execute(
        m4S.package, authorization: m4S.authorization, operation: .install)
      XCTAssertEqual(m4S.neoCalls.value, 0)

      // 4. Missing boardID fails pre-mutation with exact summary and diskUnchanged == true!
      let noBoardS = try buildScenario(
        hostFirmware: HostFirmwareProfile(
          deviceClass: "j314sap", chipID: 0x6000, systemFirmwareVersion: "mBoot-18000.161.10",
          macOSVersion: "26.6.2", sfrRestoreVersion: "25.7.83.0.0,0", boardID: nil)
      )
      defer { try? FileManager.default.removeItem(at: noBoardS.workDir) }
      do {
        _ = try await noBoardS.executor.execute(
          noBoardS.package, authorization: noBoardS.authorization, operation: .install)
        XCTFail("expected missing boardID refusal")
      } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
        XCTAssertEqual(report.notice.reason, .unclassified)
        XCTAssertTrue(report.notice.diskUnchanged)
        XCTAssertEqual(
          report.notice.summary, "host board-id is unavailable from IODeviceTree:/chosen")
      }
    }

    // MARK: - 4. Stage-Aware 32-Partition Ceiling (28/29 fresh)

    func testStageAware32PartitionCeilingFresh28Allowed29Rejected() async throws {
      // Base topology has 3 partitions (disk0s1, disk0s2, disk0s3).
      // +25 dummy = 28 partitions (28 + 4 = 32 -> ALLOWED fresh!).
      let ok28 = try buildScenario(extraDummyPartitionCount: 25)
      defer { try? FileManager.default.removeItem(at: ok28.workDir) }
      let transcript28 = try await ok28.executor.execute(
        ok28.package, authorization: ok28.authorization, operation: .install)
      // At this point disk has 32 partitions (28 + 4).
      XCTAssertEqual(ok28.disk.partitions.count, 32)

      // Record 8 resume with 32 partitions -> ALLOWED; with 33 partitions -> REJECTED!
      let j28 = try NativeStage1ExecutionJournal(
        workingDirectory: ok28.workDir, bindingDigest: ok28.package.bindingDigest)
      let lines28 = transcript28.dropLast().split(separator: 0x0A, omittingEmptySubsequences: false)
      func setPrefix(_ count: Int) throws {
        var out = Data()
        for idx in 0..<count {
          out.append(lines28[idx])
          out.append(0x0A)
        }
        try out.write(to: j28.journalURL)
        _ = Darwin.chmod(j28.journalURL.path, 0o600)
      }
      try setPrefix(8)
      _ = try await ok28.executor.execute(
        ok28.package, authorization: ok28.authorization, operation: .retryRecoveryAuthorization)

      try setPrefix(8)
      let extraP = StoragePartition(
        identifier: "disk0s99",
        uuid: "00000000-0000-4000-8000-000000000099",
        contentType: "Microsoft Basic Data",
        offsetBytes: ok28.disk.diskSizeBytes - 2_097_152,
        sizeBytes: 1_048_576
      )
      ok28.disk.partitions.append(extraP)
      XCTAssertEqual(ok28.disk.partitions.count, 33)
      do {
        _ = try await ok28.executor.execute(
          ok28.package, authorization: ok28.authorization, operation: .retryRecoveryAuthorization)
        XCTFail("expected 33-partition ceiling rejection on Record 8")
      } catch PinnedAsahiEngineExecutionError.recoveryAuthorizationFailed {
        // expected broad 8-record failure
      }

      // Record 5 resume: 29 partitions (stub exists -> 29 + 3 = 32) ALLOWED; 30 (30 + 3 = 33) REJECTED!
      ok28.disk.partitions.removeAll { ["disk0s5", "disk0s6", "disk0s7"].contains($0.identifier) }
      // 28 base + stub + extraP = 30 -> 30 + 3 = 33, exceeding 32-partition ceiling.
      XCTAssertEqual(ok28.disk.partitions.count, 30)
      try setPrefix(5)
      do {
        _ = try await ok28.executor.execute(
          ok28.package, authorization: ok28.authorization, operation: .install)
        XCTFail("expected 30+3=33 partition ceiling rejection on Record 5")
      } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
        XCTAssertTrue(report.notice.summary.contains("32"))
      }
      ok28.disk.partitions.removeAll { $0.identifier == "disk0s99" }
      XCTAssertEqual(ok28.disk.partitions.count, 29)  // 29 + 3 = 32 -> ALLOWED!
      try setPrefix(5)
      _ = try await ok28.executor.execute(
        ok28.package, authorization: ok28.authorization, operation: .install)

      // +26 dummy = 29 partitions (29 + 4 = 33 -> REJECTED fresh pre-mutation!).
      let fail29 = try buildScenario(extraDummyPartitionCount: 26)
      defer { try? FileManager.default.removeItem(at: fail29.workDir) }
      do {
        _ = try await fail29.executor.execute(
          fail29.package, authorization: fail29.authorization, operation: .install)
        XCTFail("expected 29+4=33 partition ceiling rejection")
      } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
        XCTAssertTrue(report.notice.diskUnchanged)
        XCTAssertTrue(report.notice.summary.contains("32"))
      }
    }

    // MARK: - 5. Committed Resume (Records 5, 7, 8, 9, 10), Scoped RW Remount & Extra Partition Rejection

    func testCommittedResumeAndRetryWithScopedRemountAndExtraPartitionRejection() async throws {
      // Run full install first, then test Record 10 replay vs retry rejection,
      // then truncate journal back to Records 9, 8, 7, and 5!
      let s = try buildScenario(candidateKind: "free")
      defer { try? FileManager.default.removeItem(at: s.workDir) }

      let fullTranscript = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .install)
      XCTAssertEqual(s.blesser.callCount, 1)

      // Record 10: .install replays locally mutation-free without calling bless again!
      let replayed = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .install)
      XCTAssertEqual(replayed, fullTranscript)
      XCTAssertEqual(s.blesser.callCount, 1)

      // Record 10: .retryRecoveryAuthorization MUST fail ("already complete").
      do {
        _ = try await s.executor.execute(
          s.package, authorization: s.authorization, operation: .retryRecoveryAuthorization)
        XCTFail("expected Record 10 retry rejection")
      } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
        XCTAssertFalse(report.notice.diskUnchanged)
      }

      let journal = try NativeStage1ExecutionJournal(
        workingDirectory: s.workDir, bindingDigest: s.package.bindingDigest)
      let allLines = fullTranscript.dropLast().split(
        separator: 0x0A, omittingEmptySubsequences: false)
      XCTAssertEqual(allLines.count, 10)
      func truncateJournal(to count: Int) throws {
        var prefix = Data()
        for idx in 0..<count {
          prefix.append(allLines[idx])
          prefix.append(0x0A)
        }
        try prefix.write(to: journal.journalURL)
        _ = Darwin.chmod(journal.journalURL.path, 0o600)
      }

      // Record 9: completes to Record 10 WITHOUT re-running bless!
      try truncateJournal(to: 9)
      _ = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .install)
      XCTAssertEqual(s.blesser.callCount, 1, "Record 9 must not re-run bless")

      // Record 8: .retryRecoveryAuthorization with System volume initially UNMOUNTED
      // must mount RW, keep mounted through bless, then unmount temporary mount in defer!
      try truncateJournal(to: 8)
      s.disk.systemCurrentlyMounted = false
      s.disk.systemCurrentlyWritable = false
      let beforeMounts = s.disk.mountReadWriteCalls
      let beforeUnmounts = s.disk.unmountSystemCalls
      _ = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .retryRecoveryAuthorization)
      XCTAssertEqual(s.blesser.callCount, 2)
      XCTAssertTrue(s.blesser.observedMountedWritableDuringBless)
      XCTAssertEqual(s.disk.mountReadWriteCalls, beforeMounts + 1)
      XCTAssertEqual(s.disk.unmountSystemCalls, beforeUnmounts + 1)

      // Record 8: extra physical partition inside approved extent MUST be rejected!
      try truncateJournal(to: 8)
      s.disk.partitions.append(
        StoragePartition(
          identifier: "disk0s8",
          uuid: "55555555-5555-4555-8555-555555555555",
          contentType: "Microsoft Basic Data",
          offsetBytes: s.request.offsetBytes + s.request.lengthBytes - 4_096,
          sizeBytes: 4_096
        )
      )
      do {
        _ = try await s.executor.execute(
          s.package, authorization: s.authorization, operation: .retryRecoveryAuthorization)
        XCTFail("expected extra partition rejection")
      } catch PinnedAsahiEngineExecutionError.recoveryAuthorizationFailed {
        // Broad 8-record retry classification preserves recovery retry eligibility!
      }
      // Remove rogue partition, restore valid state, test Record 7 resume!
      s.disk.partitions.removeAll { $0.identifier == "disk0s8" }
      try truncateJournal(to: 7)
      _ = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .install)
      XCTAssertEqual(s.blesser.callCount, 3)

      // Record 5 resume: removes OS partitions (leaving ONLY stub), skips fresh free-space admission,
      // and completes Stages 2 -> 3!
      try truncateJournal(to: 5)
      s.disk.partitions.removeAll { ["disk0s5", "disk0s6", "disk0s7"].contains($0.identifier) }
      _ = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .install)
      XCTAssertEqual(s.blesser.callCount, 4)
    }

    // MARK: - 6. Dual Recovery Templates (Helper Template Present vs Absent)

    func testDualRecoveryTemplatesHelperTemplateAcceptedAndMissingTemplateRejected() async throws {
      // Absent recovery_gui WITH helper recoveryTemplateURL -> succeeds!
      let withHelperTpl = try buildScenario(
        includeNativeRecoveryInPayload: false, supplyHelperRecoveryTemplate: true)
      defer { try? FileManager.default.removeItem(at: withHelperTpl.workDir) }
      _ = try await withHelperTpl.executor.execute(
        withHelperTpl.package, authorization: withHelperTpl.authorization, operation: .install)

      // Absent recovery_gui WITHOUT helper recoveryTemplateURL -> rejected pre-mutation!
      let noTpl = try buildScenario(
        includeNativeRecoveryInPayload: false, supplyHelperRecoveryTemplate: false)
      defer { try? FileManager.default.removeItem(at: noTpl.workDir) }
      do {
        _ = try await noTpl.executor.execute(
          noTpl.package, authorization: noTpl.authorization, operation: .install)
        XCTFail("expected missing recovery template refusal")
      } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
        XCTAssertTrue(report.notice.diskUnchanged)
      }

      // Live `/usr/bin/codesign` end-to-end test for channel images carrying an
      // ad-hoc-signed arm64 Recovery app (`esp/aurora/recovery/`): MUST SUCCEED
      // using the payload-bound CDHash derived from the authenticated ZIP, without
      // requiring the installer app's Developer ID / bundled-template identity!
      let validAdHocEntries = try Self.buildAdHocSignedRecoveryBundleZIPEntries()
      let adHocS = try buildScenario(
        includeNativeRecoveryInPayload: true,
        customPayloadRecoveryEntries: validAdHocEntries,
        useLiveCodesignForPayloadRecovery: true
      )
      defer { try? FileManager.default.removeItem(at: adHocS.workDir) }
      let adHocTranscript = try await adHocS.executor.execute(
        adHocS.package, authorization: adHocS.authorization, operation: .install)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(adHocTranscript).completion,
        .awaitingRecovery
      )

      // Tampered ad-hoc-signed payload Recovery app (valid manifest, broken code signature)
      // MUST fail closed pre-mutation with real `LiveCodesignBundleVerifier`!
      let tamperedEntries = try Self.buildAdHocSignedRecoveryBundleZIPEntries(
        tamperAfterSigning: true)
      let tamperedS = try buildScenario(
        includeNativeRecoveryInPayload: true,
        customPayloadRecoveryEntries: tamperedEntries,
        useLiveCodesignForPayloadRecovery: true
      )
      defer { try? FileManager.default.removeItem(at: tamperedS.workDir) }
      do {
        _ = try await tamperedS.executor.execute(
          tamperedS.package, authorization: tamperedS.authorization, operation: .install)
        XCTFail("expected tampered payload Recovery app signature rejection")
      } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
        XCTAssertTrue(report.notice.diskUnchanged)
        XCTAssertTrue(
          report.redactedStandardErrorTail.contains("signatureRejected"),
          "expected signatureRejected, got: \(report.redactedStandardErrorTail)"
        )
      }

      // Ad-hoc-signed payload Recovery app with wrong CFBundleIdentifier MUST fail closed!
      let wrongIDEntries = try Self.buildAdHocSignedRecoveryBundleZIPEntries(
        bundleIdentifier: "com.example.wrong.recovery")
      let wrongIDS = try buildScenario(
        includeNativeRecoveryInPayload: true,
        customPayloadRecoveryEntries: wrongIDEntries,
        useLiveCodesignForPayloadRecovery: true
      )
      defer { try? FileManager.default.removeItem(at: wrongIDS.workDir) }
      do {
        _ = try await wrongIDS.executor.execute(
          wrongIDS.package, authorization: wrongIDS.authorization, operation: .install)
        XCTFail("expected wrong CFBundleIdentifier payload Recovery app rejection")
      } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
        XCTAssertTrue(report.notice.diskUnchanged)
        XCTAssertTrue(
          report.redactedStandardErrorTail.contains("signatureRejected"),
          "expected signatureRejected, got: \(report.redactedStandardErrorTail)"
        )
      }
    }

    // MARK: - 7. Error Classification, Credential Rejection, Password Redaction & Broad 8-Record Retry

    func testErrorClassificationCredentialRejectionRedactionAndBroad8RecordRetry() async throws {
      // 1. OwnerIdentityError.credentialsRejected -> ClosedEngineHelperError.invalidMachineOwnerCredentials
      let credS = try buildScenario(authorizeOwnerOverride: { _ in
        throw OwnerIdentityError.credentialsRejected
      })
      defer { try? FileManager.default.removeItem(at: credS.workDir) }
      do {
        _ = try await credS.executor.execute(
          credS.package, authorization: credS.authorization, operation: .install)
        XCTFail("expected invalidMachineOwnerCredentials")
      } catch ClosedEngineHelperError.invalidMachineOwnerCredentials {
        // exact XPC error domain
      }

      // 2. Native error classification table
      let s = try buildScenario()
      defer { try? FileManager.default.removeItem(at: s.workDir) }
      let fwClass = s.executor.classifyFailure(
        FirmwareEligibilityError.systemFirmwareOlderThanMacOS("15.2"))
      XCTAssertEqual(fwClass.reason, .macOSUpdateRequired)
      XCTAssertEqual(
        fwClass.summary,
        "omarchy_firmware.FirmwareRequirementError: system firmware is older than macOS 15.2")

      let resizeMetricClass = s.executor.classifyFailure(
        AppleSiliconHostInspectionError.inconsistentResizeMetrics("bad"))
      XCTAssertEqual(resizeMetricClass.reason, .inconsistentMacOSResizeMetrics)

      let spaceClass = s.executor.classifyFailure(
        NativePlanningError.invalidPlanRequest("requested extent is too small"))
      XCTAssertEqual(spaceClass.reason, .approvedSpaceChanged)

      let layoutClass = s.executor.classifyFailure(
        NativePlanningError.invalidPlanRequest("candidate unavailable in inventory"))
      XCTAssertEqual(layoutClass.reason, .diskLayoutChanged)

      // 3. Password redaction in error tail/summary!
      let leakS = try buildScenario(authorizeOwnerOverride: { auth in
        throw NativeStage1LiveAdapterError.commandFailed(
          command: "test", detail: "leaked \(String(decoding: auth.password, as: UTF8.self)) here")
      })
      defer { try? FileManager.default.removeItem(at: leakS.workDir) }
      do {
        _ = try await leakS.executor.execute(
          leakS.package, authorization: leakS.authorization, operation: .install)
        XCTFail("expected error")
      } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
        XCTAssertFalse(report.redactedStandardErrorTail.contains(testPassword))
        XCTAssertFalse(report.notice.summary.contains(testPassword))
      }

      // 4. Broad 8-record .recoveryAuthorizationFailed on fresh Stage 3 bless failure!
      let blessFailS = try buildScenario()
      defer { try? FileManager.default.removeItem(at: blessFailS.workDir) }
      blessFailS.blesser.shouldFail = true
      do {
        _ = try await blessFailS.executor.execute(
          blessFailS.package, authorization: blessFailS.authorization, operation: .install)
        XCTFail("expected recoveryAuthorizationFailed")
      } catch PinnedAsahiEngineExecutionError.recoveryAuthorizationFailed {
        // exact broad retry classification
      }
    }

    // MARK: - 8. Operation Dispatch Matrix & Production Helper Composition

    private struct TestAcceptingCredentialValidator: MachineOwnerCredentialValidating {
      func validate(_ authorization: MachineOwnerAuthorization) throws {}
    }

    func testOperationDispatchMatrixAndProductionHelperComposition() async throws {
      // 1. Mock fallback dispatch matrix: replace & repair-installed-system delegate to fallback!
      let replaceS = try buildScenario(candidateKind: "replace")
      defer { try? FileManager.default.removeItem(at: replaceS.workDir) }
      let repOut = try await replaceS.executor.execute(
        replaceS.package, authorization: replaceS.authorization, operation: .install)
      XCTAssertEqual(replaceS.fallback.callCount, 1)
      XCTAssertEqual(repOut, Data("fallback-ok".utf8))

      let repairS = try buildScenario(candidateKind: "repair", operation: "repair-installed-system")
      defer { try? FileManager.default.removeItem(at: repairS.workDir) }
      _ = try await repairS.executor.execute(
        repairS.package, authorization: repairS.authorization, operation: .install)
      XCTAssertEqual(repairS.fallback.callCount, 1)

      // 2. Production factory wires NativeStage1InstallExecutor as top-level executor
      //    AND routes free/resize/retry natively vs replace/repair to real PinnedAsahiEngineExecutor!
      let prodDefault = ClosedEngineHelperServer.productionExecutor(environment: [:])
      let freeS = try buildScenario(
        candidateKind: "free",
        extraESPEntries: [
          .init(path: Stage1BootObjectBuilder.commonStage1Member, data: makeBlankAuroraRawStage1())
        ],
        auroraStage1JSON: [
          "kind": "common-raw-v1",
          "qualified_machines": ["j314sap": ["13.5"]],
        ]
      )
      defer { try? FileManager.default.removeItem(at: freeS.workDir) }
      let resizeS = try buildScenario(
        candidateKind: "resize",
        extraESPEntries: [
          .init(path: Stage1BootObjectBuilder.commonStage1Member, data: makeBlankAuroraRawStage1())
        ],
        auroraStage1JSON: [
          "kind": "common-raw-v1",
          "qualified_machines": ["j314sap": ["13.5"]],
        ]
      )
      defer { try? FileManager.default.removeItem(at: resizeS.workDir) }
      XCTAssertFalse(
        prodDefault.shouldDelegateToFallback(package: freeS.package, request: freeS.request))
      XCTAssertFalse(
        prodDefault.shouldDelegateToFallback(package: resizeS.package, request: resizeS.request))
      XCTAssertTrue(
        prodDefault.shouldDelegateToFallback(package: replaceS.package, request: replaceS.request))
      XCTAssertTrue(
        prodDefault.shouldDelegateToFallback(package: repairS.package, request: repairS.request))

      // 3. Packaged-helper ClosedEngineHelperServer composition:
      //    (a) Default `requireCatalogAuthentication` enforces fail-closed catalog authentication
      //        for `ClosedEngineHelperServer.productionExecutor()` (matching PinnedAsahiEngineExecutor).
      //    (b) End-to-end `ClosedEngineHelperServer.submit(packageDirectory:authorization:)` runs
      //        the real production executor factory with LIVE execution-time observers confirming
      //        ZERO fallback entries, ZERO transient `engine-execution-*` extractions, and
      //        ZERO Python subprocess launches!
      let submitS = try buildScenario(
        candidateKind: "free",
        extraESPEntries: [
          .init(path: Stage1BootObjectBuilder.commonStage1Member, data: makeBlankAuroraRawStage1())
        ],
        auroraStage1JSON: [
          "kind": "common-raw-v1",
          "qualified_machines": ["j314sap": ["13.5"]],
        ]
      )
      defer { try? FileManager.default.removeItem(at: submitS.workDir) }
      let submitSource = submitS.workDir.appendingPathComponent("handoff-source", isDirectory: true)
      let submitDest = submitS.workDir.appendingPathComponent("server-work", isDirectory: true)
      try FileManager.default.createDirectory(
        at: submitSource, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]
      )
      try FileManager.default.createDirectory(
        at: submitDest, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]
      )
      func writeReadOnly(_ data: Data, to url: URL) throws {
        try data.write(to: url, options: .withoutOverwriting)
        try FileManager.default.setAttributes([.posixPermissions: 0o400], ofItemAtPath: url.path)
      }
      let srcEngine = try Data(contentsOf: submitS.package.engineURL)
      let srcMeta = try Data(contentsOf: submitS.package.metadataURL)
      let srcPayload = try Data(contentsOf: submitS.package.payloadURL)
      let srcRestore = Data("fake-restore-image".utf8)
      try writeReadOnly(srcEngine, to: submitSource.appendingPathComponent("engine.tar.gz"))
      try writeReadOnly(srcMeta, to: submitSource.appendingPathComponent("installer-data.json"))
      try writeReadOnly(srcPayload, to: submitSource.appendingPathComponent("omarchy-test.zip"))
      try writeReadOnly(
        srcRestore, to: submitSource.appendingPathComponent(RestoreImageHelper.fileName))
      let stepsJSON = try String(
        decoding: JSONSerialization.data(withJSONObject: submitS.request.requiredHumanSteps),
        as: UTF8.self
      )
      let manifestJSON = """
        {"format":1,"binding_digest":"\(submitS.identity.bindingDigest)","request_file":"request.json","identity_file":"identity.json","engine":{"file_name":"engine.tar.gz","digest":"\(submitS.identity.engineDigest)","size_bytes":\(srcEngine.count)},"metadata":{"file_name":"installer-data.json","digest":"\(submitS.identity.metadataDigest)","size_bytes":\(srcMeta.count)},"payload":{"file_name":"omarchy-test.zip","digest":"\(submitS.identity.payloadDigest)","size_bytes":\(srcPayload.count)},"restore_image":{"file_name":"\(RestoreImageHelper.fileName)","digest":"\(SHA256Digest(hashing: srcRestore).rawValue)","size_bytes":\(srcRestore.count)}}
        """
      let requestJSON = """
        {"format":1,"operation":"install","plan_digest":"\(submitS.request.planDigest)","device_identifier":"\(submitS.request.deviceIdentifier)","store_identifier":"\(submitS.request.storeIdentifier)","layout_digest":"\(submitS.request.layoutDigest)","candidate_kind":"\(submitS.request.candidateKind)","source_identifier":"\(submitS.request.sourceIdentifier)","offset_bytes":\(submitS.request.offsetBytes),"length_bytes":\(submitS.request.lengthBytes),"engine_version":"\(submitS.request.engineVersion)","required_human_steps":\(stepsJSON)}
        """
      let identityJSON = """
        {"format":1,"binding_digest":"\(submitS.identity.bindingDigest)","trust_root_fingerprint":"\(submitS.identity.trustRootFingerprint)","catalog_sequence":\(submitS.identity.catalogSequence),"catalog_payload_digest":"\(submitS.identity.catalogPayloadDigest)","plan_digest":"\(submitS.identity.planDigest)","engine_digest":"\(submitS.identity.engineDigest)","metadata_digest":"\(submitS.identity.metadataDigest)","payload_digest":"\(submitS.identity.payloadDigest)"}
        """
      try writeReadOnly(
        Data(manifestJSON.utf8), to: submitSource.appendingPathComponent("manifest.json"))
      try writeReadOnly(
        Data(requestJSON.utf8), to: submitSource.appendingPathComponent("request.json"))
      try writeReadOnly(
        Data(identityJSON.utf8), to: submitSource.appendingPathComponent("identity.json"))

      func openDirHandle(_ url: URL) throws -> FileHandle {
        let fd = Darwin.open(url.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        XCTAssertGreaterThanOrEqual(fd, 0)
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
      }

      // 3a. Default production server requires catalog authentication.
      let defaultAuthServer = ClosedEngineHelperServer(
        workingDirectory: submitDest,
        executor: prodDefault,
        credentialValidator: TestAcceptingCredentialValidator()
      )
      do {
        let h = try openDirHandle(submitSource)
        defer { try? h.close() }
        _ = try await defaultAuthServer.submit(
          packageDirectory: h, authorization: submitS.authorization)
        XCTFail("expected default production ClosedEngineHelperServer to require catalog auth")
      } catch let err as HelperCatalogAuthError {
        XCTAssertEqual(err, .missingCatalogEnvelope)
      }

      // 3b. End-to-end ClosedEngineHelperServer.submit() with live production-factory observers!
      let fallbackEntries = Box(0)
      let archiveExtractions = Box(0)
      let pythonLaunches = Box(0)
      let prodSubmit = ClosedEngineHelperServer.makeProductionExecutor(
        environment: [:],
        dependencies: submitS.dependencies,
        fallbackEffectiveUserID: { 0 },
        fallbackRestoreImageRequirement: "always",
        fallbackVerifyRestoreImage: { _, _ in },
        onFallbackExecutionAttempt: { fallbackEntries.value += 1 },
        onFallbackArchiveExtractionAttempt: { _ in archiveExtractions.value += 1 },
        onFallbackPythonProcessLaunchAttempt: { _ in pythonLaunches.value += 1 }
      )
      let prodServer = ClosedEngineHelperServer(
        workingDirectory: submitDest,
        executor: prodSubmit,
        credentialValidator: TestAcceptingCredentialValidator(),
        requireCatalogAuthentication: false
      )
      XCTAssertFalse(prodServer.isRetiring)
      do {
        let h = try openDirHandle(submitSource)
        defer { try? h.close() }
        let serverTranscript = try await prodServer.submit(
          packageDirectory: h, authorization: submitS.authorization)
        XCTAssertEqual(
          try AppleInstallerTrustCore().validateEngineTranscript(serverTranscript).completion,
          .awaitingRecovery
        )
      }
      XCTAssertEqual(fallbackEntries.value, 0, "native helper submit must never enter fallback")
      XCTAssertEqual(
        archiveExtractions.value, 0, "native helper submit must never extract engine archive")
      XCTAssertEqual(
        pythonLaunches.value, 0, "native helper submit must never launch Python subprocesses")

      // 4. Direct production-composed execution on free `.install`, `.retryRecoveryAuthorization`,
      //    and resize `.install` with `engine.tar.gz` DELETED from disk AND live zero-count observers!
      let prodFree = ClosedEngineHelperServer.makeProductionExecutor(
        environment: [:],
        dependencies: freeS.dependencies,
        fallbackEffectiveUserID: { 0 },
        fallbackRestoreImageRequirement: "always",
        fallbackVerifyRestoreImage: { _, _ in },
        onFallbackExecutionAttempt: { fallbackEntries.value += 1 },
        onFallbackArchiveExtractionAttempt: { _ in archiveExtractions.value += 1 },
        onFallbackPythonProcessLaunchAttempt: { _ in pythonLaunches.value += 1 }
      )
      let prodResize = ClosedEngineHelperServer.makeProductionExecutor(
        environment: [:],
        dependencies: resizeS.dependencies,
        fallbackEffectiveUserID: { 0 },
        fallbackRestoreImageRequirement: "always",
        fallbackVerifyRestoreImage: { _, _ in },
        onFallbackExecutionAttempt: { fallbackEntries.value += 1 },
        onFallbackArchiveExtractionAttempt: { _ in archiveExtractions.value += 1 },
        onFallbackPythonProcessLaunchAttempt: { _ in pythonLaunches.value += 1 }
      )

      try FileManager.default.removeItem(at: freeS.package.engineURL)
      XCTAssertFalse(FileManager.default.fileExists(atPath: freeS.package.engineURL.path))
      let nativeOut = try await prodFree.execute(
        freeS.package, authorization: freeS.authorization, operation: .install)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(nativeOut).completion,
        .awaitingRecovery
      )

      let jFree = try NativeStage1ExecutionJournal(
        workingDirectory: freeS.workDir, bindingDigest: freeS.package.bindingDigest)
      let lines8 = nativeOut.dropLast().split(separator: 0x0A, omittingEmptySubsequences: false)
        .prefix(8)
      var prefix8 = Data()
      for line in lines8 {
        prefix8.append(line)
        prefix8.append(0x0A)
      }
      try prefix8.write(to: jFree.journalURL)
      _ = Darwin.chmod(jFree.journalURL.path, 0o600)
      let retryOut = try await prodFree.execute(
        freeS.package, authorization: freeS.authorization, operation: .retryRecoveryAuthorization)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(retryOut).completion,
        .awaitingRecovery
      )

      try FileManager.default.removeItem(at: resizeS.package.engineURL)
      XCTAssertFalse(FileManager.default.fileExists(atPath: resizeS.package.engineURL.path))
      let resizeOut = try await prodResize.execute(
        resizeS.package, authorization: resizeS.authorization, operation: .install)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(resizeOut).completion,
        .awaitingRecovery
      )
      XCTAssertEqual(fallbackEntries.value, 0)
      XCTAssertEqual(archiveExtractions.value, 0)
      XCTAssertEqual(pythonLaunches.value, 0)

      // 5. Precise `replace` fallback negative controls:
      //    (a) Unprivileged production factory returns exact `.privilegeRequired` from
      //        `PinnedAsahiEngineExecutor.execute`.
      let prodReplaceUnpriv = ClosedEngineHelperServer.productionExecutor(
        environment: [:], dependencies: replaceS.dependencies)
      do {
        _ = try await prodReplaceUnpriv.execute(
          replaceS.package, authorization: replaceS.authorization, operation: .install)
        XCTFail("expected exact .privilegeRequired from unprivileged PinnedAsahiEngineExecutor")
      } catch let err as PinnedAsahiEngineExecutionError {
        XCTAssertEqual(err, .privilegeRequired)
      }

      //    (b) Privileged controlled fallback with valid restoreImageURL and deleted `engine.tar.gz`
      //        reaches archive opening and returns exact `.unsafeArchive` (1 fallback entry,
      //        0 extractions, 0 Python launches).
      let replaceRestoreURL = replaceS.package.packageURL.appendingPathComponent(
        RestoreImageHelper.fileName)
      try Data("fake-restore".utf8).write(to: replaceRestoreURL)
      let replaceWithRestore = ImportedEngineHandoffPackage(
        packageURL: replaceS.package.packageURL,
        manifestURL: replaceS.package.manifestURL,
        requestURL: replaceS.package.requestURL,
        identityURL: replaceS.package.identityURL,
        engineURL: replaceS.package.engineURL,
        metadataURL: replaceS.package.metadataURL,
        payloadURL: replaceS.package.payloadURL,
        repairManifestURL: replaceS.package.repairManifestURL,
        restoreImageURL: replaceRestoreURL,
        recoveryTemplateURL: replaceS.package.recoveryTemplateURL,
        bindingDigest: replaceS.package.bindingDigest,
        planDigest: replaceS.package.planDigest,
        deviceIdentifier: replaceS.package.deviceIdentifier,
        storeIdentifier: replaceS.package.storeIdentifier,
        parsedRequest: replaceS.request,
        parsedIdentity: replaceS.identity
      )
      try FileManager.default.removeItem(at: replaceWithRestore.engineURL)
      let replaceFallbackEntries = Box(0)
      let replaceExtractions = Box(0)
      let replacePythons = Box(0)
      let prodReplacePriv = ClosedEngineHelperServer.makeProductionExecutor(
        environment: [:],
        dependencies: replaceS.dependencies,
        fallbackEffectiveUserID: { 0 },
        fallbackRestoreImageRequirement: "always",
        fallbackVerifyRestoreImage: { _, _ in },
        onFallbackExecutionAttempt: { replaceFallbackEntries.value += 1 },
        onFallbackArchiveExtractionAttempt: { _ in replaceExtractions.value += 1 },
        onFallbackPythonProcessLaunchAttempt: { _ in replacePythons.value += 1 }
      )
      do {
        _ = try await prodReplacePriv.execute(
          replaceWithRestore, authorization: replaceS.authorization, operation: .install)
        XCTFail("expected exact .unsafeArchive when replace fallback opens missing engine.tar.gz")
      } catch let err as PinnedAsahiEngineExecutionError {
        XCTAssertEqual(err, .unsafeArchive)
      }
      XCTAssertEqual(replaceFallbackEntries.value, 1)
      XCTAssertEqual(replaceExtractions.value, 0)
      XCTAssertEqual(replacePythons.value, 0)
    }

    // MARK: - 9. Real Interrupted Installation States Recognized by OmarchyRemovalRecognition

    private struct FailingOfflineFirmwareParser: OfflineFirmwareParsing {
      func parse(bundle: AcquiredFirmwareBundle, outputDirectory: URL) throws
        -> ParsedFirmwareArtifacts
      {
        throw NativeStage1LiveAdapterError.commandFailed(
          command: "offline-parser", detail: "simulated mid-install abort after receipt")
      }
    }

    func testRealInterruptedInstallationsRecognizedByRemovalInterruptedInstallParse() async throws {
      // 1. Abort mid-install right after APFS creation (before stub built — MockStubBuilder fails at Record 6).
      let abortAfterAPFS = try buildScenario(candidateKind: "free")
      defer { try? FileManager.default.removeItem(at: abortAfterAPFS.workDir) }
      abortAfterAPFS.stubBuilder.failWithError = NativeStage1LiveAdapterError.commandFailed(
        command: "stub-builder", detail: "simulated abort after apfs-target-prepared")
      do {
        _ = try await abortAfterAPFS.executor.execute(
          abortAfterAPFS.package, authorization: abortAfterAPFS.authorization, operation: .install)
        XCTFail("expected simulated stub-builder abort")
      } catch PinnedAsahiEngineExecutionError.engineFailed {
        // expected
      }
      let j1 = try NativeStage1ExecutionJournal(
        workingDirectory: abortAfterAPFS.workDir,
        bindingDigest: abortAfterAPFS.package.bindingDigest)
      XCTAssertEqual(j1.records.count, 6)
      let parsed1 = try XCTUnwrap(
        RemovalInterruptedInstall.parse(
          transcript: try j1.readTranscriptData(),
          target: try j1.readVerifiedEvidence(for: "apfs-target-prepared"),
          receipt: nil
        )
      )
      XCTAssertEqual(parsed1.stubUUID, stubPartUUID)
      XCTAssertNil(parsed1.partitions)

      // 2. Abort AFTER stub built, while creating EFI partition (call #2)!
      // 3. Abort AFTER stub built and EFI created, while creating Boot partition (call #3)!
      // 4. Abort AFTER stub built, EFI & Boot created, while creating Root partition (call #4)!
      for (callNumber, expectedPresentIDs, expectedAbsentIDs, label) in [
        (2, ["disk0s4"], ["disk0s5", "disk0s6", "disk0s7"], "after stub before EFI"),
        (3, ["disk0s4", "disk0s5"], ["disk0s6", "disk0s7"], "after EFI before Boot"),
        (4, ["disk0s4", "disk0s5", "disk0s6"], ["disk0s7"], "after Boot before Root"),
      ] {
        let abortMidOSParts = try buildScenario(candidateKind: "free")
        defer { try? FileManager.default.removeItem(at: abortMidOSParts.workDir) }
        abortMidOSParts.disk.failAddPartitionOnCallNumber = callNumber
        abortMidOSParts.disk.failAddPartitionError = NativeStage1LiveAdapterError.commandFailed(
          command: "diskutil addPartition", detail: "simulated abort \(label)")
        do {
          _ = try await abortMidOSParts.executor.execute(
            abortMidOSParts.package, authorization: abortMidOSParts.authorization,
            operation: .install
          )
          XCTFail("expected simulated mid-OS-partition abort (\(label))")
        } catch PinnedAsahiEngineExecutionError.engineFailed {
          // expected
        }
        let jMid = try NativeStage1ExecutionJournal(
          workingDirectory: abortMidOSParts.workDir,
          bindingDigest: abortMidOSParts.package.bindingDigest)
        XCTAssertEqual(jMid.records.count, 6, label)
        XCTAssertTrue(
          AppleStubBuilder.checkExistingStub(systemMount: abortMidOSParts.disk.stubSystemMountURL),
          "stub was already built before \(label)"
        )
        for presentID in expectedPresentIDs {
          XCTAssertTrue(
            abortMidOSParts.disk.partitions.contains { $0.identifier == presentID },
            "\(presentID) must exist for \(label)"
          )
        }
        for absentID in expectedAbsentIDs {
          XCTAssertFalse(
            abortMidOSParts.disk.partitions.contains { $0.identifier == absentID },
            "\(absentID) must NOT exist for \(label)"
          )
        }
        XCTAssertFalse(
          FileManager.default.fileExists(atPath: jMid.partitionsReceiptURL.path),
          "incomplete OS partition creation (\(label)) must NOT publish 4-partition receipt"
        )
        let parsedMid = try XCTUnwrap(
          RemovalInterruptedInstall.parse(
            transcript: try jMid.readTranscriptData(),
            target: try jMid.readVerifiedEvidence(for: "apfs-target-prepared"),
            receipt: nil
          ),
          label
        )
        XCTAssertEqual(parsedMid.stubUUID, stubPartUUID, label)
        XCTAssertNil(parsedMid.partitions, label)
      }

      // 3. Abort mid-install AFTER all 4 OS partitions & .partitions.receipt publication (BEFORE ESP publication).
      let abortAfterReceipt = try buildScenario(
        candidateKind: "free",
        offlineParserOverride: FailingOfflineFirmwareParser()
      )
      defer { try? FileManager.default.removeItem(at: abortAfterReceipt.workDir) }
      do {
        _ = try await abortAfterReceipt.executor.execute(
          abortAfterReceipt.package, authorization: abortAfterReceipt.authorization,
          operation: .install)
        XCTFail("expected simulated parser abort")
      } catch PinnedAsahiEngineExecutionError.engineFailed {
        // expected
      }
      let j2 = try NativeStage1ExecutionJournal(
        workingDirectory: abortAfterReceipt.workDir,
        bindingDigest: abortAfterReceipt.package.bindingDigest)
      XCTAssertEqual(j2.records.count, 6)
      let parsed2 = try XCTUnwrap(
        RemovalInterruptedInstall.parse(
          transcript: try j2.readTranscriptData(),
          target: try j2.readVerifiedEvidence(for: "apfs-target-prepared"),
          receipt: try Data(contentsOf: j2.partitionsReceiptURL)
        )
      )
      XCTAssertEqual(parsed2.partitions?.count, 4)
      XCTAssertEqual(
        parsed2.partitions?.map(\.uuid),
        [stubPartUUID, efiPartUUID, bootPartUUID, rootPartUUID]
      )

      // 4. Abort AFTER ESP publication (Stage 3 bless failure): asahi/installer.log + asahi/stub_info.json
      //    both prove the full 4-partition installation via RemovalEvidence!
      let abortInStage3 = try buildScenario(candidateKind: "free")
      defer { try? FileManager.default.removeItem(at: abortInStage3.workDir) }
      abortInStage3.blesser.shouldFail = true
      do {
        _ = try await abortInStage3.executor.execute(
          abortInStage3.package, authorization: abortInStage3.authorization, operation: .install)
        XCTFail("expected Stage 3 bless failure")
      } catch PinnedAsahiEngineExecutionError.recoveryAuthorizationFailed {
        // expected
      }
      let logData = try Data(
        contentsOf: abortInStage3.disk.espMountURL.appendingPathComponent("asahi/installer.log"))
      let stubInfoData = try Data(
        contentsOf: abortInStage3.disk.espMountURL.appendingPathComponent("asahi/stub_info.json"))
      XCTAssertEqual(
        RemovalEvidence.createdPartitions(log: logData),
        [
          RemovalCreatedPartition(uuid: stubPartUUID, type: "Apple_APFS"),
          RemovalCreatedPartition(uuid: efiPartUUID, type: "EFI"),
          RemovalCreatedPartition(uuid: bootPartUUID, type: "Linux Filesystem"),
          RemovalCreatedPartition(uuid: rootPartUUID, type: "Linux Filesystem"),
        ]
      )
      XCTAssertEqual(RemovalEvidence.volumeGroup(stubInfo: stubInfoData), stubVGID)
    }

    // MARK: - 10. Codex B1-B7 Regression Coverage (Preboot Plist, Pre-Mach-O J700 Stage 2, RO Mounts, Unflushed Rollback, Fsync, Python-Created Journal, install.conf)

    func testLivePrebootAdminParserReadsTopLevelKeysAndEnablesCleanRollback() throws {
      // Realistic macOS Preboot AdminUserRecoveryInfo.plist: account short names
      // are TOP-LEVEL dictionary keys, with NO nested `ShortName` key!
      let plist: [String: Any] = [
        "maralc": [
          "GeneratedUID": "12345678-1234-4123-8123-1234567890AB",
          "RealName": "Marcelo Alcantara",
        ],
        "otheradmin": [
          "GeneratedUID": "ABCDEF12-1234-4123-8123-1234567890AB",
          "RealName": "Other Admin",
        ],
      ]
      let plistData = try PropertyListSerialization.data(
        fromPropertyList: plist, format: .xml, options: 0)
      let parsed = NativeStage1ExecutorDependencies.parsePrebootAdminUsernames(plistData: plistData)
      XCTAssertEqual(parsed, ["maralc", "otheradmin"])

      let ctx = PrebootMutationContext(
        hasPrimaryOS: true, bootMode: "macOS", authenticatedOwner: "maralc",
        prebootAdminUsers: parsed
      )
      XCTAssertFalse(
        ctx.mayMutatePreboot, "known top-level Preboot owner must allow clean rollback")
    }

    func testPreMachOJ700EmptyBoardSpecificStage2RejectedInStage0BeforeMutation() async throws {
      let rawAurora = makeBlankAuroraRawStage1()
      let s = try buildScenario(
        hostFirmware: HostFirmwareProfile(
          deviceClass: "j700ap", chipID: 0x8140, systemFirmwareVersion: "mBoot-18000.161.10",
          macOSVersion: "26.6.2", sfrRestoreVersion: "25.7.83.0.0,0", boardID: 0x0A),
        extraESPEntries: [
          .init(path: "esp/aurora/stage1-j700.bin", data: rawAurora),
          .init(path: "esp/m1n1/boot-j700.bin", data: Data()),  // EMPTY selected Stage 2!
        ]
      )
      defer { try? FileManager.default.removeItem(at: s.workDir) }
      let partsBefore = s.disk.partitions
      do {
        _ = try await s.executor.execute(
          s.package, authorization: s.authorization, operation: .install)
        XCTFail("expected empty board-specific Stage 2 rejection in Stage 0")
      } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
        XCTAssertTrue(
          report.notice.diskUnchanged, "Stage 0 rejection must occur before disk mutation")
      }
      XCTAssertEqual(s.disk.partitions, partsBefore)
    }

    func testRecord8ResumeMountOwnershipAcrossUnmountedReadOnlyAndWritableOnSuccessAndFailure()
      async throws
    {
      let s = try buildScenario(candidateKind: "free")
      defer { try? FileManager.default.removeItem(at: s.workDir) }
      let fullTranscript = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .install)
      let journal = try NativeStage1ExecutionJournal(
        workingDirectory: s.workDir, bindingDigest: s.package.bindingDigest)
      let allLines = fullTranscript.dropLast().split(
        separator: 0x0A, omittingEmptySubsequences: false)
      func resetToRecord8() throws {
        var prefix = Data()
        for idx in 0..<8 {
          prefix.append(allLines[idx])
          prefix.append(0x0A)
        }
        try prefix.write(to: journal.journalURL)
        _ = Darwin.chmod(journal.journalURL.path, 0o600)
      }

      // Case A: Initially READ-ONLY -> remounted RW during bless, restored READ-ONLY on BOTH success and failure!
      for failBless in [false, true] {
        try resetToRecord8()
        s.disk.systemCurrentlyMounted = true
        s.disk.systemCurrentlyWritable = false
        s.blesser.shouldFail = failBless
        let roBefore = s.disk.mountReadOnlySystemCalls
        if failBless {
          do {
            _ = try await s.executor.execute(
              s.package, authorization: s.authorization, operation: .retryRecoveryAuthorization)
            XCTFail("expected bless failure")
          } catch PinnedAsahiEngineExecutionError.recoveryAuthorizationFailed {}
        } else {
          _ = try await s.executor.execute(
            s.package, authorization: s.authorization, operation: .retryRecoveryAuthorization)
        }
        XCTAssertTrue(s.blesser.observedMountedWritableDuringBless)
        XCTAssertEqual(s.disk.mountReadOnlySystemCalls, roBefore + 1)
        XCTAssertTrue(s.disk.systemCurrentlyMounted)
        XCTAssertFalse(s.disk.systemCurrentlyWritable, "must restore read-only state")
      }

      // Case B: Initially ALREADY WRITABLE -> left mounted writable on BOTH success and failure!
      for failBless in [false, true] {
        try resetToRecord8()
        s.disk.systemCurrentlyMounted = true
        s.disk.systemCurrentlyWritable = true
        s.blesser.shouldFail = failBless
        let unmountsBefore = s.disk.unmountSystemCalls
        if failBless {
          do {
            _ = try await s.executor.execute(
              s.package, authorization: s.authorization, operation: .retryRecoveryAuthorization)
            XCTFail("expected bless failure")
          } catch PinnedAsahiEngineExecutionError.recoveryAuthorizationFailed {}
        } else {
          _ = try await s.executor.execute(
            s.package, authorization: s.authorization, operation: .retryRecoveryAuthorization)
        }
        XCTAssertEqual(s.disk.unmountSystemCalls, unmountsBefore)
        XCTAssertTrue(s.disk.systemCurrentlyMounted && s.disk.systemCurrentlyWritable)
      }

      // Case C: Initially UNMOUNTED on failing Stage 3 -> unmounted cleanly in defer!
      try resetToRecord8()
      s.disk.systemCurrentlyMounted = false
      s.disk.systemCurrentlyWritable = false
      s.blesser.shouldFail = true
      let unmountsBefore = s.disk.unmountSystemCalls
      do {
        _ = try await s.executor.execute(
          s.package, authorization: s.authorization, operation: .retryRecoveryAuthorization)
        XCTFail("expected bless failure")
      } catch PinnedAsahiEngineExecutionError.recoveryAuthorizationFailed {}
      XCTAssertEqual(s.disk.unmountSystemCalls, unmountsBefore + 1)
      XCTAssertFalse(s.disk.systemCurrentlyMounted)

      // Case D: Mount cleanup/restoration failures MUST propagate as retryable
      // `.recoveryAuthorizationFailed`, leave the journal at 8 records (NOT 9!),
      // preserve the original mount-restoration obligation across retry, and
      // restore the exact original mount state on the subsequent retry!
      // D1: Busy unmount failure on originally READ-ONLY System volume -> stays writable
      //     until retry, then retry restores READ-ONLY state and clears sidecar!
      try resetToRecord8()
      s.disk.systemCurrentlyMounted = true
      s.disk.systemCurrentlyWritable = false
      s.blesser.shouldFail = false
      s.disk.failSystemUnmount = true
      do {
        _ = try await s.executor.execute(
          s.package, authorization: s.authorization, operation: .retryRecoveryAuthorization)
        XCTFail("expected busy unmount restoration failure to propagate")
      } catch PinnedAsahiEngineExecutionError.recoveryAuthorizationFailed {
        // expected retryable failure
      }
      let jAfterD1 = try NativeStage1ExecutionJournal(
        workingDirectory: s.workDir, bindingDigest: s.package.bindingDigest)
      XCTAssertEqual(
        jAfterD1.records.count, 8,
        "busy unmount failure must NOT advance journal to checkpoint 9"
      )
      XCTAssertTrue(
        s.disk.systemCurrentlyMounted && s.disk.systemCurrentlyWritable,
        "volume remained writable after failed busy unmount"
      )
      XCTAssertTrue(
        FileManager.default.fileExists(atPath: jAfterD1.systemMountRestoreURL.path),
        "pending mount restoration obligation must be durably persisted across retry"
      )
      s.disk.failSystemUnmount = false
      // Recovery retry MUST succeed cleanly AND restore the original READ-ONLY state!
      let retryAfterD1 = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .retryRecoveryAuthorization)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(retryAfterD1).completion,
        .awaitingRecovery
      )
      XCTAssertTrue(s.disk.systemCurrentlyMounted)
      XCTAssertFalse(
        s.disk.systemCurrentlyWritable,
        "D1 retry must restore the original read-only mount state preserved across retry"
      )
      XCTAssertFalse(
        FileManager.default.fileExists(atPath: jAfterD1.systemMountRestoreURL.path),
        "pending mount restoration sidecar must be cleared after verified restoration"
      )

      // D2: Read-only remount failure on originally READ-ONLY System volume leaves volume
      //     unmounted -> retry preserves READ-ONLY obligation and restores READ-ONLY state!
      try resetToRecord8()
      s.disk.systemCurrentlyMounted = true
      s.disk.systemCurrentlyWritable = false
      s.blesser.shouldFail = false
      s.disk.failSystemMountReadOnly = true
      do {
        _ = try await s.executor.execute(
          s.package, authorization: s.authorization, operation: .retryRecoveryAuthorization)
        XCTFail("expected read-only remount restoration failure to propagate")
      } catch PinnedAsahiEngineExecutionError.recoveryAuthorizationFailed {
        // expected retryable failure
      }
      let jAfterD2 = try NativeStage1ExecutionJournal(
        workingDirectory: s.workDir, bindingDigest: s.package.bindingDigest)
      XCTAssertEqual(jAfterD2.records.count, 8)
      XCTAssertFalse(
        s.disk.systemCurrentlyMounted, "unmount succeeded before read-only remount failed")
      XCTAssertTrue(FileManager.default.fileExists(atPath: jAfterD2.systemMountRestoreURL.path))
      s.disk.failSystemMountReadOnly = false
      let retryAfterD2 = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .retryRecoveryAuthorization)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(retryAfterD2).completion,
        .awaitingRecovery
      )
      XCTAssertTrue(s.disk.systemCurrentlyMounted)
      XCTAssertFalse(
        s.disk.systemCurrentlyWritable,
        "D2 retry must restore original read-only state even though volume was unmounted at retry entry"
      )
      XCTAssertFalse(FileManager.default.fileExists(atPath: jAfterD2.systemMountRestoreURL.path))

      // D3: Unmount returns 0 without clearing MountPoint on originally UNMOUNTED System volume
      //     -> retry preserves UNMOUNTED obligation and unmounts cleanly!
      try resetToRecord8()
      s.disk.systemCurrentlyMounted = false
      s.disk.systemCurrentlyWritable = false
      s.blesser.shouldFail = false
      s.disk.leaveSystemMountedAfterUnmount = true
      do {
        _ = try await s.executor.execute(
          s.package, authorization: s.authorization, operation: .retryRecoveryAuthorization)
        XCTFail("expected post-unmount state drift to fail restoration verification")
      } catch PinnedAsahiEngineExecutionError.recoveryAuthorizationFailed {
        // expected retryable failure
      }
      let jAfterD3 = try NativeStage1ExecutionJournal(
        workingDirectory: s.workDir, bindingDigest: s.package.bindingDigest)
      XCTAssertEqual(jAfterD3.records.count, 8)
      XCTAssertTrue(FileManager.default.fileExists(atPath: jAfterD3.systemMountRestoreURL.path))
      s.disk.leaveSystemMountedAfterUnmount = false
      let retryAfterD3 = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .retryRecoveryAuthorization)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(retryAfterD3).completion,
        .awaitingRecovery
      )
      XCTAssertFalse(
        s.disk.systemCurrentlyMounted,
        "D3 retry must restore original unmounted state preserved across retry"
      )
      XCTAssertFalse(FileManager.default.fileExists(atPath: jAfterD3.systemMountRestoreURL.path))
    }

    func testInterruptedSidecarAndEvidenceTempFilesDoNotBlockReconcilerOrResume() async throws {
      let s = try buildScenario(candidateKind: "free")
      defer { try? FileManager.default.removeItem(at: s.workDir) }
      let fullTranscript = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .install)
      let journal = try NativeStage1ExecutionJournal(
        workingDirectory: s.workDir, bindingDigest: s.package.bindingDigest)
      let allLines = fullTranscript.dropLast().split(
        separator: 0x0A, omittingEmptySubsequences: false)
      func resetToRecordCount(_ count: Int) throws {
        var prefix = Data()
        for idx in 0..<count {
          prefix.append(allLines[idx])
          prefix.append(0x0A)
        }
        try prefix.write(to: journal.journalURL)
        _ = Darwin.chmod(journal.journalURL.path, 0o600)
        try? FileManager.default.removeItem(at: journal.systemMountRestoreURL)
        try? FileManager.default.removeItem(
          at: PendingSystemMountRestorationStore.temporaryURL(for: journal.systemMountRestoreURL))
        let handoffEvidence = journal.evidenceURL(for: "recovery-handoff-prepared")
        try? FileManager.default.removeItem(at: handoffEvidence)
        try? FileManager.default.removeItem(
          at: URL(fileURLWithPath: "\(handoffEvidence.path).new", isDirectory: false))
      }

      let journalsDir = s.workDir.appendingPathComponent("execution-journals", isDirectory: true)
      let sidecarTmpURL = PendingSystemMountRestorationStore.temporaryURL(
        for: journal.systemMountRestoreURL)
      XCTAssertTrue(
        sidecarTmpURL.lastPathComponent.hasPrefix("\(journal.journalURL.lastPathComponent)."),
        "sidecar temp file must use canonical <journal>.<suffix> companion prefix"
      )

      let unusedDisks = MacRemovalDiskOperator(commands: { args in
        throw NSError(
          domain: "NativeStage1InstallExecutorTests", code: 99,
          userInfo: [NSLocalizedDescriptionKey: "unexpected diskutil invocation: \(args)"])
      })

      // 1. Interrupted sidecar write at record 7 (initially READ-ONLY System volume):
      //    `.install` passes `UncommittedAPFSJournalReconciler`, durably commits
      //    the mount-restoration sidecar BEFORE mutating the System mount,
      //    completes Stage 3, restores READ-ONLY state, and leaves zero `.new` temp files.
      try resetToRecordCount(7)
      try Data("{\"disposition\":".utf8).write(to: sidecarTmpURL)
      _ = Darwin.chmod(sidecarTmpURL.path, 0o600)
      s.disk.systemCurrentlyMounted = true
      s.disk.systemCurrentlyWritable = false
      s.blesser.shouldFail = false
      var sidecarCommittedBeforeMount = false
      var staleTempRemovedBeforeMount = false
      s.disk.onBeforeMountSystemReadWrite = {
        sidecarCommittedBeforeMount = FileManager.default.fileExists(
          atPath: journal.systemMountRestoreURL.path)
        staleTempRemovedBeforeMount = !FileManager.default.fileExists(atPath: sidecarTmpURL.path)
      }
      defer { s.disk.onBeforeMountSystemReadWrite = nil }

      let reconcileRec7RO = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
        package: s.package,
        workingDirectory: s.workDir,
        disks: unusedDisks,
        expectedOwner: geteuid()
      )
      XCTAssertEqual(reconcileRec7RO, .notApplicable)

      let resumedRec7RO = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .install)
      s.disk.onBeforeMountSystemReadWrite = nil
      XCTAssertTrue(
        sidecarCommittedBeforeMount,
        "mount-restoration sidecar must be durably committed BEFORE mountVolumeReadWrite mutates the mount"
      )
      XCTAssertTrue(
        staleTempRemovedBeforeMount,
        "stale .new sidecar temp file must be replaced BEFORE mountVolumeReadWrite mutates the mount"
      )
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(resumedRec7RO).completion,
        .awaitingRecovery
      )
      XCTAssertTrue(s.disk.systemCurrentlyMounted)
      XCTAssertFalse(s.disk.systemCurrentlyWritable)
      XCTAssertFalse(FileManager.default.fileExists(atPath: journal.systemMountRestoreURL.path))
      XCTAssertFalse(FileManager.default.fileExists(atPath: sidecarTmpURL.path))

      // 1b. If `mountVolumeReadWrite` fails without elevating the mount, the
      //     write-ahead sidecar is cleaned up when the volume remains in its
      //     original unmounted/read-only state.
      try resetToRecordCount(7)
      s.disk.systemCurrentlyMounted = false
      s.disk.systemCurrentlyWritable = false
      s.disk.failSystemMountReadWrite = true
      do {
        _ = try await s.executor.execute(
          s.package, authorization: s.authorization, operation: .install)
        XCTFail("expected mountVolumeReadWrite failure")
      } catch PinnedAsahiEngineExecutionError.engineFailed(let report) {
        XCTAssertTrue(
          report.redactedStandardErrorTail.contains("injected read-write mount failure"))
      }
      s.disk.failSystemMountReadWrite = false
      XCTAssertFalse(
        FileManager.default.fileExists(atPath: journal.systemMountRestoreURL.path),
        "write-ahead sidecar must be cleared when mount fails without altering original state"
      )

      // 1c. If `mountVolumeReadWrite` fails AFTER partially mutating a read-only
      //     mount (e.g., unmounted before remount failed), the sidecar MUST be
      //     preserved so retry restores the original read-only state!
      try resetToRecordCount(7)
      s.disk.systemCurrentlyMounted = true
      s.disk.systemCurrentlyWritable = false
      s.disk.failSystemMountReadWriteAfterMutatingToUnmounted = true
      do {
        _ = try await s.executor.execute(
          s.package, authorization: s.authorization, operation: .install)
        XCTFail("expected partial-mutation mount failure")
      } catch PinnedAsahiEngineExecutionError.engineFailed(let report) {
        XCTAssertTrue(
          report.redactedStandardErrorTail.contains("injected partial-mutation mount failure"))
      }
      s.disk.failSystemMountReadWriteAfterMutatingToUnmounted = false
      XCTAssertFalse(s.disk.systemCurrentlyMounted)
      XCTAssertTrue(
        FileManager.default.fileExists(atPath: journal.systemMountRestoreURL.path),
        "partial-mutation mount failure must preserve restoration sidecar across retry"
      )
      _ = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .install)
      XCTAssertTrue(s.disk.systemCurrentlyMounted)
      XCTAssertFalse(
        s.disk.systemCurrentlyWritable,
        "retry after partial-mutation mount failure must restore original read-only mount"
      )
      XCTAssertFalse(FileManager.default.fileExists(atPath: journal.systemMountRestoreURL.path))

      // 1d. If `mountVolumeReadWrite` fails on a read-only volume and post-failure
      //     `diskInfoPlist` omits writability keys (inconclusive), the sidecar MUST
      //     be preserved rather than treating nil writability as read-only.
      try resetToRecordCount(7)
      s.disk.systemCurrentlyMounted = true
      s.disk.systemCurrentlyWritable = false
      s.disk.failSystemMountReadWrite = true
      s.disk.onBeforeMountSystemReadWrite = {
        s.disk.omitSystemWritableKeyInDiskInfo = true
      }
      do {
        _ = try await s.executor.execute(
          s.package, authorization: s.authorization, operation: .install)
        XCTFail("expected mount failure with inconclusive post-failure writability")
      } catch PinnedAsahiEngineExecutionError.engineFailed {}
      s.disk.onBeforeMountSystemReadWrite = nil
      s.disk.failSystemMountReadWrite = false
      s.disk.omitSystemWritableKeyInDiskInfo = false
      XCTAssertTrue(
        FileManager.default.fileExists(atPath: journal.systemMountRestoreURL.path),
        "inconclusive post-failure writability must preserve restoration sidecar"
      )

      // 1e. Reverse transition: initially unmounted at `systemInfo`, then another
      //     owner mounts the volume RW before `mountVolumeReadWrite` runs. The
      //     speculative sidecar MUST be cleared and the external RW mount MUST
      //     remain mounted writable (never unmounted by cleanup)!
      try resetToRecordCount(7)
      s.disk.systemCurrentlyMounted = false
      s.disk.systemCurrentlyWritable = false
      let unmountsBeforeReverse = s.disk.unmountSystemCalls
      s.disk.onBeforeMountSystemReadWrite = {
        // Simulate another process mounting the System volume RW right before acquisition.
        s.disk.systemCurrentlyMounted = true
        s.disk.systemCurrentlyWritable = true
      }
      let resumedReverse = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .install)
      s.disk.onBeforeMountSystemReadWrite = nil
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(resumedReverse).completion,
        .awaitingRecovery
      )
      XCTAssertEqual(
        s.disk.unmountSystemCalls, unmountsBeforeReverse,
        "must never unmount a volume independently mounted writable before acquisition"
      )
      XCTAssertTrue(s.disk.systemCurrentlyMounted && s.disk.systemCurrentlyWritable)
      XCTAssertFalse(FileManager.default.fileExists(atPath: journal.systemMountRestoreURL.path))

      // 1f. Replacement save failure after unmounted -> read-only transition:
      //     speculative `.newlyMountedWritable` sidecar is written, another owner
      //     mounts the volume read-only before acquisition, replacement save fails
      //     on fsync before rename, rollback restores read-only AND clears the
      //     obsolete speculative sidecar so retry preserves read-only state!
      final class LockedInt: @unchecked Sendable {
        private let lock = NSLock()
        private var value = 0
        func incrementAndGet() -> Int {
          lock.lock()
          defer { lock.unlock() }
          value += 1
          return value
        }
        func reset() {
          lock.lock()
          defer { lock.unlock() }
          value = 0
        }
      }
      let sidecarTempFsyncCount = LockedInt()
      let s1f = try buildScenario(
        candidateKind: "free",
        fsyncFileOverride: { fd in
          var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
          if fcntl(fd, F_GETPATH, &pathBuf) == 0 {
            let p = String(
              decoding: pathBuf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) },
              as: UTF8.self
            )
            if p.hasSuffix(".system-mount-restore.json.new") {
              if sidecarTempFsyncCount.incrementAndGet() == 2 {
                errno = EIO
                return -1
              }
            }
          }
          return Darwin.fsync(fd)
        }
      )
      defer { try? FileManager.default.removeItem(at: s1f.workDir) }
      let full1f = try await s1f.executor.execute(
        s1f.package, authorization: s1f.authorization, operation: .install)
      let journal1f = try NativeStage1ExecutionJournal(
        workingDirectory: s1f.workDir, bindingDigest: s1f.package.bindingDigest)
      let lines1f = full1f.dropLast().split(separator: 0x0A, omittingEmptySubsequences: false)
      var prefix7 = Data()
      for idx in 0..<7 {
        prefix7.append(lines1f[idx])
        prefix7.append(0x0A)
      }
      try prefix7.write(to: journal1f.journalURL)
      _ = Darwin.chmod(journal1f.journalURL.path, 0o600)
      try? FileManager.default.removeItem(at: journal1f.systemMountRestoreURL)
      sidecarTempFsyncCount.reset()
      s1f.disk.systemCurrentlyMounted = false
      s1f.disk.systemCurrentlyWritable = false
      s1f.disk.onBeforeMountSystemReadWrite = {
        // Simulate another owner mounting the System volume read-only right before acquisition.
        s1f.disk.systemCurrentlyMounted = true
        s1f.disk.systemCurrentlyWritable = false
      }
      do {
        _ = try await s1f.executor.execute(
          s1f.package, authorization: s1f.authorization, operation: .install)
        XCTFail("expected replacement sidecar save failure on fsync")
      } catch PinnedAsahiEngineExecutionError.engineFailed {}
      s1f.disk.onBeforeMountSystemReadWrite = nil
      XCTAssertTrue(
        s1f.disk.systemCurrentlyMounted && !s1f.disk.systemCurrentlyWritable,
        "rollback after failed replacement save must restore read-only state"
      )
      XCTAssertFalse(
        FileManager.default.fileExists(atPath: journal1f.systemMountRestoreURL.path),
        "verified rollback must clear obsolete speculative sidecar"
      )
      let retry1f = try await s1f.executor.execute(
        s1f.package, authorization: s1f.authorization, operation: .install)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(retry1f).completion,
        .awaitingRecovery
      )
      XCTAssertTrue(
        s1f.disk.systemCurrentlyMounted && !s1f.disk.systemCurrentlyWritable,
        "retry after cleared obsolete sidecar must preserve read-only mount rather than unmounting"
      )
      XCTAssertFalse(FileManager.default.fileExists(atPath: journal1f.systemMountRestoreURL.path))

      // 2. Interrupted sidecar write at record 7 (already-writable System volume):
      //    reconciler allows resume and `clearStaleTemporary` cleans up the leftover `.new`.
      try resetToRecordCount(7)
      try Data("partial".utf8).write(to: sidecarTmpURL)
      _ = Darwin.chmod(sidecarTmpURL.path, 0o600)
      s.disk.systemCurrentlyMounted = true
      s.disk.systemCurrentlyWritable = true

      let reconcileRec7RW = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
        package: s.package,
        workingDirectory: s.workDir,
        disks: unusedDisks,
        expectedOwner: geteuid()
      )
      XCTAssertEqual(reconcileRec7RW, .notApplicable)

      let resumedRec7RW = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .install)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(resumedRec7RW).completion,
        .awaitingRecovery
      )
      XCTAssertFalse(FileManager.default.fileExists(atPath: sidecarTmpURL.path))

      // 3. Interrupted checkpoint evidence write at record 8 (`recovery-handoff-prepared.evidence.new`):
      //    reconciler allows `.install` resume and `writeAtomicPrivateFile` recovers cleanly.
      try resetToRecordCount(8)
      let evidenceTmpURL = URL(
        fileURLWithPath: "\(journal.evidenceURL(for: "recovery-handoff-prepared").path).new",
        isDirectory: false
      )
      try Data("truncated".utf8).write(to: evidenceTmpURL)
      _ = Darwin.chmod(evidenceTmpURL.path, 0o600)
      s.disk.systemCurrentlyMounted = false
      s.disk.systemCurrentlyWritable = false

      let reconcileRec8 = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
        package: s.package,
        workingDirectory: s.workDir,
        disks: unusedDisks,
        expectedOwner: geteuid()
      )
      XCTAssertEqual(reconcileRec8, .notApplicable)

      let resumedRec8 = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .install)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(resumedRec8).completion,
        .awaitingRecovery
      )
      XCTAssertFalse(s.disk.systemCurrentlyMounted)
      let remainingEntries = try FileManager.default.contentsOfDirectory(atPath: journalsDir.path)
      XCTAssertFalse(
        remainingEntries.contains { $0.hasSuffix(".new") },
        "no leftover .new temporary companion files may remain: \(remainingEntries)"
      )
    }

    func testUnflushedRollbackDirectoryForcesDiskUnchangedFalseAndFsyncFailureBlocksCheckpoint7()
      async throws
    {
      // 1. Unflushed directory fsync during 4->3 rollback MUST report diskUnchanged == false
      //    and include the directory-fsync failure note in redactedStandardErrorTail!
      let rbS = try buildScenario(
        candidateKind: "resize",
        rollbackFsyncDirOverride: { _ in
          errno = EIO
          return -1
        }
      )
      defer { try? FileManager.default.removeItem(at: rbS.workDir) }
      rbS.disk.failResizeOnCallNumber = 2
      rbS.disk.failResizeError = TargetPartitioningError.resizeWouldCrossLiveMinimum(
        requestedBytes: 250 * 1_073_741_824,
        minimumPreferredBytes: 280 * 1_073_741_824,
        minimumNoGuardBytes: 270 * 1_073_741_824
      )
      do {
        _ = try await rbS.executor.execute(
          rbS.package, authorization: rbS.authorization, operation: .install)
        XCTFail("expected resize refusal")
      } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
        XCTAssertFalse(
          report.notice.diskUnchanged,
          ".rolledBackUnflushedDirectory must conservatively report diskUnchanged == false"
        )
        XCTAssertTrue(report.redactedStandardErrorTail.contains("parent directory fsync failed"))
      }

      // 2. Independently exercise failing fsync on (a) `installer.log`, (b) `installer.log`'s
      //    parent directory (`asahi`), (c) `boot.bin`, and (d) `boot.bin`'s parent directory
      //    (`Resources`), proving EVERY artifact failure reaches its exact callsite and prevents
      //    checkpoint 7 (`stub-and-esp-installed`)!
      let pathForFD: @Sendable (Int32) -> String = { fd in
        var buf = [UInt8](repeating: 0, count: Int(MAXPATHLEN))
        guard fcntl(fd, F_GETPATH, &buf) == 0 else { return "" }
        let length = buf.firstIndex(of: 0) ?? buf.count
        return String(decoding: buf[0..<length], as: UTF8.self)
      }
      for targetNeedle in [
        ".installer.log.tmp.",
        "/asahi",
        ".boot.bin.tmp.",
        "/Finish Installation.app/Contents/Resources",
      ] {
        let hitTarget = Box(false)
        let seenInstallerLogFileFsync = Box(false)
        let fsyncS = try buildScenario(
          candidateKind: "free",
          fsyncFileOverride: { fd in
            let p = pathForFD(fd)
            if p.contains(".installer.log.tmp.") {
              if targetNeedle == ".installer.log.tmp." {
                hitTarget.value = true
                errno = EIO
                return -1
              }
              seenInstallerLogFileFsync.value = true
              return Darwin.fsync(fd)
            }
            if targetNeedle == "/asahi" {
              // Arm `/asahi` directory flush ONLY AFTER `InstallerRemovalLogWriter.write`
              // has fsync'd `.installer.log.tmp.` and renamed it, skipping the earlier
              // firmware publication parent-dir flush on `asahi/all_firmware.tar.gz`!
              if seenInstallerLogFileFsync.value && p.hasSuffix("/asahi") {
                hitTarget.value = true
                errno = EIO
                return -1
              }
              return Darwin.fsync(fd)
            }
            if p.contains(targetNeedle)
              && (!targetNeedle.hasPrefix("/") || p.hasSuffix(targetNeedle))
            {
              hitTarget.value = true
              errno = EIO
              return -1
            }
            return Darwin.fsync(fd)
          }
        )
        defer { try? FileManager.default.removeItem(at: fsyncS.workDir) }
        var capturedErrorTail = ""
        do {
          _ = try await fsyncS.executor.execute(
            fsyncS.package, authorization: fsyncS.authorization, operation: .install)
          XCTFail("expected Stage 2 fsync failure on \(targetNeedle)")
        } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
          capturedErrorTail = report.redactedStandardErrorTail
        }
        XCTAssertTrue(hitTarget.value, "must actually reach and fail fsync for \(targetNeedle)")
        if targetNeedle == "/asahi" {
          XCTAssertTrue(
            seenInstallerLogFileFsync.value,
            "must observe installer.log file fsync before arming asahi dir flush failure"
          )
          XCTAssertTrue(
            FileManager.default.fileExists(
              atPath: fsyncS.disk.espMountURL.appendingPathComponent("asahi/installer.log").path),
            "renamed installer.log must exist before InstallerRemovalLogWriter fsync(asahi dir) fails"
          )
          XCTAssertTrue(
            capturedErrorTail.contains("fsync(asahi dir)"),
            "failure must come from InstallerRemovalLogWriter fsync(asahi dir), got: \(capturedErrorTail)"
          )
        }
        let fsyncJournal = try NativeStage1ExecutionJournal(
          workingDirectory: fsyncS.workDir, bindingDigest: fsyncS.package.bindingDigest)
        XCTAssertEqual(
          fsyncJournal.records.count, 6,
          "fsync failure on \(targetNeedle) must prevent checkpoint 7 publication"
        )
      }

      // 3. Record 0 explicit retry maps cleanly to EngineFailureReason.planIntegrity!
      let rec0S = try buildScenario(candidateKind: "free")
      defer { try? FileManager.default.removeItem(at: rec0S.workDir) }
      do {
        _ = try await rec0S.executor.execute(
          rec0S.package, authorization: rec0S.authorization, operation: .retryRecoveryAuthorization)
        XCTFail("expected Record 0 retry rejection")
      } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
        XCTAssertEqual(report.notice.reason, .planIntegrity)
        XCTAssertTrue(report.notice.diskUnchanged)
      }
    }

    func
      testPythonCreatedJournalWithRetainedStage1J700ContinuedEndToEndBySwiftAndInstallConfHandoff()
      async throws
    {
      let rawAurora = makeBlankAuroraRawStage1()
      let s = try buildScenario(
        candidateKind: "free",
        extraESPEntries: [
          .init(path: "esp/aurora/stage1-j700.bin", data: rawAurora)
        ]
      )
      defer { try? FileManager.default.removeItem(at: s.workDir) }

      // Perform a normal install first ONLY to materialize the disk partitions, stub, and raw images,
      // then overwrite the ESP with Python's historical layout (RETAINING foreign aurora/stage1-j700.bin!)
      // and have `/usr/bin/python3` write the ENTIRE 8-line journal + companion evidence files!
      _ = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .install)

      // Recreate Python-style ESP (keeping aurora/stage1-j700.bin) on disk!
      let j700Dest = s.disk.espMountURL.appendingPathComponent("aurora/stage1-j700.bin")
      try FileManager.default.createDirectory(
        at: j700Dest.deletingLastPathComponent(), withIntermediateDirectories: true)
      try rawAurora.write(to: j700Dest)

      let journal = try NativeStage1ExecutionJournal(
        workingDirectory: s.workDir, bindingDigest: s.package.bindingDigest)
      let apfsEvidencePath = journal.evidenceURL(for: "apfs-target-prepared").path
      let installedEvidencePath = journal.evidenceURL(for: "stub-and-esp-installed").path
      let stubPart = try XCTUnwrap(s.disk.partitions.first { $0.identifier == "disk0s4" })
      let efiPart = try XCTUnwrap(s.disk.partitions.first { $0.identifier == "disk0s5" })
      let bootPart = try XCTUnwrap(s.disk.partitions.first { $0.identifier == "disk0s6" })
      let rootPart = try XCTUnwrap(s.disk.partitions.first { $0.identifier == "disk0s7" })
      let origInv = try XCTUnwrap(journal.inventory)
      let origCand = try XCTUnwrap(origInv.candidates.first { $0.kind == "free" })

      // Remove ALL Swift-written journal/evidence files so Python's REAL production
      // `omarchy_contract.Journal` authors 100% of records 1..8 and BOTH companion
      // evidence files completely from scratch!
      try? FileManager.default.removeItem(at: journal.journalURL)
      try? FileManager.default.removeItem(at: journal.evidenceURL(for: "apfs-target-prepared"))
      try? FileManager.default.removeItem(at: journal.evidenceURL(for: "stub-and-esp-installed"))
      try? FileManager.default.removeItem(at: journal.evidenceURL(for: "recovery-handoff-prepared"))

      let overlaySrc = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("Engine/overlay/src", isDirectory: true)
        .path

      let pyCandidates: [[String: Any]] = origInv.candidates.map { cand in
        var dict: [String: Any] = [
          "kind": cand.kind,
          "source_identifier": cand.sourceIdentifier,
          "offset_bytes": cand.offsetBytes,
          "length_bytes": cand.lengthBytes,
          "minimum_install_bytes": cand.minimumInstallBytes,
          "minimum_container_bytes": cand.minimumContainerBytes,
        ]
        if let recInst = cand.recommendedInstallBytes, let recCont = cand.recommendedContainerBytes
        {
          dict["recommended_install_bytes"] = recInst
          dict["recommended_container_bytes"] = recCont
        }
        return dict
      }

      let pyContinueScript = """
        import hashlib, json, struct, sys, zipfile

        cfg = json.loads(sys.argv[1])
        sys.path.insert(0, cfg["overlay_src"])
        import omarchy_contract

        # 1. Production Python `omarchy_contract.Journal` authors records 1..3
        #    and independently computes layout_digest & plan_digest!
        j = omarchy_contract.Journal(cfg["journal_path"])
        j.inspection(cfg["device"], "supported")
        layout_digest = j.inventory(cfg["store"], cfg["candidates"])
        plan_digest = j.plan(
          device_identifier=cfg["device"],
          layout_digest=layout_digest,
          candidate_kind=cfg["cand_kind"],
          source_identifier=cfg["cand_source"],
          requested_length_bytes=cfg["plan_length"],
          engine_version=cfg["engine_version"],
          engine_digest=cfg["engine_digest"],
          metadata_digest=cfg["metadata_digest"],
          payload_digest=cfg["payload_digest"],
          required_human_steps=cfg["human_steps"],
        )
        assert layout_digest == cfg["expected_layout_digest"], (layout_digest, cfg["expected_layout_digest"])
        assert plan_digest == cfg["expected_plan_digest"], (plan_digest, cfg["expected_plan_digest"])

        # 2. Python independently computes historical ESP hash (including retained stage1-j700.bin),
        #    Boot/Root raw hashes, and icon hash directly from payload.zip!
        with zipfile.ZipFile(cfg["payload_zip"], "r") as zf:
          esp_members = sorted(
            i.filename for i in zf.infolist()
            if not i.is_dir() and i.filename.startswith("esp/")
          )
          h = hashlib.sha256()
          esp_bytes = 0
          for m in esp_members:
            data = zf.read(m)
            enc = m.encode("utf-8")
            h.update(struct.pack(">Q", len(enc)))
            h.update(enc)
            h.update(hashlib.sha256(data).digest())
            esp_bytes += len(data)
          py_esp_sha = h.hexdigest()
          boot_raw = zf.read("boot.img")
          root_raw = zf.read("root.img")
          icon_raw = zf.read("omarchy-volume.icns")

        apfs_obj = {
          "plan_digest": plan_digest,
          "partition_identifier": cfg["stub_id"],
          "uuid": cfg["stub_uuid"],
          "offset_bytes": cfg["stub_offset"],
          "size_bytes": cfg["stub_size"],
        }
        apfs_bytes = json.dumps(apfs_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

        inst_obj = {
          "plan_digest": plan_digest,
          "apfs_vgid": cfg["vgid"].upper(),
          "system_volume": "disk3s1",
          "efi_partition": cfg["efi_uuid"].lower(),
          "populated_partitions": [
            {
              "name": "EFI",
              "partition_identifier": cfg["efi_id"],
              "partition_uuid": cfg["efi_uuid"].lower(),
              "partition_size_bytes": cfg["efi_size"],
              "population": "esp",
              "installed_bytes": esp_bytes,
              "verification": "copied-tree-sha256",
              "content_sha256": py_esp_sha,
            },
            {
              "name": "Boot",
              "partition_identifier": cfg["boot_id"],
              "partition_uuid": cfg["boot_uuid"].lower(),
              "partition_size_bytes": cfg["boot_size"],
              "population": "boot.img",
              "installed_bytes": len(boot_raw),
              "verification": "raw-prefix-sha256",
              "content_sha256": hashlib.sha256(boot_raw).hexdigest(),
            },
            {
              "name": "Root",
              "partition_identifier": cfg["root_id"],
              "partition_uuid": cfg["root_uuid"].lower(),
              "partition_size_bytes": cfg["root_size"],
              "population": "root.img",
              "installed_bytes": len(root_raw),
              "verification": "source-sha256-write-flushed-v1",
              "content_sha256": hashlib.sha256(root_raw).hexdigest(),
            },
          ],
          "startup_volume_icon": {
            "member": "omarchy-volume.icns",
            "installed_bytes": len(icon_raw),
            "content_sha256": hashlib.sha256(icon_raw).hexdigest(),
            "verification": "stub-file-sha256",
          },
        }
        inst_bytes = json.dumps(inst_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

        # 3. Production Python `omarchy_contract.Journal` writes records 4..8 and both evidence files!
        j.event("apfs_preparation_started")
        j.checkpoint("apfs-target-prepared", "apfs_preparation", apfs_bytes)
        j.event("stub_and_esp_started")
        j.checkpoint("stub-and-esp-installed", "stub_and_esp", inst_bytes)
        j.event("recovery_handoff_started")
        """
      let pyConfig: [String: Any] = [
        "overlay_src": overlaySrc,
        "journal_path": journal.journalURL.path,
        "payload_zip": s.package.payloadURL.path,
        "device": s.request.deviceIdentifier,
        "store": s.request.storeIdentifier,
        "candidates": pyCandidates,
        "cand_kind": origCand.kind,
        "cand_source": origCand.sourceIdentifier,
        "plan_length": s.request.lengthBytes,
        "engine_version": s.request.engineVersion,
        "engine_digest": s.identity.engineDigest,
        "metadata_digest": s.identity.metadataDigest,
        "payload_digest": s.identity.payloadDigest,
        "human_steps": s.request.requiredHumanSteps,
        "expected_layout_digest": s.request.layoutDigest,
        "expected_plan_digest": s.request.planDigest,
        "vgid": stubVGID,
        "stub_id": stubPart.identifier,
        "stub_uuid": stubPart.uuid,
        "stub_offset": stubPart.offsetBytes,
        "stub_size": stubPart.sizeBytes,
        "efi_id": efiPart.identifier,
        "efi_uuid": efiPart.uuid,
        "efi_size": efiPart.sizeBytes,
        "boot_id": bootPart.identifier,
        "boot_uuid": bootPart.uuid,
        "boot_size": bootPart.sizeBytes,
        "root_id": rootPart.identifier,
        "root_uuid": rootPart.uuid,
        "root_size": rootPart.sizeBytes,
      ]
      let pyConfigJSON = String(
        decoding: try JSONSerialization.data(withJSONObject: pyConfig, options: [.sortedKeys]),
        as: UTF8.self
      )
      _ = try BoundedProcessRunner.run(
        executable: "/usr/bin/python3",
        arguments: ["-c", pyContinueScript, pyConfigJSON],
        timeout: 15,
        outputLimit: 1_048_576
      )

      // Execute Swift NativeStage1InstallExecutor (.retryRecoveryAuthorization) directly
      // against the 100% Python-authored 8-line journal and Python ESP retaining stage1-j700.bin!
      let completedTranscript = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .retryRecoveryAuthorization)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(completedTranscript).completion,
        .awaitingRecovery
      )

      // Verify post-retry install.conf handoff against the ESP!
      struct MockInstallConfDisk: InstallConfESPDiskOperating {
        let espURL: URL
        let partition: InstallConfESPPartition
        func partitions(on storeIdentifier: String) throws -> [InstallConfESPPartition] {
          [partition]
        }
        func mount(_ identifier: String, at mountPoint: URL) throws -> Int32 {
          let fd = Darwin.open(espURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
          guard fd >= 0 else { throw InstallConfESPError.mountFailed }
          return fd
        }
        func unmount(_ identifier: String) throws {}
      }
      let confWriter = InstallConfESPMountWriter(
        disks: MockInstallConfDisk(
          espURL: s.disk.espMountURL,
          partition: InstallConfESPPartition(
            identifier: efiPart.identifier,
            storeIdentifier: "disk0",
            type: efiPart.contentType,
            name: efiPart.volumeName,
            offsetBytes: efiPart.offsetBytes,
            lengthBytes: efiPart.sizeBytes
          )
        ),
        workingDirectory: s.workDir
      )
      let installConf = try InstallConf(encrypt: true, lane: "edge")
      try confWriter.write(
        installConf,
        storeIdentifier: "disk0",
        offsetBytes: s.request.offsetBytes,
        lengthBytes: s.request.lengthBytes
      )
      let writtenConf = try Data(
        contentsOf: s.disk.espMountURL.appendingPathComponent("omarchy/install.conf"))
      XCTAssertEqual(writtenConf, installConf.serializedData)

      // Isolated single-field negative evidence fixtures (starting from REAL valid evidence!):
      let validInstalledBytes = try Data(contentsOf: URL(fileURLWithPath: installedEvidencePath))
      let validAPFSBytes = try Data(contentsOf: URL(fileURLWithPath: apfsEvidencePath))
      let validAPFS = try APFSTargetPreparedEvidence.decodeStrict(from: validAPFSBytes)
      let validInstalled = try StubAndESPInstalledEvidence.decodeStrict(from: validInstalledBytes)

      // 1. Extra unknown JSON key in stub-and-esp-installed.evidence -> decodeStrict rejects!
      var extraKeyObj = try XCTUnwrap(
        JSONSerialization.jsonObject(with: validInstalledBytes) as? [String: Any])
      extraKeyObj["unexpected_extra_key"] = true
      let extraKeyBytes = try JSONSerialization.data(withJSONObject: extraKeyObj)
      XCTAssertThrowsError(try StubAndESPInstalledEvidence.decodeStrict(from: extraKeyBytes)) {
        err in
        guard case NativeStage1JournalError.corruptJournal = err else {
          return XCTFail("expected corruptJournal for extra key, got \(err)")
        }
      }

      // 2. Extra unknown JSON key in apfs-target-prepared.evidence -> decodeStrict rejects!
      var extraAPFSObj = try XCTUnwrap(
        JSONSerialization.jsonObject(with: validAPFSBytes) as? [String: Any])
      extraAPFSObj["unexpected"] = 1
      XCTAssertThrowsError(
        try APFSTargetPreparedEvidence.decodeStrict(
          from: try JSONSerialization.data(withJSONObject: extraAPFSObj))
      ) { err in
        guard case NativeStage1JournalError.corruptJournal = err else {
          return XCTFail("expected corruptJournal for extra APFS key, got \(err)")
        }
      }

      let fh = try FileHandle(forReadingFrom: s.package.payloadURL)
      var pSt = stat()
      XCTAssertEqual(fstat(fh.fileDescriptor, &pSt), 0)
      let zipArchive = try PayloadZIPArchive(
        fileHandle: fh, fileName: "omarchy-test.zip", totalSizeBytes: UInt64(pSt.st_size),
        containerSHA256: SHA256Digest(rawValue: s.identity.payloadDigest)!,
        expectedDeviceID: pSt.st_dev, expectedInode: pSt.st_ino
      )
      let reconstructor = InstalledStubReconstructor(inspector: s.disk, rawPrefixReader: s.disk)

      // 3. Isolated single-field mutation: invalid verification string on EFI.
      var badVerificationParts = validInstalled.populatedPartitions
      let p0 = badVerificationParts[0]
      badVerificationParts[0] = PopulatedPartitionEvidence(
        name: p0.name, partitionIdentifier: p0.partitionIdentifier, partitionUUID: p0.partitionUUID,
        partitionSizeBytes: p0.partitionSizeBytes, population: p0.population,
        installedBytes: p0.installedBytes, verification: "bogus-verification",
        contentSHA256: p0.contentSHA256)
      let badVerEvidence = StubAndESPInstalledEvidence(
        apfsVGID: validInstalled.apfsVGID, efiPartition: validInstalled.efiPartition,
        planDigest: validInstalled.planDigest, populatedPartitions: badVerificationParts,
        startupVolumeIcon: validInstalled.startupVolumeIcon,
        systemVolume: validInstalled.systemVolume)
      XCTAssertThrowsError(
        try reconstructor.withReconstructedStage3Target(
          storeIdentifier: "disk0", planOffsetBytes: s.request.offsetBytes,
          planLengthBytes: s.request.lengthBytes, apfsEvidence: validAPFS,
          installedEvidence: badVerEvidence, payloadZIP: zipArchive, deviceClass: "j314sap",
          osFirmware: "13.5", strategy: .legacyM1N1, body: { _ in }
        )
      ) { err in
        XCTAssertEqual(
          err as? NativeStage1LiveAdapterError,
          .reconstructionFailed("stub-and-esp-installed evidence failed contract validation")
        )
      }

      // 4. Isolated single-field mutation: non-canonical icon member (`wrong.icns`).
      let badIconEvidence = StubAndESPInstalledEvidence(
        apfsVGID: validInstalled.apfsVGID, efiPartition: validInstalled.efiPartition,
        planDigest: validInstalled.planDigest,
        populatedPartitions: validInstalled.populatedPartitions,
        startupVolumeIcon: StartupVolumeIconEvidence(
          member: "wrong.icns",
          installedBytes: validInstalled.startupVolumeIcon.installedBytes,
          contentSHA256: validInstalled.startupVolumeIcon.contentSHA256),
        systemVolume: validInstalled.systemVolume)
      XCTAssertThrowsError(
        try reconstructor.withReconstructedStage3Target(
          storeIdentifier: "disk0", planOffsetBytes: s.request.offsetBytes,
          planLengthBytes: s.request.lengthBytes, apfsEvidence: validAPFS,
          installedEvidence: badIconEvidence, payloadZIP: zipArchive, deviceClass: "j314sap",
          osFirmware: "13.5", strategy: .legacyM1N1, body: { _ in }
        )
      ) { err in
        XCTAssertEqual(
          err as? NativeStage1LiveAdapterError,
          .reconstructionFailed("stub-and-esp-installed evidence failed contract validation")
        )
      }

      // 5. Isolated single-field mutation: Boot `installed_bytes > partition_size_bytes`.
      var oversizeParts = validInstalled.populatedPartitions
      let p1 = oversizeParts[1]
      oversizeParts[1] = PopulatedPartitionEvidence(
        name: p1.name, partitionIdentifier: p1.partitionIdentifier, partitionUUID: p1.partitionUUID,
        partitionSizeBytes: p1.partitionSizeBytes, population: p1.population,
        installedBytes: p1.partitionSizeBytes + 4_096, verification: p1.verification,
        contentSHA256: p1.contentSHA256)
      let oversizeEvidence = StubAndESPInstalledEvidence(
        apfsVGID: validInstalled.apfsVGID, efiPartition: validInstalled.efiPartition,
        planDigest: validInstalled.planDigest, populatedPartitions: oversizeParts,
        startupVolumeIcon: validInstalled.startupVolumeIcon,
        systemVolume: validInstalled.systemVolume)
      XCTAssertThrowsError(
        try reconstructor.withReconstructedStage3Target(
          storeIdentifier: "disk0", planOffsetBytes: s.request.offsetBytes,
          planLengthBytes: s.request.lengthBytes, apfsEvidence: validAPFS,
          installedEvidence: oversizeEvidence, payloadZIP: zipArchive, deviceClass: "j314sap",
          osFirmware: "13.5", strategy: .legacyM1N1, body: { _ in }
        )
      ) { err in
        XCTAssertEqual(
          err as? NativeStage1LiveAdapterError,
          .reconstructionFailed("stub-and-esp-installed evidence failed contract validation")
        )
      }
    }

    func testStandardMachOGatedOnRecoveryTemplateBootModesCapability() async throws {
      let dualFormatESP: [PayloadZIPArchiveTests.SyntheticZIPEntry] = [
        .init(path: "esp/aurora/stage1.bin", data: makeBlankAuroraRawStage1(), method: 0),
        .init(path: "esp/aurora/stage1.macho", data: makeValidMachOStage1(), method: 0),
      ]
      let policy: [String: Any] = [
        "kind": "common-raw-v1",
        "qualified_machines": ["j314sap": ["13.5"]],
      ]

      // 1. Pre-Wave-1C Recovery template (no OmarchyRecoveryBootModes) stays on raw.
      let legacy = try buildScenario(
        candidateKind: "free",
        customPayloadRecoveryEntries: Self.buildRecoveryBundleZIPEntries(),
        extraESPEntries: dualFormatESP,
        auroraStage1JSON: policy
      )
      defer { try? FileManager.default.removeItem(at: legacy.workDir) }
      _ = try await legacy.executor.execute(
        legacy.package, authorization: legacy.authorization, operation: .install)
      let legacyConfigURL = legacy.disk.stubSystemMountURL.appendingPathComponent(
        "Aurora/Recovery/InstallData/install-config.json")
      let legacyConfig = try XCTUnwrap(
        try JSONSerialization.jsonObject(with: Data(contentsOf: legacyConfigURL)) as? [String: Any]
      )
      XCTAssertEqual(legacyConfig["bootMode"] as? String, "raw")
      XCTAssertEqual(legacyConfig["stage2Path"] as? String, "m1n1/boot.bin")
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: legacy.disk.espMountURL.appendingPathComponent("aurora/stage1.bin").path)
      )
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: legacy.disk.stubSystemMountURL.appendingPathComponent(
            "Aurora/Recovery/InstallData/AuraPayloads/raw/aura-raw.bin"
          ).path)
      )
      XCTAssertFalse(
        FileManager.default.fileExists(
          atPath: legacy.disk.stubSystemMountURL.appendingPathComponent(
            "Aurora/Recovery/InstallData/AuraPayloads/macho/aura-boot.macho"
          ).path)
      )

      // 2. Wave 1C Recovery template declaring macho-standard selects .standardMachO.
      let modern = try buildScenario(
        candidateKind: "free",
        customPayloadRecoveryEntries: Self.buildRecoveryBundleZIPEntries(
          supportedBootModes: ["raw", "macho-standard", "macho"]),
        extraESPEntries: dualFormatESP,
        auroraStage1JSON: policy
      )
      defer { try? FileManager.default.removeItem(at: modern.workDir) }
      _ = try await modern.executor.execute(
        modern.package, authorization: modern.authorization, operation: .install)
      let modernConfigURL = modern.disk.stubSystemMountURL.appendingPathComponent(
        "Aurora/Recovery/InstallData/install-config.json")
      let modernConfig = try XCTUnwrap(
        try JSONSerialization.jsonObject(with: Data(contentsOf: modernConfigURL)) as? [String: Any]
      )
      XCTAssertEqual(modernConfig["bootMode"] as? String, "macho-standard")
      XCTAssertEqual(modernConfig["stage2Path"] as? String, "m1n1/boot.bin")
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: modern.disk.stubSystemMountURL.appendingPathComponent(
            "Aurora/Recovery/InstallData/AuraPayloads/macho/aura-boot.macho"
          ).path)
      )
      XCTAssertFalse(
        FileManager.default.fileExists(
          atPath: modern.disk.espMountURL.appendingPathComponent("aurora/stage1.bin").path)
      )
    }

    func testExecutorPreflightRejectsOversizedSelectedBoardSpecificStage2() async throws {
      let oversizedBytes = UInt64(Stage1BootObjectBuilder.maxStandardStage2Bytes) + 1
      let neoHost = HostFirmwareProfile(
        deviceClass: "j700ap",
        chipID: 0x8140,
        systemFirmwareVersion: "mBoot-18000.161.10",
        macOSVersion: "26.6.2",
        sfrRestoreVersion: "25.7.83.0.0,0",
        boardID: 0x06
      )
      let s = try buildScenario(
        candidateKind: "free",
        hostFirmware: neoHost,
        extraESPEntries: [
          .init(path: "esp/aurora/stage1-j700.bin", data: makeBlankAuroraRawStage1(), method: 0),
          .init(
            path: "esp/m1n1/boot-j700.bin",
            data: Data("STAGE2_J700".utf8),
            method: 8,
            forceZIP64: true,
            overrideUncompressedSize: oversizedBytes
          ),
        ]
      )
      defer { try? FileManager.default.removeItem(at: s.workDir) }

      do {
        _ = try await s.executor.execute(
          s.package, authorization: s.authorization, operation: .install)
        XCTFail("expected preflight refusal for oversized esp/m1n1/boot-j700.bin")
      } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
        XCTAssertTrue(report.notice.diskUnchanged)
        XCTAssertTrue(
          report.notice.summary.localizedCaseInsensitiveContains("boot-j700.bin")
            && report.notice.summary.localizedCaseInsensitiveContains("256 MiB"),
          "unexpected summary: \(report.notice.summary) / stderr: \(report.redactedStandardErrorTail)"
        )
      }
      XCTAssertEqual(s.blesser.callCount, 0)
    }

    func testExecutorEnforcesExplicitTemplateBootModesForAllStrategies() async throws {
      let machoStage1 = makeValidMachOStage1()
      let rawAurora = makeBlankAuroraRawStage1()

      // 1. Execute-window M4 host with explicit ["raw"] template must fail in preflight.
      let m4Host = HostFirmwareProfile(
        deviceClass: "j713ap",
        chipID: 0x8132,
        systemFirmwareVersion: "mBoot-18000.161.10",
        macOSVersion: "26.6.2",
        sfrRestoreVersion: "25.7.83.0.0,0",
        boardID: 0x20
      )
      let rawOnlyOnM4 = try buildScenario(
        candidateKind: "free",
        hostFirmware: m4Host,
        customPayloadRecoveryEntries: Self.buildRecoveryBundleZIPEntries(
          supportedBootModes: ["raw"]),
        extraESPEntries: [
          .init(path: "esp/aurora/stage1.macho", data: machoStage1, method: 0),
          .init(path: "esp/m1n1/boot-ctxr.bin", data: Data("STAGE2_CTXR".utf8), method: 0),
        ]
      )
      defer { try? FileManager.default.removeItem(at: rawOnlyOnM4.workDir) }
      do {
        _ = try await rawOnlyOnM4.executor.execute(
          rawOnlyOnM4.package, authorization: rawOnlyOnM4.authorization, operation: .install)
        XCTFail("expected preflight refusal for explicit ['raw'] template on M4 execute-window")
      } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
        XCTAssertTrue(report.notice.diskUnchanged)
        XCTAssertTrue(
          report.notice.summary.contains("macho"),
          "unexpected summary: \(report.notice.summary)"
        )
      }
      XCTAssertEqual(rawOnlyOnM4.blesser.callCount, 0)

      // 2. M1 host with explicit [] template must fail in preflight even for raw.
      let emptyModes = try buildScenario(
        candidateKind: "free",
        customPayloadRecoveryEntries: Self.buildRecoveryBundleZIPEntries(supportedBootModes: []),
        extraESPEntries: [
          .init(path: "esp/aurora/stage1.bin", data: rawAurora, method: 0)
        ],
        auroraStage1JSON: [
          "kind": "common-raw-v1",
          "qualified_machines": ["j314sap": ["13.5"]],
        ]
      )
      defer { try? FileManager.default.removeItem(at: emptyModes.workDir) }
      do {
        _ = try await emptyModes.executor.execute(
          emptyModes.package, authorization: emptyModes.authorization, operation: .install)
        XCTFail("expected preflight refusal for explicit [] template")
      } catch let PinnedAsahiEngineExecutionError.engineFailed(report) {
        XCTAssertTrue(report.notice.diskUnchanged)
        XCTAssertTrue(
          report.notice.summary.contains("raw"),
          "unexpected summary: \(report.notice.summary)"
        )
      }
      XCTAssertEqual(emptyModes.blesser.callCount, 0)
    }

    func testRecords7And8ResumeMatchesPreflightForPayloadAndHelperTemplates() async throws {
      let dualFormatESP: [PayloadZIPArchiveTests.SyntheticZIPEntry] = [
        .init(path: "esp/aurora/stage1.bin", data: makeBlankAuroraRawStage1(), method: 0),
        .init(path: "esp/aurora/stage1.macho", data: makeValidMachOStage1(), method: 0),
      ]
      let policy: [String: Any] = [
        "kind": "common-raw-v1",
        "qualified_machines": ["j314sap": ["13.5"]],
      ]

      // 1. Payload-backed macho-standard install resumes cleanly at Records 7 and 8.
      let payloadScenario = try buildScenario(
        candidateKind: "free",
        customPayloadRecoveryEntries: Self.buildRecoveryBundleZIPEntries(
          supportedBootModes: ["raw", "macho-standard", "macho"]),
        extraESPEntries: dualFormatESP,
        auroraStage1JSON: policy
      )
      defer { try? FileManager.default.removeItem(at: payloadScenario.workDir) }
      let payloadTranscript = try await payloadScenario.executor.execute(
        payloadScenario.package, authorization: payloadScenario.authorization, operation: .install)
      let payloadJournal = try NativeStage1ExecutionJournal(
        workingDirectory: payloadScenario.workDir,
        bindingDigest: payloadScenario.package.bindingDigest
      )
      let payloadLines = payloadTranscript.dropLast().split(
        separator: 0x0A, omittingEmptySubsequences: false)
      XCTAssertEqual(payloadLines.count, 10)
      for recordCount in [7, 8] {
        var prefix = Data()
        for idx in 0..<recordCount {
          prefix.append(payloadLines[idx])
          prefix.append(0x0A)
        }
        try prefix.write(to: payloadJournal.journalURL)
        _ = Darwin.chmod(payloadJournal.journalURL.path, 0o600)
        _ = try await payloadScenario.executor.execute(
          payloadScenario.package,
          authorization: payloadScenario.authorization,
          operation: recordCount == 8 ? .retryRecoveryAuthorization : .install
        )
      }
      XCTAssertEqual(payloadScenario.blesser.callCount, 3)

      // 2. Helper-backed dual-format install with legacy template (no OmarchyRecoveryBootModes)
      // installs raw and resumes cleanly at Records 7 and 8.
      let helperScenario = try buildScenario(
        candidateKind: "free",
        includeNativeRecoveryInPayload: false,
        supplyHelperRecoveryTemplate: true,
        helperTemplateSupportedBootModes: nil,
        extraESPEntries: dualFormatESP,
        auroraStage1JSON: policy
      )
      defer { try? FileManager.default.removeItem(at: helperScenario.workDir) }
      let helperTranscript = try await helperScenario.executor.execute(
        helperScenario.package, authorization: helperScenario.authorization, operation: .install)
      let helperConfigURL = helperScenario.disk.stubSystemMountURL.appendingPathComponent(
        "Aurora/Recovery/InstallData/install-config.json")
      let helperConfig = try XCTUnwrap(
        try JSONSerialization.jsonObject(with: Data(contentsOf: helperConfigURL)) as? [String: Any]
      )
      XCTAssertEqual(helperConfig["bootMode"] as? String, "raw")
      let helperJournal = try NativeStage1ExecutionJournal(
        workingDirectory: helperScenario.workDir,
        bindingDigest: helperScenario.package.bindingDigest
      )
      let helperLines = helperTranscript.dropLast().split(
        separator: 0x0A, omittingEmptySubsequences: false)
      XCTAssertEqual(helperLines.count, 10)
      for recordCount in [7, 8] {
        var prefix = Data()
        for idx in 0..<recordCount {
          prefix.append(helperLines[idx])
          prefix.append(0x0A)
        }
        try prefix.write(to: helperJournal.journalURL)
        _ = Darwin.chmod(helperJournal.journalURL.path, 0o600)
        _ = try await helperScenario.executor.execute(
          helperScenario.package,
          authorization: helperScenario.authorization,
          operation: recordCount == 8 ? .retryRecoveryAuthorization : .install
        )
      }
      XCTAssertEqual(helperScenario.blesser.callCount, 3)

      // 3. Raw checkpoint resumed with a ["macho-standard"]-only helper must fail before bless.
      let stdOnlyDeps = NativeStage1ExecutorDependencies(
        firmwareReader: helperScenario.dependencies.firmwareReader,
        topologyProbe: helperScenario.dependencies.topologyProbe,
        authorizeOwner: helperScenario.dependencies.authorizeOwner,
        readPrebootAdminUsers: helperScenario.dependencies.readPrebootAdminUsers,
        deriveRecoveryBootstrap: helperScenario.dependencies.deriveRecoveryBootstrap,
        partitionCommandRunner: helperScenario.dependencies.partitionCommandRunner,
        livePartitionVerifier: helperScenario.dependencies.livePartitionVerifier,
        stubBuilderFactory: helperScenario.dependencies.stubBuilderFactory,
        prepareNeo25G83Radio: helperScenario.dependencies.prepareNeo25G83Radio,
        prepareNeo26B123Radio: helperScenario.dependencies.prepareNeo26B123Radio,
        prepareStubWiFi: helperScenario.dependencies.prepareStubWiFi,
        prepareAudioTuning: helperScenario.dependencies.prepareAudioTuning,
        prepareDisplayCalibration: helperScenario.dependencies.prepareDisplayCalibration,
        prepareISPANE: helperScenario.dependencies.prepareISPANE,
        firmwareInputReaderFactory: helperScenario.dependencies.firmwareInputReaderFactory,
        offlineFirmwareParser: helperScenario.dependencies.offlineFirmwareParser,
        rawDeviceOpener: helperScenario.dependencies.rawDeviceOpener,
        stage3DiskInspector: helperScenario.dependencies.stage3DiskInspector,
        rawPrefixReader: helperScenario.dependencies.rawPrefixReader,
        payloadRecoverySigningRequirementResolver:
          helperScenario.dependencies.payloadRecoverySigningRequirementResolver,
        recoverySignatureVerifier: helperScenario.dependencies.recoverySignatureVerifier,
        recoveryStagingVerifierFactory: helperScenario.dependencies.recoveryStagingVerifierFactory,
        prepareHelperRecoveryTemplate: { _ in
          let staging = helperScenario.workDir.appendingPathComponent(
            "helper-std-only-\(UUID().uuidString)", isDirectory: true)
          guard Darwin.mkdir(staging.path, 0o700) == 0 else { throw POSIXError(.EIO) }
          let entries = try Self.buildRecoveryBundleZIPEntries(
            supportedBootModes: ["macho-standard"]
          )
          let appURL = staging.appendingPathComponent(
            InstallerProductIdentity.recoveryAppBundleName, isDirectory: true)
          let contentsURL = appURL.appendingPathComponent("Contents", isDirectory: true)
          let macOSURL = contentsURL.appendingPathComponent("MacOS", isDirectory: true)
          _ = Darwin.mkdir(appURL.path, 0o700)
          _ = Darwin.mkdir(contentsURL.path, 0o700)
          _ = Darwin.mkdir(macOSURL.path, 0o700)
          let infoURL = contentsURL.appendingPathComponent("Info.plist")
          let execURL = macOSURL.appendingPathComponent("OmarchyRecovery")
          let manifestURL = staging.appendingPathComponent("omarchy-recovery-app.json")
          try entries[0].data.write(to: infoURL)
          _ = Darwin.chmod(infoURL.path, 0o400)
          try entries[1].data.write(to: execURL)
          _ = Darwin.chmod(execURL.path, 0o700)
          try entries[2].data.write(to: manifestURL)
          _ = Darwin.chmod(manifestURL.path, 0o600)
          return PreparedNativeRecoveryTemplate(
            directory: staging, app: appURL, manifest: manifestURL,
            requirement: "identifier \"\(RecoveryTemplateIdentity.identifier)\"")
        },
        startupDiskBlesser: helperScenario.blesser,
        expectedOwner: geteuid(),
        fullReadback: false
      )
      let stdOnlyExecutor = NativeStage1InstallExecutor(
        fallbackExecutor: helperScenario.fallback,
        dependencies: stdOnlyDeps
      )
      for recordCount in [7, 8] {
        var prefix = Data()
        for idx in 0..<recordCount {
          prefix.append(helperLines[idx])
          prefix.append(0x0A)
        }
        try prefix.write(to: helperJournal.journalURL)
        _ = Darwin.chmod(helperJournal.journalURL.path, 0o600)
        do {
          _ = try await stdOnlyExecutor.execute(
            helperScenario.package,
            authorization: helperScenario.authorization,
            operation: recordCount == 8 ? .retryRecoveryAuthorization : .install
          )
          XCTFail(
            "expected Record \(recordCount) refusal for standard-only helper on raw checkpoint"
          )
        } catch {
          // Expected failure before bless.
        }
      }
      XCTAssertEqual(helperScenario.blesser.callCount, 3)
    }

    func testExecutorRecordsAudioTuningProvenanceAndNonBlockingSkipWarning() async throws {
      // 1. Collected audio tuning records source + count in the Stage 1 journal.
      let collected = NativeAudioTuningInputs.PreparedAudioTuning(
        build: "26B123",
        files: [
          LiveCapturedFileSource(
            relativePath: "manifest.json",
            data: Data("{\"schema\":2}".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "lsm2-mask-lattice.bin",
            data: Data(repeating: 0x01, count: NativeLSM2Lattice.size)
          ),
        ],
        skippedReason: nil
      )
      let okScenario = try buildScenario(audioTuningOverride: collected)
      defer { try? FileManager.default.removeItem(at: okScenario.workDir) }
      _ = try await okScenario.executor.execute(
        okScenario.package, authorization: okScenario.authorization, operation: .install)
      let okJournal = try NativeStage1ExecutionJournal(
        workingDirectory: okScenario.workDir, bindingDigest: okScenario.package.bindingDigest)
      let okPerfText = try String(contentsOf: okJournal.performanceLogURL, encoding: .utf8)
      XCTAssertTrue(
        okPerfText.contains("\"phase\":\"audio_tuning_firmware\""),
        "missing phase in performance log"
      )
      XCTAssertTrue(
        okPerfText.contains("\"audio_tuning_source\":\"ipsw:26B123\""),
        "missing provenance in performance log"
      )
      XCTAssertTrue(
        okPerfText.contains("\"audio_tuning_files\":\"2\""),
        "missing file count in performance log"
      )

      // 2. Skipped audio tuning does not block install and records a visible warning.
      let skipped = NativeAudioTuningInputs.PreparedAudioTuning(
        build: nil,
        files: [],
        skippedReason: "this Mac's device tree reported no audio acoustic-id"
      )
      let skipScenario = try buildScenario(audioTuningOverride: skipped)
      defer { try? FileManager.default.removeItem(at: skipScenario.workDir) }
      _ = try await skipScenario.executor.execute(
        skipScenario.package, authorization: skipScenario.authorization, operation: .install)
      let skipJournal = try NativeStage1ExecutionJournal(
        workingDirectory: skipScenario.workDir, bindingDigest: skipScenario.package.bindingDigest)
      let skipPerfText = try String(contentsOf: skipJournal.performanceLogURL, encoding: .utf8)
      XCTAssertTrue(
        skipPerfText.contains("\"warning_code\":\"speaker_tuning_skipped\""),
        "missing warning code in performance log"
      )
      XCTAssertTrue(
        skipPerfText.contains("no audio acoustic-id"),
        "missing skip reason in performance log"
      )
      let skipInstallerLogURL = skipScenario.disk.espMountURL.appendingPathComponent(
        "asahi/installer.log")
      let skipInstallerLog = try String(contentsOf: skipInstallerLogURL, encoding: .utf8)
      XCTAssertTrue(
        skipInstallerLog.contains("no audio acoustic-id"),
        "missing skip warning in asahi/installer.log"
      )
    }

    func testExecutorRecordsDisplayCalibrationAndISPANETelemetryAndSkipWarnings() async throws {
      let lcda = Data("LCDA".utf8) + Data(repeating: 0x02, count: 16)
      let okDisplay = NativeDisplayCalibrationInputs.PreparedDisplayCalibration(
        build: "26B123",
        files: [LiveCapturedFileSource(relativePath: "238-od.bin", data: lcda)],
        skippedReason: nil
      )
      let okISP = NativeISPANEInputs.PreparedISPANE(
        build: "26B123",
        file: LiveCapturedFileSource(relativePath: "ispane.afpp", data: Data("AFPP".utf8)),
        skippedReason: nil
      )
      let okScenario = try buildScenario(
        displayCalibrationOverride: okDisplay,
        ispANEOverride: okISP
      )
      defer { try? FileManager.default.removeItem(at: okScenario.workDir) }
      _ = try await okScenario.executor.execute(
        okScenario.package, authorization: okScenario.authorization, operation: .install)
      let okJournal = try NativeStage1ExecutionJournal(
        workingDirectory: okScenario.workDir, bindingDigest: okScenario.package.bindingDigest)
      let okPerf = try String(contentsOf: okJournal.performanceLogURL, encoding: .utf8)
      XCTAssertTrue(okPerf.contains("\"phase\":\"display_calibration_firmware\""))
      XCTAssertTrue(okPerf.contains("\"display_calibration_source\":\"ipsw:26B123\""))
      XCTAssertTrue(okPerf.contains("\"phase\":\"isp_ane_firmware\""))
      XCTAssertTrue(okPerf.contains("\"isp_ane_source\":\"ipsw:26B123\""))

      let skipScenario = try buildScenario(
        displayCalibrationOverride: NativeDisplayCalibrationInputs.PreparedDisplayCalibration(
          build: nil, files: [], skippedReason: "display range fetch failed"
        ),
        ispANEOverride: NativeISPANEInputs.PreparedISPANE(
          build: nil, file: nil, skippedReason: "isp range fetch failed"
        )
      )
      defer { try? FileManager.default.removeItem(at: skipScenario.workDir) }
      _ = try await skipScenario.executor.execute(
        skipScenario.package, authorization: skipScenario.authorization, operation: .install)
      let skipJournal = try NativeStage1ExecutionJournal(
        workingDirectory: skipScenario.workDir, bindingDigest: skipScenario.package.bindingDigest)
      let skipPerf = try String(contentsOf: skipJournal.performanceLogURL, encoding: .utf8)
      XCTAssertTrue(skipPerf.contains("\"warning_code\":\"display_calibration_skipped\""))
      XCTAssertTrue(skipPerf.contains("\"warning_code\":\"isp_ane_skipped\""))
      let skipLog = try String(
        contentsOf: skipScenario.disk.espMountURL.appendingPathComponent("asahi/installer.log"),
        encoding: .utf8
      )
      XCTAssertTrue(skipLog.contains("display range fetch failed"))
      XCTAssertTrue(skipLog.contains("isp range fetch failed"))
    }

    func testExecutorSkipsHostWiFiReadOnCentauriN1Macs() async throws {
      let n1Host = HostFirmwareProfile(
        deviceClass: "j815ap",
        chipID: 0x8142,
        systemFirmwareVersion: "mBoot-20457.41.3",
        macOSVersion: "27.2",
        sfrRestoreVersion: "26.2.123.0.0,0",
        boardID: 0x08
      )
      func runCentauriCase(
        assets: [StubManifestAsset],
        centauriFiles: [LiveCapturedFileSource],
        parserWarnings: [OfflineFirmwareWarning] = []
      ) async throws -> (skipHost: Bool?, stubCount: Int?, perfLog: String) {
        let capturedSkip = Box<Bool?>(nil)
        let capturedStubWiFiCount = Box<Int?>(nil)
        let scenario = try buildScenario(
          hostFirmware: n1Host,
          extraESPEntries: [
            .init(path: Stage1BootObjectBuilder.machoStage1Member, data: makeValidMachOStage1()),
            .init(path: "esp/m1n1/boot-ctxr.bin", data: Data("CONFINED_STAGE2_M5".utf8)),
          ],
          offlineParserOverride: MockOfflineFirmwareParser(warnings: parserWarnings),
          supportedFirmware: ["13.5", "14.8.3", "26.6.2", "27.2"],
          stubManifestAssets: assets,
          mockCentauriFiles: centauriFiles,
          onFirmwareReaderInput: { input in
            capturedSkip.value = input.skipInstalledSystemWiFiRead
            capturedStubWiFiCount.value = input.preExtractedStubWiFiFiles.count
          }
        )
        defer { try? FileManager.default.removeItem(at: scenario.workDir) }
        let deps = NativeStage1ExecutorDependencies(
          firmwareReader: scenario.dependencies.firmwareReader,
          topologyProbe: scenario.dependencies.topologyProbe,
          authorizeOwner: scenario.dependencies.authorizeOwner,
          readPrebootAdminUsers: scenario.dependencies.readPrebootAdminUsers,
          deriveRecoveryBootstrap: scenario.dependencies.deriveRecoveryBootstrap,
          partitionCommandRunner: scenario.dependencies.partitionCommandRunner,
          livePartitionVerifier: scenario.dependencies.livePartitionVerifier,
          stubBuilderFactory: scenario.dependencies.stubBuilderFactory,
          prepareNeo25G83Radio: scenario.dependencies.prepareNeo25G83Radio,
          prepareNeo26B123Radio: scenario.dependencies.prepareNeo26B123Radio,
          prepareStubWiFi: scenario.dependencies.prepareStubWiFi,
          prepareAudioTuning: scenario.dependencies.prepareAudioTuning,
          prepareDisplayCalibration: scenario.dependencies.prepareDisplayCalibration,
          prepareISPANE: scenario.dependencies.prepareISPANE,
          firmwareInputReaderFactory: scenario.dependencies.firmwareInputReaderFactory,
          offlineFirmwareParser: scenario.dependencies.offlineFirmwareParser,
          rawDeviceOpener: scenario.dependencies.rawDeviceOpener,
          stage3DiskInspector: scenario.dependencies.stage3DiskInspector,
          rawPrefixReader: scenario.dependencies.rawPrefixReader,
          payloadRecoverySigningRequirementResolver:
            scenario.dependencies.payloadRecoverySigningRequirementResolver,
          recoverySignatureVerifier: scenario.dependencies.recoverySignatureVerifier,
          recoveryStagingVerifierFactory: scenario.dependencies.recoveryStagingVerifierFactory,
          startupDiskBlesser: scenario.dependencies.startupDiskBlesser,
          ipswPinVerifier: { _, _, _, _, _ in },
          expectedOwner: scenario.dependencies.expectedOwner,
          fullReadback: false
        )
        let executor = NativeStage1InstallExecutor(
          fallbackExecutor: scenario.fallback,
          dependencies: deps
        )
        _ = try await executor.execute(
          scenario.package, authorization: scenario.authorization, operation: .install)
        let journal = try NativeStage1ExecutionJournal(
          workingDirectory: scenario.workDir, bindingDigest: scenario.package.bindingDigest)
        let perf = try String(contentsOf: journal.performanceLogURL, encoding: .utf8)
        return (capturedSkip.value, capturedStubWiFiCount.value, perf)
      }

      let singleN1Asset = [
        StubManifestAsset(
          manifestKey: "Wireless1,WiFiFW",
          relativePath: "Firmware/centauri/ftab.bin"
        )
      ]
      let validCentauriInputs = [
        LiveCapturedFileSource(relativePath: "ftab.bin", data: Data("FTAB".utf8)),
        LiveCapturedFileSource(relativePath: "centauri.j815ap.im4m", data: Data("IM4M".utf8)),
      ]

      // 1. Successful N1 Centauri extraction skips host Wi-Fi read and records stub:centauri.
      let ok = try await runCentauriCase(
        assets: singleN1Asset, centauriFiles: validCentauriInputs)
      XCTAssertEqual(ok.skipHost, true)
      XCTAssertEqual(ok.stubCount, 0)
      XCTAssertTrue(ok.perfLog.contains("\"phase\":\"stub_wifi_firmware\""))
      XCTAssertTrue(ok.perfLog.contains("\"wifi_source\":\"stub:centauri\""))

      // 2. Missing Centauri inputs still skip host Broadcom read but record stub:centauri-unavailable.
      let missing = try await runCentauriCase(assets: singleN1Asset, centauriFiles: [])
      XCTAssertEqual(missing.skipHost, true)
      XCTAssertEqual(missing.stubCount, 0)
      XCTAssertTrue(missing.perfLog.contains("\"wifi_source\":\"stub:centauri-unavailable\""))

      // 3. Personalization failure warning also records stub:centauri-unavailable.
      let skipped = try await runCentauriCase(
        assets: singleN1Asset,
        centauriFiles: validCentauriInputs,
        parserWarnings: [
          OfflineFirmwareWarning(
            code: "centauri_firmware_skipped",
            message: NativeCentauriFirmware.warningLine("bad ticket")
          )
        ]
      )
      XCTAssertEqual(skipped.skipHost, true)
      XCTAssertTrue(skipped.perfLog.contains("\"wifi_source\":\"stub:centauri-unavailable\""))

      // 4. Ambiguous N1 manifest (problem != nil) skips host Broadcom read and records unavailable.
      let ambiguous = try await runCentauriCase(
        assets: [
          StubManifestAsset(manifestKey: "Wireless1,A", relativePath: "Firmware/centauri/a.bin"),
          StubManifestAsset(manifestKey: "Wireless1,B", relativePath: "Firmware/centauri/b.bin"),
        ],
        centauriFiles: []
      )
      XCTAssertEqual(ambiguous.skipHost, true)
      XCTAssertTrue(ambiguous.perfLog.contains("\"wifi_source\":\"stub:centauri-unavailable\""))
    }

    func testM3On1483OTAPassesPreflightAndSetsIsOTA() async throws {
      let m3Host = HostFirmwareProfile(
        deviceClass: "j433ap",
        chipID: 0x8122,
        systemFirmwareVersion: "mBoot-20457.41.3",
        macOSVersion: "27.2",
        sfrRestoreVersion: "26.2.123.0.0,0",
        boardID: 0x08
      )
      let s = try buildScenario(
        candidateKind: "free",
        hostFirmware: m3Host,
        supportedFirmware: ["13.5", "14.8.3", "26.5.1", "26.6.2", "27.2"]
      )
      defer { try? FileManager.default.removeItem(at: s.workDir) }

      let transcript = try await s.executor.execute(
        s.package, authorization: s.authorization, operation: .install)
      XCTAssertEqual(s.fallback.callCount, 0)

      let validated = try AppleInstallerTrustCore().validateEngineTranscript(transcript)
      XCTAssertEqual(validated.completion, .awaitingRecovery)

      let stubRequest = try XCTUnwrap(s.stubBuilder.lastRequest)
      XCTAssertEqual(stubRequest.ipsw.version, "14.8.3")
      XCTAssertTrue(stubRequest.ipsw.isOTA)
      XCTAssertTrue(stubRequest.ipsw.url.path.hasSuffix(".zip"))
      XCTAssertNil(stubRequest.expectedPin)
      XCTAssertEqual(
        FirmwareCatalog.compiledOTAURLs,
        [stubRequest.ipsw.url.absoluteString]
      )
    }

    private func makeMinimalARM64PEUKI(uname: String) -> Data {
      let peOffset = 0x80
      let optionalSize = 112
      let sectionTableOffset = peOffset + 24 + optionalSize
      let unameOffset = 0x200
      let unameBytes = Data(uname.utf8) + Data([0])
      var data = Data(repeating: 0, count: unameOffset + unameBytes.count)
      data[0] = 0x4D
      data[1] = 0x5A
      var lePEOffset = UInt32(peOffset).littleEndian
      withUnsafeBytes(of: &lePEOffset) { data.replaceSubrange(60..<64, with: $0) }
      data.replaceSubrange(peOffset..<(peOffset + 4), with: Data([0x50, 0x45, 0x00, 0x00]))
      var machine = UInt16(0xAA64).littleEndian
      var sectionCount = UInt16(1).littleEndian
      var optSize = UInt16(optionalSize).littleEndian
      var optMagic = UInt16(0x020B).littleEndian
      withUnsafeBytes(of: &machine) {
        data.replaceSubrange((peOffset + 4)..<(peOffset + 6), with: $0)
      }
      withUnsafeBytes(of: &sectionCount) {
        data.replaceSubrange((peOffset + 6)..<(peOffset + 8), with: $0)
      }
      withUnsafeBytes(of: &optSize) {
        data.replaceSubrange((peOffset + 20)..<(peOffset + 22), with: $0)
      }
      withUnsafeBytes(of: &optMagic) {
        data.replaceSubrange((peOffset + 24)..<(peOffset + 26), with: $0)
      }
      data.replaceSubrange(
        sectionTableOffset..<(sectionTableOffset + 8), with: Data(".uname\0\0".utf8))
      var virtualSize = UInt32(unameBytes.count).littleEndian
      var rawSize = UInt32(unameBytes.count).littleEndian
      var rawOffset = UInt32(unameOffset).littleEndian
      withUnsafeBytes(of: &virtualSize) {
        data.replaceSubrange((sectionTableOffset + 8)..<(sectionTableOffset + 12), with: $0)
      }
      withUnsafeBytes(of: &rawSize) {
        data.replaceSubrange((sectionTableOffset + 16)..<(sectionTableOffset + 20), with: $0)
      }
      withUnsafeBytes(of: &rawOffset) {
        data.replaceSubrange((sectionTableOffset + 20)..<(sectionTableOffset + 24), with: $0)
      }
      data.replaceSubrange(unameOffset..<(unameOffset + unameBytes.count), with: unameBytes)
      return data
    }

    func testM3On272RefusesSignedKernel23ImageBeforeAnyDiskChangeIncludingReusedAsset() async throws
    {
      let m3Models: [(deviceClass: String, deviceIdentifier: String, chipID: UInt32)] = [
        ("j613ap", "apple,j613", 0x8122),
        ("j615ap", "apple,j615", 0x8122),
        ("j504ap", "apple,j504", 0x8122),
        ("j514sap", "apple,j514s", 0x6030),
        ("j516sap", "apple,j516s", 0x6030),
        ("j514cap", "apple,j514c", 0x6031),
        ("j516cap", "apple,j516c", 0x6031),
        ("j514map", "apple,j514m", 0x6034),
        ("j516map", "apple,j516m", 0x6034),
      ]

      for model in m3Models {
        // The 14-core M3 Max needs release 26, the others 24.
        let oldKernel = model.chipID == 0x6034 ? "7.3.0-25-1-ARCH" : "7.3.0-23-1-ARCH"
        let host = HostFirmwareProfile(
          deviceClass: model.deviceClass,
          chipID: model.chipID,
          systemFirmwareVersion: "mBoot-20457.41.3",
          macOSVersion: "27.2",
          sfrRestoreVersion: "26.2.123.0.0,0",
          boardID: 0x08
        )
        let s = try buildScenario(
          candidateKind: "free",
          hostFirmware: host,
          customPayloadRecoveryEntries: try Self.buildRecoveryBundleZIPEntries(
            supportedBootModes: ["raw", "macho-standard", "macho"]),
          extraESPEntries: [
            .init(path: "esp/aurora/stage1.macho", data: makeValidMachOStage1(), method: 0)
          ],
          supportedFirmware: ["13.5", "14.8.3", "26.5.1", "26.6.2", "27.2"],
          ukiData: makeMinimalARM64PEUKI(uname: oldKernel),
          ipswPinVerifierOverride: { _, _, _, _, _ in }
        )
        defer { try? FileManager.default.removeItem(at: s.workDir) }

        // Prove a Schema 4 signed edge catalog (no expiry, fresh rollback store)
        // admits this Dec 31 kernel-23 27.2 image and VerifiedArtifactStager
        // reuses the already-downloaded file on disk.
        let signingKey = Curve25519.Signing.PrivateKey()
        let publicKeyBytes = signingKey.publicKey.rawRepresentation
        let trustRoot = try AppOwnedTrustRoot(
          rawRepresentation: publicKeyBytes,
          expectedFingerprint: SHA256Digest(hashing: publicKeyBytes).rawValue
        )
        let engineBytes = try Data(contentsOf: s.package.engineURL)
        let metadataBytes = try Data(contentsOf: s.package.metadataURL)
        let payloadBytes = try Data(contentsOf: s.package.payloadURL)
        let catalogJSON: [String: Any] = [
          "schemaVersion": 4,
          "channel": "edge",
          "sequence": 1_798_684_976,
          "issuedAt": "2026-12-31T02:42:56Z",
          "installer": [
            "minimumVersion": "2.5.0",
            "latestVersion": "2.5.0",
            "downloadURL": "https://downloads.example.com/installer.dmg",
          ],
          "models": [
            [
              "deviceIdentifier": model.deviceIdentifier,
              "status": "enabled",
              "asahiInstallerTag": "v0.9.2",
              "asahiInstallerRevision": String(repeating: "a", count: 40),
              "asahiInstallerDataRevision": String(repeating: "b", count: 40),
              "downstreamRevision": String(repeating: "c", count: 40),
              "engineVersion": "v0.9.2-omarchy.20261226.84c12fd0118d",
              "engineDigest": SHA256Digest(hashing: engineBytes).rawValue,
              "metadataDigest": SHA256Digest(hashing: metadataBytes).rawValue,
              "payloadDigest": SHA256Digest(hashing: payloadBytes).rawValue,
              "evidenceRevision": "omarchy-mac-edge-2026.12.31-391de150e9e2-d45ccdd17aa3",
              "engineArtifact": [
                "sourceURL": "https://downloads.example.com/engine.tar.gz",
                "fileName": s.package.engineURL.lastPathComponent,
                "sizeBytes": engineBytes.count,
              ],
              "metadataArtifact": [
                "sourceURL": "https://downloads.example.com/installer_data.json",
                "fileName": s.package.metadataURL.lastPathComponent,
                "sizeBytes": metadataBytes.count,
              ],
              "payloadArtifact": [
                "sourceURL": "https://downloads.example.com/omarchy-test.zip",
                "fileName": s.package.payloadURL.lastPathComponent,
                "sizeBytes": payloadBytes.count,
              ],
            ]
          ],
        ]
        let catalogPayload = try JSONSerialization.data(
          withJSONObject: catalogJSON, options: [.sortedKeys])
        let catalogSignature = try signingKey.signature(for: catalogPayload)
        let validatedCatalog = try AppleInstallerTrustCore().validateSupportCatalog(
          payload: catalogPayload,
          signature: catalogSignature,
          trustRoot: trustRoot,
          now: Date(),
          expectedChannel: "edge",
          previouslyAccepted: nil,
          currentInstallerVersion: InstallerVersion("2.5.0"),
          installerVersionPolicy: .failClosed
        )
        let modelAdmission = validatedCatalog.admission(for: model.deviceIdentifier)
        guard case .admitted(let admission) = modelAdmission else {
          XCTFail("Signed Schema 4 catalog should admit \(model.deviceIdentifier)")
          return
        }
        let payloadArtifact = try XCTUnwrap(admission.delivery?.payload)
        let stagedPayload = try await VerifiedArtifactStager().stage(
          payloadArtifact,
          in: s.package.payloadURL.deletingLastPathComponent()
        )
        XCTAssertTrue(stagedPayload.reusedExistingFile)
        XCTAssertEqual(stagedPayload.fileURL.path, s.package.payloadURL.path)

        do {
          _ = try await s.executor.execute(
            s.package, authorization: s.authorization, operation: .install)
          XCTFail(
            "Expected kernel \(oldKernel) image on 27.2 to be refused for \(model.deviceClass)")
        } catch PinnedAsahiEngineExecutionError.engineFailed(let report) {
          XCTAssertEqual(report.notice.reason, .imageTooOldForFirmware)
          XCTAssertTrue(
            report.notice.diskUnchanged,
            "Refusal for \(model.deviceClass) must happen before any disk change")
          XCTAssertTrue(
            report.notice.summary.contains(oldKernel)
              && report.notice.summary.contains("27.2"),
            "Unexpected summary: \(report.notice.summary)")
        }
        XCTAssertEqual(s.disk.readResizeLimitsCalls, 0)
        XCTAssertEqual(s.disk.addPartitionCalls, 0)
        XCTAssertNil(s.stubBuilder.lastRequest)
      }
    }

    func testM3On272StopsOnACorruptedUKIBeforeAnyDiskChange() async throws {
      let host = HostFirmwareProfile(
        deviceClass: "j613ap",
        chipID: 0x8122,
        systemFirmwareVersion: "mBoot-20457.41.3",
        macOSVersion: "27.2",
        sfrRestoreVersion: "26.2.123.0.0,0",
        boardID: 0x08
      )
      let s = try buildScenario(
        candidateKind: "free",
        hostFirmware: host,
        customPayloadRecoveryEntries: try Self.buildRecoveryBundleZIPEntries(
          supportedBootModes: ["raw", "macho-standard", "macho"]),
        extraESPEntries: [
          .init(path: "esp/aurora/stage1.macho", data: makeValidMachOStage1(), method: 0)
        ],
        supportedFirmware: ["13.5", "14.8.3", "26.5.1", "26.6.2", "27.2"],
        ukiData: makeMinimalARM64PEUKI(uname: "7.3.0-24-1-ARCH"),
        ukiCRC32: 1,
        ipswPinVerifierOverride: { _, _, _, _, _ in }
      )
      defer { try? FileManager.default.removeItem(at: s.workDir) }

      do {
        _ = try await s.executor.execute(
          s.package, authorization: s.authorization, operation: .install)
        XCTFail("Expected a corrupted UKI to stop the install")
      } catch PinnedAsahiEngineExecutionError.engineFailed(let report) {
        XCTAssertTrue(report.notice.diskUnchanged)
      }
      XCTAssertEqual(s.disk.addPartitionCalls, 0)
      XCTAssertNil(s.stubBuilder.lastRequest)
    }

    func testM3On272AcceptsKernel24AndNewerAndUnknownFormsAndLeavesRCAndStableUntouched()
      async throws
    {
      let host = HostFirmwareProfile(
        deviceClass: "j613ap",
        chipID: 0x8122,
        systemFirmwareVersion: "mBoot-20457.41.3",
        macOSVersion: "27.2",
        sfrRestoreVersion: "26.2.123.0.0,0",
        boardID: 0x08
      )

      // 1. Real 24-1-ARCH, 24-0.1-ARCH test package, 7.4 RC, and unreadable/missing UKI pass.
      let passingUKIs: [Data?] = [
        makeMinimalARM64PEUKI(uname: "7.3.0-24-1-ARCH"),
        makeMinimalARM64PEUKI(uname: "7.3.0-24-0.1-ARCH"),
        makeMinimalARM64PEUKI(uname: "7.4.0-rc1-1-ARCH"),
        Data("NOT_A_PE_BINARY".utf8),
        nil,
      ]
      for ukiData in passingUKIs {
        let okEdge = try buildScenario(
          candidateKind: "free",
          hostFirmware: host,
          customPayloadRecoveryEntries: try Self.buildRecoveryBundleZIPEntries(
            supportedBootModes: ["raw", "macho-standard", "macho"]),
          extraESPEntries: [
            .init(path: "esp/aurora/stage1.macho", data: makeValidMachOStage1(), method: 0)
          ],
          supportedFirmware: ["13.5", "14.8.3", "26.5.1", "26.6.2", "27.2"],
          ukiData: ukiData,
          ipswPinVerifierOverride: { _, _, _, _, _ in }
        )
        defer { try? FileManager.default.removeItem(at: okEdge.workDir) }
        let edgeTranscript = try await okEdge.executor.execute(
          okEdge.package, authorization: okEdge.authorization, operation: .install)
        XCTAssertEqual(
          try AppleInstallerTrustCore().validateEngineTranscript(edgeTranscript).completion,
          .awaitingRecovery)
        XCTAssertEqual(okEdge.stubBuilder.lastRequest?.ipsw.version, "27.2")
      }

      // 2. RC / Stable (no 27.2 in supported_fw) with kernel 7.3.0-23-1-ARCH stays on 14.8.3.
      let rcStable = try buildScenario(
        candidateKind: "free",
        hostFirmware: host,
        customPayloadRecoveryEntries: try Self.buildRecoveryBundleZIPEntries(
          supportedBootModes: ["raw", "macho-standard", "macho"]),
        extraESPEntries: [
          .init(path: "esp/aurora/stage1.macho", data: makeValidMachOStage1(), method: 0)
        ],
        supportedFirmware: ["13.5", "14.8.3", "26.5.1", "26.6.2"],
        ukiData: makeMinimalARM64PEUKI(uname: "7.3.0-23-1-ARCH")
      )
      defer { try? FileManager.default.removeItem(at: rcStable.workDir) }
      let rcTranscript = try await rcStable.executor.execute(
        rcStable.package, authorization: rcStable.authorization, operation: .install)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(rcTranscript).completion,
        .awaitingRecovery)
      XCTAssertEqual(rcStable.stubBuilder.lastRequest?.ipsw.version, "14.8.3")
    }

    func testJ613On272Uses26B123SixGBStubAndMachOStandardAndRefusesMissingStage1BeforeDiskChange()
      async throws
    {
      let host = HostFirmwareProfile(
        deviceClass: "j613ap",
        chipID: 0x8122,
        systemFirmwareVersion: "mBoot-20457.41.3",
        macOSVersion: "27.2",
        sfrRestoreVersion: "26.2.123.0.0,0",
        boardID: 0x08
      )

      // 1. Complete J613 27.2 install verifies build 26B123, 6 GB stub partition,
      //    and macho-standard boot mode in staged Recovery config.
      let ok = try buildScenario(
        candidateKind: "free",
        hostFirmware: host,
        customPayloadRecoveryEntries: try Self.buildRecoveryBundleZIPEntries(
          supportedBootModes: ["raw", "macho-standard", "macho"]),
        extraESPEntries: [
          .init(path: "esp/aurora/stage1.macho", data: makeValidMachOStage1(), method: 0)
        ],
        supportedFirmware: ["13.5", "14.8.3", "26.5.1", "26.6.2", "27.2"],
        ukiData: makeMinimalARM64PEUKI(uname: "7.3.0-24-1-ARCH"),
        ipswPinVerifierOverride: { _, _, _, _, _ in }
      )
      defer { try? FileManager.default.removeItem(at: ok.workDir) }
      let transcript = try await ok.executor.execute(
        ok.package, authorization: ok.authorization, operation: .install)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(transcript).completion,
        .awaitingRecovery)

      let stubRequest = try XCTUnwrap(ok.stubBuilder.lastRequest)
      XCTAssertEqual(stubRequest.ipsw.version, "27.2")
      XCTAssertEqual(stubRequest.expectedPin?.build, "26B123")
      let stubPartition = try XCTUnwrap(ok.disk.partitions.first { $0.uuid == stubPartUUID })
      XCTAssertEqual(stubPartition.sizeBytes, FirmwareCatalog.macOS26StubSizeBytes)
      let configURL = try RecoveryInstallData.configuration(
        system: ok.disk.stubSystemMountURL,
        appName: InstallerProductIdentity.recoveryAppBundleName
      )
      let configJSON =
        try JSONSerialization.jsonObject(with: Data(contentsOf: configURL)) as? [String: Any]
      XCTAssertEqual(configJSON?["bootMode"] as? String, "macho-standard")

      // 2. Without esp/aurora/stage1.macho, preflight refuses before any partition command runs.
      let missingStage1 = try buildScenario(
        candidateKind: "free",
        hostFirmware: host,
        customPayloadRecoveryEntries: try Self.buildRecoveryBundleZIPEntries(
          supportedBootModes: ["raw", "macho-standard", "macho"]),
        extraESPEntries: [],
        supportedFirmware: ["13.5", "14.8.3", "26.5.1", "26.6.2", "27.2"],
        ukiData: makeMinimalARM64PEUKI(uname: "7.3.0-24-1-ARCH"),
        ipswPinVerifierOverride: { _, _, _, _, _ in }
      )
      defer { try? FileManager.default.removeItem(at: missingStage1.workDir) }
      do {
        _ = try await missingStage1.executor.execute(
          missingStage1.package, authorization: missingStage1.authorization, operation: .install)
        XCTFail("Expected missing stage1.macho on J613 27.2 to be refused")
      } catch PinnedAsahiEngineExecutionError.engineFailed(let report) {
        XCTAssertTrue(report.notice.diskUnchanged)
        XCTAssertTrue(
          report.notice.summary.contains("esp/aurora/stage1.macho"),
          "Unexpected summary: \(report.notice.summary)")
      }
      XCTAssertEqual(missingStage1.disk.readResizeLimitsCalls, 0)
      XCTAssertEqual(missingStage1.disk.addPartitionCalls, 0)
      XCTAssertNil(missingStage1.stubBuilder.lastRequest)
    }

    private func seedRecord5PreparedStubJournal(
      scenario: Scenario,
      hostFirmware: HostFirmwareProfile,
      stubSizeBytes: UInt64
    ) throws -> NativeStage1ExecutionJournal {
      let metadataData = try Data(contentsOf: scenario.package.metadataURL)
      let parsedMeta = try NativeFullOSPackageMetadata.parse(from: metadataData)
      let planner = NativeInstallPlanner()
      let inspection = try planner.inspect(
        topology: scenario.disk.currentTopology(),
        firmware: hostFirmware,
        metadata: parsedMeta.toPlannerMetadata(),
        requireFirmwareEligibility: false
      )
      let validatedInventory = try XCTUnwrap(inspection.validated.inventory)
      let inventoryMessage = EngineInventoryMessage(
        layoutDigest: validatedInventory.layoutDigest,
        systemStoreIdentifier: validatedInventory.systemStoreIdentifier,
        candidates: validatedInventory.candidates.map {
          EngineInstallCandidate(
            kind: $0.kind,
            sourceIdentifier: $0.sourceIdentifier,
            offsetBytes: $0.offsetBytes,
            lengthBytes: $0.lengthBytes,
            minimumInstallBytes: $0.minimumInstallBytes,
            minimumContainerBytes: $0.minimumContainerBytes,
            identityDigest: $0.identityDigest,
            recommendedInstallBytes: $0.recommendedInstallBytes,
            recommendedContainerBytes: $0.recommendedContainerBytes
          )
        }
      )
      let identity = try XCTUnwrap(scenario.package.parsedIdentity)
      let planMessage = EnginePlanMessage(
        planDigest: scenario.request.planDigest,
        deviceIdentifier: scenario.request.deviceIdentifier,
        storeIdentifier: scenario.request.storeIdentifier,
        layoutDigest: scenario.request.layoutDigest,
        candidateKind: scenario.request.candidateKind,
        sourceIdentifier: scenario.request.sourceIdentifier,
        offsetBytes: scenario.request.offsetBytes,
        lengthBytes: scenario.request.lengthBytes,
        engineVersion: scenario.request.engineVersion,
        engineDigest: identity.engineDigest,
        metadataDigest: identity.metadataDigest,
        payloadDigest: identity.payloadDigest,
        repairManifestDigest: identity.repairManifestDigest,
        requiredHumanSteps: scenario.request.requiredHumanSteps
      )
      let journal = try NativeStage1ExecutionJournal(
        workingDirectory: scenario.workDir,
        bindingDigest: scenario.package.bindingDigest
      )
      try journal.appendInspection(
        EngineInspectionMessage(
          deviceIdentifier: scenario.request.deviceIdentifier,
          support: "supported"
        )
      )
      _ = try journal.recordOrMergeInventory(inventoryMessage)
      try journal.appendPlan(planMessage)
      try journal.appendEvent(
        planDigest: scenario.request.planDigest, name: "apfs_preparation_started")
      let preparedStub = StoragePartition(
        identifier: "disk0s4",
        uuid: stubPartUUID,
        contentType: "Apple_APFS",
        offsetBytes: scenario.request.offsetBytes,
        sizeBytes: stubSizeBytes
      )
      scenario.disk.partitions.append(preparedStub)
      let evidenceData = try APFSTargetPreparedEvidence(
        offsetBytes: preparedStub.offsetBytes,
        partitionIdentifier: preparedStub.identifier,
        planDigest: scenario.request.planDigest,
        sizeBytes: preparedStub.sizeBytes,
        uuid: preparedStub.uuid
      ).canonicalJSONData()
      try journal.appendCheckpoint(
        planDigest: scenario.request.planDigest,
        identifier: "apfs-target-prepared",
        phase: "apfs_preparation",
        evidenceData: evidenceData
      )
      return journal
    }

    func testApp250ResumeOn272KeepsStarted1483FirmwareAndRefusesIncompatiblePayloadBeforeRecord6()
      async throws
    {
      let host272 = HostFirmwareProfile(
        deviceClass: "j613ap",
        chipID: 0x8122,
        systemFirmwareVersion: "mBoot-20457.41.3",
        macOSVersion: "27.2",
        sfrRestoreVersion: "26.2.123.0.0,0",
        boardID: 0x08
      )

      // 1. App 2.5.0 created a 2.5 GB APFS stub (for 14.8.3) and stopped at Record 5.
      //    Resuming on macOS 27.2 with the same edge catalog must keep 14.8.3 (2.5 GB)
      //    instead of writing Record 6 and trying a 6 GB 27.2 stub in the 2.5 GB partition.
      let resume250 = try buildScenario(
        candidateKind: "free",
        hostFirmware: host272,
        customPayloadRecoveryEntries: try Self.buildRecoveryBundleZIPEntries(
          supportedBootModes: ["raw", "macho-standard", "macho"]),
        extraESPEntries: [
          .init(path: "esp/aurora/stage1.macho", data: makeValidMachOStage1(), method: 0)
        ],
        supportedFirmware: ["13.5", "14.8.3", "26.5.1", "26.6.2", "27.2"],
        ukiData: makeMinimalARM64PEUKI(uname: "7.3.0-24-1-ARCH"),
        ipswPinVerifierOverride: { _, _, _, _, _ in }
      )
      defer { try? FileManager.default.removeItem(at: resume250.workDir) }
      _ = try seedRecord5PreparedStubJournal(
        scenario: resume250,
        hostFirmware: host272,
        stubSizeBytes: FirmwareCatalog.defaultStubSizeBytes
      )
      let transcript1 = try await resume250.executor.execute(
        resume250.package, authorization: resume250.authorization, operation: .install)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(transcript1).completion,
        .awaitingRecovery)
      XCTAssertEqual(resume250.stubBuilder.lastRequest?.ipsw.version, "14.8.3")
      XCTAssertEqual(resume250.stubBuilder.lastRequest?.ipsw.isOTA, true)
      XCTAssertEqual(resume250.disk.addPartitionCalls, 3)

      // 2. Same 2.5 GB 14.8.3 resume without stage1.macho and with kernel 7.3.0-23:
      //    Record 5 keeps 14.8.3 (bypassing 27.2-only Mach-O and kernel guards),
      //    and Records 7 and 8 (Recovery retry) also keep 14.8.3 on macOS 27.2.
      let resumeRaw1483 = try buildScenario(
        candidateKind: "free",
        hostFirmware: host272,
        customPayloadRecoveryEntries: try Self.buildRecoveryBundleZIPEntries(
          supportedBootModes: ["raw", "macho-standard", "macho"]),
        extraESPEntries: [],
        supportedFirmware: ["13.5", "14.8.3", "26.5.1", "26.6.2", "27.2"],
        ukiData: makeMinimalARM64PEUKI(uname: "7.3.0-23-1-ARCH"),
        ipswPinVerifierOverride: { _, _, _, _, _ in }
      )
      defer { try? FileManager.default.removeItem(at: resumeRaw1483.workDir) }
      let rawJournal = try seedRecord5PreparedStubJournal(
        scenario: resumeRaw1483,
        hostFirmware: host272,
        stubSizeBytes: FirmwareCatalog.defaultStubSizeBytes
      )
      let rawTranscript = try await resumeRaw1483.executor.execute(
        resumeRaw1483.package, authorization: resumeRaw1483.authorization, operation: .install)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(rawTranscript).completion,
        .awaitingRecovery)
      XCTAssertEqual(resumeRaw1483.stubBuilder.lastRequest?.ipsw.version, "14.8.3")

      let rawLines = rawTranscript.dropLast().split(
        separator: 0x0A, omittingEmptySubsequences: false)
      XCTAssertEqual(rawLines.count, 10)
      for recordCount in [7, 8] {
        var prefix = Data()
        for idx in 0..<recordCount {
          prefix.append(rawLines[idx])
          prefix.append(0x0A)
        }
        try prefix.write(to: rawJournal.journalURL)
        _ = Darwin.chmod(rawJournal.journalURL.path, 0o600)
        _ = try await resumeRaw1483.executor.execute(
          resumeRaw1483.package,
          authorization: resumeRaw1483.authorization,
          operation: recordCount == 8 ? .retryRecoveryAuthorization : .install
        )
      }
      XCTAssertEqual(resumeRaw1483.blesser.callCount, 3)

      // 3. A 2.5 GB prepared stub resumed against a 27.2-only image (no 14.8.3 in supported_fw)
      //    must fail closed BEFORE writing Record 6 (stub_and_esp_started) or calling buildStub.
      let incompatible = try buildScenario(
        candidateKind: "free",
        hostFirmware: host272,
        customPayloadRecoveryEntries: try Self.buildRecoveryBundleZIPEntries(
          supportedBootModes: ["raw", "macho-standard", "macho"]),
        extraESPEntries: [
          .init(path: "esp/aurora/stage1.macho", data: makeValidMachOStage1(), method: 0)
        ],
        supportedFirmware: ["27.2"],
        ukiData: makeMinimalARM64PEUKI(uname: "7.3.0-24-1-ARCH"),
        ipswPinVerifierOverride: { _, _, _, _, _ in }
      )
      defer { try? FileManager.default.removeItem(at: incompatible.workDir) }
      let incompatJournal = try seedRecord5PreparedStubJournal(
        scenario: incompatible,
        hostFirmware: host272,
        stubSizeBytes: FirmwareCatalog.defaultStubSizeBytes
      )
      do {
        _ = try await incompatible.executor.execute(
          incompatible.package, authorization: incompatible.authorization, operation: .install)
        XCTFail("Expected 2.5 GB prepared stub against 27.2-only payload to fail closed")
      } catch PinnedAsahiEngineExecutionError.engineFailed {
        // Expected preparedResumeMismatch before Record 6.
      }
      let linesAfterRefusal = try Data(contentsOf: incompatJournal.journalURL)
        .dropLast()
        .split(separator: 0x0A, omittingEmptySubsequences: false)
      XCTAssertEqual(
        linesAfterRefusal.count, 5, "Record 6 stub_and_esp_started must not be written")
      XCTAssertNil(incompatible.stubBuilder.lastRequest)

      // 4. A 6 GB prepared stub on macOS 27.2 stays on 27.2 (26B123, macho-standard).
      let resume272 = try buildScenario(
        candidateKind: "free",
        hostFirmware: host272,
        customPayloadRecoveryEntries: try Self.buildRecoveryBundleZIPEntries(
          supportedBootModes: ["raw", "macho-standard", "macho"]),
        extraESPEntries: [
          .init(path: "esp/aurora/stage1.macho", data: makeValidMachOStage1(), method: 0)
        ],
        supportedFirmware: ["13.5", "14.8.3", "26.5.1", "26.6.2", "27.2"],
        ukiData: makeMinimalARM64PEUKI(uname: "7.3.0-24-1-ARCH"),
        ipswPinVerifierOverride: { _, _, _, _, _ in }
      )
      defer { try? FileManager.default.removeItem(at: resume272.workDir) }
      _ = try seedRecord5PreparedStubJournal(
        scenario: resume272,
        hostFirmware: host272,
        stubSizeBytes: FirmwareCatalog.macOS26StubSizeBytes
      )
      let transcript272 = try await resume272.executor.execute(
        resume272.package, authorization: resume272.authorization, operation: .install)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(transcript272).completion,
        .awaitingRecovery)
      XCTAssertEqual(resume272.stubBuilder.lastRequest?.ipsw.version, "27.2")
      XCTAssertEqual(resume272.stubBuilder.lastRequest?.expectedPin?.build, "26B123")
    }

    func testApp250M4ResumeOn272NeverMixesFirmwareAtRecords5And7And8() async throws {
      // App 2.5.0 installs 26.6.2 on this M4. 26.6.2 and 27.2 share the 6 GB stub
      // size, so the partition size can't show which one an install started on.
      let allFirmware = ["13.5", "14.8.3", "26.5.1", "26.6.2", "27.2"]
      let host272 = HostFirmwareProfile(
        deviceClass: "j604ap",
        chipID: 0x8132,
        systemFirmwareVersion: "mBoot-20457.41.3",
        macOSVersion: "27.2",
        sfrRestoreVersion: "26.2.123.0.0,0",
        boardID: 0x08
      )
      let host2662 = HostFirmwareProfile(
        deviceClass: "j604ap",
        chipID: 0x8132,
        systemFirmwareVersion: "mBoot-18000.161.10",
        macOSVersion: "26.6.2",
        sfrRestoreVersion: "25.7.83.0.0,0",
        boardID: 0x08
      )
      XCTAssertEqual(
        try FirmwareCatalog.current.defaultIPSW(host: host272, supportedFirmware: allFirmware)?
          .version, "27.2")

      func scenario(_ host: HostFirmwareProfile, firmware: [String]) throws -> Scenario {
        try buildScenario(
          candidateKind: "free",
          hostFirmware: host,
          customPayloadRecoveryEntries: try Self.buildRecoveryBundleZIPEntries(
            supportedBootModes: ["raw", "macho-standard", "macho"]),
          extraESPEntries: [
            .init(path: "esp/aurora/stage1.macho", data: makeValidMachOStage1(), method: 0),
            .init(path: "esp/m1n1/boot-ctxr.bin", data: Data("STAGE2_CTXR".utf8), method: 0),
          ],
          supportedFirmware: firmware,
          ukiData: makeMinimalARM64PEUKI(uname: "7.3.0-24-1-ARCH"),
          ipswPinVerifierOverride: { _, _, _, _, _ in }
        )
      }
      func stubVersion(_ scenario: Scenario) throws -> String? {
        // The installer disables the version file when it finishes the stub.
        let coreServices = scenario.disk.stubSystemMountURL.appendingPathComponent(
          "System/Library/CoreServices")
        let url = try XCTUnwrap(
          ["SystemVersion.plist", "SystemVersion-disabled.plist"]
            .map { coreServices.appendingPathComponent($0) }
            .first { FileManager.default.fileExists(atPath: $0.path) })
        let plist = try PropertyListSerialization.propertyList(
          from: Data(contentsOf: url), format: nil)
        return (plist as? [String: Any])?["ProductVersion"] as? String
      }
      func bootMode(_ scenario: Scenario) throws -> String? {
        let url = try RecoveryInstallData.configuration(
          system: scenario.disk.stubSystemMountURL,
          appName: InstallerProductIdentity.recoveryAppBundleName)
        let config = try JSONSerialization.jsonObject(with: Data(contentsOf: url))
        return (config as? [String: Any])?["bootMode"] as? String
      }
      func stubFiles(_ scenario: Scenario) throws -> [String: Data] {
        let root = scenario.disk.stubSystemMountURL
        var files: [String: Data] = [:]
        for path in try FileManager.default.subpathsOfDirectory(atPath: root.path) {
          let url = root.appendingPathComponent(path)
          if try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true {
            files[path] = try Data(contentsOf: url)
          }
        }
        return files
      }

      // Record 5: the partition is made but still empty, so all of 27.2 goes in.
      let record5 = try scenario(host272, firmware: allFirmware)
      defer { try? FileManager.default.removeItem(at: record5.workDir) }
      _ = try seedRecord5PreparedStubJournal(
        scenario: record5, hostFirmware: host272,
        stubSizeBytes: FirmwareCatalog.macOS26StubSizeBytes)
      let transcript5 = try await record5.executor.execute(
        record5.package, authorization: record5.authorization, operation: .install)
      XCTAssertEqual(
        try AppleInstallerTrustCore().validateEngineTranscript(transcript5).completion,
        .awaitingRecovery)
      XCTAssertEqual(record5.stubBuilder.lastRequest?.ipsw.version, "27.2")
      XCTAssertEqual(record5.stubBuilder.lastRequest?.expectedPin?.build, "26B123")
      XCTAssertEqual(try stubVersion(record5), "27.2")
      XCTAssertEqual(try bootMode(record5), "macho")
      let prepared = try XCTUnwrap(record5.disk.partitions.first { $0.uuid == stubPartUUID })
      XCTAssertEqual(prepared.sizeBytes, FirmwareCatalog.macOS26StubSizeBytes)

      // Record 5 with system firmware still on 26.6.2: stays on 26.6.2.
      let older = try scenario(host2662, firmware: allFirmware)
      defer { try? FileManager.default.removeItem(at: older.workDir) }
      _ = try seedRecord5PreparedStubJournal(
        scenario: older, hostFirmware: host2662,
        stubSizeBytes: FirmwareCatalog.macOS26StubSizeBytes)
      _ = try await older.executor.execute(
        older.package, authorization: older.authorization, operation: .install)
      XCTAssertEqual(older.stubBuilder.lastRequest?.ipsw.version, "26.6.2")
      XCTAssertEqual(try stubVersion(older), "26.6.2")

      // Records 7 and 8: 26.6.2 is already on disk. Leaving 27.2 out of the
      // metadata for the first run gives the install app 2.5.0 would have made.
      let written = try scenario(host272, firmware: allFirmware.dropLast())
      defer { try? FileManager.default.removeItem(at: written.workDir) }
      let transcript = try await written.executor.execute(
        written.package, authorization: written.authorization, operation: .install)
      XCTAssertEqual(written.stubBuilder.lastRequest?.ipsw.version, "26.6.2")
      XCTAssertEqual(try bootMode(written), "macho")
      let filesBefore = try stubFiles(written)

      var metadata = try XCTUnwrap(
        try JSONSerialization.jsonObject(with: Data(contentsOf: written.package.metadataURL))
          as? [String: Any])
      var osList = try XCTUnwrap(metadata["os_list"] as? [[String: Any]])
      osList[0]["supported_fw"] = allFirmware
      metadata["os_list"] = osList
      try JSONSerialization.data(withJSONObject: metadata, options: [.sortedKeys])
        .write(to: written.package.metadataURL)

      let journal = try NativeStage1ExecutionJournal(
        workingDirectory: written.workDir, bindingDigest: written.package.bindingDigest)
      let lines = transcript.dropLast().split(separator: 0x0A, omittingEmptySubsequences: false)
      XCTAssertEqual(lines.count, 10)
      let partitionsBefore = written.disk.partitions
      for recordCount in [7, 8] {
        var prefix = Data()
        for line in lines.prefix(recordCount) {
          prefix.append(line)
          prefix.append(0x0A)
        }
        try prefix.write(to: journal.journalURL)
        _ = Darwin.chmod(journal.journalURL.path, 0o600)
        written.stubBuilder.lastRequest = nil
        let resumed = try await written.executor.execute(
          written.package,
          authorization: written.authorization,
          operation: recordCount == 8 ? .retryRecoveryAuthorization : .install
        )
        XCTAssertEqual(
          try AppleInstallerTrustCore().validateEngineTranscript(resumed).completion,
          .awaitingRecovery)
        XCTAssertNil(written.stubBuilder.lastRequest, "record \(recordCount) must not rebuild")
        XCTAssertEqual(try stubVersion(written), "26.6.2", "record \(recordCount)")
        XCTAssertEqual(try stubFiles(written), filesBefore, "record \(recordCount)")
        XCTAssertEqual(written.disk.partitions, partitionsBefore, "record \(recordCount)")
      }
      XCTAssertEqual(written.blesser.callCount, 3)
    }

    func testSelectedRestoreURLAllowlistRejectsUntrustedOrQueryZIPs() throws {
      let compiledOTARaw = try XCTUnwrap(
        FirmwareCatalog.current.ipswVersions.first { $0.version == "14.8.3" }?.url
      )
      let compiledOTAURL = try XCTUnwrap(URL(string: compiledOTARaw))
      XCTAssertTrue(NativeStage1InstallExecutor.isAllowedSelectedRestoreURL(compiledOTAURL))
      XCTAssertFalse(CompiledHardwareCapabilityCeiling.isAllowedIPSWURL(compiledOTAURL))

      let rejected = [
        compiledOTARaw.replacingOccurrences(
          of: "https://updates.cdn-apple.com/",
          with: "https://evil.example.com/"
        ),
        "\(compiledOTARaw)?token=abc",
        "\(compiledOTARaw)#frag",
        compiledOTARaw.replacingOccurrences(of: "https://", with: "http://"),
        compiledOTARaw.replacingOccurrences(
          of: "/2025FallFCS/",
          with: "/2025FallFCS/../2025FallFCS/"
        ),
        "https://updates.cdn-apple.com/2026FallFCS/ota/uncompiled.zip",
      ]
      for raw in rejected {
        let url = try XCTUnwrap(URL(string: raw))
        XCTAssertFalse(
          NativeStage1InstallExecutor.isAllowedSelectedRestoreURL(url),
          "Expected preflight restore URL check to refuse \(raw)"
        )
      }
    }
  }
#endif
