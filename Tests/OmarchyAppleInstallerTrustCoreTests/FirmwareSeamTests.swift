#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class FirmwareSeamTests: XCTestCase {
    private var tempRoot: URL!

    override func setUpWithError() throws {
      try super.setUpWithError()
      let base = FileManager.default.temporaryDirectory.appendingPathComponent(
        "omarchy-fw-seam-tests-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      try FileManager.default.createDirectory(
        at: base,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      guard let real = FirmwareBundlePOSIX.realpathString(at: base.path) else {
        XCTFail("could not resolve tempRoot")
        return
      }
      tempRoot = URL(fileURLWithPath: real, isDirectory: true)
      _ = chmod(tempRoot.path, 0o700)
    }

    override func tearDownWithError() throws {
      if let tempRoot {
        try? FileManager.default.removeItem(at: tempRoot)
      }
      try super.tearDownWithError()
    }

    // MARK: - Helpers

    private func repoRootURL() -> URL {
      // Tests/OmarchyAppleInstallerTrustCoreTests/FirmwareSeamTests.swift -> repo root
      URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
    }

    private func makePrivateDir(_ name: String) throws -> URL {
      let dir = tempRoot.appendingPathComponent(name, isDirectory: true)
      try FileManager.default.createDirectory(
        at: dir,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      _ = chmod(dir.path, 0o700)
      return dir
    }

    private func sha256Hex(_ data: Data) -> String {
      SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private func makeISPBlob(magic: UInt32, size: Int, fill: UInt8) -> Data {
      let aligned = (size + 63) & ~63
      var data = Data()
      let words: [UInt32] = [magic, 1, 0, 0, 0x0100_0000, 0x0001_0000, 0, 0x03C0_0000]
      for w in words {
        var be = w.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
      }
      data.append(Data(repeating: fill, count: aligned - 32))
      let rem = data.count % 0x1000
      if rem != 0 {
        data.append(Data(repeating: 0, count: 0x1000 - rem))
      }
      return data
    }

    private func makeSyntheticKernelcache(asmediaPayload: Data? = nil) -> Data {
      let payload = asmediaPayload ?? Data(repeating: 0xAB, count: 0x18000)
      var raw = Data("KERNEL_PREFIX".utf8)
      raw.append(Data("2214A_RCFG".utf8))
      raw.append(Data(repeating: 0, count: 0x2F - 10))
      var sizeLE = UInt32(payload.count).littleEndian
      withUnsafeBytes(of: &sizeLE) { raw.append(contentsOf: $0) }
      raw.append(payload)
      return makeIM4P(name: "krnl", payload: raw)
    }

    private func makeIM4P(name: String, payload: Data, desc: String = "synthetic") -> Data {
      der(
        0x30,
        der(0x16, Data("IM4P".utf8))
          + der(0x16, Data(name.utf8))
          + der(0x16, Data(desc.utf8))
          + der(0x04, payload)
      )
    }

    private func makeTrackpadMTFWIM4P(deviceKey: String) -> Data {
      let xml =
        "<dict><key>\(deviceKey)</key><array>"
        + "<dict><key>Type</key><string>Config</string>"
        + "<key>Config</key><dict><key>Interface Config</key><array>"
        + "<dict><key>bInterfaceNumber</key><integer>0</integer></dict>"
        + "</array></dict></dict></array></dict>"
      return makeIM4P(name: "mtfw", payload: Data(xml.utf8))
    }

    private func makeLSCIBlob() -> Data {
      var bytes = [UInt8](repeating: 0, count: 156)
      bytes[0] = 0x05
      bytes[1] = 0x04
      bytes[4] = 156
      bytes[5] = 0
      // Five signed Q16 coefficients at offset 28
      let coeffs: [Int32] = [65536, 131072, -32768, 65536, 0]
      for (i, c) in coeffs.enumerated() {
        var le = c.littleEndian
        withUnsafeBytes(of: &le) { buf in
          for (j, b) in buf.enumerated() { bytes[28 + i * 4 + j] = b }
        }
      }
      for offset in [58, 60, 62, 64, 66, 68] {
        bytes[offset] = 255
        bytes[offset + 1] = 0
      }
      return Data(bytes)
    }

    private func makePlist(_ object: Any) throws -> Data {
      try PropertyListSerialization.data(fromPropertyList: object, format: .xml, options: 0)
    }

    private func der(_ tag: UInt8, _ body: Data) -> Data {
      var out = Data([tag])
      let n = body.count
      if n < 0x80 {
        out.append(UInt8(n))
      } else {
        var lenBytes: [UInt8] = []
        var rem = n
        while rem > 0 {
          lenBytes.insert(UInt8(rem & 0xFF), at: 0)
          rem >>= 8
        }
        out.append(0x80 | UInt8(lenBytes.count))
        out.append(contentsOf: lenBytes)
      }
      out.append(body)
      return out
    }

    private func makeSyntheticFSC2IMG4() -> Data {
      let payload = Data("CALB".utf8) + Data(repeating: 0x5A, count: 300)
      let im4p = der(
        0x30,
        der(0x16, Data("IM4P".utf8))
          + der(0x16, Data("FSC2".utf8))
          + der(0x16, Data("mesa".utf8))
          + der(0x04, payload)
      )
      let manifest = der(0xA0, der(0x30, der(0x16, Data("IM4M".utf8))))
      return der(0x30, der(0x16, Data("IMG4".utf8)) + im4p + manifest)
    }

    private func makeSyntheticSeal() -> Data {
      der(
        0x30,
        der(0x16, Data("IM4M".utf8))
          + der(0x02, Data([0]))
          + der(0x04, Data("sealing manifest".utf8))
      )
    }

    private func writeMinimalReferenceAsahiFirmwarePackage(at parentDir: URL) throws -> URL {
      let pkgRoot = parentDir.appendingPathComponent("ref_asahi_pkg", isDirectory: true)
      let pkgDir = pkgRoot.appendingPathComponent("asahi_firmware", isDirectory: true)
      try FileManager.default.createDirectory(
        at: pkgDir,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      try "".write(
        to: pkgDir.appendingPathComponent("__init__.py"),
        atomically: true,
        encoding: .utf8
      )

      let cpioPy = """
        import os.path, tarfile

        class CPIO:
            DIR = 0o040755
            FILE = 0o100644
            def __init__(self, filename):
                self.fd = open(filename, "wb")
                self.closed = False
                self.dirs = set()
                self.inode = 1
                self.nlink = {}
                self.nlinkoff = {}
                self.inodemap = {}
            def cpio_hdr(self, name, mode, size, target=None):
                if target is not None:
                    inode = self.inodemap[target]
                    self.nlink[inode] += 1
                    p = self.fd.tell()
                    for i in self.nlinkoff[inode]:
                        self.fd.seek(i)
                        self.fd.write(b"%08x" % self.nlink[inode])
                    self.fd.seek(p)
                else:
                    inode = self.inode
                    self.inode += 1
                    self.nlink[inode] = 1
                    self.nlinkoff[inode] = []
                self.inodemap[name] = inode
                p = self.fd.tell()
                if p & 3:
                    self.fd.write(bytes(4 - (p & 3)))
                self.fd.write(b"070701")
                self.nlinkoff[inode].append(self.fd.tell() + 8 * 4)
                hdr = [inode, mode, 0, 0, self.nlink[inode], 0, size, 0, 0, 0, 0, len(name) + 1, 0]
                self.fd.write(b"".join(b"%08x" % i for i in hdr))
                self.fd.write(name.encode("ascii") + b"\\x00")
                p = self.fd.tell()
                if p & 3:
                    self.fd.write(bytes(4 - (p & 3)))
            def addfile(self, ti, fd):
                path = ""
                for i in ti.name.split("/")[:-1]:
                    if not i:
                        continue
                    path = os.path.join(path, i)
                    if path not in self.dirs:
                        self.cpio_hdr(path, self.DIR, 0)
                        self.dirs.add(path)
                if ti.type == tarfile.LNKTYPE:
                    self.cpio_hdr(ti.name, self.FILE, 0, ti.linkname)
                elif ti.type == tarfile.REGTYPE:
                    self.cpio_hdr(ti.name, self.FILE, ti.size)
                    self.fd.write(fd.read())
            def close(self):
                if self.closed:
                    return
                self.closed = True
                self.cpio_hdr("TRAILER!!!", self.FILE, 0)
                self.fd.close()
        """
      try cpioPy.write(
        to: pkgDir.appendingPathComponent("cpio.py"),
        atomically: true,
        encoding: .utf8
      )

      let corePy = """
        import io, os, tarfile
        from hashlib import sha256
        from . import cpio

        UBOOT_FILES = {"asmedia/asm2214a-apple.bin"}

        class FWFile:
            def __init__(self, name, data):
                self.name = name
                self.data = data
                self.sha = sha256(data).hexdigest()

        class FWPackage:
            def __init__(self, path):
                self.closed = False
                self.path = path
                self.tarfile = tarfile.open(os.path.join(path, "firmware.tar"), mode="w")
                self.cpiofile = cpio.CPIO(os.path.join(path, "firmware.cpio"))
                self.hashes = {}
                self.manifest = []
            def add_file(self, name, data):
                ti = tarfile.TarInfo(name)
                fd = None
                if data.sha in self.hashes:
                    ti.type = tarfile.LNKTYPE
                    ti.linkname = self.hashes[data.sha]
                    self.manifest.append(f"LINK {name} {ti.linkname}")
                else:
                    ti.type = tarfile.REGTYPE
                    ti.size = len(data.data)
                    fd = io.BytesIO(data.data)
                    self.hashes[data.sha] = name
                    self.manifest.append(f"FILE {name} SHA256 {data.sha}")
                self.tarfile.addfile(ti, fd)
                if fd is not None:
                    fd.seek(0)
                ti.name = os.path.join("vendorfw", ti.name)
                if ti.linkname:
                    ti.linkname = os.path.join("vendorfw", ti.linkname)
                self.cpiofile.addfile(ti, fd)
                if name in UBOOT_FILES:
                    out = os.path.join(self.path, "u-boot", name)
                    os.makedirs(os.path.dirname(out), exist_ok=True)
                    with open(out, "wb") as f:
                        f.write(data.data)
            def add_files(self, it):
                for name, data in it:
                    self.add_file(name, data)
            def close(self):
                if self.closed:
                    return
                self.closed = True
                ti = tarfile.TarInfo("vendorfw/.vendorfw.manifest")
                ti.type = tarfile.REGTYPE
                buf = io.BytesIO("".join(i + "\\n" for i in self.manifest).encode("ascii"))
                ti.size = len(buf.getvalue())
                self.cpiofile.addfile(ti, buf)
                self.tarfile.close()
                self.cpiofile.close()
                with open(os.path.join(self.path, "manifest.txt"), "w", encoding="utf-8") as f:
                    for i in self.manifest:
                        f.write(i + "\\n")
        """
      try corePy.write(
        to: pkgDir.appendingPathComponent("core.py"),
        atomically: true,
        encoding: .utf8
      )

      let wifiPy = """
        from .core import FWFile

        class FWNode:
            def __init__(self, this=None, leaves=None):
                self.this = this
                self.leaves = {} if leaves is None else leaves

        class WiFiFWCollection:
            EXTMAP = {"trx": "bin", "txt": "txt", "clmb": "clm_blob", "txcb": "txcap_blob", "sig": "sig"}
            DIMS = ["C", "s", "P", "M", "V", "m", "A"]
            def __init__(self, source_path):
                self.root = FWNode()
                self.load(source_path)
            def process_nvram(self, data):
                return data
            def files(self):
                out = []
                def walk(node, path):
                    if node.this is not None:
                        ext, chip, step = path[0], path[1].lower(), path[2].lower()
                        rest = path[3:]
                        board = rest[0].lower() if rest else ""
                        suffix = "-" + "-".join(rest[1:]) if len(rest) > 1 else ""
                        if board:
                            name = f"brcm/brcmfmac{chip}{step}-pcie.apple,{board}{suffix}.{self.EXTMAP[ext]}"
                        else:
                            name = f"brcm/brcmfmac{chip}{step}-pcie.apple.{self.EXTMAP[ext]}"
                        out.append((name, node.this))
                    for k, child in sorted(node.leaves.items()):
                        walk(child, path + [k])
                walk(self.root, [])
                return out
        """
      try wifiPy.write(
        to: pkgDir.appendingPathComponent("wifi.py"),
        atomically: true,
        encoding: .utf8
      )

      let btPy = """
        import os
        from pathlib import Path
        from .core import FWFile

        class BluetoothFWCollection:
            VENDORMAP = {"AMKOR": "a", "MUR": "m", "USI": "u", "GEN": None}
            def __init__(self, source_path):
                self._files = []
                for fname in sorted(os.listdir(source_path)):
                    root, ext = os.path.splitext(fname)
                    if ext not in (".bin", ".ptb"):
                        continue
                    parts = root.split("_")
                    if not parts[0].lower().startswith("bcm"):
                        continue
                    chip_step = parts[0].lower()[3:]
                    pcie_idx = parts.index("PCIE")
                    board = parts[pcie_idx + 1].lower()
                    vendor = next((v for k, v in self.VENDORMAP.items() if k in parts), None)
                    base = f"brcm/brcmbt{chip_step}-apple,{board}"
                    if vendor:
                        base += f"-{vendor}"
                    self._files.append((base + ext, FWFile(fname, (Path(source_path) / fname).read_bytes())))
            def files(self):
                return self._files
        """
      try btPy.write(
        to: pkgDir.appendingPathComponent("bluetooth.py"),
        atomically: true,
        encoding: .utf8
      )

      let ispPy = """
        from collections import namedtuple
        from .core import FWFile

        SetFile = namedtuple("SetFile", "sensor magic name size")
        ISP_SETFILES = (
            SetFile(0x558, 0x19210106, "1921_01XX", 0xAD40),
            SetFile(0x558, 0x19220201, "1922_02XX", 0xAD40),
        )

        class ISPFWCollection:
            def __init__(self, source_path):
                self.fwfiles = []
                self.load(source_path)
            def files(self):
                return self.fwfiles
        """
      try ispPy.write(
        to: pkgDir.appendingPathComponent("isp.py"),
        atomically: true,
        encoding: .utf8
      )

      let mtPy = """
        from pathlib import Path
        import plistlib
        import omarchy_mesa
        from .core import FWFile

        DEVICE_KIND_TRACKPAD = "trackpad"
        DEVICE_KIND_TOUCHBAR = "touchbar"
        DEVICE_KIND_UNKNOWN = "unknown"

        def _extract_im4p(data):
            tag, start, end = omarchy_mesa._tlv(data, 0)
            assert tag == 0x30 and end == len(data)
            parts = list(omarchy_mesa._children(data, start, end))
            assert len(parts) == 4 and omarchy_mesa._ia5(data, parts[0]) == b"IM4P"
            name = omarchy_mesa._ia5(data, parts[1]).decode("ascii")
            assert parts[3][0] == 0x04
            return name, bytes(data[parts[3][1]:parts[3][2]])

        def device_key_to_kind(key):
            if key.startswith("C1FD"):
                return DEVICE_KIND_TRACKPAD
            if key.startswith("C1FB"):
                return DEVICE_KIND_TOUCHBAR
            return DEVICE_KIND_UNKNOWN

        class MultitouchFWCollection:
            def __init__(self, source_path):
                self.fwfiles = []
                root = Path(source_path)
                if not root.exists():
                    return
                for machine in sorted(root.iterdir()):
                    if not machine.name.startswith("j") or not machine.is_dir():
                        continue
                    mtfw = machine / "Multitouch.im4p"
                    if not mtfw.is_file():
                        continue
                    im4p_name, xml_bytes = _extract_im4p(mtfw.read_bytes())
                    assert im4p_name == "mtfw"
                    wrapped = b'<plist version="1.0">' + xml_bytes.rstrip(b"\\x00") + b"</plist>"
                    plist = plistlib.loads(wrapped)
                    for key in sorted(plist):
                        if device_key_to_kind(key) == DEVICE_KIND_TRACKPAD:
                            name = f"apple/tpmtfw-{machine.name}.bin"
                            self.fwfiles.append((name, FWFile(name, b"HIDF" + key.encode("ascii"))))
            def files(self):
                return self.fwfiles
        """
      try mtPy.write(
        to: pkgDir.appendingPathComponent("multitouch.py"),
        atomically: true,
        encoding: .utf8
      )

      let kernelPy = """
        from pathlib import Path
        import struct
        import omarchy_mesa
        from .core import FWFile

        def _extract_im4p(data):
            tag, start, end = omarchy_mesa._tlv(data, 0)
            assert tag == 0x30 and end == len(data)
            parts = list(omarchy_mesa._children(data, start, end))
            assert len(parts) == 4 and omarchy_mesa._ia5(data, parts[0]) == b"IM4P"
            name = omarchy_mesa._ia5(data, parts[1]).decode("ascii")
            assert parts[3][0] == 0x04
            return name, bytes(data[parts[3][1]:parts[3][2]])

        class KernelFWCollection:
            def __init__(self, source_path):
                im4p_name, raw = _extract_im4p(Path(source_path).read_bytes())
                assert im4p_name == "krnl"
                off = raw.index(b"2214A_RCFG")
                size = struct.unpack("<I", raw[off + 0x2F : off + 0x33])[0]
                if size != 0x18000:
                    raise ValueError(f"Unexpected ASMedia size {size:#x}")
                blob = raw[off + 0x33 : off + 0x33 + size]
                self.fwfiles = [("asmedia/asm2214a-apple.bin", FWFile("asmedia/asm2214a-apple.bin", blob))]
            def files(self):
                return self.fwfiles
        """
      try kernelPy.write(
        to: pkgDir.appendingPathComponent("kernel.py"),
        atomically: true,
        encoding: .utf8
      )

      try "".write(
        to: pkgDir.appendingPathComponent("asmedia.py"),
        atomically: true,
        encoding: .utf8
      )

      return pkgRoot
    }

    private func findPython3URL() -> URL {
      for candidate in ["/usr/bin/python3", "/opt/homebrew/bin/python3", "/usr/local/bin/python3"] {
        if FileManager.default.isExecutableFile(atPath: candidate) {
          return URL(fileURLWithPath: candidate)
        }
      }
      return URL(fileURLWithPath: "/usr/bin/python3")
    }

    // MARK: - Mock Live Host Reader

    private final class MockLiveFirmwareReader: LiveFirmwareInputReading, @unchecked Sendable {
      var iscImage: Data?
      var readISCCallCount = 0
      var factoryEntries: [LiveFactoryEntryDescriptor] = []
      var factoryBlobs: [String: Data] = [:]
      var readFactoryNames: [String] = []
      var ioregSnapshots: [IORegSnapshotKind: Data] = [:]
      var ioregErrors: [IORegSnapshotKind: Error] = [:]
      var errorOnFactoryList: Error?
      var factoryReadErrors: [String: Error] = [:]
      var recoveryInputs = LiveRecoveryInputTree()
      var ipswInputs = LiveIPSWInputTree()
      var systemWiFi: LiveInstalledSystemWiFiTree?
      var errorOnRecovery: Error?

      func readISCPartitionImage(maxBytes: UInt64) throws -> Data? {
        readISCCallCount += 1
        return iscImage
      }

      func listFactoryDataEntries() throws -> [LiveFactoryEntryDescriptor] {
        if let errorOnFactoryList { throw errorOnFactoryList }
        return factoryEntries
      }

      func readFactoryDataEntry(named name: String, maxBytes: UInt64) throws -> Data {
        readFactoryNames.append(name)
        if let err = factoryReadErrors[name] { throw err }
        guard let data = factoryBlobs[name] else {
          throw PrivilegedFirmwareAcquisitionError.emptyInput(name)
        }
        return data
      }

      func readIORegSnapshot(_ kind: IORegSnapshotKind, maxBytes: UInt64) throws -> Data? {
        if let err = ioregErrors[kind] { throw err }
        return ioregSnapshots[kind]
      }

      func readRecoveryInputs(maxBytes: UInt64) throws -> LiveRecoveryInputTree {
        if let errorOnRecovery { throw errorOnRecovery }
        return recoveryInputs
      }

      func readIPSWInputs(maxBytes: UInt64) throws -> LiveIPSWInputTree {
        ipswInputs
      }

      func readInstalledSystemWiFi(maxBytes: UInt64) throws -> LiveInstalledSystemWiFiTree? {
        systemWiFi
      }
    }

    // MARK: - 1. PrivilegedFirmwareAcquisition & Manifest Security Tests

    func testAcquisitionIgnoresRootKeysAndCapturesAllowlistedInputsCleanly() throws {
      let stagingParent = try makePrivateDir("acq-parent")
      let reader = MockLiveFirmwareReader()
      let seal = makeSyntheticSeal()
      let trust = Data("synthetic trust object".utf8)
      let trustName = "trustobject-\(sha256Hex(trust))"

      reader.iscImage = Data(repeating: 0, count: 128) + makeSyntheticFSC2IMG4()
      reader.factoryEntries = [
        LiveFactoryEntryDescriptor(name: "MSRk-0000", sizeBytes: 64),
        LiveFactoryEntryDescriptor(name: "root_key.bin", sizeBytes: 64),
        LiveFactoryEntryDescriptor(name: "sep-secret", sizeBytes: 64),
        LiveFactoryEntryDescriptor(name: "private_key.der", sizeBytes: 64),
        LiveFactoryEntryDescriptor(name: "appv-0000", sizeBytes: 64),
        LiveFactoryEntryDescriptor(name: "seal-0000", sizeBytes: UInt64(seal.count)),
        LiveFactoryEntryDescriptor(name: trustName, sizeBytes: UInt64(trust.count)),
        LiveFactoryEntryDescriptor(name: "trustobject-current", sizeBytes: UInt64(trust.count)),
      ]
      reader.factoryBlobs = [
        "MSRk-0000": Data("MUST_NEVER_BE_READ".utf8),
        "seal-0000": seal,
        trustName: trust,
        "trustobject-current": trust,
      ]
      reader.ioregSnapshots[.exbrightLSCI] = try makePlist([
        ["IORegistryEntryName": "exbright", "LSCI": makeLSCIBlob()]
      ])
      reader.ioregSnapshots[.armIOSPI2] = try makePlist([
        [
          "IORegistryEntryName": "arm-io",
          "IORegistryEntryChildren": [["IORegistryEntryName": "spi2@385108000"]],
        ]
      ])

      let host = FirmwareHostMetadata(
        deviceClass: "j700ap",
        deviceIdentifier: "apple,j700",
        chipID: "0x8140",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [],
        optionalPeripherals: [.radio, .touchID]
      )
      let request = FirmwareAcquisitionRequest.standard(for: host)
      let bundle = try PrivilegedFirmwareAcquisition().acquire(
        request: request,
        reader: reader,
        stagingParentDirectory: stagingParent
      )

      // Collector NEVER even read MSRk-0000 / root_key / sep / private_key / appv!
      XCTAssertFalse(reader.readFactoryNames.contains("MSRk-0000"))
      XCTAssertFalse(reader.readFactoryNames.contains("root_key.bin"))
      XCTAssertFalse(reader.readFactoryNames.contains("sep-secret"))
      XCTAssertFalse(reader.readFactoryNames.contains("private_key.der"))
      XCTAssertFalse(reader.readFactoryNames.contains("appv-0000"))
      // Collector carved ONLY the single FSC2 DER record out of the ISC image (NEVER staged raw ISC!).
      XCTAssertEqual(reader.readISCCallCount, 1)
      XCTAssertEqual(
        bundle.manifest.iscFactory.mesaCalibrationRecord?.relativePath,
        "isc_factory/mesa_calibration.der"
      )
      XCTAssertEqual(
        bundle.manifest.iscFactory.mesaCalibrationRecord?.sha256,
        sha256Hex(makeSyntheticFSC2IMG4())
      )
      XCTAssertEqual(
        bundle.manifest.iscFactory.sealRecord?.relativePath, "isc_factory/factory/seal-0000")
      XCTAssertEqual(bundle.manifest.iscFactory.trustObject?.sha256, sha256Hex(trust))
      XCTAssertEqual(bundle.manifest.iscFactory.trustObjectCurrent?.sha256, sha256Hex(trust))

      // Re-validation passes cleanly.
      let revalidated = try FirmwareAcquisitionManifest.validateBundle(
        at: bundle.bundleDirectoryURL)
      XCTAssertEqual(revalidated, bundle)

      // When arm-io lacks spi2 on j700ap, collector MUST NOT read Apple_APFS_ISC at all (B1)!
      let noSPI2Reader = MockLiveFirmwareReader()
      noSPI2Reader.iscImage = Data(repeating: 0, count: 128) + makeSyntheticFSC2IMG4()
      noSPI2Reader.ioregSnapshots[.armIOSPI2] = try makePlist([
        [
          "IORegistryEntryName": "arm-io",
          "IORegistryEntryChildren": [["IORegistryEntryName": "spi3@7510C000"]],
        ]
      ])
      let noSPI2Bundle = try PrivilegedFirmwareAcquisition().acquire(
        request: request,
        reader: noSPI2Reader,
        stagingParentDirectory: stagingParent
      )
      XCTAssertEqual(noSPI2Reader.readISCCallCount, 0)
      XCTAssertNil(noSPI2Bundle.manifest.iscFactory.mesaCalibrationRecord)
    }

    func testAcquisitionRejectsForbiddenKeysSymlinksNonReadOnlyWiFiAndCleansUpOnError() throws {
      let stagingParent = try makePrivateDir("acq-reject")
      let host = FirmwareHostMetadata(
        deviceClass: "j314sap",
        deviceIdentifier: "apple,j314s",
        chipID: "0x6000",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0"
      )
      let acq = PrivilegedFirmwareAcquisition()
      let reader = MockLiveFirmwareReader()

      for forbidden in ["MSRk-0000", "root_key", "sep", "private_key"] {
        let req = FirmwareAcquisitionRequest(host: host, explicitFactoryRecordNames: [forbidden])
        XCTAssertThrowsError(
          try acq.acquire(request: req, reader: reader, stagingParentDirectory: stagingParent)
        ) { error in
          XCTAssertEqual(
            error as? PrivilegedFirmwareAcquisitionError,
            .forbiddenKeyRequested(forbidden)
          )
        }
      }

      // Symlink input rejected & staging directory cleaned up completely!
      reader.recoveryInputs = LiveRecoveryInputTree(
        bluetoothFiles: [
          LiveCapturedFileSource(
            relativePath: "bcm4387c2_PCIE_j314s_USI.bin",
            data: Data("bt".utf8),
            isSymlink: true
          )
        ]
      )
      XCTAssertThrowsError(
        try acq.acquire(
          request: FirmwareAcquisitionRequest(host: host, collectInstalledSystemWiFi: false),
          reader: reader,
          stagingParentDirectory: stagingParent
        )
      ) { error in
        XCTAssertEqual(
          error as? PrivilegedFirmwareAcquisitionError,
          .symlinkInputRejected("bcm4387c2_PCIE_j314s_USI.bin")
        )
      }
      XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: stagingParent.path), [])

      // Non-read-only installedSystemWiFi rejected & cleaned up.
      reader.recoveryInputs = LiveRecoveryInputTree()
      reader.systemWiFi = LiveInstalledSystemWiFiTree(
        sourceVolumeReadOnly: false,
        files: [
          LiveCapturedFileSource(relativePath: "C-4388__s-C2/aruba.trx", data: Data("x".utf8))
        ]
      )
      XCTAssertThrowsError(
        try acq.acquire(
          request: FirmwareAcquisitionRequest(host: host, collectInstalledSystemWiFi: true),
          reader: reader,
          stagingParentDirectory: stagingParent
        )
      ) { error in
        XCTAssertEqual(
          error as? PrivilegedFirmwareAcquisitionError,
          .nonReadOnlySystemWiFiVolume
        )
      }
      XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: stagingParent.path), [])
    }

    func testManifestValidatorRejectsTamperingSymlinksHardlinksUnlistedFilesAndCaps() throws {
      let stagingParent = try makePrivateDir("val-sec")
      let reader = MockLiveFirmwareReader()
      reader.recoveryInputs = LiveRecoveryInputTree(
        bluetoothFiles: [
          LiveCapturedFileSource(
            relativePath: "bcm4387c2_PCIE_j314s_USI.bin",
            data: Data("bluetooth-firmware".utf8)
          )
        ]
      )
      let host = FirmwareHostMetadata(
        deviceClass: "j314sap",
        deviceIdentifier: "apple,j314s",
        chipID: "0x6000",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0"
      )
      let bundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest(host: host, collectInstalledSystemWiFi: false),
        reader: reader,
        stagingParentDirectory: stagingParent
      )

      // 1. Byte cap enforcement
      let tinyLimits = FirmwareCaptureLimits(maxRecoveryInputsBytes: 4)
      XCTAssertThrowsError(
        try FirmwareAcquisitionManifest.validateBundle(
          at: bundle.bundleDirectoryURL,
          limits: tinyLimits
        )
      ) { error in
        guard
          case .categoryByteLimitExceeded(.recoveryInput, _, 4) =
            error as? FirmwareAcquisitionManifestError
        else {
          return XCTFail("unexpected error: \(error)")
        }
      }

      // 2. Unlisted file rejection
      let extraURL = bundle.bundleDirectoryURL.appendingPathComponent("recovery_inputs/extra.bin")
      try Data("x".utf8).write(to: extraURL)
      _ = chmod(extraURL.path, 0o600)
      XCTAssertThrowsError(
        try FirmwareAcquisitionManifest.validateBundle(at: bundle.bundleDirectoryURL)
      ) { error in
        XCTAssertEqual(
          error as? FirmwareAcquisitionManifestError,
          .unlistedBundleEntry("recovery_inputs/extra.bin")
        )
      }
      try FileManager.default.removeItem(at: extraURL)

      // 3. Symlink rejection
      let linkURL = bundle.bundleDirectoryURL.appendingPathComponent("recovery_inputs/sym")
      try FileManager.default.createSymbolicLink(
        atPath: linkURL.path, withDestinationPath: "/etc/hosts")
      XCTAssertThrowsError(
        try FirmwareAcquisitionManifest.validateBundle(at: bundle.bundleDirectoryURL)
      ) { error in
        XCTAssertEqual(
          error as? FirmwareAcquisitionManifestError,
          .symlinkEncountered("recovery_inputs/sym")
        )
      }
      try FileManager.default.removeItem(at: linkURL)

      // 4. Hardlink rejection (st_nlink > 1)
      let btURL = bundle.bundleDirectoryURL.appendingPathComponent(
        "recovery_inputs/bluetooth/bcm4387c2_PCIE_j314s_USI.bin"
      )
      let hardlink = tempRoot.appendingPathComponent("external-hardlink.bin")
      XCTAssertEqual(Darwin.link(btURL.path, hardlink.path), 0)
      XCTAssertThrowsError(
        try FirmwareAcquisitionManifest.validateBundle(at: bundle.bundleDirectoryURL)
      ) { error in
        guard case .hardlinkedFile(_, let nlink) = error as? FirmwareAcquisitionManifestError else {
          return XCTFail("unexpected error: \(error)")
        }
        XCTAssertEqual(nlink, 2)
      }
      try FileManager.default.removeItem(at: hardlink)

      // 5. Digest mismatch rejection
      try Data("TAMPERED-FIRMWARE!".utf8).write(to: btURL)
      _ = chmod(btURL.path, 0o600)
      XCTAssertThrowsError(
        try FirmwareAcquisitionManifest.validateBundle(at: bundle.bundleDirectoryURL)
      ) { error in
        guard case .digestMismatch = error as? FirmwareAcquisitionManifestError else {
          return XCTFail("unexpected error: \(error)")
        }
      }

      // 6. Duplicate JSON key rejection in acquisition-manifest.json
      let manifestURL = bundle.bundleDirectoryURL.appendingPathComponent(
        FirmwareAcquisitionManifest.manifestFileName
      )
      try Data("{\"schema_version\": 1, \"schema_version\": 1}".utf8).write(to: manifestURL)
      _ = chmod(manifestURL.path, 0o600)
      XCTAssertThrowsError(
        try FirmwareAcquisitionManifest.validateBundle(at: bundle.bundleDirectoryURL)
      ) { error in
        XCTAssertEqual(
          error as? FirmwareAcquisitionManifestError,
          .duplicateJSONKey("schema_version")
        )
      }
    }

    // MARK: - 2. End-to-End Round-Trip: Acquisition -> Adapter A -> Real Python Worker -> Verifier + Parity

    func testEndToEndM1ProAcquisitionToPythonWorkerToContractVerifierAndParity() throws {
      let stagingParent = try makePrivateDir("e2e-m1-acq")
      let outputDirA = try makePrivateDir("e2e-m1-out-a")
      let outputDirB = try makePrivateDir("e2e-m1-out-b")
      let pkgParent = try makePrivateDir("e2e-m1-pkg")
      let refPkgRoot = try writeMinimalReferenceAsahiFirmwarePackage(at: pkgParent)

      let reader = MockLiveFirmwareReader()
      let sharedWiFi = Data("IDENTICAL_WIFI_BLOB_TESTING_HARDLINK_AND_NLINK".utf8)
      reader.recoveryInputs = LiveRecoveryInputTree(
        wifiFiles: [
          LiveCapturedFileSource(relativePath: "C-4387__s-C2/j314s.trx", data: sharedWiFi),
          LiveCapturedFileSource(relativePath: "C-4387__s-C2/j314s.clmb", data: sharedWiFi),
          LiveCapturedFileSource(
            relativePath: "C-4387__s-C2/P-j314s_M-SPPR.txt",
            data: Data("nvram=1\n".utf8)
          ),
        ],
        bluetoothFiles: [
          LiveCapturedFileSource(
            relativePath: "bcm4387c2_PCIE_j314s_USI.bin",
            data: Data("bt-bin-bytes".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "bcm4387c2_PCIE_j314s_USI.ptb",
            data: Data("bt-ptb-bytes".utf8)
          ),
        ],
        cameraDaemons: [
          LiveCapturedFileSource(
            relativePath: "usr/sbin/appleh13camerad",
            data: makeISPBlob(magic: 0x1921_0106, size: 0xAD40, fill: 0x41)
          )
        ]
      )
      reader.ipswInputs = LiveIPSWInputTree(
        fudFirmwareFiles: [
          LiveCapturedFileSource(
            relativePath: "j314s/Multitouch.im4p",
            data: makeTrackpadMTFWIM4P(deviceKey: "C1FD0,0")
          )
        ],
        kernelcache: LiveCapturedFileSource(
          relativePath: "kernelcache.release.mac13g",
          data: makeSyntheticKernelcache()
        )
      )
      reader.ioregSnapshots[.wlan] = try makePlist([
        [
          "IORegistryEntryName": "wlan",
          "compatible": Data("wlan-pcie,bcm4387\0".utf8),
          "vendor-id": Data([0xE4, 0x14, 0x00, 0x00]),
          "module-instance": Data("j314s\0".utf8),
        ]
      ])
      reader.ioregSnapshots[.als] = try makePlist([
        [
          "IORegistryEntryName": "als",
          "IORegistryEntryChildren": [
            [
              "IORegistryEntryChildren": [
                ["IORegistryEntryChildren": [["CalibrationData": Data("ALS_CAL".utf8)]]]
              ]
            ]
          ],
        ]
      ])
      reader.factoryEntries = [
        LiveFactoryEntryDescriptor(name: "HmCA0001", sizeBytes: 12),
        LiveFactoryEntryDescriptor(name: "MSRk-0000", sizeBytes: 12),
      ]
      reader.factoryBlobs = [
        "HmCA0001": Data("HMCA_RAW_CAL".utf8),
        "MSRk-0000": Data("FORBIDDENKEY".utf8),
      ]

      let host = FirmwareHostMetadata(
        deviceClass: "j314sap",
        deviceIdentifier: "apple,j314s",
        chipID: "0x6000",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [.wifi, .bluetooth, .camera, .multitouch, .asmedia, .als]
      )
      let bundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: host),
        reader: reader,
        stagingParentDirectory: stagingParent
      )

      let overlaySrc = repoRootURL().appendingPathComponent("Engine/overlay/src", isDirectory: true)
      let adapter = PythonOfflineFirmwareParserAdapter(
        pythonExecutableURL: findPython3URL(),
        workerModuleSearchPaths: [overlaySrc, refPkgRoot],
        timeout: 30
      )

      let parsedA = try adapter.parse(bundle: bundle, outputDirectory: outputDirA)
      let parsedB = try adapter.parse(bundle: bundle, outputDirectory: outputDirB)

      XCTAssertEqual(parsedA.deviceClass, "j314sap")
      XCTAssertEqual(parsedA.paritySnapshot, parsedB.paritySnapshot)
      XCTAssertNotNil(parsedA.optionalASMediaBinary)
      XCTAssertTrue(parsedA.manifestEntryCount >= 8)

      // Confirm intentional TAR hardlink + CPIO nlink == 2 on duplicated Wi-Fi blob!
      let hardlinks = parsedA.paritySnapshot.tarEntries.values.filter { $0.kind == .hardlink }
      XCTAssertEqual(hardlinks.count, 1)
      let nlinkTwoCPIO = parsedA.paritySnapshot.cpioEntries.values.filter { $0.nlink == 2 }
      XCTAssertEqual(nlinkTwoCPIO.count, 2)

      // Confirm deterministic parity report across two independent runs!
      let parity = try FirmwareOutputParityReport.compare(
        baselineOutputDirectory: outputDirA,
        baselineLabel: "run-a",
        candidateOutputDirectory: outputDirB,
        candidateLabel: "run-b"
      )
      XCTAssertTrue(parity.isExactMatch, "unexpected diffs: \(parity.differences)")

      // Confirm tampering with optional ASMedia binary fails FirmwareOutputContractVerifier!
      let asmURL = outputDirA.appendingPathComponent("vendorfw/u-boot/asmedia/asm2214a-apple.bin")
      try Data(repeating: 0x11, count: 0x18000).write(to: asmURL)
      _ = chmod(asmURL.path, 0o600)
      XCTAssertThrowsError(try FirmwareOutputContractVerifier.verify(outputDirectory: outputDirA)) {
        error in
        guard case .asmediaMismatch = error as? FirmwareOutputContractError else {
          return XCTFail("expected asmediaMismatch, got \(error)")
        }
      }
    }

    func testEndToEndJ715DecoupledH16AndNeoRequiredOptionalRulesThroughAdapterA() throws {
      let stagingParent = try makePrivateDir("e2e-neo-acq")
      let pkgParent = try makePrivateDir("e2e-neo-pkg")
      let refPkgRoot = try writeMinimalReferenceAsahiFirmwarePackage(at: pkgParent)
      let overlaySrc = repoRootURL().appendingPathComponent("Engine/overlay/src", isDirectory: true)
      let adapter = PythonOfflineFirmwareParserAdapter(
        pythonExecutableURL: findPython3URL(),
        workerModuleSearchPaths: [overlaySrc, refPkgRoot],
        timeout: 30
      )

      // 1. Neo with optional radio & touch-id missing -> succeeds with sanitized warnings.
      let neoReader = MockLiveFirmwareReader()
      neoReader.recoveryInputs = LiveRecoveryInputTree(
        cameraDaemons: [
          LiveCapturedFileSource(
            relativePath: "usr/libexec/appleh16camerad",
            data: makeISPBlob(magic: 0x1921_0106, size: 0xAD40, fill: 0x21)
              + makeISPBlob(magic: 0x1922_0201, size: 0xAD40, fill: 0x22)
              + makeISPBlob(magic: 0x1925_0306, size: 0xCBC0, fill: 0x25)
          )
        ]
      )
      neoReader.ipswInputs = LiveIPSWInputTree(
        fudFirmwareFiles: [
          LiveCapturedFileSource(
            relativePath: "j700/Multitouch.im4p",
            data: makeTrackpadMTFWIM4P(deviceKey: "C1FE0,0")
          )
        ]
      )
      neoReader.ioregSnapshots[.exbrightLSCI] = try makePlist([
        ["IORegistryEntryName": "exbright", "LSCI": makeLSCIBlob()]
      ])
      neoReader.ioregSnapshots[.armIOSPI2] = try makePlist([
        [
          "IORegistryEntryName": "arm-io",
          "IORegistryEntryChildren": [["IORegistryEntryName": "spi2@385108000"]],
        ]
      ])

      let optionalHost = FirmwareHostMetadata(
        deviceClass: "j700ap",
        deviceIdentifier: "apple,j700",
        chipID: "0x8140",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [],
        optionalPeripherals: [.radio, .touchID]
      )
      let optBundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: optionalHost),
        reader: neoReader,
        stagingParentDirectory: stagingParent
      )
      let optOut = try makePrivateDir("e2e-neo-opt-out")
      let optResult = try adapter.parse(bundle: optBundle, outputDirectory: optOut)
      XCTAssertEqual(
        Set(optResult.warnings.map(\.code)),
        Set(["neo_radio_optional_unavailable", "neo_touch_id_optional_unavailable"])
      )
      XCTAssertNotNil(optResult.paritySnapshot.manifestEntries["apple/tpmtfw-j700.bin"])
      XCTAssertNotNil(optResult.paritySnapshot.manifestEntries["apple/j700-aop-als-cal.bin"])
      XCTAssertNotNil(optResult.paritySnapshot.manifestEntries["apple/isp_1925_03XX.dat"])

      // 2. Same Neo bundle with `radio` REQUIRED -> fails closed & leaves outputDirectory empty!
      let requiredHost = FirmwareHostMetadata(
        deviceClass: "j700ap",
        deviceIdentifier: "apple,j700",
        chipID: "0x8140",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [.radio],
        optionalPeripherals: [.touchID]
      )
      let reqBundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: requiredHost),
        reader: neoReader,
        stagingParentDirectory: stagingParent
      )
      let reqOut = try makePrivateDir("e2e-neo-req-out")
      XCTAssertThrowsError(try adapter.parse(bundle: reqBundle, outputDirectory: reqOut)) { error in
        guard case .workerFailed(let code, _, let status) = error as? OfflineFirmwareParserError
        else {
          return XCTFail("expected workerFailed, got \(error)")
        }
        XCTAssertEqual(code, "neo_radio_firmware_failed")
        XCTAssertEqual(status, 1)
      }
      XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: reqOut.path), [])
    }

    func testParityComparatorDetectsDifferencesAndIgnoresSyntheticCPIOInodeNumbers() throws {
      let base = FirmwareOutputParitySnapshot(
        manifestEntries: [
          "brcm/a.bin": .file(sha256: String(repeating: "a", count: 64)),
          "brcm/b.bin": .link(target: "brcm/a.bin"),
        ],
        tarEntries: [
          "brcm/a.bin": NormalizedTarEntry(
            kind: .regularFile,
            sha256: String(repeating: "a", count: 64),
            linkTarget: nil,
            sizeBytes: 10,
            mode: 0o644
          ),
          "brcm/b.bin": NormalizedTarEntry(
            kind: .hardlink,
            sha256: nil,
            linkTarget: "brcm/a.bin",
            sizeBytes: 0,
            mode: 0o644
          ),
        ],
        cpioEntries: [
          "vendorfw/brcm/a.bin": NormalizedCPIOEntry(
            isDirectory: false,
            sha256: String(repeating: "a", count: 64),
            sizeBytes: 10,
            mode: 0o100644,
            nlink: 2,
            hardlinkGroupCanonicalMember: "vendorfw/brcm/a.bin"
          ),
          "vendorfw/brcm/b.bin": NormalizedCPIOEntry(
            isDirectory: false,
            sha256: String(repeating: "a", count: 64),
            sizeBytes: 10,
            mode: 0o100644,
            nlink: 2,
            hardlinkGroupCanonicalMember: "vendorfw/brcm/a.bin"
          ),
        ],
        asmediaSHA256: nil,
        fallbackArchiveEntries: [:]
      )

      let exact = FirmwareOutputParityReport.compare(baseline: base, candidate: base)
      XCTAssertTrue(exact.isExactMatch)

      let mutated = FirmwareOutputParitySnapshot(
        manifestEntries: base.manifestEntries,
        tarEntries: base.tarEntries,
        cpioEntries: [
          "vendorfw/brcm/a.bin": NormalizedCPIOEntry(
            isDirectory: false,
            sha256: String(repeating: "a", count: 64),
            sizeBytes: 10,
            mode: 0o100644,
            nlink: 1,
            hardlinkGroupCanonicalMember: "vendorfw/brcm/a.bin"
          ),
          "vendorfw/brcm/b.bin": NormalizedCPIOEntry(
            isDirectory: false,
            sha256: String(repeating: "a", count: 64),
            sizeBytes: 10,
            mode: 0o100644,
            nlink: 1,
            hardlinkGroupCanonicalMember: "vendorfw/brcm/b.bin"
          ),
        ],
        asmediaSHA256: String(repeating: "b", count: 64),
        fallbackArchiveEntries: [:]
      )
      let diffReport = FirmwareOutputParityReport.compare(baseline: base, candidate: mutated)
      XCTAssertFalse(diffReport.isExactMatch)
      XCTAssertTrue(
        diffReport.differences.contains {
          if case .cpioHardlinkGroupMismatch = $0 { return true }
          return false
        }
      )
      XCTAssertTrue(
        diffReport.differences.contains {
          if case .cpioNlinkMismatch = $0 { return true }
          return false
        }
      )
      XCTAssertTrue(
        diffReport.differences.contains {
          if case .asmediaDigestMismatch = $0 { return true }
          return false
        }
      )
    }

    func testVerifierRejectsCorruptGzipAndBrokenTarHardlinkAndCPIOTrailingGarbage() throws {
      // 1. Corrupt gzip CRC/magic
      XCTAssertThrowsError(
        try FirmwareOutputContractVerifier.gunzipVerified(
          Data("not-gzip-at-all-bytes".utf8),
          maxDecompressedBytes: 1_024
        )
      ) { error in
        guard case .invalidGzipStream = error as? FirmwareOutputContractError else {
          return XCTFail("expected invalidGzipStream, got \(error)")
        }
      }

      // 2. Broken CPIO trailing garbage after TRAILER!!!
      var cpio = Data()
      func appendCPIOHeader(name: String, mode: UInt32, size: UInt32, inode: UInt32, nlink: UInt32)
      {
        let pad = (4 - (cpio.count & 3)) & 3
        cpio.append(Data(repeating: 0, count: pad))
        let hdr = String(
          format: "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
          inode,
          mode,
          0,
          0,
          nlink,
          0,
          size,
          0,
          0,
          0,
          0,
          name.utf8.count + 1,
          0
        )
        cpio.append(Data(hdr.utf8))
        cpio.append(Data(name.utf8))
        cpio.append(0)
        let namePad = (4 - (cpio.count & 3)) & 3
        cpio.append(Data(repeating: 0, count: namePad))
      }
      appendCPIOHeader(name: "vendorfw/a.bin", mode: 0o100644, size: 3, inode: 1, nlink: 1)
      cpio.append(Data("abc".utf8))
      appendCPIOHeader(name: "TRAILER!!!", mode: 0o100644, size: 0, inode: 2, nlink: 1)
      cpio.append(Data("JUNK".utf8))

      XCTAssertThrowsError(try FirmwareOutputContractVerifier.parseAndValidateCPIO(cpio)) { error in
        guard case .invalidCPIOArchive = error as? FirmwareOutputContractError else {
          return XCTFail("expected invalidCPIOArchive, got \(error)")
        }
      }

      // 3. TAR symlink member rejected
      var tarHeader = [UInt8](repeating: 0, count: 512)
      let nameBytes = Array("brcm/evil".utf8)
      for (i, b) in nameBytes.enumerated() { tarHeader[i] = b }
      let modeBytes = Array("0000644\0".utf8)
      for (i, b) in modeBytes.enumerated() { tarHeader[100 + i] = b }
      let sizeBytes = Array("00000000000\0".utf8)
      for (i, b) in sizeBytes.enumerated() { tarHeader[124 + i] = b }
      tarHeader[156] = 0x32  // SYMTYPE '2'
      let targetBytes = Array("/etc/passwd".utf8)
      for (i, b) in targetBytes.enumerated() { tarHeader[157 + i] = b }
      for i in 148..<156 { tarHeader[i] = 0x20 }
      let sum = tarHeader.reduce(UInt64(0)) { $0 + UInt64($1) }
      let csumBytes = Array(String(format: "%06o\0 ", sum).utf8)
      for (i, b) in csumBytes.enumerated() { tarHeader[148 + i] = b }
      var tarData = Data(tarHeader)
      tarData.append(Data(repeating: 0, count: 1024))

      XCTAssertThrowsError(
        try FirmwareOutputContractVerifier.parseAndValidateTar(
          tarData,
          label: "firmware.tar",
          requireRegularFiles: true
        )
      ) { error in
        guard case .unsafeTarMember = error as? FirmwareOutputContractError else {
          return XCTFail("expected unsafeTarMember, got \(error)")
        }
      }
    }

    func testAdapterARealLocked28AsahiFirmwareEndToEndWhenCachePresent() throws {
      let expected28SHA256 =
        "0cf1aa87760f90a545298b7cef737c9b497f2cad421d79ac59f557a81f2eb146"
      let cachedEngine = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent(".cache/omarchy-engine/\(expected28SHA256)")
      guard FileManager.default.fileExists(atPath: cachedEngine.path) else {
        throw XCTSkip("locked .28 engine archive not cached on this machine")
      }
      guard sha256Hex(try Data(contentsOf: cachedEngine)) == expected28SHA256 else {
        XCTFail("locked .28 engine archive SHA-256 mismatch")
        return
      }

      let pkgDir = try makePrivateDir("real-28-asahi-pkg")
      // Extract ONLY asahi_firmware/*.py from the locked .28 archive.
      let extractScript = """
        import tarfile, sys
        from pathlib import Path
        out = Path(sys.argv[2])
        with tarfile.open(sys.argv[1], "r:*") as tf:
            for m in tf.getmembers():
                clean = m.name.lstrip("./")
                if clean.startswith("asahi_firmware/") and clean.endswith(".py") and "/._" not in clean:
                    dest = out / clean
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(tf.extractfile(m).read())
        """
      _ = try BoundedProcessRunner.run(
        executable: findPython3URL().path,
        arguments: ["-B", "-s", "-c", extractScript, cachedEngine.path, pkgDir.path],
        timeout: 30
      )

      let stagingParent = try makePrivateDir("real-28-acq")
      let outputDir = try makePrivateDir("real-28-out")
      let reader = MockLiveFirmwareReader()
      let btBlob = Data("REAL_28_SYNTHETIC_BT_FIRMWARE".utf8)
      reader.recoveryInputs = LiveRecoveryInputTree(
        bluetoothFiles: [
          LiveCapturedFileSource(relativePath: "bcm4388c2_PCIE_aruba_USI.bin", data: btBlob),
          LiveCapturedFileSource(relativePath: "bcm4388c2_PCIE_aruba_USI.ptb", data: btBlob),
        ],
        cameraDaemons: [
          LiveCapturedFileSource(
            relativePath: "usr/libexec/appleh16camerad",
            data: makeISPBlob(magic: 0x2224_0106, size: 0x6FF4, fill: 0x55)
              + makeISPBlob(magic: 0x2226_0201, size: 0x6FF4, fill: 0x66)
          )
        ]
      )
      reader.systemWiFi = LiveInstalledSystemWiFiTree(
        sourceVolumeReadOnly: true,
        files: [
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/aruba.trx", data: Data("c2-trx".utf8)),
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/aruba.clmb", data: Data("c2-clmb".utf8)),
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/P-aruba_M-SPPR.txt", data: Data("nvram=1\n".utf8)),
        ]
      )
      reader.ioregSnapshots[.wlan] = try makePlist([
        [
          "IORegistryEntryName": "wlan",
          "compatible": Data("wlan-pcie,bcm4388\0".utf8),
          "vendor-id": Data([0xE4, 0x14, 0x00, 0x00]),
          "module-instance": Data("aruba\0".utf8),
        ]
      ])
      reader.ipswInputs = LiveIPSWInputTree(
        fudFirmwareFiles: [
          LiveCapturedFileSource(
            relativePath: "j715/Multitouch.im4p",
            data: makeTrackpadMTFWIM4P(deviceKey: "C1FD0,0")
          )
        ],
        kernelcache: LiveCapturedFileSource(
          relativePath: "kernelcache.release.mac16g",
          data: makeSyntheticKernelcache(asmediaPayload: Data(repeating: 0x5A, count: 0x18000))
        )
      )
      reader.ioregSnapshots[.als] = try makePlist([
        [
          "IORegistryEntryName": "als",
          "IORegistryEntryChildren": [
            [
              "IORegistryEntryChildren": [
                ["IORegistryEntryChildren": [["CalibrationData": Data("REAL_28_ALS".utf8)]]]
              ]
            ]
          ],
        ]
      ])
      let host = FirmwareHostMetadata(
        deviceClass: "j715ap",
        deviceIdentifier: "apple,j715",
        chipID: "0x8132",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [.wifi, .bluetooth, .camera, .multitouch, .asmedia, .als]
      )
      let bundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: host),
        reader: reader,
        stagingParentDirectory: stagingParent
      )

      let overlaySrc = repoRootURL().appendingPathComponent("Engine/overlay/src", isDirectory: true)
      let adapter = PythonOfflineFirmwareParserAdapter(
        pythonExecutableURL: findPython3URL(),
        workerModuleSearchPaths: [overlaySrc, pkgDir],
        timeout: 30
      )
      let parsed = try adapter.parse(bundle: bundle, outputDirectory: outputDir)
      XCTAssertEqual(parsed.deviceClass, "j715ap")
      XCTAssertEqual(
        parsed.paritySnapshot.manifestEntries["brcm/brcmbt4388c2-apple,aruba-u.ptb"],
        .link(target: "brcm/brcmbt4388c2-apple,aruba-u.bin")
      )
      XCTAssertNotNil(
        parsed.paritySnapshot.manifestEntries["brcm/brcmfmac4388c2-pcie.apple,aruba.bin"])
      XCTAssertNotNil(parsed.paritySnapshot.manifestEntries["apple/isp_2224_01XX.dat"])
      XCTAssertNotNil(parsed.paritySnapshot.manifestEntries["apple/isp_2226_02XX.dat"])
      XCTAssertNotNil(parsed.paritySnapshot.manifestEntries["apple/tpmtfw-j715.bin"])
      XCTAssertNotNil(parsed.paritySnapshot.manifestEntries["apple/aop-als-cal.bin"])
      XCTAssertNotNil(parsed.optionalASMediaBinary)

      // Also exercise MacBook Neo (j700ap) through real locked .28 asahi_firmware:
      // carved Mesa FSC2 + seal/trustobject + 3 ISP sensors + C1FE trackpad + LSCI ALS.
      let neoReader = MockLiveFirmwareReader()
      let seal = makeSyntheticSeal()
      let trust = Data("synthetic-trust-28".utf8)
      let trustName = "trustobject-\(sha256Hex(trust))"
      neoReader.iscImage = Data(repeating: 0, count: 256) + makeSyntheticFSC2IMG4()
      neoReader.factoryEntries = [
        LiveFactoryEntryDescriptor(name: "MSRk-0000", sizeBytes: 32),
        LiveFactoryEntryDescriptor(name: "seal-0000", sizeBytes: UInt64(seal.count)),
        LiveFactoryEntryDescriptor(name: trustName, sizeBytes: UInt64(trust.count)),
        LiveFactoryEntryDescriptor(name: "trustobject-current", sizeBytes: UInt64(trust.count)),
      ]
      neoReader.factoryBlobs = [
        "MSRk-0000": Data("MUST_NOT_TOUCH".utf8),
        "seal-0000": seal,
        trustName: trust,
        "trustobject-current": trust,
      ]
      neoReader.recoveryInputs = LiveRecoveryInputTree(
        cameraDaemons: [
          LiveCapturedFileSource(
            relativePath: "usr/libexec/appleh16camerad",
            data: makeISPBlob(magic: 0x1921_0106, size: 0xAD40, fill: 0x21)
              + makeISPBlob(magic: 0x1922_0201, size: 0xAD40, fill: 0x22)
              + makeISPBlob(magic: 0x1925_0306, size: 0xCBC0, fill: 0x25)
          )
        ]
      )
      neoReader.ipswInputs = LiveIPSWInputTree(
        fudFirmwareFiles: [
          LiveCapturedFileSource(
            relativePath: "j700/Multitouch.im4p",
            data: makeTrackpadMTFWIM4P(deviceKey: "C1FE0,0")
          )
        ]
      )
      neoReader.ioregSnapshots[.exbrightLSCI] = try makePlist([
        ["IORegistryEntryName": "exbright", "LSCI": makeLSCIBlob()]
      ])
      neoReader.ioregSnapshots[.armIOSPI2] = try makePlist([
        [
          "IORegistryEntryName": "arm-io",
          "IORegistryEntryChildren": [["IORegistryEntryName": "spi2@385108000"]],
        ]
      ])
      let neoHost = FirmwareHostMetadata(
        deviceClass: "j700ap",
        deviceIdentifier: "apple,j700",
        chipID: "0x8140",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [.camera, .multitouch, .als, .touchID],
        optionalPeripherals: [.radio]
      )
      let neoBundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: neoHost),
        reader: neoReader,
        stagingParentDirectory: stagingParent
      )
      let neoOut = try makePrivateDir("real-28-neo-out")
      let neoParsed = try adapter.parse(bundle: neoBundle, outputDirectory: neoOut)
      XCTAssertEqual(neoParsed.deviceClass, "j700ap")
      XCTAssertNotNil(neoParsed.paritySnapshot.manifestEntries["apple/tpmtfw-j700.bin"])
      XCTAssertNotNil(neoParsed.paritySnapshot.manifestEntries["apple/j700-aop-als-cal.bin"])
      XCTAssertNotNil(neoParsed.paritySnapshot.manifestEntries["apple/isp_1925_03XX.dat"])
      XCTAssertNotNil(neoParsed.paritySnapshot.manifestEntries["apple/mesacal-j700.bin"])
      XCTAssertNil(neoParsed.paritySnapshot.manifestEntries["apple/msrk-j700.bin"])
      XCTAssertEqual(neoParsed.warnings.map(\.code), ["neo_radio_optional_unavailable"])
    }

    func testAdapterAScrubbedEnvironmentTimeoutBundleContinuityAndDisjointChecks() throws {
      let stagingParent = try makePrivateDir("adapter-sec-acq")
      let reader = MockLiveFirmwareReader()
      reader.recoveryInputs = LiveRecoveryInputTree(
        bluetoothFiles: [
          LiveCapturedFileSource(
            relativePath: "bcm4387c2_PCIE_j314s_USI.bin",
            data: Data("bt-payload".utf8)
          )
        ]
      )
      let host = FirmwareHostMetadata(
        deviceClass: "j314sap",
        deviceIdentifier: "apple,j314s",
        chipID: "0x6000",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0"
      )
      let bundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest(host: host, collectInstalledSystemWiFi: false),
        reader: reader,
        stagingParentDirectory: stagingParent
      )

      // 1. Overlapping bundle & outputDirectory rejected before spawning worker.
      let overlaySrc = repoRootURL().appendingPathComponent("Engine/overlay/src", isDirectory: true)
      let adapter = PythonOfflineFirmwareParserAdapter(
        pythonExecutableURL: findPython3URL(),
        workerModuleSearchPaths: [overlaySrc],
        timeout: 10
      )
      XCTAssertThrowsError(
        try adapter.parse(bundle: bundle, outputDirectory: bundle.bundleDirectoryURL)
      ) { error in
        guard case .overlappingPaths = error as? OfflineFirmwareParserError else {
          return XCTFail("expected overlappingPaths, got \(error)")
        }
      }

      // 2. Non-empty outputDirectory rejected before spawning worker.
      let nonEmptyOut = try makePrivateDir("non-empty-out")
      try Data("x".utf8).write(to: nonEmptyOut.appendingPathComponent("stale.txt"))
      XCTAssertThrowsError(try adapter.parse(bundle: bundle, outputDirectory: nonEmptyOut)) {
        error in
        guard case .outputDirectoryNotEmpty = error as? OfflineFirmwareParserError else {
          return XCTFail("expected outputDirectoryNotEmpty, got \(error)")
        }
      }

      // 3. Scrubbed environment check: inject a secret into parent process env
      // and confirm a probe worker never observes it while receiving PYTHONDONTWRITEBYTECODE=1
      // and isolated 0700 HOME / TMPDIR.
      let envProbeDir = try makePrivateDir("env-probe-mod")
      let secretKey =
        "OMARCHY_SEAM_TEST_SECRET_\(UUID().uuidString.replacingOccurrences(of: "-", with: ""))"
      setenv(secretKey, "super-secret-value", 1)
      defer { unsetenv(secretKey) }
      let probeWorker = """
        import json, os, stat, sys
        def main():
            assert os.environ.get("PYTHONDONTWRITEBYTECODE") == "1"
            assert os.environ.get("PYTHONNOUSERSITE") == "1"
            assert \(String(reflecting: secretKey)) not in os.environ
            for k in ("HOME", "TMPDIR"):
                p = os.environ[k]
                assert stat.S_IMODE(os.stat(p).st_mode) == 0o700
            sys.exit(7)
        if __name__ == "__main__":
            main()
        """
      try probeWorker.write(
        to: envProbeDir.appendingPathComponent("omarchy_offline_firmware_worker.py"),
        atomically: true,
        encoding: .utf8
      )
      let probeAdapter = PythonOfflineFirmwareParserAdapter(
        pythonExecutableURL: findPython3URL(),
        workerModuleSearchPaths: [envProbeDir],
        timeout: 10
      )
      let probeOut = try makePrivateDir("env-probe-out")
      XCTAssertThrowsError(try probeAdapter.parse(bundle: bundle, outputDirectory: probeOut)) {
        error in
        guard case .workerFailed(_, _, let status) = error as? OfflineFirmwareParserError else {
          return XCTFail("expected workerFailed with exit 7, got \(error)")
        }
        XCTAssertEqual(status, 7)
      }

      // 4. Timeout enforcement check.
      let sleepDir = try makePrivateDir("sleep-mod")
      try "import time; time.sleep(10)\n".write(
        to: sleepDir.appendingPathComponent("omarchy_offline_firmware_worker.py"),
        atomically: true,
        encoding: .utf8
      )
      let sleepAdapter = PythonOfflineFirmwareParserAdapter(
        pythonExecutableURL: findPython3URL(),
        workerModuleSearchPaths: [sleepDir],
        timeout: 0.25
      )
      let sleepOut = try makePrivateDir("sleep-out")
      XCTAssertThrowsError(try sleepAdapter.parse(bundle: bundle, outputDirectory: sleepOut)) {
        error in
        guard case .processTimedOut = error as? OfflineFirmwareParserError else {
          return XCTFail("expected processTimedOut, got \(error)")
        }
      }
      XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: sleepOut.path), [])

      // 5. Bundle continuity check: different manifestSHA256 fails closed.
      let staleBundle = AcquiredFirmwareBundle(
        bundleDirectoryURL: bundle.bundleDirectoryURL,
        manifest: bundle.manifest,
        manifestSHA256: String(repeating: "0", count: 64),
        totalBytes: bundle.totalBytes
      )
      XCTAssertThrowsError(try adapter.parse(bundle: staleBundle, outputDirectory: sleepOut)) {
        error in
        XCTAssertEqual(error as? OfflineFirmwareParserError, .bundleDigestChanged)
      }
    }

    func testVerifierHandlesPAXLongPathsAndRejectsGzipDecompressionBombs() throws {
      // Build a real Python PAX TAR with >100-char regular path + hardlink,
      // and a real gzip stream exceeding a tight maxDecompressedBytes limit.
      let pythonScript = """
        import gzip, io, sys, tarfile
        mode = sys.argv[1]
        if mode == "pax":
            buf = io.BytesIO()
            long_a = "brcm/" + ("very_long_segment_" * 7) + "primary.bin"
            long_b = "brcm/" + ("very_long_segment_" * 7) + "hardlink.bin"
            payload = b"PAX_PAYLOAD_BYTES"
            with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
                ti = tarfile.TarInfo(long_a)
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
                lnk = tarfile.TarInfo(long_b)
                lnk.type = tarfile.LNKTYPE
                lnk.linkname = long_a
                tf.addfile(lnk)
            sys.stdout.buffer.write(buf.getvalue())
        elif mode == "bomb":
            sys.stdout.buffer.write(gzip.compress(b"A" * 65536))
        """
      let paxTarData = try BoundedProcessRunner.run(
        executable: findPython3URL().path,
        arguments: ["-B", "-s", "-c", pythonScript, "pax"],
        timeout: 15
      )
      let parsed = try FirmwareOutputContractVerifier.parseAndValidateTar(
        paxTarData,
        label: "pax.tar",
        requireRegularFiles: true
      )
      let longA = "brcm/" + String(repeating: "very_long_segment_", count: 7) + "primary.bin"
      let longB = "brcm/" + String(repeating: "very_long_segment_", count: 7) + "hardlink.bin"
      XCTAssertEqual(parsed[longA]?.kind, .regularFile)
      XCTAssertEqual(parsed[longB]?.kind, .hardlink)
      XCTAssertEqual(parsed[longB]?.linkTarget, longA)

      let bombData = try BoundedProcessRunner.run(
        executable: findPython3URL().path,
        arguments: ["-B", "-s", "-c", pythonScript, "bomb"],
        timeout: 15
      )
      XCTAssertThrowsError(
        try FirmwareOutputContractVerifier.gunzipVerified(bombData, maxDecompressedBytes: 1_024)
      ) { error in
        guard case .gzipDecompressionLimitExceeded = error as? FirmwareOutputContractError else {
          return XCTFail("expected gzipDecompressionLimitExceeded, got \(error)")
        }
      }
    }

    // MARK: - 3. Round 2 Hardening Tests (B1-B9 & N1-N5)

    func testRound2Pinned25G83RawISCRootKeyExplicitNullAndExplicitFactoryNames() throws {
      let stagingParent = try makePrivateDir("r2-acq")
      let hostNeo = FirmwareHostMetadata(
        deviceClass: "j700ap",
        deviceIdentifier: "apple,j700",
        chipID: "0x8140",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [],
        optionalPeripherals: [.radio, .touchID]
      )

      // 1. Fake/unpinned Apple 25G83 radio file rejected by default (B4).
      let fakeRadioReader = MockLiveFirmwareReader()
      fakeRadioReader.ipswInputs = LiveIPSWInputTree(
        pinnedRadio25G83Files: [
          LiveCapturedFileSource(
            relativePath: "sunrise/IZUBA_W7932_2.bin",
            data: Data("FAKE_RADIO_NOT_PINNED".utf8)
          )
        ]
      )
      XCTAssertThrowsError(
        try PrivilegedFirmwareAcquisition().acquire(
          request: FirmwareAcquisitionRequest.standard(for: hostNeo),
          reader: fakeRadioReader,
          stagingParentDirectory: stagingParent
        )
      ) { error in
        guard case .unpinned25G83RadioFile = error as? PrivilegedFirmwareAcquisitionError else {
          return XCTFail("expected unpinned25G83RadioFile, got \(error)")
        }
      }

      // Even if a test constructs a bundle with a custom Swift pin override,
      // the production Python CLI worker still enforces AUTHORITATIVE_25G83_RADIO_PINS (B4).
      let fakeData = Data("FAKE_RADIO_NOT_PINNED".utf8)
      let syntheticPins: [String: PinnedRadio25G83Pin] = [
        "sunrise/IZUBA_W7932_2.bin": PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_W7932_2.bin",
          sizeBytes: UInt64(fakeData.count),
          sha256: sha256Hex(fakeData)
        )
      ]
      let syntheticBundle = try PrivilegedFirmwareAcquisition(pinned25G83RadioPins: syntheticPins)
        .acquire(
          request: FirmwareAcquisitionRequest.standard(for: hostNeo),
          reader: fakeRadioReader,
          stagingParentDirectory: stagingParent
        )
      // Default validator rejects synthetic pins:
      XCTAssertThrowsError(
        try FirmwareAcquisitionManifest.validateBundle(at: syntheticBundle.bundleDirectoryURL)
      ) { error in
        guard case .unpinned25G83RadioFile = error as? FirmwareAcquisitionManifestError else {
          return XCTFail("expected unpinned25G83RadioFile, got \(error)")
        }
      }
      // Production Python CLI rejects it too even when Swift adapter uses synthetic pins:
      let overlaySrc = repoRootURL().appendingPathComponent("Engine/overlay/src", isDirectory: true)
      let cliOut = try makePrivateDir("r2-25g83-cli-out")
      let adapterWithTestPins = PythonOfflineFirmwareParserAdapter(
        pythonExecutableURL: findPython3URL(),
        workerModuleSearchPaths: [overlaySrc],
        timeout: 20,
        pinned25G83RadioPins: syntheticPins
      )
      XCTAssertThrowsError(
        try adapterWithTestPins.parse(bundle: syntheticBundle, outputDirectory: cliOut)
      ) { error in
        guard case .workerFailed(let code, _, let status) = error as? OfflineFirmwareParserError
        else {
          return XCTFail("expected workerFailed invalid_bundle, got \(error)")
        }
        XCTAssertEqual(code, "invalid_bundle")
        XCTAssertEqual(status, 2)
      }

      // 2. Optional Neo touch-id bad/empty ISC calibration does NOT abort acquisition (B7f).
      let optBadISCReader = MockLiveFirmwareReader()
      optBadISCReader.iscImage = Data("NOT_A_MESA_CALIBRATION".utf8)
      optBadISCReader.ioregSnapshots[.armIOSPI2] = try makePlist([
        [
          "IORegistryEntryName": "arm-io",
          "IORegistryEntryChildren": [["IORegistryEntryName": "spi2@385108000"]],
        ]
      ])
      let optBundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: hostNeo),
        reader: optBadISCReader,
        stagingParentDirectory: stagingParent
      )
      XCTAssertNil(optBundle.manifest.iscFactory.mesaCalibrationRecord)

      // 3. Explicit JSON `null` rejected in acquisition-manifest.json (N2).
      let manifestURL = optBundle.bundleDirectoryURL.appendingPathComponent(
        FirmwareAcquisitionManifest.manifestFileName
      )
      var rawJSON = try String(contentsOf: manifestURL, encoding: .utf8)
      rawJSON = rawJSON.replacingOccurrences(
        of: "\"ioreg_snapshots\" : {",
        with: "\"ioreg_snapshots\" : { \"chosen_plist\": null,"
      )
      try Data(rawJSON.utf8).write(to: manifestURL)
      _ = chmod(manifestURL.path, 0o600)
      XCTAssertThrowsError(
        try FirmwareAcquisitionManifest.validateBundle(at: optBundle.bundleDirectoryURL)
      ) { error in
        guard case .invalidManifestJSON = error as? FirmwareAcquisitionManifestError else {
          return XCTFail("expected invalidManifestJSON on explicit null, got \(error)")
        }
      }

      // 4. Raw whole-partition dump stuffed into mesa_calibration.der rejected by validateBundle (B1).
      let badMesaDir = try makePrivateDir("r2-bad-mesa-bundle")
      let iscDir = badMesaDir.appendingPathComponent("isc_factory", isDirectory: true)
      try FileManager.default.createDirectory(
        at: iscDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
      )
      _ = chmod(iscDir.path, 0o700)
      let rawPadded =
        Data(repeating: 0, count: 64) + makeSyntheticFSC2IMG4() + Data(repeating: 0, count: 64)
      let calURL = iscDir.appendingPathComponent("mesa_calibration.der")
      try rawPadded.write(to: calURL)
      _ = chmod(calURL.path, 0o600)
      let badManifest = FirmwareAcquisitionManifest(
        host: hostNeo,
        iscFactory: ISCFactoryCaptureSection(
          mesaCalibrationRecord: FirmwareCapturedFile(
            relativePath: "isc_factory/mesa_calibration.der",
            sizeBytes: UInt64(rawPadded.count),
            sha256: sha256Hex(rawPadded),
            category: .iscFactory
          )
        )
      )
      let encoded = try JSONEncoder().encode(badManifest)
      let badManifestURL = badMesaDir.appendingPathComponent(
        FirmwareAcquisitionManifest.manifestFileName
      )
      try encoded.write(to: badManifestURL)
      _ = chmod(badManifestURL.path, 0o600)
      XCTAssertThrowsError(try FirmwareAcquisitionManifest.validateBundle(at: badMesaDir)) {
        error in
        guard case .invalidMesaCalibrationRecord = error as? FirmwareAcquisitionManifestError else {
          return XCTFail("expected invalidMesaCalibrationRecord, got \(error)")
        }
      }

      // 5. explicitFactoryRecordNames wired & missing record throws (N1).
      let expReader = MockLiveFirmwareReader()
      expReader.factoryEntries = [
        LiveFactoryEntryDescriptor(name: "HmCA0001", sizeBytes: 4)
      ]
      expReader.factoryBlobs = ["HmCA0001": Data("HMCA".utf8)]
      let hostNonNeo = FirmwareHostMetadata(
        deviceClass: "j314sap",
        deviceIdentifier: "apple,j314s",
        chipID: "0x6000",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0"
      )
      XCTAssertThrowsError(
        try PrivilegedFirmwareAcquisition().acquire(
          request: FirmwareAcquisitionRequest(
            host: hostNonNeo,
            collectInstalledSystemWiFi: false,
            explicitFactoryRecordNames: ["HmCA9999"]
          ),
          reader: expReader,
          stagingParentDirectory: stagingParent
        )
      ) { error in
        XCTAssertEqual(
          error as? PrivilegedFirmwareAcquisitionError,
          .missingExplicitFactoryRecord("HmCA9999")
        )
      }

      // 6. APFS case-alias overlap check (B2).
      XCTAssertTrue(
        FirmwareBundlePOSIX.pathsOverlap(
          tempRoot.appendingPathComponent("Bundle"),
          tempRoot.appendingPathComponent("bundle")
        )
      )
      XCTAssertTrue(
        FirmwareBundlePOSIX.pathsOverlap(
          tempRoot.appendingPathComponent("Output/sub"),
          tempRoot.appendingPathComponent("output")
        )
      )
    }

    func testRound2ArchiveContractHardeningCPIODataPositionOverflowAndTarDirectories() throws {
      // Helper to build raw SVR4 newc CPIO bytes.
      func buildCPIO(_ records: [(String, UInt32, UInt32, UInt32, Data)]) -> Data {
        var out = Data()
        for (name, mode, ino, nlink, payload) in records {
          let pad = (4 - (out.count & 3)) & 3
          out.append(Data(repeating: 0, count: pad))
          let hdr = String(
            format: "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
            ino, mode, 0, 0, nlink, 0, UInt32(payload.count), 0, 0, 0, 0, name.utf8.count + 1, 0
          )
          out.append(Data(hdr.utf8))
          out.append(Data(name.utf8))
          out.append(0)
          let pad2 = (4 - (out.count & 3)) & 3
          out.append(Data(repeating: 0, count: pad2))
          out.append(payload)
        }
        let pad = (4 - (out.count & 3)) & 3
        out.append(Data(repeating: 0, count: pad))
        let hdr = String(
          format: "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
          999, 0o100644, 0, 0, 1, 0, 0, 0, 0, 0, 0, "TRAILER!!!".utf8.count + 1, 0
        )
        out.append(Data(hdr.utf8))
        out.append(Data("TRAILER!!!\0".utf8))
        let pad2 = (4 - (out.count & 3)) & 3
        out.append(Data(repeating: 0, count: pad2))
        return out
      }

      // 1. Standard SVR4 newc (data on LAST hardlink) accepted & canonicalized identically (B5).
      let payload = Data("HARDLINK_PAYLOAD".utf8)
      let sha = sha256Hex(payload)
      let cpioFirst = buildCPIO([
        ("vendorfw", 0o040755, 1, 1, Data()),
        ("vendorfw/a.bin", 0o100644, 2, 2, payload),
        ("vendorfw/b.bin", 0o100644, 2, 2, Data()),
        ("vendorfw/.vendorfw.manifest", 0o100644, 3, 1, Data("FILE a.bin SHA256 \(sha)\n".utf8)),
      ])
      let cpioLast = buildCPIO([
        ("vendorfw", 0o040755, 1, 1, Data()),
        ("vendorfw/a.bin", 0o100644, 2, 2, Data()),
        ("vendorfw/b.bin", 0o100644, 2, 2, payload),
        ("vendorfw/.vendorfw.manifest", 0o100644, 3, 1, Data("FILE a.bin SHA256 \(sha)\n".utf8)),
      ])
      let (parsedFirst, _) = try FirmwareOutputContractVerifier.parseAndValidateCPIO(cpioFirst)
      let (parsedLast, _) = try FirmwareOutputContractVerifier.parseAndValidateCPIO(cpioLast)
      XCTAssertEqual(parsedFirst, parsedLast)
      XCTAssertEqual(parsedLast["vendorfw/a.bin"]?.sha256, sha)
      XCTAssertEqual(parsedLast["vendorfw/b.bin"]?.sha256, sha)

      // 2. Two data-bearing links on same inode rejected (B5).
      let cpioTwoData = buildCPIO([
        ("vendorfw", 0o040755, 1, 1, Data()),
        ("vendorfw/a.bin", 0o100644, 2, 2, payload),
        ("vendorfw/b.bin", 0o100644, 2, 2, payload),
      ])
      XCTAssertThrowsError(try FirmwareOutputContractVerifier.parseAndValidateCPIO(cpioTwoData)) {
        error in
        guard case .cpioHardlinkInvariantViolation = error as? FirmwareOutputContractError else {
          return XCTFail("expected cpioHardlinkInvariantViolation, got \(error)")
        }
      }

      // 3. Mismatched permission modes on same inode rejected (B6d).
      let cpioModeMismatch = buildCPIO([
        ("vendorfw", 0o040755, 1, 1, Data()),
        ("vendorfw/a.bin", 0o100644, 2, 2, payload),
        ("vendorfw/b.bin", 0o100755, 2, 2, Data()),
      ])
      XCTAssertThrowsError(
        try FirmwareOutputContractVerifier.parseAndValidateCPIO(cpioModeMismatch)
      ) { error in
        guard case .cpioHardlinkInvariantViolation = error as? FirmwareOutputContractError else {
          return XCTFail("expected cpioHardlinkInvariantViolation, got \(error)")
        }
      }

      // 4. CPIO directory outside vendorfw/ & missing parent dir rejected (B6b).
      let cpioDirOutside = buildCPIO([
        ("etc", 0o040755, 1, 1, Data()),
        ("vendorfw", 0o040755, 2, 1, Data()),
      ])
      XCTAssertThrowsError(try FirmwareOutputContractVerifier.parseAndValidateCPIO(cpioDirOutside))
      let cpioMissingParent = buildCPIO([
        ("vendorfw", 0o040755, 1, 1, Data()),
        ("vendorfw/sub/a.bin", 0o100644, 2, 1, payload),
      ])
      XCTAssertThrowsError(
        try FirmwareOutputContractVerifier.parseAndValidateCPIO(cpioMissingParent)
      )

      // 5. Overflow-inducing TAR base-256 size & huge CPIO namesize fail cleanly without trap (B6f).
      var bigTar = [UInt8](repeating: 0, count: 512)
      for (i, b) in Array("brcm/a.bin".utf8).enumerated() { bigTar[i] = b }
      for (i, b) in Array("0000644\0".utf8).enumerated() { bigTar[100 + i] = b }
      // GNU base-256 UInt64.max (0x80 followed by 0x00,0x00,0x00,0xff..0xff)
      bigTar[124] = 0x80
      for i in 128..<136 { bigTar[i] = 0xFF }
      bigTar[156] = 0x30
      for i in 148..<156 { bigTar[i] = 0x20 }
      let sum = bigTar.reduce(UInt64(0)) { $0 + UInt64($1) }
      for (i, b) in Array(String(format: "%06o\0 ", sum).utf8).enumerated() { bigTar[148 + i] = b }
      var bigTarData = Data(bigTar)
      bigTarData.append(Data(repeating: 0, count: 1024))
      XCTAssertThrowsError(
        try FirmwareOutputContractVerifier.parseAndValidateTar(
          bigTarData, label: "big.tar", requireRegularFiles: true
        )
      )

      var hugeNameCPIO = Data(
        "07070100000001000081a4000000000000000000000001000000000000000000000000000000000000000000000000ffffffff00000000"
          .utf8
      )
      hugeNameCPIO.append(Data("a\0".utf8))
      XCTAssertThrowsError(try FirmwareOutputContractVerifier.parseAndValidateCPIO(hugeNameCPIO))

      // 6. TAR directory recorded in normalized entries & duplicate TAR directory rejected (B6a).
      let dirTarScript = """
        import io, sys, tarfile
        mode = sys.argv[1]
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            d = tarfile.TarInfo("brcm")
            d.type = tarfile.DIRTYPE
            d.mode = 0o755
            tf.addfile(d)
            if mode == "dup":
                tf.addfile(d)
            f = tarfile.TarInfo("brcm/a.bin")
            f.size = 1
            tf.addfile(f, io.BytesIO(b"x"))
        sys.stdout.buffer.write(buf.getvalue())
        """
      let singleDirTar = try BoundedProcessRunner.run(
        executable: findPython3URL().path,
        arguments: ["-B", "-s", "-c", dirTarScript, "single"],
        timeout: 15
      )
      let parsedDirTar = try FirmwareOutputContractVerifier.parseAndValidateTar(
        singleDirTar, label: "dir.tar", requireRegularFiles: true
      )
      XCTAssertEqual(parsedDirTar["brcm"]?.kind, .directory)

      let dupDirTar = try BoundedProcessRunner.run(
        executable: findPython3URL().path,
        arguments: ["-B", "-s", "-c", dirTarScript, "dup"],
        timeout: 15
      )
      XCTAssertThrowsError(
        try FirmwareOutputContractVerifier.parseAndValidateTar(
          dupDirTar, label: "dup.tar", requireRegularFiles: true
        )
      )
    }

    func testRound2SwiftSideRedactionAndWorkerSummaryCountCrossCheck() throws {
      let stagingParent = try makePrivateDir("r2-redact-acq")
      let reader = MockLiveFirmwareReader()
      reader.recoveryInputs = LiveRecoveryInputTree(
        bluetoothFiles: [
          LiveCapturedFileSource(
            relativePath: "bcm4387c2_PCIE_j314s_USI.bin",
            data: Data("bt-payload".utf8)
          )
        ]
      )
      let host = FirmwareHostMetadata(
        deviceClass: "j314sap",
        deviceIdentifier: "apple,j314s",
        chipID: "0x6000",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0"
      )
      let bundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest(host: host, collectInstalledSystemWiFi: false),
        reader: reader,
        stagingParentDirectory: stagingParent
      )

      // 1. Mock worker leaking secrets in stderr (no result JSON) -> redacted by Swift (B9).
      let leakStderrDir = try makePrivateDir("r2-leak-stderr")
      let leakStderrWorker = """
        import sys
        sys.stderr.write("\\x1b[31mAuthorization: Bearer TopSecretBearer99 https://alice:Hunter2Pass@example.com/p?token=SecretQuery88\\x1b[0m\\n")
        sys.exit(3)
        """
      try leakStderrWorker.write(
        to: leakStderrDir.appendingPathComponent("omarchy_offline_firmware_worker.py"),
        atomically: true,
        encoding: .utf8
      )
      let leakAdapter1 = PythonOfflineFirmwareParserAdapter(
        pythonExecutableURL: findPython3URL(),
        workerModuleSearchPaths: [leakStderrDir],
        timeout: 10
      )
      XCTAssertThrowsError(
        try leakAdapter1.parse(bundle: bundle, outputDirectory: try makePrivateDir("r2-leak-out1"))
      ) { error in
        guard case .workerFailed(_, let msg, let status) = error as? OfflineFirmwareParserError
        else {
          return XCTFail("expected workerFailed, got \(error)")
        }
        XCTAssertEqual(status, 3)
        XCTAssertFalse(msg.contains("TopSecretBearer99"), msg)
        XCTAssertFalse(msg.contains("Hunter2Pass"), msg)
        XCTAssertFalse(msg.contains("SecretQuery88"), msg)
        XCTAssertFalse(msg.contains("\u{1B}"), msg)
      }

      // 2. Mock worker leaking secrets in error JSON -> redacted by Swift (B9).
      let leakErrJSONDir = try makePrivateDir("r2-leak-errjson")
      let leakErrJSONWorker = """
        import argparse, json, os, sys
        p = argparse.ArgumentParser()
        p.add_argument("--bundle"); p.add_argument("--output"); p.add_argument("--result")
        p.add_argument("--expected-manifest-sha256", required=False)
        args = p.parse_args()
        with open(args.result, "w", encoding="utf-8") as f:
            json.dump({"schema_version": 1, "ok": False, "error": {"code": "err", "message": "password=RawSecretPassword77"}}, f)
        os.chmod(args.result, 0o600)
        sys.exit(1)
        """
      try leakErrJSONWorker.write(
        to: leakErrJSONDir.appendingPathComponent("omarchy_offline_firmware_worker.py"),
        atomically: true,
        encoding: .utf8
      )
      let leakAdapter2 = PythonOfflineFirmwareParserAdapter(
        pythonExecutableURL: findPython3URL(),
        workerModuleSearchPaths: [leakErrJSONDir],
        timeout: 10
      )
      XCTAssertThrowsError(
        try leakAdapter2.parse(bundle: bundle, outputDirectory: try makePrivateDir("r2-leak-out2"))
      ) { error in
        guard case .workerFailed(_, let msg, _) = error as? OfflineFirmwareParserError else {
          return XCTFail("expected workerFailed, got \(error)")
        }
        XCTAssertFalse(msg.contains("RawSecretPassword77"), msg)
      }

      // 3. Mock worker returning mismatched manifest_entry_count -> rejected with workerResultMismatch (N3),
      // and secret in warning JSON -> redacted by Swift (B9).
      let refPkgRoot = try writeMinimalReferenceAsahiFirmwarePackage(
        at: try makePrivateDir("r2-n3-pkg")
      )
      let overlaySrc = repoRootURL().appendingPathComponent("Engine/overlay/src", isDirectory: true)
      let wrapperDir = try makePrivateDir("r2-n3-wrapper")
      let badCountWrapper = """
        import importlib.util, json, os, sys
        spec = importlib.util.spec_from_file_location("real_w", \(String(reflecting: overlaySrc.appendingPathComponent("omarchy_offline_firmware_worker.py").path)))
        real_w = importlib.util.module_from_spec(spec)
        sys.modules["real_w"] = real_w
        spec.loader.exec_module(real_w)
        rc = real_w.main(sys.argv[1:])
        res_path = sys.argv[sys.argv.index("--result") + 1]
        data = json.loads(open(res_path, encoding="utf-8").read())
        data["manifest_entry_count"] = 9999
        with open(res_path, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.chmod(res_path, 0o600)
        sys.exit(rc)
        """
      try badCountWrapper.write(
        to: wrapperDir.appendingPathComponent("omarchy_offline_firmware_worker.py"),
        atomically: true,
        encoding: .utf8
      )
      let mismatchAdapter = PythonOfflineFirmwareParserAdapter(
        pythonExecutableURL: findPython3URL(),
        workerModuleSearchPaths: [wrapperDir, overlaySrc, refPkgRoot],
        timeout: 20
      )
      XCTAssertThrowsError(
        try mismatchAdapter.parse(
          bundle: bundle, outputDirectory: try makePrivateDir("r2-n3-out")
        )
      ) { error in
        guard case .workerResultMismatch = error as? OfflineFirmwareParserError else {
          return XCTFail("expected workerResultMismatch, got \(error)")
        }
      }

      // Also verify optional_asmedia_present mismatch rejected (N3).
      let badAsmWrapperDir = try makePrivateDir("r2-n3-asm-wrapper")
      let badAsmWrapper = """
        import importlib.util, json, os, sys
        spec = importlib.util.spec_from_file_location("real_w", \(String(reflecting: overlaySrc.appendingPathComponent("omarchy_offline_firmware_worker.py").path)))
        real_w = importlib.util.module_from_spec(spec)
        sys.modules["real_w"] = real_w
        spec.loader.exec_module(real_w)
        rc = real_w.main(sys.argv[1:])
        res_path = sys.argv[sys.argv.index("--result") + 1]
        data = json.loads(open(res_path, encoding="utf-8").read())
        data["optional_asmedia_present"] = True
        with open(res_path, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.chmod(res_path, 0o600)
        sys.exit(rc)
        """
      try badAsmWrapper.write(
        to: badAsmWrapperDir.appendingPathComponent("omarchy_offline_firmware_worker.py"),
        atomically: true,
        encoding: .utf8
      )
      let asmMismatchAdapter = PythonOfflineFirmwareParserAdapter(
        pythonExecutableURL: findPython3URL(),
        workerModuleSearchPaths: [badAsmWrapperDir, overlaySrc, refPkgRoot],
        timeout: 20
      )
      XCTAssertThrowsError(
        try asmMismatchAdapter.parse(
          bundle: bundle, outputDirectory: try makePrivateDir("r2-n3-asm-out")
        )
      ) { error in
        guard case .workerResultMismatch = error as? OfflineFirmwareParserError else {
          return XCTFail("expected workerResultMismatch, got \(error)")
        }
      }

      // Verify warning sanitization on valid worker result (B9).
      let warnWrapperDir = try makePrivateDir("r2-warn-wrapper")
      let warnWrapper = """
        import importlib.util, json, os, sys
        spec = importlib.util.spec_from_file_location("real_w", \(String(reflecting: overlaySrc.appendingPathComponent("omarchy_offline_firmware_worker.py").path)))
        real_w = importlib.util.module_from_spec(spec)
        sys.modules["real_w"] = real_w
        spec.loader.exec_module(real_w)
        rc = real_w.main(sys.argv[1:])
        res_path = sys.argv[sys.argv.index("--result") + 1]
        data = json.loads(open(res_path, encoding="utf-8").read())
        data["warnings"] = [{"code": "warn_test", "message": "token=WarnSecretToken42"}]
        with open(res_path, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.chmod(res_path, 0o600)
        sys.exit(rc)
        """
      try warnWrapper.write(
        to: warnWrapperDir.appendingPathComponent("omarchy_offline_firmware_worker.py"),
        atomically: true,
        encoding: .utf8
      )
      let warnAdapter = PythonOfflineFirmwareParserAdapter(
        pythonExecutableURL: findPython3URL(),
        workerModuleSearchPaths: [warnWrapperDir, overlaySrc, refPkgRoot],
        timeout: 20
      )
      let warnResult = try warnAdapter.parse(
        bundle: bundle,
        outputDirectory: try makePrivateDir("r2-warn-out")
      )
      XCTAssertEqual(warnResult.warnings.count, 1)
      XCTAssertFalse(warnResult.warnings[0].message.contains("WarnSecretToken42"))
    }

    // MARK: - 4. Round 3 Surgical Regression Tests (R2-B1, R2-B2, R2-B3, Trailing PAX)

    func testRound3TransactionalOptionalMesaFactoryUnifiedErrorPolicyUTF8BoundsAndTrailingPAX()
      throws
    {
      let stagingParent = try makePrivateDir("r3-acq")
      let hostNeoOpt = FirmwareHostMetadata(
        deviceClass: "j700ap",
        deviceIdentifier: "apple,j700",
        chipID: "0x8140",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [],
        optionalPeripherals: [.radio, .touchID]
      )
      let spi2PresentPlist = try makePlist([
        [
          "IORegistryEntryName": "arm-io",
          "IORegistryEntryChildren": [["IORegistryEntryName": "spi2@385108000"]],
        ]
      ])

      // 1. R2-B1: SPI2 present, optional Touch ID, valid seal-* + invalid trustobject-current
      // must NOT leave seal-* on disk as an unlisted file; acquisition & validateBundle succeed!
      let badTrustReader = MockLiveFirmwareReader()
      let seal = makeSyntheticSeal()
      badTrustReader.iscImage = Data(repeating: 0, count: 64) + makeSyntheticFSC2IMG4()
      badTrustReader.ioregSnapshots[.armIOSPI2] = spi2PresentPlist
      badTrustReader.factoryEntries = [
        LiveFactoryEntryDescriptor(name: "seal-0000", sizeBytes: UInt64(seal.count)),
        LiveFactoryEntryDescriptor(name: "trustobject-current", sizeBytes: 12),
      ]
      badTrustReader.factoryBlobs = [
        "seal-0000": seal,
        "trustobject-current": Data("ORPHAN_TRUST".utf8),
      ]
      let badTrustBundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: hostNeoOpt),
        reader: badTrustReader,
        stagingParentDirectory: stagingParent
      )
      XCTAssertNil(badTrustBundle.manifest.iscFactory.sealRecord)
      XCTAssertNil(badTrustBundle.manifest.iscFactory.trustObject)
      XCTAssertNil(badTrustBundle.manifest.iscFactory.trustObjectCurrent)
      let revalidated = try FirmwareAcquisitionManifest.validateBundle(
        at: badTrustBundle.bundleDirectoryURL
      )
      XCTAssertEqual(revalidated, badTrustBundle)

      // 2. R2-B2: Optional factory reader I/O failure degrades cleanly on Neo...
      let ioErr = NSError(domain: NSPOSIXErrorDomain, code: Int(EIO))
      let ioListReader = MockLiveFirmwareReader()
      ioListReader.ioregSnapshots[.armIOSPI2] = spi2PresentPlist
      ioListReader.errorOnFactoryList = ioErr
      let ioListBundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: hostNeoOpt),
        reader: ioListReader,
        stagingParentDirectory: stagingParent
      )
      XCTAssertNil(ioListBundle.manifest.iscFactory.sealRecord)
      XCTAssertNil(ioListBundle.manifest.ioregSnapshots.bwc2Record)

      let ioReadReader = MockLiveFirmwareReader()
      ioReadReader.ioregSnapshots[.armIOSPI2] = spi2PresentPlist
      ioReadReader.factoryEntries = [
        LiveFactoryEntryDescriptor(name: "seal-0000", sizeBytes: 16),
        LiveFactoryEntryDescriptor(name: "BWC2-0000", sizeBytes: 16),
      ]
      ioReadReader.factoryReadErrors = [
        "seal-0000": ioErr,
        "BWC2-0000": ioErr,
      ]
      let ioReadBundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: hostNeoOpt),
        reader: ioReadReader,
        stagingParentDirectory: stagingParent
      )
      XCTAssertNil(ioReadBundle.manifest.iscFactory.sealRecord)
      XCTAssertNil(ioReadBundle.manifest.ioregSnapshots.bwc2Record)

      // ...while security/unfamiliar errors (e.g. symlinkInputRejected or
      // FirmwareAcquisitionManifestError.symlinkEncountered) STILL fail fatal (R3-B1)!
      let secSnapReader = MockLiveFirmwareReader()
      secSnapReader.ioregErrors[.chosen] = PrivilegedFirmwareAcquisitionError.symlinkInputRejected(
        "ioreg_snapshots/chosen.plist"
      )
      XCTAssertThrowsError(
        try PrivilegedFirmwareAcquisition().acquire(
          request: FirmwareAcquisitionRequest.standard(for: hostNeoOpt),
          reader: secSnapReader,
          stagingParentDirectory: stagingParent
        )
      ) { error in
        XCTAssertEqual(
          error as? PrivilegedFirmwareAcquisitionError,
          .symlinkInputRejected("ioreg_snapshots/chosen.plist")
        )
      }

      let manifestSecSnapReader = MockLiveFirmwareReader()
      manifestSecSnapReader.ioregErrors[.chosen] =
        FirmwareAcquisitionManifestError.symlinkEncountered("ioreg_snapshots/chosen.plist")
      XCTAssertThrowsError(
        try PrivilegedFirmwareAcquisition().acquire(
          request: FirmwareAcquisitionRequest.standard(for: hostNeoOpt),
          reader: manifestSecSnapReader,
          stagingParentDirectory: stagingParent
        )
      ) { error in
        XCTAssertEqual(
          error as? FirmwareAcquisitionManifestError,
          .symlinkEncountered("ioreg_snapshots/chosen.plist")
        )
      }

      let manifestSecFactoryReader = MockLiveFirmwareReader()
      manifestSecFactoryReader.ioregSnapshots[.armIOSPI2] = spi2PresentPlist
      manifestSecFactoryReader.factoryEntries = [
        LiveFactoryEntryDescriptor(name: "seal-0000", sizeBytes: 16)
      ]
      manifestSecFactoryReader.factoryReadErrors = [
        "seal-0000": FirmwareAcquisitionManifestError.symlinkEncountered("seal-0000")
      ]
      XCTAssertThrowsError(
        try PrivilegedFirmwareAcquisition().acquire(
          request: FirmwareAcquisitionRequest.standard(for: hostNeoOpt),
          reader: manifestSecFactoryReader,
          stagingParentDirectory: stagingParent
        )
      ) { error in
        XCTAssertEqual(
          error as? FirmwareAcquisitionManifestError,
          .symlinkEncountered("seal-0000")
        )
      }

      // 3. R2-B3: Schema v1 1024 MiB total cap + UTF-8 path (1024 B) & component (255 B) bounds.
      XCTAssertEqual(FirmwareCaptureLimits.default.maxTotalBundleBytes, 1_073_741_824)
      let sha = String(repeating: "a", count: 64)
      let exactCapManifest = FirmwareAcquisitionManifest(
        host: hostNeoOpt,
        recoveryInputs: RecoveryInputsCaptureSection(
          kernelFiles: [
            FirmwareCapturedFile(
              relativePath: "recovery_inputs/kernel/kernelcache.part1",
              sizeBytes: 256 * 1024 * 1024,
              sha256: sha,
              category: .recoveryInput
            ),
            FirmwareCapturedFile(
              relativePath: "recovery_inputs/kernel/kernelcache.part2",
              sizeBytes: 256 * 1024 * 1024,
              sha256: sha,
              category: .recoveryInput
            ),
          ]
        ),
        ipswInputs: IPSWInputsCaptureSection(
          fudFirmwareFiles: [
            FirmwareCapturedFile(
              relativePath: "ipsw_inputs/fud_firmware/j700/part0.im4p",
              sizeBytes: 64 * 1024 * 1024,
              sha256: sha,
              category: .ipswInput
            ),
            FirmwareCapturedFile(
              relativePath: "ipsw_inputs/fud_firmware/j700/part1.im4p",
              sizeBytes: 64 * 1024 * 1024,
              sha256: sha,
              category: .ipswInput
            ),
            FirmwareCapturedFile(
              relativePath: "ipsw_inputs/fud_firmware/j700/part2.im4p",
              sizeBytes: 64 * 1024 * 1024,
              sha256: sha,
              category: .ipswInput
            ),
            FirmwareCapturedFile(
              relativePath: "ipsw_inputs/fud_firmware/j700/part3.im4p",
              sizeBytes: 64 * 1024 * 1024,
              sha256: sha,
              category: .ipswInput
            ),
          ],
          kernelcache: FirmwareCapturedFile(
            relativePath: "ipsw_inputs/kernelcache/kernelcache.release.j700",
            sizeBytes: 256 * 1024 * 1024,
            sha256: sha,
            category: .ipswInput
          )
        )
      )
      try exactCapManifest.validateStructure()

      let overCapManifest = FirmwareAcquisitionManifest(
        host: hostNeoOpt,
        recoveryInputs: exactCapManifest.recoveryInputs,
        ipswInputs: exactCapManifest.ipswInputs,
        installedSystemWiFi: InstalledSystemWiFiCaptureSection(
          sourceVolumeReadOnly: true,
          files: [
            FirmwareCapturedFile(
              relativePath: "installed_system_wifi/C-4387__s-C2/a.trx",
              sizeBytes: 1,
              sha256: sha,
              category: .installedSystemWiFi
            )
          ]
        )
      )
      XCTAssertThrowsError(try overCapManifest.validateStructure()) { error in
        guard case .totalByteLimitExceeded = error as? FirmwareAcquisitionManifestError else {
          return XCTFail("expected totalByteLimitExceeded, got \(error)")
        }
      }

      let prefix = "recovery_inputs/bluetooth/"
      try FirmwareAcquisitionManifest.validateRelativeBundlePath(
        prefix + String(repeating: "a", count: 255), requiredPrefix: "recovery_inputs"
      )
      XCTAssertThrowsError(
        try FirmwareAcquisitionManifest.validateRelativeBundlePath(
          prefix + String(repeating: "a", count: 256), requiredPrefix: "recovery_inputs"
        )
      )
      let utf8255 = String(repeating: "é", count: 127) + "a"
      let utf8256 = String(repeating: "é", count: 128)
      XCTAssertEqual(utf8255.utf8.count, 255)
      XCTAssertEqual(utf8256.utf8.count, 256)
      try FirmwareAcquisitionManifest.validateRelativeBundlePath(
        prefix + utf8255, requiredPrefix: "recovery_inputs"
      )
      XCTAssertThrowsError(
        try FirmwareAcquisitionManifest.validateRelativeBundlePath(
          prefix + utf8256, requiredPrefix: "recovery_inputs"
        )
      )
      let seg200 = String(repeating: "a", count: 200)
      let path1024 =
        "recovery_inputs/\(seg200)/\(seg200)/\(seg200)/\(seg200)/"
        + String(repeating: "b", count: 204)
      XCTAssertEqual(path1024.utf8.count, 1_024)
      try FirmwareAcquisitionManifest.validateRelativeBundlePath(
        path1024, requiredPrefix: "recovery_inputs"
      )
      XCTAssertThrowsError(
        try FirmwareAcquisitionManifest.validateRelativeBundlePath(
          path1024 + "c", requiredPrefix: "recovery_inputs"
        )
      )
      let utf81025 =
        "recovery_inputs/\(seg200)/\(seg200)/\(seg200)/\(seg200)/"
        + String(repeating: "é", count: 102) + "x"
      XCTAssertEqual(utf81025.utf8.count, 1_025)
      XCTAssertThrowsError(
        try FirmwareAcquisitionManifest.validateRelativeBundlePath(
          utf81025, requiredPrefix: "recovery_inputs"
        )
      )

      // 4. Polish: Trailing unconsumed PAX 'x' header at end of TAR rejected.
      let paxPayload = Array("19 path=brcm/a.bin\n".utf8)
      var paxHeader = [UInt8](repeating: 0, count: 512)
      for (i, b) in Array("PaxHeader/a.bin".utf8).enumerated() { paxHeader[i] = b }
      for (i, b) in Array("0000644\0".utf8).enumerated() { paxHeader[100 + i] = b }
      for (i, b) in Array(String(format: "%011o\0", paxPayload.count).utf8).enumerated() {
        paxHeader[124 + i] = b
      }
      paxHeader[156] = 0x78  // PAX 'x'
      for i in 148..<156 { paxHeader[i] = 0x20 }
      let paxSum = paxHeader.reduce(UInt64(0)) { $0 + UInt64($1) }
      for (i, b) in Array(String(format: "%06o\0 ", paxSum).utf8).enumerated() {
        paxHeader[148 + i] = b
      }
      var danglingPaxTar = Data(paxHeader)
      danglingPaxTar.append(contentsOf: paxPayload)
      danglingPaxTar.append(Data(repeating: 0, count: 512 - paxPayload.count))
      danglingPaxTar.append(Data(repeating: 0, count: 1024))
      XCTAssertThrowsError(
        try FirmwareOutputContractVerifier.parseAndValidateTar(
          danglingPaxTar,
          label: "dangling-pax.tar",
          requireRegularFiles: false
        )
      ) { error in
        guard case .invalidTarArchive = error as? FirmwareOutputContractError else {
          return XCTFail("expected invalidTarArchive for unconsumed PAX header, got \(error)")
        }
      }

      // R3-N2: Empty trailing local PAX 'x' header (size == 0) is also rejected.
      var emptyPaxHeader = [UInt8](repeating: 0, count: 512)
      for (i, b) in Array("PaxHeader/empty".utf8).enumerated() { emptyPaxHeader[i] = b }
      for (i, b) in Array("0000644\0".utf8).enumerated() { emptyPaxHeader[100 + i] = b }
      for (i, b) in Array("00000000000\0".utf8).enumerated() { emptyPaxHeader[124 + i] = b }
      emptyPaxHeader[156] = 0x78  // PAX 'x'
      for i in 148..<156 { emptyPaxHeader[i] = 0x20 }
      let emptyPaxSum = emptyPaxHeader.reduce(UInt64(0)) { $0 + UInt64($1) }
      for (i, b) in Array(String(format: "%06o\0 ", emptyPaxSum).utf8).enumerated() {
        emptyPaxHeader[148 + i] = b
      }
      var emptyDanglingPaxTar = Data(emptyPaxHeader)
      emptyDanglingPaxTar.append(Data(repeating: 0, count: 1024))
      XCTAssertThrowsError(
        try FirmwareOutputContractVerifier.parseAndValidateTar(
          emptyDanglingPaxTar,
          label: "empty-dangling-pax.tar",
          requireRegularFiles: false
        )
      ) { error in
        guard case .invalidTarArchive = error as? FirmwareOutputContractError else {
          return XCTFail("expected invalidTarArchive for empty unconsumed PAX header, got \(error)")
        }
      }
    }

    func testMissingWLANEvidenceAndCrossHostMultitouchAreRejectedFailClosed() throws {
      let tmp = try makePrivateDir("wlan-mt-checks")
      defer { try? FileManager.default.removeItem(at: tmp) }

      // 1. Missing wlan_plist on a non-Neo Mac fails closed even when requiredPeripherals is empty.
      let noWlanDir = tmp.appendingPathComponent("no-wlan-bundle", isDirectory: true)
      try FileManager.default.createDirectory(
        at: noWlanDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      let noWlanManifest = FirmwareAcquisitionManifest(
        host: FirmwareHostMetadata(
          deviceClass: "j314sap",
          deviceIdentifier: "apple,j314s",
          chipID: "0x6000",
          macOSVersion: "26.6.2",
          sfrVersion: "26.6.83.0.0,0",
          requiredPeripherals: [],
          optionalPeripherals: []
        ),
        iscFactory: .init(),
        ioregSnapshots: .init(),
        recoveryInputs: .init(),
        ipswInputs: .init(),
        installedSystemWiFi: .init(sourceVolumeReadOnly: false, files: [])
      )
      let manifestPath = noWlanDir.appendingPathComponent(
        FirmwareAcquisitionManifest.manifestFileName)
      let manifestBytes = try JSONEncoder().encode(noWlanManifest)
      try manifestBytes.write(to: manifestPath)
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o600],
        ofItemAtPath: manifestPath.path)
      let noWlanBundle = AcquiredFirmwareBundle(
        bundleDirectoryURL: noWlanDir,
        manifest: noWlanManifest,
        manifestSHA256: SHA256.hash(data: manifestBytes).map { String(format: "%02x", $0) }
          .joined(),
        totalBytes: UInt64(manifestBytes.count)
      )
      let emptyOut = tmp.appendingPathComponent("empty-out", isDirectory: true)
      try FileManager.default.createDirectory(
        at: emptyOut, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      let adapterB = SwiftOfflineFirmwareParserAdapter(expectedOwner: geteuid())
      XCTAssertThrowsError(try adapterB.parse(bundle: noWlanBundle, outputDirectory: emptyOut))

      // 2. Host-specific multitouch verification rejects another Mac's firmware (e.g. j493 on j314s)
      //    and rejects Touch-Bar-only or trackpad-only mismatches on Touch Bar Macs (j493).
      let wlanFile = FirmwareCapturedFile(
        relativePath: "ioreg_snapshots/wlan.plist",
        sizeBytes: 10,
        sha256: String(repeating: "a", count: 64),
        category: .ioregSnapshot
      )
      let j314sBundle = AcquiredFirmwareBundle(
        bundleDirectoryURL: noWlanDir,
        manifest: FirmwareAcquisitionManifest(
          host: FirmwareHostMetadata(
            deviceClass: "j314sap",
            deviceIdentifier: "apple,j314s",
            chipID: "0x6000",
            macOSVersion: "26.6.2",
            sfrVersion: "26.6.83.0.0,0",
            requiredPeripherals: [.multitouch],
            optionalPeripherals: []
          ),
          iscFactory: .init(),
          ioregSnapshots: .init(wlanPlist: wlanFile),
          recoveryInputs: .init(),
          ipswInputs: .init(),
          installedSystemWiFi: .init(sourceVolumeReadOnly: false, files: [])
        ),
        manifestSHA256: noWlanBundle.manifestSHA256,
        totalBytes: UInt64(manifestBytes.count)
      )
      let wrongMacSnapshot = FirmwareOutputParitySnapshot(
        manifestEntries: [
          "apple/tpmtfw-j493.bin": .file(sha256: String(repeating: "b", count: 64))
        ],
        tarEntries: [:],
        cpioEntries: [:],
        asmediaSHA256: nil,
        fallbackArchiveEntries: [:]
      )
      let rootFD = Darwin.open(noWlanDir.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      XCTAssertGreaterThanOrEqual(rootFD, 0)
      defer { Darwin.close(rootFD) }
      XCTAssertThrowsError(
        try OfflineFirmwareAdapterSupport.enforcePeripheralRequirements(
          bundle: j314sBundle,
          snapshot: wrongMacSnapshot,
          pinnedBundleRootFD: rootFD,
          expectedOwner: geteuid(),
          limits: .default
        )
      ) { error in
        XCTAssertEqual(
          error as? OfflineFirmwareParserError,
          .missingRequiredPeripheralFirmware(
            peripheral: "multitouch",
            missingFiles: ["apple/tpmtfw-j314s.bin"]
          )
        )
      }

      let j493Bundle = AcquiredFirmwareBundle(
        bundleDirectoryURL: noWlanDir,
        manifest: FirmwareAcquisitionManifest(
          host: FirmwareHostMetadata(
            deviceClass: "j493ap",
            deviceIdentifier: "apple,j493",
            chipID: "0x8112",
            macOSVersion: "26.6.2",
            sfrVersion: "26.6.83.0.0,0",
            requiredPeripherals: [.multitouch],
            optionalPeripherals: []
          ),
          iscFactory: .init(),
          ioregSnapshots: .init(wlanPlist: wlanFile),
          recoveryInputs: .init(),
          ipswInputs: .init(),
          installedSystemWiFi: .init(sourceVolumeReadOnly: false, files: [])
        ),
        manifestSHA256: noWlanBundle.manifestSHA256,
        totalBytes: UInt64(manifestBytes.count)
      )
      XCTAssertThrowsError(
        try OfflineFirmwareAdapterSupport.enforcePeripheralRequirements(
          bundle: j493Bundle,
          snapshot: wrongMacSnapshot,
          pinnedBundleRootFD: rootFD,
          expectedOwner: geteuid(),
          limits: .default
        )
      ) { error in
        XCTAssertEqual(
          error as? OfflineFirmwareParserError,
          .missingRequiredPeripheralFirmware(
            peripheral: "multitouch",
            missingFiles: ["apple/dfrmtfw-j493.bin"]
          )
        )
      }
      let completeJ493Snapshot = FirmwareOutputParitySnapshot(
        manifestEntries: [
          "apple/tpmtfw-j493.bin": .file(sha256: String(repeating: "b", count: 64)),
          "apple/dfrmtfw-j493.bin": .file(sha256: String(repeating: "c", count: 64)),
        ],
        tarEntries: [:],
        cpioEntries: [:],
        asmediaSHA256: nil,
        fallbackArchiveEntries: [:]
      )
      XCTAssertNoThrow(
        try OfflineFirmwareAdapterSupport.enforcePeripheralRequirements(
          bundle: j493Bundle,
          snapshot: completeJ493Snapshot,
          pinnedBundleRootFD: rootFD,
          expectedOwner: geteuid(),
          limits: .default
        )
      )
    }

    func testBundledPythonDynamicLibraryEnvironmentCoversFrameworkSymlinksAndRejectsEscapes() throws
    {
      let root = try makePrivateDir("bundled-py-env")
      let fm = FileManager.default

      // 1. System / non-framework Python returns empty env.
      XCTAssertEqual(
        PythonOfflineFirmwareParserAdapter.bundledPythonDynamicLibraryEnvironment(
          for: URL(fileURLWithPath: "/usr/bin/python3")
        ),
        [:]
      )

      // 2. Relocatable bundle layout:
      //    <root>/Frameworks/Python.framework/Versions/3.13/{bin/python3.13,lib}
      //    <root>/Frameworks/Python.framework/Versions/Current -> 3.13
      //    <root>/bin/python3 -> ../Frameworks/Python.framework/Versions/Current/bin/python3.13
      let frameworks = root.appendingPathComponent("Frameworks", isDirectory: true)
      let versionDir = frameworks.appendingPathComponent(
        "Python.framework/Versions/3.13", isDirectory: true)
      let binDir = versionDir.appendingPathComponent("bin", isDirectory: true)
      let libDir = versionDir.appendingPathComponent("lib", isDirectory: true)
      try fm.createDirectory(at: binDir, withIntermediateDirectories: true)
      try fm.createDirectory(at: libDir, withIntermediateDirectories: true)
      let pythonBin = binDir.appendingPathComponent("python3.13", isDirectory: false)
      try Data("#!/bin/sh\n".utf8).write(to: pythonBin)
      let currentLink = frameworks.appendingPathComponent(
        "Python.framework/Versions/Current", isDirectory: true)
      try fm.createSymbolicLink(atPath: currentLink.path, withDestinationPath: "3.13")
      let wrapperBinDir = root.appendingPathComponent("bin", isDirectory: true)
      try fm.createDirectory(at: wrapperBinDir, withIntermediateDirectories: true)
      let wrapperPy = wrapperBinDir.appendingPathComponent("python3", isDirectory: false)
      try fm.createSymbolicLink(
        atPath: wrapperPy.path,
        withDestinationPath: "../Frameworks/Python.framework/Versions/Current/bin/python3.13"
      )

      let expectedFrameworks = frameworks.resolvingSymlinksInPath().standardizedFileURL.path
      let expectedLib = libDir.resolvingSymlinksInPath().standardizedFileURL.path
      XCTAssertEqual(
        PythonOfflineFirmwareParserAdapter.bundledPythonDynamicLibraryEnvironment(for: pythonBin),
        [
          "DYLD_FRAMEWORK_PATH": expectedFrameworks,
          "DYLD_LIBRARY_PATH": expectedLib,
        ]
      )
      XCTAssertEqual(
        PythonOfflineFirmwareParserAdapter.bundledPythonDynamicLibraryEnvironment(for: wrapperPy),
        [
          "DYLD_FRAMEWORK_PATH": expectedFrameworks,
          "DYLD_LIBRARY_PATH": expectedLib,
        ]
      )

      // 3. Symlink-escaping `lib` is ignored while DYLD_FRAMEWORK_PATH stays set.
      let outsideLib = try makePrivateDir("outside-lib")
      try fm.removeItem(at: libDir)
      try fm.createSymbolicLink(at: libDir, withDestinationURL: outsideLib)
      XCTAssertEqual(
        PythonOfflineFirmwareParserAdapter.bundledPythonDynamicLibraryEnvironment(for: pythonBin),
        ["DYLD_FRAMEWORK_PATH": expectedFrameworks]
      )

      // 4. Missing `lib` sets DYLD_FRAMEWORK_PATH only.
      try fm.removeItem(at: libDir)
      XCTAssertEqual(
        PythonOfflineFirmwareParserAdapter.bundledPythonDynamicLibraryEnvironment(for: pythonBin),
        ["DYLD_FRAMEWORK_PATH": expectedFrameworks]
      )

      // 5. Colon-containing directory paths are rejected because dyld splits on ':'.
      let colonRoot = root.appendingPathComponent("a:b", isDirectory: true)
      let colonBinDir = colonRoot.appendingPathComponent(
        "Frameworks/Python.framework/Versions/3.13/bin", isDirectory: true)
      try fm.createDirectory(at: colonBinDir, withIntermediateDirectories: true)
      let colonPy = colonBinDir.appendingPathComponent("python3.13", isDirectory: false)
      try Data("#!/bin/sh\n".utf8).write(to: colonPy)
      XCTAssertEqual(
        PythonOfflineFirmwareParserAdapter.bundledPythonDynamicLibraryEnvironment(for: colonPy),
        [:]
      )
    }

    func testWiFiAliasMetadataValidationAndBounds() throws {
      let host = FirmwareHostMetadata(
        deviceClass: "j604ap",
        deviceIdentifier: "apple,j604",
        chipID: "0x8132",
        macOSVersion: "27.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [.wifi]
      )
      let digest = String(repeating: "a", count: 64)
      let regFile = FirmwareCapturedFile(
        relativePath: "installed_system_wifi/C-4388__s-C2/guam.trx",
        sizeBytes: 128,
        sha256: digest,
        category: .installedSystemWiFi
      )

      // Valid single-hop and chained aliases round-trip cleanly; empty wifi_aliases is omitted.
      let validManifest = FirmwareAcquisitionManifest(
        host: host,
        installedSystemWiFi: InstalledSystemWiFiCaptureSection(
          sourceVolumeReadOnly: true,
          files: [regFile],
          wifiAliases: [
            "C-4388__s-C2/hostomel.trx": "guam.trx",
            "C-4388__s-C2/mriya.trx": "hostomel.trx",
          ]
        )
      )
      XCTAssertNoThrow(try validManifest.validateStructure())
      let encodedValid = try validManifest.canonicalJSONData()
      let decodedValid = try JSONDecoder().decode(
        FirmwareAcquisitionManifest.self, from: encodedValid
      )
      XCTAssertEqual(
        decodedValid.installedSystemWiFi.wifiAliases,
        validManifest.installedSystemWiFi.wifiAliases
      )

      let emptyManifest = FirmwareAcquisitionManifest(host: host)
      let emptyJSON = String(decoding: try emptyManifest.canonicalJSONData(), as: UTF8.self)
      XCTAssertFalse(emptyJSON.contains("wifi_aliases"))

      // Explicit null wifi_aliases is rejected.
      let nullJSON = emptyJSON.replacingOccurrences(
        of: "\"source_volume_read_only\" : false",
        with: "\"source_volume_read_only\" : false,\n    \"wifi_aliases\" : null"
      )
      XCTAssertThrowsError(
        try JSONDecoder().decode(FirmwareAcquisitionManifest.self, from: Data(nullJSON.utf8))
      )

      // Non-read-only system Wi-Fi with aliases only is rejected.
      let nonRO = FirmwareAcquisitionManifest(
        host: host,
        installedSystemWiFi: InstalledSystemWiFiCaptureSection(
          sourceVolumeReadOnly: false,
          files: [],
          wifiAliases: ["C-4388__s-C2/hostomel.trx": "guam.trx"]
        )
      )
      XCTAssertThrowsError(try nonRO.validateStructure()) {
        XCTAssertEqual($0 as? FirmwareAcquisitionManifestError, .nonReadOnlySystemWiFiSource)
      }

      // Exactly 16 hops is accepted; 17 hops is rejected.
      let sixteenHops = Dictionary(
        uniqueKeysWithValues: (0..<16).map { i in
          ("C-4388__s-C2/h\(i).trx", "h\(i + 1).trx")
        }
      )
      let validSixteen = FirmwareAcquisitionManifest(
        host: host,
        installedSystemWiFi: InstalledSystemWiFiCaptureSection(
          sourceVolumeReadOnly: true,
          files: [regFile],
          wifiAliases: sixteenHops
        )
      )
      XCTAssertNoThrow(try validSixteen.validateStructure())

      // Invalid alias cases: escape, absolute target, regular collision, case collision, cycle, >16 hops.
      let invalidCases: [(String, [String: String])] = [
        ("escape", ["C-4388__s-C2/a.trx": "../../etc/passwd"]),
        ("absolute", ["C-4388__s-C2/a.trx": "/etc/passwd"]),
        ("regular-collision", ["C-4388__s-C2/guam.trx": "other.trx"]),
        ("case-collision", ["C-4388__s-C2/GUAM.trx": "other.trx"]),
        ("cycle", ["C-4388__s-C2/a.trx": "b.trx", "C-4388__s-C2/b.trx": "a.trx"]),
        (
          "dup-alias-case",
          ["C-4388__s-C2/alt.trx": "guam.trx", "C-4388__s-C2/ALT.trx": "guam.trx"]
        ),
        (
          "over-16-hops",
          Dictionary(
            uniqueKeysWithValues: (0..<17).map { i in
              ("C-4388__s-C2/h\(i).trx", "h\(i + 1).trx")
            }
          )
        ),
      ]
      for (label, aliases) in invalidCases {
        let m = FirmwareAcquisitionManifest(
          host: host,
          installedSystemWiFi: InstalledSystemWiFiCaptureSection(
            sourceVolumeReadOnly: true,
            files: [regFile],
            wifiAliases: aliases
          )
        )
        XCTAssertThrowsError(try m.validateStructure(), "expected rejection for \(label)")
      }

      // Alias count limit enforced.
      let tinyLimits = FirmwareCaptureLimits(maxWiFiAliasCount: 1)
      XCTAssertThrowsError(try validManifest.validateStructure(limits: tinyLimits)) { error in
        guard case .wifiAliasCountExceeded = error as? FirmwareAcquisitionManifestError else {
          return XCTFail("expected wifiAliasCountExceeded, got \(error)")
        }
      }
    }
  }
#endif
