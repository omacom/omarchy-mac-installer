#if os(macOS)
  import Darwin
  import Foundation

  /// Errors thrown by the core peripheral firmware parsers
  /// (Bluetooth, Wi-Fi, ISP Camera, Multitouch, Kernel/ASMedia, and ALS).
  public enum SwiftPeripheralParserError: Error, Equatable, Sendable {
    case wifiError(String)
    case ispError(String)
    case multitouchError(String)
    case kernelError(String)
    case asmediaError(String)
    case alsError(String)
    case bluetoothError(String)
  }

  // MARK: - Bluetooth (exact port of .28/asahi_firmware/bluetooth.py)

  public struct SwiftBluetoothChip: Equatable, Hashable, Sendable {
    public let chip: String
    public let stepping: String
    public let boardType: String
    public let vendor: String?

    public init(chip: String, stepping: String, boardType: String, vendor: String?) {
      self.chip = chip
      self.stepping = stepping
      self.boardType = boardType
      self.vendor = vendor
    }
  }

  public enum SwiftBluetoothFirmwareParser {
    public static let vendorMap: [String: String?] = [
      "AMKOR": "a",
      "MUR": "m",
      "USI": "u",
      "GEN": nil,
    ]
    public static let stripSuffixes = ["ES2"]
    public static let incompleteChips: Set<String> = [
      "4388|b0|apple,tokara",
      "4388|b0|apple,amami",
    ]

    public static func parseFilename(_ stem: String) -> SwiftBluetoothChip? {
      let parts = stem.split(separator: "_", omittingEmptySubsequences: false).map(String.init)
      guard !parts.isEmpty else { return nil }

      let first = parts[0].lowercased()
      guard let (chip, stepping) = parseChipAndStepping(first) else {
        return nil
      }

      guard let pcieOffset = parts.firstIndex(of: "PCIE") else {
        return nil
      }

      var btOffset = pcieOffset + 1
      guard btOffset < parts.count else { return nil }
      if parts[btOffset] == "macOS" {
        btOffset += 1
      }
      guard btOffset < parts.count else { return nil }
      if parts[btOffset] == "Willamette" {
        btOffset += 1
      }
      guard btOffset < parts.count else { return nil }

      var boardType = parts[btOffset]
      // Exact parity with Python `str.rstrip(i)` (character-set strip from right).
      for suffix in stripSuffixes {
        let stripChars = Set(suffix)
        while let last = boardType.last, stripChars.contains(last) {
          boardType.removeLast()
        }
      }
      boardType = "apple," + boardType.lowercased()

      var otpValues = Set<String?>()
      for (vendorKey, otpValue) in vendorMap {
        if parts.contains(vendorKey) {
          otpValues.insert(otpValue)
        }
      }
      guard otpValues.count == 1, let vendor = otpValues.first else {
        return nil
      }

      return SwiftBluetoothChip(
        chip: chip,
        stepping: stepping,
        boardType: boardType,
        vendor: vendor
      )
    }

    /// Scans symlink-free `sourceDirectory` using FD-confined `openat` + `O_NOFOLLOW`
    /// and emits deterministic sorted `(packagePath, SwiftFirmwareFile)` pairs.
    public static func collect(
      from sourceDirectory: URL,
      maxFiles: Int = 4096,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) throws -> [(String, SwiftFirmwareFile)] {
      let dirFD: Int32
      do {
        dirFD = try SwiftBoundedFileReader.openConfinedDirectory(at: sourceDirectory)
      } catch {
        throw SwiftPeripheralParserError.bluetoothError(
          "cannot open Bluetooth firmware directory: \(error)"
        )
      }
      defer { close(dirFD) }

      let rawNames: [String]
      do {
        rawNames = try SwiftBoundedFileReader.listDirectoryEntries(
          dirFD: dirFD,
          label: sourceDirectory.path
        )
      } catch {
        throw SwiftPeripheralParserError.bluetoothError(
          "cannot list Bluetooth firmware directory: \(error)"
        )
      }
      guard rawNames.count <= maxFiles else {
        throw SwiftPeripheralParserError.bluetoothError("Bluetooth directory exceeds file limit")
      }

      var entries: [SwiftBluetoothChip: (bin: SwiftFirmwareFile?, ptb: SwiftFirmwareFile?)] = [:]

      for fname in rawNames {
        if SwiftArchivePathValidator.isForbiddenRootKeyBasename(fname) {
          continue
        }
        var st = stat()
        guard fstatat(dirFD, fname, &st, AT_SYMLINK_NOFOLLOW) == 0 else {
          throw SwiftPeripheralParserError.bluetoothError("cannot stat Bluetooth entry \(fname)")
        }
        let fmt = st.st_mode & S_IFMT
        if fmt == S_IFLNK {
          throw SwiftPeripheralParserError.bluetoothError(
            "symlink forbidden in Bluetooth firmware directory: \(fname)"
          )
        }
        if fmt != S_IFREG {
          continue
        }

        let (root, ext) = splitExtension(fname)
        let isBin: Bool
        if ext == ".bin" {
          isBin = true
        } else if ext == ".ptb" {
          isBin = false
        } else {
          continue
        }

        if root.contains("_DEV") {
          continue
        }

        guard let chip = parseFilename(root) else {
          continue
        }

        var slot = entries[chip] ?? (nil, nil)
        if isBin && slot.bin != nil {
          continue
        }
        if !isBin && slot.ptb != nil {
          continue
        }

        let logicalPath = sourceDirectory.appendingPathComponent(fname).path
        let data: Data
        do {
          data = try SwiftBoundedFileReader.readRegularFileAt(
            dirFD: dirFD,
            name: fname,
            logicalPath: logicalPath,
            reader: reader
          )
        } catch {
          throw SwiftPeripheralParserError.bluetoothError(
            "cannot read Bluetooth firmware \(fname): \(error)"
          )
        }

        let fw = SwiftFirmwareFile(name: fname, data: data)
        if isBin {
          slot.bin = fw
        } else {
          slot.ptb = fw
        }
        entries[chip] = slot
      }

      var output: [(String, SwiftFirmwareFile)] = []
      var seenNames = Set<String>()
      for (chip, pair) in entries {
        var base = "brcm/brcmbt\(chip.chip)\(chip.stepping)-\(chip.boardType)"
        if let vendor = chip.vendor {
          base += "-\(vendor)"
        }
        guard let bin = pair.bin else {
          continue
        }
        let binName = base + ".bin"
        guard seenNames.insert(binName).inserted else {
          throw SwiftPeripheralParserError.bluetoothError(
            "duplicate normalized Bluetooth firmware path: \(binName)"
          )
        }
        output.append((binName, bin))
        if let ptb = pair.ptb {
          let ptbName = base + ".ptb"
          guard seenNames.insert(ptbName).inserted else {
            throw SwiftPeripheralParserError.bluetoothError(
              "duplicate normalized Bluetooth firmware path: \(ptbName)"
            )
          }
          output.append((ptbName, ptb))
        }
      }
      return output.sorted(by: { $0.0 < $1.0 })
    }

    private static func parseChipAndStepping(_ token: String) -> (String, String)? {
      let chars = Array(token)
      // Fullmatch: bcm(43[0-9]{2})([a-z][0-9]) -> exact length 9
      guard chars.count == 9,
        chars[0] == "b", chars[1] == "c", chars[2] == "m",
        chars[3] == "4", chars[4] == "3",
        chars[5] >= "0" && chars[5] <= "9",
        chars[6] >= "0" && chars[6] <= "9",
        chars[7] >= "a" && chars[7] <= "z",
        chars[8] >= "0" && chars[8] <= "9"
      else {
        return nil
      }
      return (String(chars[3...6]), String(chars[7...8]))
    }

    private static func splitExtension(_ filename: String) -> (root: String, ext: String) {
      // Matches Python os.path.splitext behavior (leading dots are not extensions).
      let chars = Array(filename)
      guard let lastDot = chars.lastIndex(of: ".") else {
        return (filename, "")
      }
      let firstNonDot = chars.firstIndex(where: { $0 != "." })
      guard let firstNonDot, lastDot > firstNonDot else {
        return (filename, "")
      }
      return (String(chars[..<lastDot]), String(chars[lastDot...]))
    }
  }

  // MARK: - Wi-Fi (exact port of .28/asahi_firmware/wifi.py + omarchy_wifi.py)

  public enum WiFiFirmwareSource: String, Equatable, Sendable {
    case recovery
    case system
  }

  public enum SwiftWiFiFirmwareParser {
    public static let extMap: [String: String] = [
      "trx": "bin",
      "txt": "txt",
      "clmb": "clm_blob",
      "txcb": "txcap_blob",
      "sig": "sig",
    ]
    public static let dims = ["C", "s", "P", "M", "V", "m", "A"]
    public static let antennaSKUs = ["ID", "X0", "X2", "X3"]
    public static let upstreamSkippedDir = "C-4388__s-C2"
    public static let skippedChip = "4388c2"
    public static let broadcomWLANPrefix = Data("wlan-pcie,bcm".utf8)
    public static let broadcomPCIVendor: UInt32 = 0x14E4

    private final class TrieNode: Equatable {
      var this: SwiftFirmwareFile?
      var leaves: [String: TrieNode] = [:]

      static func == (lhs: TrieNode, rhs: TrieNode) -> Bool {
        lhs.this == rhs.this && lhs.leaves == rhs.leaves
      }
    }

    /// Walks a strictly symlink-free Wi-Fi firmware tree using FD-confined `openat`/`O_NOFOLLOW`,
    /// applies optional pre-validated `aliases` metadata (`relativeAliasPath -> relativeTarget`),
    /// performs trie pruning and byte-exact NVRAM cleanup, and emits deterministic sorted
    /// `(packagePath, SwiftFirmwareFile)` pairs.
    public static func collect(
      from sourceDirectory: URL,
      skipUpstreamC2: Bool = false,
      aliases: [String: String] = [:],
      maxDepth: Int = 8,
      maxFiles: Int = 8192,
      maxAliases: Int = FirmwareCaptureLimits.default.maxWiFiAliasCount,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) throws -> [(String, SwiftFirmwareFile)] {
      let rootFD: Int32
      do {
        rootFD = try SwiftBoundedFileReader.openConfinedDirectory(at: sourceDirectory)
      } catch {
        throw SwiftPeripheralParserError.wifiError(
          "cannot open Wi-Fi firmware directory \(sourceDirectory.path): \(error)"
        )
      }
      defer { close(rootFD) }

      let root = TrieNode()
      var visitedFiles = 0
      var visitedAliases = 0
      var seenRelPaths = Set<String>()
      var cachedTargetBytes: [String: Data] = [:]

      func insertIntoTrie(rawName: String, subpath: String, relpath: String, rawData: Data) throws {
        var data = rawData
        if rawName.hasSuffix(".txt") {
          data = try processNVRAM(data)
        }
        let effectiveName = rawName.hasSuffix(".txt") ? rawName : ("P-" + rawName)
        let joined = subpath == "." ? effectiveName : "\(subpath)/\(effectiveName)"
        guard let extSplit = joined.lastIndex(of: ".") else {
          throw SwiftPeripheralParserError.wifiError("missing extension in \(joined)")
        }
        let idpath = String(joined[..<extSplit])
        let ext = String(joined[joined.index(after: extSplit)...])

        var props: [String: String] = [:]
        let normalizedTokens = idpath.replacingOccurrences(of: "/", with: "_").split(
          separator: "_"
        )
        for tokenSub in normalizedTokens {
          if tokenSub.isEmpty { continue }
          let token = String(tokenSub)
          guard let dashIdx = token.firstIndex(of: "-") else {
            throw SwiftPeripheralParserError.wifiError("malformed Wi-Fi token \(token)")
          }
          let k = String(token[..<dashIdx])
          let v = String(token[token.index(after: dashIdx)...])
          if k == "P", let antDash = v.firstIndex(of: "-") {
            props["P"] = String(v[..<antDash])
            props["A"] = String(v[v.index(after: antDash)...])
          } else {
            props[k] = v
          }
        }

        var ident = [ext]
        for dim in dims {
          if let value = props.removeValue(forKey: dim) {
            ident.append(value)
          }
        }
        guard props.isEmpty else {
          throw SwiftPeripheralParserError.wifiError(
            "unknown Wi-Fi property keys: \(props.keys.sorted().joined(separator: ","))"
          )
        }
        guard ident.count >= 3 else {
          throw SwiftPeripheralParserError.wifiError(
            "incomplete Wi-Fi firmware identifier for \(relpath)"
          )
        }

        var node = root
        for key in ident {
          if let existing = node.leaves[key] {
            node = existing
          } else {
            let created = TrieNode()
            node.leaves[key] = created
            node = created
          }
        }
        node.this = SwiftFirmwareFile(name: relpath, data: data)
      }

      func walkFD(_ dirFD: Int32, subpath: String, depth: Int) throws {
        guard depth <= maxDepth else {
          throw SwiftPeripheralParserError.wifiError("Wi-Fi directory nesting exceeds limit")
        }
        let dirLabel = subpath == "." ? sourceDirectory.path : "\(sourceDirectory.path)/\(subpath)"
        let entries: [String]
        do {
          entries = try SwiftBoundedFileReader.listDirectoryEntries(dirFD: dirFD, label: dirLabel)
        } catch {
          throw SwiftPeripheralParserError.wifiError(
            "cannot list Wi-Fi directory \(dirLabel): \(error)"
          )
        }

        var subdirs: [(name: String, nextSubpath: String)] = []
        var files: [String] = []

        for name in entries {
          if SwiftArchivePathValidator.isForbiddenRootKeyBasename(name) {
            continue
          }
          var lst = stat()
          guard fstatat(dirFD, name, &lst, AT_SYMLINK_NOFOLLOW) == 0 else {
            throw SwiftPeripheralParserError.wifiError("cannot stat \(dirLabel)/\(name)")
          }
          let fmt = lst.st_mode & S_IFMT
          if fmt == S_IFDIR {
            if name == "perf" || name == "assert" {
              continue
            }
            if skipUpstreamC2 && name == upstreamSkippedDir {
              continue
            }
            let nextSubpath = subpath == "." ? name : "\(subpath)/\(name)"
            subdirs.append((name, nextSubpath))
          } else if fmt == S_IFLNK {
            throw SwiftPeripheralParserError.wifiError(
              "symlink forbidden in Wi-Fi firmware tree: \(dirLabel)/\(name)"
            )
          } else if fmt == S_IFREG {
            files.append(name)
          } else {
            throw SwiftPeripheralParserError.wifiError(
              "non-regular file forbidden in Wi-Fi firmware tree: \(dirLabel)/\(name)"
            )
          }
        }

        for rawName in files {
          visitedFiles += 1
          guard visitedFiles <= maxFiles else {
            throw SwiftPeripheralParserError.wifiError("Wi-Fi firmware tree exceeds file limit")
          }
          let relpath = subpath == "." ? rawName : "\(subpath)/\(rawName)"
          seenRelPaths.insert(relpath)

          guard let dotIdx = rawName.lastIndex(of: ".") else { continue }
          let candidateExt = String(rawName[rawName.index(after: dotIdx)...])
          guard extMap[candidateExt] != nil else { continue }
          if rawName.contains("_gen") { continue }

          let data: Data
          do {
            data = try SwiftBoundedFileReader.readRegularFileAt(
              dirFD: dirFD,
              name: rawName,
              logicalPath: "\(dirLabel)/\(rawName)",
              reader: reader
            )
          } catch {
            throw SwiftPeripheralParserError.wifiError(
              "cannot read Wi-Fi firmware \(relpath): \(error)"
            )
          }
          cachedTargetBytes[relpath] = data
          try insertIntoTrie(rawName: rawName, subpath: subpath, relpath: relpath, rawData: data)
        }

        for (subdirName, nextSubpath) in subdirs {
          let subFD: Int32
          do {
            subFD = try SwiftBoundedFileReader.openConfinedSubdir(
              dirFD: dirFD,
              name: subdirName,
              label: "\(dirLabel)/\(subdirName)"
            )
          } catch {
            throw SwiftPeripheralParserError.wifiError(
              "cannot open Wi-Fi subdirectory \(nextSubpath): \(error)"
            )
          }
          defer { close(subFD) }
          try walkFD(subFD, subpath: nextSubpath, depth: depth + 1)
        }
      }

      try walkFD(rootFD, subpath: ".", depth: 0)

      // Process validated confined alias metadata (never follows filesystem symlinks).
      if !aliases.isEmpty {
        var canonicalAliases: [String: String] = [:]
        for (rawAlias, rawTarget) in aliases {
          let cleanAlias: String
          do {
            cleanAlias = try SwiftArchivePathValidator.validateMemberPath(rawAlias)
            try SwiftArchivePathValidator.rejectForbiddenRootKeyPath(cleanAlias)
            try SwiftArchivePathValidator.rejectForbiddenRootKeyPath(rawTarget)
            try SwiftArchivePathValidator.validateConfinedSymlink(
              memberPath: cleanAlias,
              target: rawTarget
            )
          } catch {
            throw SwiftPeripheralParserError.wifiError(
              "invalid Wi-Fi alias metadata \(rawAlias) -> \(rawTarget): \(error)"
            )
          }
          guard canonicalAliases[cleanAlias] == nil else {
            throw SwiftPeripheralParserError.wifiError("duplicate Wi-Fi alias path: \(cleanAlias)")
          }
          canonicalAliases[cleanAlias] = rawTarget
        }

        for cleanAlias in canonicalAliases.keys.sorted() {
          visitedAliases += 1
          guard visitedAliases <= maxAliases else {
            throw SwiftPeripheralParserError.wifiError("Wi-Fi firmware tree exceeds alias limit")
          }
          guard !seenRelPaths.contains(cleanAlias) else {
            throw SwiftPeripheralParserError.wifiError(
              "Wi-Fi alias collides with regular file: \(cleanAlias)"
            )
          }
          let parts = cleanAlias.split(separator: "/").map(String.init)
          guard let rawName = parts.last else { continue }
          let parentDirs = Array(parts.dropLast())
          if parentDirs.contains("perf") || parentDirs.contains("assert") {
            continue
          }
          if skipUpstreamC2 && parentDirs.contains(upstreamSkippedDir) {
            continue
          }
          guard let dotIdx = rawName.lastIndex(of: ".") else { continue }
          let candidateExt = String(rawName[rawName.index(after: dotIdx)...])
          guard extMap[candidateExt] != nil else { continue }
          if rawName.contains("_gen") { continue }

          let resolvedRelTarget = try resolveAliasMetadata(
            start: cleanAlias,
            aliases: canonicalAliases
          )
          let targetBytes: Data
          if let cached = cachedTargetBytes[resolvedRelTarget] {
            targetBytes = cached
          } else {
            guard
              let loaded = try readConfinedRelativeFile(
                rootFD: rootFD,
                rootLabel: sourceDirectory.path,
                relativePath: resolvedRelTarget,
                reader: reader
              )
            else {
              // Confined dangling or non-regular firmware alias.
              continue
            }
            cachedTargetBytes[resolvedRelTarget] = loaded
            targetBytes = loaded
          }
          let subpath = parentDirs.isEmpty ? "." : parentDirs.joined(separator: "/")
          try insertIntoTrie(
            rawName: rawName,
            subpath: subpath,
            relpath: cleanAlias,
            rawData: targetBytes
          )
        }
      }

      prune(root, depth: 0)
      return try finalizeTrie(root)
    }

    private static func resolveAliasMetadata(
      start: String,
      aliases: [String: String],
      maxHops: Int = 16
    ) throws -> String {
      var current = start
      var visited = Set<String>()
      var hops = 0
      while true {
        guard visited.insert(current).inserted else {
          throw SwiftPeripheralParserError.wifiError("Wi-Fi alias metadata loop at \(start)")
        }
        guard let target = aliases[current] else {
          return current
        }
        hops += 1
        guard hops <= maxHops else {
          throw SwiftPeripheralParserError.wifiError(
            "Wi-Fi alias metadata hop limit exceeded: \(start)")
        }
        var stack = current.split(separator: "/").dropLast().map(String.init)
        for comp in target.split(separator: "/", omittingEmptySubsequences: false) {
          if comp.isEmpty || comp == "." { continue }
          if comp == ".." {
            guard !stack.isEmpty else {
              throw SwiftPeripheralParserError.wifiError("Wi-Fi alias escapes root: \(start)")
            }
            stack.removeLast()
          } else {
            stack.append(String(comp))
          }
        }
        guard !stack.isEmpty else {
          throw SwiftPeripheralParserError.wifiError("Wi-Fi alias resolves to root: \(start)")
        }
        current = stack.joined(separator: "/")
      }
    }

    private static func readConfinedRelativeFile(
      rootFD: Int32,
      rootLabel: String,
      relativePath: String,
      reader: any SwiftFirmwareFileReading
    ) throws -> Data? {
      let parts = relativePath.split(separator: "/").map(String.init)
      guard !parts.isEmpty else { return nil }
      var currentFD = rootFD
      var openedFDs: [Int32] = []
      defer {
        for fd in openedFDs.reversed() {
          close(fd)
        }
      }
      var currentLabel = rootLabel
      for dirName in parts.dropLast() {
        currentLabel += "/\(dirName)"
        var st = stat()
        if fstatat(currentFD, dirName, &st, AT_SYMLINK_NOFOLLOW) != 0 {
          if errno == ENOENT || errno == ENOTDIR { return nil }
          throw SwiftPeripheralParserError.wifiError("cannot stat \(currentLabel)")
        }
        let fmt = st.st_mode & S_IFMT
        if fmt == S_IFLNK {
          throw SwiftPeripheralParserError.wifiError(
            "symlink forbidden in Wi-Fi tree: \(currentLabel)")
        }
        guard fmt == S_IFDIR else { return nil }
        let nextFD = try SwiftBoundedFileReader.openConfinedSubdir(
          dirFD: currentFD,
          name: dirName,
          label: currentLabel
        )
        openedFDs.append(nextFD)
        currentFD = nextFD
      }

      let fileName = parts[parts.count - 1]
      currentLabel += "/\(fileName)"
      var st = stat()
      if fstatat(currentFD, fileName, &st, AT_SYMLINK_NOFOLLOW) != 0 {
        if errno == ENOENT || errno == ENOTDIR { return nil }
        throw SwiftPeripheralParserError.wifiError("cannot stat \(currentLabel)")
      }
      let fmt = st.st_mode & S_IFMT
      if fmt == S_IFLNK {
        throw SwiftPeripheralParserError.wifiError(
          "symlink forbidden in Wi-Fi tree: \(currentLabel)")
      }
      guard fmt == S_IFREG else {
        // Non-regular targets (e.g. subdirectories) are skipped cleanly to match omarchy_wifi.py.
        return nil
      }
      return try SwiftBoundedFileReader.readRegularFileAt(
        dirFD: currentFD,
        name: fileName,
        logicalPath: currentLabel,
        reader: reader
      )
    }

    private static func finalizeTrie(_ root: TrieNode) throws -> [(String, SwiftFirmwareFile)] {
      var results: [(String, SwiftFirmwareFile)] = []
      var seenNames = Set<String>()
      func collectFiles(_ node: TrieNode, ident: [String]) throws {
        if let file = node.this {
          guard ident.count >= 3, let mappedExt = extMap[ident[0]] else {
            throw SwiftPeripheralParserError.wifiError("invalid Wi-Fi trie leaf identifier")
          }
          let chip = ident[1]
          let rev = ident[2].lowercased()
          let rest = ident.dropFirst(3)
          let restSuffix = rest.isEmpty ? "" : "," + rest.joined(separator: "-")
          let filename = "brcm/brcmfmac\(chip)\(rev)-pcie.apple\(restSuffix).\(mappedExt)"
          guard seenNames.insert(filename).inserted else {
            throw SwiftPeripheralParserError.wifiError(
              "duplicate normalized Wi-Fi firmware path: \(filename)"
            )
          }
          results.append((filename, file))
        }
        for key in node.leaves.keys.sorted() {
          if let child = node.leaves[key] {
            try collectFiles(child, ident: ident + [key])
          }
        }
      }
      try collectFiles(root, ident: [])
      return results.sorted(by: { $0.0 < $1.0 })
    }

    private static func prune(_ node: TrieNode, depth: Int) {
      for child in node.leaves.values {
        prune(child, depth: depth + 1)
      }
      if node.this == nil && !node.leaves.isEmpty && depth > 3 {
        let children = Array(node.leaves.values)
        if let first = children.first, children.allSatisfy({ $0 == first }) {
          node.this = first.this
        }
      }
      var canClearLeaves = true
      for child in node.leaves.values {
        if child.this == nil || node.this == nil || child.this != node.this {
          canClearLeaves = false
          break
        }
      }
      if canClearLeaves {
        node.leaves.removeAll()
      }
    }

    /// Exact byte-for-byte port of `WiFiFWCollection.process_nvram`.
    /// Splits raw ASCII bytes on `0x0A` (`\n`) rather than Swift grapheme clusters so CRLF
    /// inputs match Python's `data.decode("ascii").split("\n")` identically.
    public static func processNVRAM(_ data: Data) throws -> Data {
      guard data.allSatisfy({ $0 <= 0x7F }) else {
        throw SwiftPeripheralParserError.wifiError("NVRAM file is not valid ASCII")
      }
      var output = Data()
      output.reserveCapacity(data.count)
      let bytes = Array(data)
      var lineStart = 0
      let total = bytes.count

      func processLine(_ slice: ArraySlice<UInt8>) throws {
        if slice.isEmpty {
          return
        }
        guard let eqIdx = slice.firstIndex(of: UInt8(ascii: "=")) else {
          throw SwiftPeripheralParserError.wifiError("malformed NVRAM line missing '='")
        }
        let keyTrimmed = trimPythonASCIIWhitespace(slice[..<eqIdx])
        let valueSlice = slice[slice.index(after: eqIdx)...]
        output.append(contentsOf: keyTrimmed)
        output.append(UInt8(ascii: "="))
        output.append(contentsOf: valueSlice)
        output.append(0x0A)
      }

      for idx in 0..<total {
        if bytes[idx] == 0x0A {
          try processLine(bytes[lineStart..<idx])
          lineStart = idx + 1
        }
      }
      if lineStart < total {
        try processLine(bytes[lineStart..<total])
      }
      return output
    }

    private static func isPythonASCIIWhitespace(_ byte: UInt8) -> Bool {
      // Exact set of ASCII characters where Python `str.isspace()` is True (0x09..0x0D, 0x1C..0x20).
      (byte >= 0x09 && byte <= 0x0D) || (byte >= 0x1C && byte <= 0x20)
    }

    private static func trimPythonASCIIWhitespace(_ slice: ArraySlice<UInt8>) -> ArraySlice<UInt8> {
      var start = slice.startIndex
      var end = slice.endIndex
      while start < end && isPythonASCIIWhitespace(slice[start]) {
        start = slice.index(after: start)
      }
      while end > start {
        let prev = slice.index(before: end)
        if isPythonASCIIWhitespace(slice[prev]) {
          end = prev
        } else {
          break
        }
      }
      return slice[start..<end]
    }

    // MARK: - omarchy_wifi.py Board Detection & Selection

    public static func admittedBoardName(_ value: Data) -> String? {
      let prefix: Data
      if let nulIdx = value.firstIndex(of: 0) {
        prefix = value[..<nulIdx]
      } else {
        prefix = value
      }
      let text = String(decoding: prefix, as: UTF8.self)
      let bytes = Array(text.utf8)
      guard !bytes.isEmpty, bytes.count <= 32,
        bytes[0] >= UInt8(ascii: "a") && bytes[0] <= UInt8(ascii: "z"),
        bytes.allSatisfy({
          ($0 >= UInt8(ascii: "a") && $0 <= UInt8(ascii: "z"))
            || ($0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9"))
        })
      else {
        return nil
      }
      return text
    }

    public static func isBroadcomCompatible(_ value: Any?) -> Bool {
      let raw: Data
      if let data = value as? Data {
        raw = data
      } else if let str = value as? String {
        raw = Data(str.utf8)
      } else {
        return false
      }
      for entry in raw.split(separator: 0, omittingEmptySubsequences: false) {
        if entry.starts(with: broadcomWLANPrefix) {
          return true
        }
      }
      return false
    }

    public static func pciBroadcom(_ node: [String: Any]) -> Bool? {
      var vid: UInt32?
      if let vendorData = node["vendor-id"] as? Data {
        if vendorData.count == 2 {
          vid = UInt32(readLittleEndianUInt16(vendorData, at: 0))
        } else if vendorData.count == 4 {
          vid = readLittleEndianUInt32(vendorData, at: 0)
        }
      } else if let number = node["vendor-id"] as? NSNumber,
        CFGetTypeID(number) != CFBooleanGetTypeID()
      {
        let signed = number.int64Value
        if signed > 0 && signed < 0xFFFF {
          vid = UInt32(signed)
        }
      }
      if let vid, vid > 0 && vid < 0xFFFF {
        return vid == broadcomPCIVendor
      }

      let compatibleRaw: Data?
      if let data = node["compatible"] as? Data {
        compatibleRaw = data
      } else if let str = node["compatible"] as? String {
        compatibleRaw = Data(str.utf8)
      } else {
        compatibleRaw = nil
      }

      if let compatibleRaw {
        var vendors = Set<UInt32>()
        for entry in compatibleRaw.split(separator: 0, omittingEmptySubsequences: false) {
          let text = String(decoding: entry, as: UTF8.self).lowercased()
          if let parsed = parsePCIVendorPrefix(text), parsed > 0 && parsed < 0xFFFF {
            vendors.insert(parsed)
          }
        }
        if !vendors.isEmpty {
          return vendors.contains(broadcomPCIVendor)
        }
      }
      return nil
    }

    /// Exact port of `omarchy_wifi.board` operating on pre-acquired `ioreg` plist bytes.
    public static func parseBroadcomBoard(fromIORegPlist data: Data) throws -> String? {
      let trimmed = trimASCIIWhitespace(String(decoding: data, as: UTF8.self))
      if trimmed.isEmpty {
        return nil
      }
      let plistObject: Any
      do {
        plistObject = try PropertyListSerialization.propertyList(
          from: data,
          options: [],
          format: nil
        )
      } catch {
        throw SwiftPeripheralParserError.wifiError(
          "cannot read the device tree's wlan node: \(error)"
        )
      }
      let rawNodes: [Any]
      if let array = plistObject as? [Any] {
        rawNodes = array
      } else {
        rawNodes = [plistObject]
      }
      let nodes = rawNodes.compactMap { $0 as? [String: Any] }
      let pciVendors = nodes.compactMap { pciBroadcom($0) }
      if !pciVendors.isEmpty && !pciVendors.contains(true) {
        return nil
      }
      guard nodes.contains(where: { isBroadcomCompatible($0["compatible"]) }) else {
        return nil
      }
      for node in nodes {
        if let value = node["module-instance"] as? Data {
          return admittedBoardName(value)
        }
      }
      return nil
    }

    public static func carriesWiFi(outputs: [String: Data], board: String) -> Bool {
      outputs.contains { name, data in
        !data.isEmpty
          && name.hasPrefix("brcm/brcmfmac")
          && name.hasSuffix(".bin")
          && (name.contains("-pcie.apple,\(board).") || name.contains("-pcie.apple,\(board)-"))
      }
    }

    public static func boardChips(outputs: [String: Data], board: String) -> Set<String> {
      let prefix = "brcm/brcmfmac"
      let suffixDot = "-pcie.apple,\(board)."
      let suffixDash = "-pcie.apple,\(board)-"
      var chips = Set<String>()
      for name in outputs.keys {
        guard name.hasPrefix(prefix) else { continue }
        let afterPrefix = name.dropFirst(prefix.count)
        let matchRange = afterPrefix.range(of: suffixDot) ?? afterPrefix.range(of: suffixDash)
        guard let matchRange else { continue }
        let chip = String(afterPrefix[..<matchRange.lowerBound])
        guard !chip.isEmpty,
          chip.utf8.allSatisfy({
            ($0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9"))
              || ($0 >= UInt8(ascii: "a") && $0 <= UInt8(ascii: "z"))
          })
        else { continue }
        chips.insert(chip)
      }
      return chips
    }

    public static func selectWiFiSource(
      board: String?,
      system: [String: Data]?,
      recovery: [String: Data]? = nil
    ) -> WiFiFirmwareSource {
      guard let board, !board.isEmpty, let system, carriesWiFi(outputs: system, board: board) else {
        return .recovery
      }
      if let recovery, carriesWiFi(outputs: recovery, board: board) {
        let combinedChips = boardChips(outputs: system, board: board)
          .union(boardChips(outputs: recovery, board: board))
        if !combinedChips.contains(skippedChip) {
          return .recovery
        }
      }
      return .system
    }

    public static func missingWiFi(
      outputs: [String: Data],
      chip: String,
      board: String
    ) -> [String] {
      let base = "brcm/brcmfmac\(chip)-pcie.apple"
      let named = Set(outputs.compactMap { $0.value.isEmpty ? nil : $0.key })

      func hasNVRAM(stem: String, skuSpecific: Bool) -> Bool {
        for name in named {
          guard name.hasSuffix(".txt") else { continue }
          if name == stem + ".txt" {
            return true
          }
          guard name.hasPrefix(stem + "-") else { continue }
          if skuSpecific {
            return true
          }
          let rest = String(name.dropFirst(stem.count + 1))
          let firstToken =
            rest.split(maxSplits: 1, whereSeparator: { $0 == "-" || $0 == "." })
            .first.map(String.init) ?? ""
          if !antennaSKUs.contains(firstToken) {
            return true
          }
        }
        return false
      }

      var missing: [String] = []
      for sku in [""] + antennaSKUs {
        let stems = (sku.isEmpty ? [] : ["\(base),\(board)-\(sku)"]) + ["\(base),\(board)"]
        for ext in ["bin", "clm_blob"] {
          let candidates = stems.map { "\($0).\(ext)" } + ["\(base).\(ext)"]
          if !candidates.contains(where: { named.contains($0) }) {
            missing.append(candidates[0])
          }
        }
        let present =
          (!sku.isEmpty && hasNVRAM(stem: stems[0], skuSpecific: true))
          || hasNVRAM(stem: "\(base),\(board)", skuSpecific: false)
          || named.contains("\(base).txt")
        if !present {
          missing.append(stems[0] + ".txt")
        }
      }
      return missing
    }

    public static func missingBluetooth(
      outputs: [String: Data],
      chip: String,
      board: String
    ) -> [String] {
      let stem = "brcm/brcmbt\(chip)-apple,\(board)"
      for vendor in ["-a", "-m", "-u", ""] {
        let hasBin = !(outputs["\(stem)\(vendor).bin"]?.isEmpty ?? true)
        let hasPtb = !(outputs["\(stem)\(vendor).ptb"]?.isEmpty ?? true)
        if hasBin && hasPtb {
          return []
        }
      }
      return ["\(stem)-u.bin", "\(stem)-u.ptb"]
    }

    public static func validateBroadcomRadios(
      machine: String,
      board: String?,
      sources: [[String: Data]],
      selectedWiFi: [String: Data],
      bluetooth: [String: Data]
    ) throws {
      guard let board else { return }
      var chips = Set<String>()
      for source in sources {
        chips.formUnion(boardChips(outputs: source, board: board))
      }
      if chips.isEmpty {
        throw SwiftPeripheralParserError.wifiError(
          "\(machine): neither Recovery nor the installed macOS has firmware for the device tree's Wi-Fi board \(board)"
        )
      }
      if !chips.contains(skippedChip) {
        return
      }
      let missing =
        missingWiFi(outputs: selectedWiFi, chip: skippedChip, board: board)
        + missingBluetooth(outputs: bluetooth, chip: skippedChip, board: board)
      if !missing.isEmpty {
        throw SwiftPeripheralParserError.wifiError(
          "\(machine): the firmware package lacks " + missing.joined(separator: ", ")
        )
      }
    }

    /// Exact prefix semantics of Python `re.compile(rb"pci([0-9a-f]{1,4}),[0-9a-f]+").match(entry.lower())`.
    private static func parsePCIVendorPrefix(_ text: String) -> UInt32? {
      let bytes = Array(text.utf8)
      guard bytes.count >= 6,
        bytes[0] == UInt8(ascii: "p"),
        bytes[1] == UInt8(ascii: "c"),
        bytes[2] == UInt8(ascii: "i")
      else {
        return nil
      }
      var idx = 3
      var vendorBytes: [UInt8] = []
      while idx < bytes.count && isLowerASCIIHex(bytes[idx]) && vendorBytes.count < 4 {
        vendorBytes.append(bytes[idx])
        idx += 1
      }
      guard (1...4).contains(vendorBytes.count),
        idx < bytes.count,
        bytes[idx] == UInt8(ascii: ","),
        idx + 1 < bytes.count,
        isLowerASCIIHex(bytes[idx + 1])
      else {
        return nil
      }
      let vendorHex = String(decoding: vendorBytes, as: UTF8.self)
      return UInt32(vendorHex, radix: 16)
    }

    private static func isLowerASCIIHex(_ byte: UInt8) -> Bool {
      (byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9"))
        || (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "f"))
    }

    private static func trimASCIIWhitespace(_ text: String) -> String {
      let whitespace: Set<Character> = [" ", "\t", "\r", "\n", "\u{0B}", "\u{0C}"]
      var start = text.startIndex
      var end = text.endIndex
      while start < end && whitespace.contains(text[start]) {
        start = text.index(after: start)
      }
      while end > start {
        let prev = text.index(before: end)
        if whitespace.contains(text[prev]) {
          end = prev
        } else {
          break
        }
      }
      return String(text[start..<end])
    }
  }

  // MARK: - ISP Camera (exact port of .28/asahi_firmware/isp.py + omarchy_isp.py)

  public struct ISPSetFileSpec: Equatable, Hashable, Sendable {
    public let sensor: UInt32
    public let magic: UInt32
    public let name: String
    public let size: Int

    public init(sensor: UInt32, magic: UInt32, name: String, size: Int) {
      self.sensor = sensor
      self.magic = magic
      self.name = name
      self.size = size
    }
  }

  public struct SwiftISPDaemonArtifact: Equatable, Sendable {
    public let name: String
    public let data: Data
    public let mode: UInt32

    public init(name: String, data: Data, mode: UInt32) {
      self.name = name
      self.data = data
      self.mode = mode
    }
  }

  public enum SwiftISPFirmwareParser {
    public static let alignment = 0x1000
    public static let daemonNames = ["appleh13camerad", "appleh16camerad"]
    public static let daemonSubdirs = ["sbin", "libexec"]
    public static let neoRequiredSensors = ["1921_01XX", "1922_02XX", "1925_03XX"]

    /// Upstream `.28/asahi_firmware/isp.py` inherited setfile entries.
    public static let inheritedSetfiles: [ISPSetFileSpec] = [
      ISPSetFileSpec(sensor: 0x248, magic: 0x1820_0103, name: "1820_01XX", size: 0x442C),
      ISPSetFileSpec(sensor: 0x248, magic: 0x1822_0201, name: "1822_02XX", size: 0x442C),
      ISPSetFileSpec(sensor: 0x364, magic: 0x8720_0103, name: "8720_01XX", size: 0x36AC),
      ISPSetFileSpec(sensor: 0x364, magic: 0x8723_0101, name: "8723_01XX", size: 0x361C),
      ISPSetFileSpec(sensor: 0x558, magic: 0x1921_0106, name: "1921_01XX", size: 0xAD40),
      ISPSetFileSpec(sensor: 0x558, magic: 0x1922_0201, name: "1922_02XX", size: 0xAD40),
    ]

    public static let imx558Setfile1925 = ISPSetFileSpec(
      sensor: 0x558, magic: 0x1925_0306, name: "1925_03XX", size: 0xCBC0)
    public static let imx958Setfile2224 = ISPSetFileSpec(
      sensor: 0x958, magic: 0x2224_0106, name: "2224_01XX", size: 0x6FF4)
    public static let imx958Setfile2226 = ISPSetFileSpec(
      sensor: 0x958, magic: 0x2226_0201, name: "2226_02XX", size: 0x6FF4)

    public static let extraSetfiles: [ISPSetFileSpec] = [
      imx558Setfile1925, imx958Setfile2224, imx958Setfile2226,
    ]

    public static func extendedSetfiles(
      _ inherited: [ISPSetFileSpec] = inheritedSetfiles
    ) throws -> [ISPSetFileSpec] {
      var entriesByMagic: [UInt32: ISPSetFileSpec] = [:]
      var magicByName: [String: UInt32] = [:]
      var ordered: [ISPSetFileSpec] = []
      for entry in inherited + extraSetfiles {
        if let previous = entriesByMagic[entry.magic] {
          if previous != entry {
            throw SwiftPeripheralParserError.ispError(
              String(format: "conflicting ISP registry entry 0x%x", entry.magic)
            )
          }
          continue
        }
        if let existingMagic = magicByName[entry.name], existingMagic != entry.magic {
          throw SwiftPeripheralParserError.ispError("conflicting ISP firmware name \(entry.name)")
        }
        if entry.size < 32 || entry.name.isEmpty || entry.name.contains("/")
          || entry.name.contains("\\")
        {
          throw SwiftPeripheralParserError.ispError("invalid ISP setfile registry entry")
        }
        entriesByMagic[entry.magic] = entry
        magicByName[entry.name] = entry.magic
        ordered.append(entry)
      }
      return ordered
    }

    public static func isValidHeader(_ hdr: [UInt32]) -> Bool {
      guard hdr.count == 8 else { return false }
      return hdr[2] == 0
        && hdr[3] == 0
        && hdr[6] == 0
        && hdr[4] != 0
        && (hdr[4] & 0xFF00_0000) == hdr[4]
        && hdr[5] != 0
        && (hdr[5] & 0xFFFF_0000) == hdr[5]
        && hdr[7] == 0x03C0_0000
    }

    /// Extracts all known 4 KiB-aligned ISP setfiles from one camera daemon binary.
    public static func extract(
      from rawData: Data,
      setfiles: [ISPSetFileSpec] = inheritedSetfiles
    ) throws -> [String: Data] {
      let data = rawData.startIndex == 0 ? rawData : Data(rawData)
      let knownList = try extendedSetfiles(setfiles)
      let known = Dictionary(uniqueKeysWithValues: knownList.map { ($0.magic, $0) })
      var files: [String: Data] = [:]
      guard data.count >= 32 else { return files }

      var offset = 0
      while offset + 32 <= data.count {
        let header: [UInt32] = (0..<8).map { readBigEndianUInt32(data, at: offset + $0 * 4) }
        if isValidHeader(header), let entry = known[header[0]] {
          let alignedSize = (entry.size + 63) & ~63
          guard offset + alignedSize <= data.count else {
            throw SwiftPeripheralParserError.ispError(
              String(format: "truncated ISP setfile %@ at 0x%x", entry.name, offset)
            )
          }
          let name = "apple/isp_\(entry.name).dat"
          let blob = data.subdata(in: offset..<(offset + alignedSize))
          if let existing = files[name], existing != blob {
            throw SwiftPeripheralParserError.ispError("conflicting copies of \(name)")
          }
          files[name] = blob
        }
        offset += alignment
      }
      return files
    }

    /// Locates one Recovery camera daemon in `usr/sbin` or `usr/libexec` using strictly
    /// symlink-free FD-confined `openat`/`O_NOFOLLOW`.
    public static func findDaemon(
      recoveryRoot: URL,
      daemonName: String,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) throws -> URL? {
      try findDaemonArtifact(recoveryRoot: recoveryRoot, daemonName: daemonName, reader: reader)?
        .url
    }

    /// Collects camera daemon bytes and normalized executable mode (`0755` vs `0644`) directly
    /// from FD-confined descriptors without path-reopen TOCTOU.
    public static func collectDaemons(
      recoveryRoot: URL,
      names: [String] = daemonNames,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) throws -> [SwiftISPDaemonArtifact] {
      var artifacts: [SwiftISPDaemonArtifact] = []
      for daemonName in names {
        if let found = try findDaemonArtifact(
          recoveryRoot: recoveryRoot,
          daemonName: daemonName,
          reader: reader
        ) {
          artifacts.append(found.artifact)
        }
      }
      return artifacts
    }

    private struct FoundDaemon {
      let url: URL
      let artifact: SwiftISPDaemonArtifact
    }

    private static func findDaemonArtifact(
      recoveryRoot: URL,
      daemonName: String,
      reader: any SwiftFirmwareFileReading
    ) throws -> FoundDaemon? {
      guard !daemonName.isEmpty, daemonName != ".", daemonName != "..",
        !daemonName.contains("/"), !daemonName.contains("\\")
      else {
        throw SwiftPeripheralParserError.ispError("invalid ISP daemon name: \(daemonName)")
      }
      try requireNoTraversal(recoveryRoot)
      let rootStat: stat?
      do {
        rootStat = try SwiftBoundedFileReader.statConfinedLeaf(at: recoveryRoot)
      } catch {
        throw SwiftPeripheralParserError.ispError("cannot stat \(recoveryRoot.path): \(error)")
      }
      guard rootStat != nil else { return nil }
      let rootFD: Int32
      do {
        rootFD = try SwiftBoundedFileReader.openConfinedDirectory(at: recoveryRoot)
      } catch {
        throw SwiftPeripheralParserError.ispError(
          "ISP recovery root is not a real directory: \(recoveryRoot.path)"
        )
      }
      defer { close(rootFD) }

      var usrStat = stat()
      if fstatat(rootFD, "usr", &usrStat, AT_SYMLINK_NOFOLLOW) != 0 {
        if errno == ENOENT { return nil }
        throw SwiftPeripheralParserError.ispError("cannot stat \(recoveryRoot.path)/usr")
      }
      if (usrStat.st_mode & S_IFMT) == S_IFLNK {
        throw SwiftPeripheralParserError.ispError(
          "symlink forbidden at \(recoveryRoot.path)/usr"
        )
      }
      guard (usrStat.st_mode & S_IFMT) == S_IFDIR else {
        throw SwiftPeripheralParserError.ispError(
          "ISP daemon directory is not a directory: \(recoveryRoot.path)/usr"
        )
      }
      let usrFD = try openISPSubdir(
        parentFD: rootFD, name: "usr", label: "\(recoveryRoot.path)/usr")
      defer { close(usrFD) }

      struct DevIno: Hashable {
        let dev: dev_t
        let ino: ino_t
      }
      var found: [FoundDaemon] = []
      var seen = Set<DevIno>()
      for subdir in daemonSubdirs {
        var subStat = stat()
        if fstatat(usrFD, subdir, &subStat, AT_SYMLINK_NOFOLLOW) != 0 {
          if errno == ENOENT { continue }
          throw SwiftPeripheralParserError.ispError("cannot stat usr/\(subdir)")
        }
        if (subStat.st_mode & S_IFMT) == S_IFLNK {
          throw SwiftPeripheralParserError.ispError("symlink forbidden at usr/\(subdir)")
        }
        guard (subStat.st_mode & S_IFMT) == S_IFDIR else {
          throw SwiftPeripheralParserError.ispError("ISP subdir is not a directory: usr/\(subdir)")
        }
        let subLabel = "\(recoveryRoot.path)/usr/\(subdir)"
        let subFD = try openISPSubdir(parentFD: usrFD, name: subdir, label: subLabel)
        defer { close(subFD) }

        var fileStat = stat()
        if fstatat(subFD, daemonName, &fileStat, AT_SYMLINK_NOFOLLOW) != 0 {
          if errno == ENOENT { continue }
          throw SwiftPeripheralParserError.ispError("cannot stat \(subLabel)/\(daemonName)")
        }
        if (fileStat.st_mode & S_IFMT) == S_IFLNK {
          throw SwiftPeripheralParserError.ispError(
            "symlink forbidden for ISP daemon: \(subLabel)/\(daemonName)"
          )
        }
        guard (fileStat.st_mode & S_IFMT) == S_IFREG else {
          throw SwiftPeripheralParserError.ispError(
            "ISP daemon is not a regular file: \(subLabel)/\(daemonName)"
          )
        }

        let key = DevIno(dev: fileStat.st_dev, ino: fileStat.st_ino)
        if seen.insert(key).inserted {
          let logicalPath = "\(subLabel)/\(daemonName)"
          let bytes: Data
          do {
            bytes = try SwiftBoundedFileReader.readRegularFileAt(
              dirFD: subFD,
              name: daemonName,
              logicalPath: logicalPath,
              reader: reader
            )
          } catch {
            throw SwiftPeripheralParserError.ispError(
              "cannot read ISP daemon \(logicalPath): \(error)")
          }
          let normalizedMode: UInt32 = (fileStat.st_mode & 0o111) != 0 ? 0o755 : 0o644
          found.append(
            FoundDaemon(
              url: URL(fileURLWithPath: logicalPath),
              artifact: SwiftISPDaemonArtifact(name: daemonName, data: bytes, mode: normalizedMode)
            )
          )
        }
      }

      guard let first = found.first else { return nil }
      for other in found.dropFirst() {
        if other.artifact.data != first.artifact.data {
          throw SwiftPeripheralParserError.ispError("conflicting copies of \(daemonName)")
        }
      }
      return first
    }

    /// Scans Recovery camera daemon directories (`usr/sbin` + `usr/libexec`), flat directory, or one file
    /// using FD-confined `openat`/`O_NOFOLLOW` reads.
    public static func collect(
      from sourcePath: URL,
      setfiles: [ISPSetFileSpec] = inheritedSetfiles,
      names: [String] = daemonNames,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) throws -> [(String, SwiftFirmwareFile)] {
      try requireNoTraversal(sourcePath)
      let daemonBlobs = try readDaemonBlobs(sourcePath: sourcePath, names: names, reader: reader)
      var files: [String: Data] = [:]
      for data in daemonBlobs {
        for (name, blob) in try extract(from: data, setfiles: setfiles) {
          if let existing = files[name], existing != blob {
            throw SwiftPeripheralParserError.ispError("conflicting copies of \(name)")
          }
          files[name] = blob
        }
      }
      return files.keys.sorted().compactMap { name in
        files[name].map { (name, SwiftFirmwareFile(name: name, data: $0)) }
      }
    }

    private static func readDaemonBlobs(
      sourcePath: URL,
      names: [String],
      reader: any SwiftFirmwareFileReading
    ) throws -> [Data] {
      for name in names {
        guard !name.isEmpty, name != ".", name != "..",
          !name.contains("/"), !name.contains("\\")
        else {
          throw SwiftPeripheralParserError.ispError("invalid ISP daemon name: \(name)")
        }
      }

      let lastName = sourcePath.lastPathComponent
      let parent = sourcePath.deletingLastPathComponent()
      let parentName = parent.lastPathComponent
      let isRecoveryDaemonDir =
        (daemonSubdirs.contains(lastName) && parentName == "usr") || lastName == "usr"
      let hasTrailingSep = sourcePath.path.hasSuffix("/") && sourcePath.path != "/"

      if !isRecoveryDaemonDir && !hasTrailingSep {
        let leafStat: stat?
        do {
          leafStat = try SwiftBoundedFileReader.statConfinedLeaf(at: sourcePath)
        } catch {
          throw SwiftPeripheralParserError.ispError("cannot stat \(sourcePath.path): \(error)")
        }
        guard let lst = leafStat else { return [] }
        let fmt = lst.st_mode & S_IFMT
        if fmt == S_IFLNK {
          throw SwiftPeripheralParserError.ispError(
            "symlink forbidden for ISP source: \(sourcePath.path)"
          )
        }
        if fmt == S_IFREG {
          do {
            return [
              try SwiftBoundedFileReader.readRegularFile(
                at: sourcePath,
                reader: reader
              )
            ]
          } catch {
            throw SwiftPeripheralParserError.ispError("cannot read ISP daemon: \(error)")
          }
        }
        guard fmt == S_IFDIR else {
          throw SwiftPeripheralParserError.ispError(
            "ISP daemon is not a regular file: \(sourcePath.path)"
          )
        }
      }

      struct DevIno: Hashable {
        let dev: dev_t
        let ino: ino_t
      }
      var seen = Set<DevIno>()
      var blobs: [Data] = []

      func scanDirectoryFD(_ dirFD: Int32, label: String) throws {
        for name in names {
          var st = stat()
          if fstatat(dirFD, name, &st, AT_SYMLINK_NOFOLLOW) != 0 {
            if errno == ENOENT { continue }
            throw SwiftPeripheralParserError.ispError("cannot stat \(label)/\(name)")
          }
          if (st.st_mode & S_IFMT) == S_IFLNK {
            throw SwiftPeripheralParserError.ispError(
              "symlink forbidden for ISP daemon: \(label)/\(name)"
            )
          }
          guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw SwiftPeripheralParserError.ispError(
              "ISP daemon is not a regular file: \(label)/\(name)"
            )
          }
          let key = DevIno(dev: st.st_dev, ino: st.st_ino)
          if seen.insert(key).inserted {
            do {
              blobs.append(
                try SwiftBoundedFileReader.readRegularFileAt(
                  dirFD: dirFD,
                  name: name,
                  logicalPath: "\(label)/\(name)",
                  reader: reader
                )
              )
            } catch {
              throw SwiftPeripheralParserError.ispError("cannot read \(label)/\(name): \(error)")
            }
          }
        }
      }

      func scanUsrSubdirs(usrFD: Int32, usrLabel: String, includeSelf: Bool) throws {
        if includeSelf {
          try scanDirectoryFD(usrFD, label: usrLabel)
        }
        for subdir in daemonSubdirs {
          var st = stat()
          if fstatat(usrFD, subdir, &st, AT_SYMLINK_NOFOLLOW) != 0 {
            if errno == ENOENT { continue }
            throw SwiftPeripheralParserError.ispError("cannot stat \(usrLabel)/\(subdir)")
          }
          if (st.st_mode & S_IFMT) == S_IFLNK {
            throw SwiftPeripheralParserError.ispError("symlink forbidden at \(usrLabel)/\(subdir)")
          }
          guard (st.st_mode & S_IFMT) == S_IFDIR else {
            throw SwiftPeripheralParserError.ispError(
              "ISP daemon directory is not a directory: \(usrLabel)/\(subdir)"
            )
          }
          let subFD = try openISPSubdir(
            parentFD: usrFD,
            name: subdir,
            label: "\(usrLabel)/\(subdir)"
          )
          defer { close(subFD) }
          try scanDirectoryFD(subFD, label: "\(usrLabel)/\(subdir)")
        }
      }

      if daemonSubdirs.contains(lastName) && parentName == "usr" {
        let usrStat: stat?
        do {
          usrStat = try SwiftBoundedFileReader.statConfinedLeaf(at: parent)
        } catch {
          throw SwiftPeripheralParserError.ispError("cannot stat \(parent.path): \(error)")
        }
        guard usrStat != nil else { return [] }
        let usrFD = try openISPDir(at: parent)
        defer { close(usrFD) }
        try scanUsrSubdirs(usrFD: usrFD, usrLabel: parent.path, includeSelf: false)
        return blobs
      }

      if lastName == "usr" {
        let usrStat: stat?
        do {
          usrStat = try SwiftBoundedFileReader.statConfinedLeaf(at: sourcePath)
        } catch {
          throw SwiftPeripheralParserError.ispError("cannot stat \(sourcePath.path): \(error)")
        }
        guard usrStat != nil else { return [] }
        let usrFD = try openISPDir(at: sourcePath)
        defer { close(usrFD) }
        try scanUsrSubdirs(usrFD: usrFD, usrLabel: sourcePath.path, includeSelf: true)
        return blobs
      }

      let srcStat: stat?
      do {
        srcStat = try SwiftBoundedFileReader.statConfinedLeaf(at: sourcePath)
      } catch {
        throw SwiftPeripheralParserError.ispError("cannot stat \(sourcePath.path): \(error)")
      }
      guard srcStat != nil else { return [] }
      let srcFD = try openISPDir(at: sourcePath)
      defer { close(srcFD) }
      try scanDirectoryFD(srcFD, label: sourcePath.path)

      var usrStat = stat()
      if fstatat(srcFD, "usr", &usrStat, AT_SYMLINK_NOFOLLOW) == 0 {
        if (usrStat.st_mode & S_IFMT) == S_IFLNK {
          throw SwiftPeripheralParserError.ispError("symlink forbidden at \(sourcePath.path)/usr")
        }
        guard (usrStat.st_mode & S_IFMT) == S_IFDIR else {
          throw SwiftPeripheralParserError.ispError(
            "ISP daemon directory is not a directory: \(sourcePath.path)/usr"
          )
        }
        let usrFD = try openISPSubdir(
          parentFD: srcFD,
          name: "usr",
          label: "\(sourcePath.path)/usr"
        )
        defer { close(usrFD) }
        try scanUsrSubdirs(usrFD: usrFD, usrLabel: "\(sourcePath.path)/usr", includeSelf: false)
      }
      return blobs
    }

    private static func openISPDir(at url: URL) throws -> Int32 {
      do {
        return try SwiftBoundedFileReader.openConfinedDirectory(at: url)
      } catch {
        throw SwiftPeripheralParserError.ispError(
          "ISP daemon directory is not a real directory: \(url.path)"
        )
      }
    }

    private static func openISPSubdir(parentFD: Int32, name: String, label: String) throws -> Int32
    {
      do {
        return try SwiftBoundedFileReader.openConfinedSubdir(
          dirFD: parentFD,
          name: name,
          label: label
        )
      } catch {
        throw SwiftPeripheralParserError.ispError("cannot open ISP subdir \(label): \(error)")
      }
    }

    private static func requireNoTraversal(_ url: URL) throws {
      if url.pathComponents.contains("..") {
        throw SwiftPeripheralParserError.ispError("unsafe ISP path traversal: \(url.path)")
      }
    }
  }

  // MARK: - Multitouch (exact port of .28/asahi_firmware/multitouch.py + C1FE Neo trackpad key)

  public enum SwiftMultitouchDeviceKind: String, Equatable, Sendable {
    case trackpad
    case touchbar
    case unknown
  }

  /// Insertion-order-preserving plist value required for exact byte-for-byte parity
  /// with Python's ordered `dict` serialization in `plist_to_bin_trackpad`.
  public indirect enum OrderedPlistValue: Equatable, Sendable {
    case dict([(String, OrderedPlistValue)])
    case array([OrderedPlistValue])
    case string(String)
    case integer(Int64)
    case bool(Bool)
    case data(Data)
    case null

    public static func == (lhs: OrderedPlistValue, rhs: OrderedPlistValue) -> Bool {
      switch (lhs, rhs) {
      case (.dict(let a), .dict(let b)):
        return a.count == b.count && zip(a, b).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }
      case (.array(let a), .array(let b)):
        return a == b
      case (.string(let a), .string(let b)):
        return a == b
      case (.integer(let a), .integer(let b)):
        return a == b
      case (.bool(let a), .bool(let b)):
        return a == b
      case (.data(let a), .data(let b)):
        return a == b
      case (.null, .null):
        return true
      default:
        return false
      }
    }

    func lookup(_ key: String) -> OrderedPlistValue? {
      guard case .dict(let pairs) = self else { return nil }
      return pairs.first(where: { $0.0 == key })?.1
    }
  }

  public enum SwiftMultitouchFirmwareParser {
    private static let loadCommandInitPayload: UInt32 = 0
    private static let loadCommandSendBlob: UInt32 = 1
    private static let loadCommandSendCalibration: UInt32 = 2
    public static let defaultMaxExpandedXMLNodes = 100_000
    public static let defaultMaxExpandedPayloadBytes = 64 * 1024 * 1024

    public static func deviceKeyToKind(_ key: String) -> SwiftMultitouchDeviceKind {
      if key.hasPrefix("C1FD") || key.hasPrefix("C1FE") {
        return .trackpad
      }
      if key.hasPrefix("C1FB") {
        return .touchbar
      }
      return .unknown
    }

    /// Parses Apple Multitouch XML plist (including `ID`/`IDREF` reference compression)
    /// into an insertion-order-preserving `OrderedPlistValue`, enforcing strict cumulative
    /// node AND expanded payload byte budgets before copying referenced subtrees.
    public static func parsePlistXML(
      _ rawData: Data,
      maxExpandedNodes: Int = defaultMaxExpandedXMLNodes,
      maxExpandedPayloadBytes: Int = defaultMaxExpandedPayloadBytes
    ) throws -> OrderedPlistValue {
      let trimmed = trimTrailingNULs(rawData)
      guard let ascii = String(data: trimmed, encoding: .ascii) else {
        throw SwiftPeripheralParserError.multitouchError("multitouch plist is not ASCII XML")
      }
      let document: XMLDocument
      do {
        document = try XMLDocument(xmlString: ascii, options: [.nodeLoadExternalEntitiesNever])
      } catch {
        throw SwiftPeripheralParserError.multitouchError("invalid multitouch XML: \(error)")
      }
      guard let root = document.rootElement() else {
        throw SwiftPeripheralParserError.multitouchError("multitouch XML missing root element")
      }

      var idMap: [String: (element: XMLElement, nodeCount: Int, payloadBytes: Int)] = [:]
      var totalExpandedNodes = 0
      var totalExpandedBytes = 0

      func unmunge(_ element: XMLElement, depth: Int) throws -> (
        element: XMLElement, nodeCount: Int, payloadBytes: Int
      ) {
        guard depth <= 64 else {
          throw SwiftPeripheralParserError.multitouchError("multitouch XML depth exceeded")
        }
        if let idref = element.attribute(forName: "IDREF")?.stringValue {
          guard let referenced = idMap[idref] else {
            throw SwiftPeripheralParserError.multitouchError("unknown XML IDREF \(idref)")
          }
          guard referenced.nodeCount <= maxExpandedNodes - totalExpandedNodes else {
            throw SwiftPeripheralParserError.multitouchError(
              "multitouch XML IDREF expansion exceeds node budget (\(maxExpandedNodes))"
            )
          }
          guard referenced.payloadBytes <= maxExpandedPayloadBytes - totalExpandedBytes else {
            throw SwiftPeripheralParserError.multitouchError(
              "multitouch XML IDREF expansion exceeds byte budget (\(maxExpandedPayloadBytes))"
            )
          }
          totalExpandedNodes += referenced.nodeCount
          totalExpandedBytes += referenced.payloadBytes
          guard let copied = referenced.element.copy() as? XMLElement else {
            throw SwiftPeripheralParserError.multitouchError("failed to copy XML IDREF \(idref)")
          }
          return (copied, referenced.nodeCount, referenced.payloadBytes)
        }

        totalExpandedNodes += 1
        guard totalExpandedNodes <= maxExpandedNodes else {
          throw SwiftPeripheralParserError.multitouchError(
            "multitouch XML node count exceeds budget (\(maxExpandedNodes))"
          )
        }

        // Strip XML attributes on reconstructed nodes (only original nodes carry ID/IDREF) AND
        // charge element name + attribute UTF-8 bytes into subtreeBytes so IDREF attribute
        // amplification bombs are both stripped and deterministically rejected before copying.
        let elementName = element.name ?? ""
        let copy = XMLElement(name: elementName)
        var ownMetaBytes = elementName.utf8.count
        if let attrs = element.attributes {
          for attr in attrs {
            ownMetaBytes += (attr.name?.utf8.count ?? 0) + (attr.stringValue?.utf8.count ?? 0)
          }
        }
        guard ownMetaBytes <= maxExpandedPayloadBytes - totalExpandedBytes else {
          throw SwiftPeripheralParserError.multitouchError(
            "multitouch XML metadata exceeds byte budget (\(maxExpandedPayloadBytes))"
          )
        }
        totalExpandedBytes += ownMetaBytes
        var subtreeNodes = 1
        var subtreeBytes = ownMetaBytes
        let childElements = element.children?.compactMap { $0 as? XMLElement } ?? []
        if childElements.isEmpty {
          let text = element.stringValue ?? ""
          let textBytes = text.utf8.count
          guard textBytes <= maxExpandedPayloadBytes - totalExpandedBytes else {
            throw SwiftPeripheralParserError.multitouchError(
              "multitouch XML payload exceeds byte budget (\(maxExpandedPayloadBytes))"
            )
          }
          totalExpandedBytes += textBytes
          subtreeBytes += textBytes
          copy.stringValue = text
        } else {
          for child in childElements {
            let expanded = try unmunge(child, depth: depth + 1)
            copy.addChild(expanded.element)
            subtreeNodes += expanded.nodeCount
            subtreeBytes += expanded.payloadBytes
          }
        }
        if let id = element.attribute(forName: "ID")?.stringValue {
          idMap[id] = (copy, subtreeNodes, subtreeBytes)
        }
        return (copy, subtreeNodes, subtreeBytes)
      }

      let unmungedRoot = try unmunge(root, depth: 0).element
      let payloadElement: XMLElement
      if unmungedRoot.name == "plist" {
        guard let first = unmungedRoot.children?.compactMap({ $0 as? XMLElement }).first else {
          throw SwiftPeripheralParserError.multitouchError("empty <plist> element")
        }
        payloadElement = first
      } else {
        payloadElement = unmungedRoot
      }
      var decodedPayloadBytes = 0
      return try decodeXMLElement(
        payloadElement,
        depth: 0,
        decodedBytes: &decodedPayloadBytes,
        maxDecodedBytes: maxExpandedPayloadBytes
      )
    }

    private static func decodeXMLElement(
      _ element: XMLElement,
      depth: Int,
      decodedBytes: inout Int,
      maxDecodedBytes: Int
    ) throws -> OrderedPlistValue {
      guard depth <= 64 else {
        throw SwiftPeripheralParserError.multitouchError("plist nesting depth exceeded")
      }
      switch element.name {
      case "dict":
        let children = element.children?.compactMap { $0 as? XMLElement } ?? []
        guard children.count % 2 == 0 else {
          throw SwiftPeripheralParserError.multitouchError("odd number of children in <dict>")
        }
        var pairs: [(String, OrderedPlistValue)] = []
        var idx = 0
        while idx < children.count {
          let keyEl = children[idx]
          guard keyEl.name == "key" else {
            throw SwiftPeripheralParserError.multitouchError("expected <key> in <dict>")
          }
          let key = keyEl.stringValue ?? ""
          guard key.utf8.count <= maxDecodedBytes - decodedBytes else {
            throw SwiftPeripheralParserError.multitouchError(
              "multitouch plist exceeds decoded byte budget (\(maxDecodedBytes))"
            )
          }
          decodedBytes += key.utf8.count
          let value = try decodeXMLElement(
            children[idx + 1],
            depth: depth + 1,
            decodedBytes: &decodedBytes,
            maxDecodedBytes: maxDecodedBytes
          )
          if let existingIdx = pairs.firstIndex(where: { $0.0 == key }) {
            pairs[existingIdx] = (key, value)
          } else {
            pairs.append((key, value))
          }
          idx += 2
        }
        return .dict(pairs)
      case "array":
        let children = element.children?.compactMap { $0 as? XMLElement } ?? []
        return .array(
          try children.map {
            try decodeXMLElement(
              $0,
              depth: depth + 1,
              decodedBytes: &decodedBytes,
              maxDecodedBytes: maxDecodedBytes
            )
          }
        )
      case "string":
        let text = element.stringValue ?? ""
        guard text.utf8.count <= maxDecodedBytes - decodedBytes else {
          throw SwiftPeripheralParserError.multitouchError(
            "multitouch plist exceeds decoded byte budget (\(maxDecodedBytes))"
          )
        }
        decodedBytes += text.utf8.count
        return .string(text)
      case "integer":
        let raw = (element.stringValue ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let parsed: Int64?
        if raw.hasPrefix("0x") || raw.hasPrefix("0X") {
          parsed = UInt64(raw.dropFirst(2), radix: 16).map { Int64(bitPattern: $0) }
        } else {
          parsed = Int64(raw, radix: 10)
        }
        guard let value = parsed else {
          throw SwiftPeripheralParserError.multitouchError("invalid <integer> \(raw)")
        }
        return .integer(value)
      case "true":
        return .bool(true)
      case "false":
        return .bool(false)
      case "data":
        let cleaned = (element.stringValue ?? "").filter { !$0.isWhitespace }
        guard let decoded = Data(base64Encoded: cleaned) else {
          throw SwiftPeripheralParserError.multitouchError("invalid base64 in <data>")
        }
        guard decoded.count <= maxDecodedBytes - decodedBytes else {
          throw SwiftPeripheralParserError.multitouchError(
            "multitouch plist exceeds decoded byte budget (\(maxDecodedBytes))"
          )
        }
        decodedBytes += decoded.count
        return .data(decoded)
      default:
        throw SwiftPeripheralParserError.multitouchError(
          "unsupported plist XML element <\(element.name ?? "")>"
        )
      }
    }

    private static func checkedUInt32(_ signed: Int64, field: String) throws -> UInt32 {
      guard let value = UInt32(exactly: signed) else {
        throw SwiftPeripheralParserError.multitouchError(
          "Touch Bar \(field) value \(signed) out of uint32 range"
        )
      }
      return value
    }

    /// Exact port of `asahi_firmware.multitouch.plist_to_bin_touchbar`.
    /// Requires mandatory `Type` fields on every command and enforces checked unsigned conversions.
    public static func serializeTouchbar(_ plist: OrderedPlistValue) throws -> Data {
      guard case .array(let items) = plist else {
        throw SwiftPeripheralParserError.multitouchError("touchbar plist must be an array")
      }
      var out = Data()
      out.append(contentsOf: "Z2FW".utf8)
      appendLittleEndianUInt32(1, to: &out)

      for item in items {
        guard case .dict = item,
          case .string(let type) = item.lookup("Type")
        else {
          throw SwiftPeripheralParserError.multitouchError(
            "Touch Bar command missing mandatory 'Type'")
        }
        if type != "Config" {
          continue
        }
        guard let config = item.lookup("Config"),
          let spiConfig = config.lookup("SPI Config"),
          case .data(let initPayload) = spiConfig.lookup("Init Payload"),
          let initLen = UInt32(exactly: initPayload.count)
        else {
          throw SwiftPeripheralParserError.multitouchError("missing Touch Bar SPI Init Payload")
        }
        appendLittleEndianUInt32(loadCommandInitPayload, to: &out)
        appendLittleEndianUInt32(initLen, to: &out)
        out.append(initPayload)
        let realign = initPayload.count % 4
        if realign != 0 {
          out.append(Data(count: 4 - realign))
        }
      }

      for item in items {
        guard case .dict = item,
          case .string(let type) = item.lookup("Type")
        else {
          throw SwiftPeripheralParserError.multitouchError(
            "Touch Bar command missing mandatory 'Type'")
        }
        var pktLen = 0
        switch type {
        case "Binary":
          guard case .data(let payload) = item.lookup("Payload"),
            case .integer(let rawAddr) = item.lookup("Address")
          else {
            throw SwiftPeripheralParserError.multitouchError("malformed Touch Bar Binary command")
          }
          let addr = try checkedUInt32(rawAddr, field: "Binary Address")
          let wordCount = (payload.count + 3) / 4
          guard let wordCountU16 = UInt16(exactly: wordCount) else {
            throw SwiftPeripheralParserError.multitouchError("Touch Bar Binary payload too large")
          }
          pktLen = 14 + payload.count
          guard let pktLenU32 = UInt32(exactly: pktLen) else {
            throw SwiftPeripheralParserError.multitouchError("Touch Bar Binary packet too large")
          }
          appendLittleEndianUInt32(loadCommandSendBlob, to: &out)
          appendLittleEndianUInt32(pktLenU32, to: &out)
          var hdr = Data()
          appendLittleEndianUInt16(0x3001, to: &hdr)
          appendLittleEndianUInt16(wordCountU16, to: &hdr)
          appendLittleEndianUInt32(addr, to: &hdr)
          out.append(hdr)
          let hdrSum = hdr.dropFirst(2).reduce(0) { $0 + Int($1) }
          guard let hdrSumU16 = UInt16(exactly: hdrSum) else {
            throw SwiftPeripheralParserError.multitouchError("Touch Bar header checksum overflow")
          }
          appendLittleEndianUInt16(hdrSumU16, to: &out)
          out.append(payload)
          var payloadSum: UInt64 = 0
          for byte in payload {
            payloadSum += UInt64(byte)
          }
          guard let payloadSumU32 = UInt32(exactly: payloadSum) else {
            throw SwiftPeripheralParserError.multitouchError("Touch Bar payload checksum overflow")
          }
          appendLittleEndianUInt32(payloadSumU32, to: &out)
        case "Property":
          guard case .integer(let rawAddr) = item.lookup("Address") else {
            throw SwiftPeripheralParserError.multitouchError("malformed Touch Bar Property command")
          }
          let addr = try checkedUInt32(rawAddr, field: "Property Address")
          appendLittleEndianUInt32(loadCommandSendCalibration, to: &out)
          appendLittleEndianUInt32(addr, to: &out)
        case "RequestCalibration":
          pktLen = 2
          appendLittleEndianUInt32(loadCommandSendBlob, to: &out)
          appendLittleEndianUInt32(UInt32(pktLen), to: &out)
          appendLittleEndianUInt16(0x1F01, to: &out)
        case "ReadModifyWrite":
          guard case .integer(let rawAddr) = item.lookup("Address"),
            case .integer(let rawMask) = item.lookup("Mask"),
            case .integer(let rawValue) = item.lookup("Value")
          else {
            throw SwiftPeripheralParserError.multitouchError(
              "malformed Touch Bar ReadModifyWrite command"
            )
          }
          let addr = try checkedUInt32(rawAddr, field: "ReadModifyWrite Address")
          let mask = try checkedUInt32(rawMask, field: "ReadModifyWrite Mask")
          let value = try checkedUInt32(rawValue, field: "ReadModifyWrite Value")
          pktLen = 16
          appendLittleEndianUInt32(loadCommandSendBlob, to: &out)
          appendLittleEndianUInt32(UInt32(pktLen), to: &out)
          var cmdData = Data()
          appendLittleEndianUInt16(0x1E33, to: &cmdData)
          appendLittleEndianUInt32(addr, to: &cmdData)
          appendLittleEndianUInt32(mask, to: &cmdData)
          appendLittleEndianUInt32(value, to: &cmdData)
          out.append(cmdData)
          let cmdSum = cmdData.dropFirst(2).reduce(0) { $0 + Int($1) }
          guard let cmdSumU16 = UInt16(exactly: cmdSum) else {
            throw SwiftPeripheralParserError.multitouchError("Touch Bar command checksum overflow")
          }
          appendLittleEndianUInt16(cmdSumU16, to: &out)
        default:
          break
        }
        let realign = pktLen % 4
        if realign != 0 {
          out.append(Data(count: 4 - realign))
        }
      }
      return out
    }

    /// Exact port of `asahi_firmware.multitouch.plist_to_bin_trackpad`.
    /// Requires mandatory `Type` fields and `Config.Interface Config` structure on `Config` entries.
    public static func serializeTrackpad(_ plist: OrderedPlistValue) throws -> Data {
      guard case .array(var items) = plist else {
        throw SwiftPeripheralParserError.multitouchError("trackpad plist must be an array")
      }

      for idx in items.indices {
        guard case .dict(var itemPairs) = items[idx],
          case .string(let type) = itemPairs.first(where: { $0.0 == "Type" })?.1
        else {
          throw SwiftPeripheralParserError.multitouchError(
            "trackpad command missing mandatory 'Type'"
          )
        }
        guard type == "Config" else { continue }
        guard let cfgIdx = itemPairs.firstIndex(where: { $0.0 == "Config" }),
          case .dict(var cfgPairs) = itemPairs[cfgIdx].1,
          let ifaceIdx = cfgPairs.firstIndex(where: { $0.0 == "Interface Config" }),
          case .array(var ifaces) = cfgPairs[ifaceIdx].1
        else {
          throw SwiftPeripheralParserError.multitouchError(
            "trackpad Config command missing Config/Interface Config"
          )
        }

        for jIdx in ifaces.indices {
          guard case .dict(var jPairs) = ifaces[jIdx] else {
            throw SwiftPeripheralParserError.multitouchError(
              "trackpad Interface Config entry must be a dict"
            )
          }
          if jPairs.contains(where: { $0.0 == "HIDRecorder Descriptor" }) {
            continue
          }
          if let existing = jPairs.firstIndex(where: { $0.0 == "bInterfaceNumber" }) {
            jPairs[existing] = ("bInterfaceNumber", .null)
          } else {
            jPairs.append(("bInterfaceNumber", .null))
          }
          ifaces[jIdx] = .dict(jPairs)
        }
        cfgPairs[ifaceIdx] = ("Interface Config", .array(ifaces))
        itemPairs[cfgIdx] = ("Config", .dict(cfgPairs))
        items[idx] = .dict(itemPairs)
      }

      enum Token {
        case bytes(Data)
        case ifacePlaceholder
        case align(Int, Int)
      }

      var tokens: [Token] = []
      func emit(_ value: OrderedPlistValue) throws {
        switch value {
        case .null:
          tokens.append(.ifacePlaceholder)
        case .bool(true):
          tokens.append(.bytes(Data([0xF5])))
        case .bool(false):
          tokens.append(.bytes(Data([0x00])))
        case .dict(let pairs):
          guard pairs.count < 0x10 else {
            throw SwiftPeripheralParserError.multitouchError("unsupported trackpad dict size")
          }
          tokens.append(.bytes(Data([UInt8(0xA0 + pairs.count)])))
          for (k, v) in pairs {
            try emit(.string(k))
            try emit(v)
          }
        case .array(let elements):
          guard elements.count < 0x18 else {
            throw SwiftPeripheralParserError.multitouchError("unsupported trackpad array size")
          }
          tokens.append(.bytes(Data([UInt8(0x80 + elements.count)])))
          for element in elements {
            try emit(element)
          }
        case .string(let text):
          var raw = Data(text.utf8)
          raw.append(0)
          if raw.count < 0x18 {
            tokens.append(.bytes(Data([UInt8(0x60 + raw.count)])))
          } else if raw.count <= 0xFF {
            tokens.append(.bytes(Data([0x78, UInt8(raw.count)])))
          } else {
            throw SwiftPeripheralParserError.multitouchError("unsupported trackpad string length")
          }
          tokens.append(.bytes(raw))
        case .integer(let signed):
          guard signed >= 0, signed <= Int64(UInt32.max) else {
            throw SwiftPeripheralParserError.multitouchError("unsupported trackpad integer")
          }
          let val = UInt32(signed)
          if val < 0x18 {
            tokens.append(.bytes(Data([UInt8(val)])))
          } else if val <= 0xFF {
            tokens.append(.bytes(Data([0x18, UInt8(val)])))
          } else if val <= 0xFFFF {
            var buf = Data([0x19])
            appendBigEndianUInt16(UInt16(val), to: &buf)
            tokens.append(.bytes(buf))
          } else {
            var buf = Data([0x1A])
            appendBigEndianUInt32(val, to: &buf)
            tokens.append(.bytes(buf))
          }
        case .data(let raw):
          guard raw.count <= 0xFFFF else {
            throw SwiftPeripheralParserError.multitouchError("unsupported trackpad blob length")
          }
          tokens.append(.align(4, 3))
          var hdr = Data([0x59])
          appendBigEndianUInt16(UInt16(raw.count), to: &hdr)
          tokens.append(.bytes(hdr))
          tokens.append(.bytes(raw))
        }
      }

      try emit(.array(items))

      var ifaceOffset: Int?
      var blob = Data()
      for token in tokens {
        switch token {
        case .ifacePlaceholder:
          guard ifaceOffset == nil else {
            throw SwiftPeripheralParserError.multitouchError(
              "multiple bInterfaceNumber placeholders in trackpad plist"
            )
          }
          ifaceOffset = blob.count
          blob.append(0x00)
        case .align(let alignment, let prefixBytes):
          let rem = (blob.count + prefixBytes) % alignment
          if rem != 0 {
            let pad = alignment - rem
            blob.append(Data(repeating: 0xD3, count: pad))
          }
        case .bytes(let chunk):
          blob.append(chunk)
        }
      }

      guard let resolvedIfaceOffset = ifaceOffset else {
        throw SwiftPeripheralParserError.multitouchError(
          "trackpad plist missing bInterfaceNumber placeholder"
        )
      }

      var header = Data()
      header.append(contentsOf: "HIDF".utf8)
      appendLittleEndianUInt32(1, to: &header)
      appendLittleEndianUInt32(32, to: &header)
      appendLittleEndianUInt32(UInt32(blob.count), to: &header)
      appendLittleEndianUInt32(UInt32(resolvedIfaceOffset), to: &header)
      header.append(Data(count: 12))
      header.append(blob)
      return header
    }

    public static func extractFromIM4P(
      machine: String,
      im4pData: Data
    ) throws -> [(String, SwiftFirmwareFile)] {
      let extracted = try IMG4PayloadExtractor.extract(from: im4pData)
      guard extracted.type == "mtfw" else {
        throw SwiftPeripheralParserError.multitouchError(
          "expected IM4P type 'mtfw', got '\(extracted.type)'"
        )
      }
      let plist = try parsePlistXML(extracted.data)
      guard case .dict(let pairs) = plist else {
        throw SwiftPeripheralParserError.multitouchError("multitouch plist root must be a <dict>")
      }
      var collected = Set<String>()
      var results: [(String, SwiftFirmwareFile)] = []
      for (key, value) in pairs {
        let kind = deviceKeyToKind(key)
        guard kind != .unknown else { continue }
        let filename: String
        let binary: Data
        switch kind {
        case .trackpad:
          filename = "apple/tpmtfw-\(machine).bin"
          binary = try serializeTrackpad(value)
        case .touchbar:
          filename = "apple/dfrmtfw-\(machine).bin"
          binary = try serializeTouchbar(value)
        case .unknown:
          continue
        }
        guard collected.insert(filename).inserted else {
          throw SwiftPeripheralParserError.multitouchError(
            "tried to collect firmware \(filename) twice"
          )
        }
        results.append((filename, SwiftFirmwareFile(name: filename, data: binary)))
      }
      return results.sorted(by: { $0.0 < $1.0 })
    }

    /// Scans symlink-free `fudFirmwareDirectory` (`[jk]<digits><suffix>/Multitouch.im4p`) via FD-confined `openat`/`O_NOFOLLOW`.
    public static func collect(
      from fudFirmwareDirectory: URL,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) throws -> [(String, SwiftFirmwareFile)] {
      let rootStat: stat?
      do {
        rootStat = try SwiftBoundedFileReader.statConfinedLeaf(at: fudFirmwareDirectory)
      } catch {
        throw SwiftPeripheralParserError.multitouchError(
          "cannot stat fud_firmware directory: \(fudFirmwareDirectory.path): \(error)"
        )
      }
      guard rootStat != nil else { return [] }
      let rootFD: Int32
      do {
        rootFD = try SwiftBoundedFileReader.openConfinedDirectory(at: fudFirmwareDirectory)
      } catch {
        throw SwiftPeripheralParserError.multitouchError(
          "cannot open fud_firmware directory: \(error)"
        )
      }
      defer { close(rootFD) }

      let entries: [String]
      do {
        entries = try SwiftBoundedFileReader.listDirectoryEntries(
          dirFD: rootFD,
          label: fudFirmwareDirectory.path
        )
      } catch {
        throw SwiftPeripheralParserError.multitouchError(
          "cannot list fud_firmware directory: \(error)"
        )
      }

      var output: [(String, SwiftFirmwareFile)] = []
      var seenNames = Set<String>()
      for fname in entries {
        guard fname.range(of: #"^[jk][0-9]+[a-z]*$"#, options: .regularExpression) != nil else {
          continue
        }
        var dirStat = stat()
        guard fstatat(rootFD, fname, &dirStat, AT_SYMLINK_NOFOLLOW) == 0 else { continue }
        let fmt = dirStat.st_mode & S_IFMT
        if fmt == S_IFLNK {
          throw SwiftPeripheralParserError.multitouchError(
            "symlink forbidden in fud_firmware directory: \(fname)"
          )
        }
        guard fmt == S_IFDIR else { continue }
        let machineLabel = "\(fudFirmwareDirectory.path)/\(fname)"
        let machineFD: Int32
        do {
          machineFD = try SwiftBoundedFileReader.openConfinedSubdir(
            dirFD: rootFD,
            name: fname,
            label: machineLabel
          )
        } catch {
          throw SwiftPeripheralParserError.multitouchError(
            "cannot open machine directory \(fname): \(error)"
          )
        }
        defer { close(machineFD) }

        var st = stat()
        if fstatat(machineFD, "Multitouch.im4p", &st, AT_SYMLINK_NOFOLLOW) != 0 {
          if errno == ENOENT { continue }
          throw SwiftPeripheralParserError.multitouchError(
            "cannot stat \(machineLabel)/Multitouch.im4p"
          )
        }
        if (st.st_mode & S_IFMT) == S_IFLNK {
          throw SwiftPeripheralParserError.multitouchError(
            "symlink forbidden at \(machineLabel)/Multitouch.im4p"
          )
        }
        let im4p: Data
        do {
          im4p = try SwiftBoundedFileReader.readRegularFileAt(
            dirFD: machineFD,
            name: "Multitouch.im4p",
            logicalPath: "\(machineLabel)/Multitouch.im4p",
            reader: reader
          )
        } catch {
          throw SwiftPeripheralParserError.multitouchError(
            "cannot read \(machineLabel)/Multitouch.im4p: \(error)"
          )
        }
        for entry in try extractFromIM4P(machine: fname, im4pData: im4p) {
          guard seenNames.insert(entry.0).inserted else {
            throw SwiftPeripheralParserError.multitouchError(
              "duplicate multitouch firmware path: \(entry.0)"
            )
          }
          output.append(entry)
        }
      }
      return output.sorted(by: { $0.0 < $1.0 })
    }

    private static func trimTrailingNULs(_ data: Data) -> Data {
      var end = data.endIndex
      while end > data.startIndex && data[data.index(before: end)] == 0 {
        end = data.index(before: end)
      }
      return Data(data[data.startIndex..<end])
    }
  }

  // MARK: - ASMedia & Kernel (exact port of .28/asahi_firmware/{asmedia.py, kernel.py})

  public enum SwiftASMediaExtractor {
    public static let magic = Data("2214A_RCFG".utf8)
    public static let expectedSize = 0x18000
    public static let firmwareName = "asmedia/asm2214a-apple.bin"

    public static func extract(from rawKernel: Data) throws -> SwiftFirmwareFile {
      let kernel = rawKernel.startIndex == 0 ? rawKernel : Data(rawKernel)
      guard let range = kernel.range(of: magic) else {
        throw SwiftPeripheralParserError.asmediaError("Could not find ASMedia firmware")
      }
      let offset = range.lowerBound
      guard offset + 0x33 <= kernel.count else {
        throw SwiftPeripheralParserError.asmediaError("Truncated ASMedia firmware header")
      }
      let size = Int(readLittleEndianUInt32(kernel, at: offset + 0x2F))
      guard size == expectedSize else {
        throw SwiftPeripheralParserError.asmediaError(
          String(format: "Unexpected ASMedia firmware size 0x%x", size)
        )
      }
      let dataStart = offset + 0x33
      guard dataStart + size <= kernel.count else {
        throw SwiftPeripheralParserError.asmediaError("Truncated ASMedia firmware payload")
      }
      let blob = kernel.subdata(in: dataStart..<(dataStart + size))
      return SwiftFirmwareFile(name: firmwareName, data: blob)
    }
  }

  public enum SwiftKernelFirmwareParser {
    public static func collect(
      from sourcePath: URL,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) throws -> [(String, SwiftFirmwareFile)] {
      let leafStat: stat?
      do {
        leafStat = try SwiftBoundedFileReader.statConfinedLeaf(at: sourcePath)
      } catch {
        throw SwiftPeripheralParserError.kernelError(
          "cannot inspect kernel path \(sourcePath.path): \(error)"
        )
      }
      guard let st = leafStat else {
        throw SwiftPeripheralParserError.kernelError("Kernel path not found: \(sourcePath.path)")
      }
      let fmt = st.st_mode & S_IFMT
      if fmt == S_IFLNK {
        throw SwiftPeripheralParserError.kernelError(
          "symlink forbidden for kernel path: \(sourcePath.path)"
        )
      }
      let im4p: Data
      if fmt == S_IFDIR {
        let dirFD: Int32
        do {
          dirFD = try SwiftBoundedFileReader.openConfinedDirectory(at: sourcePath)
        } catch {
          throw SwiftPeripheralParserError.kernelError(
            "cannot open kernel directory \(sourcePath.path): \(error)"
          )
        }
        defer { close(dirFD) }
        let entries: [String]
        do {
          entries = try SwiftBoundedFileReader.listDirectoryEntries(
            dirFD: dirFD,
            label: sourcePath.path
          )
        } catch {
          throw SwiftPeripheralParserError.kernelError(
            "cannot list kernel directory \(sourcePath.path): \(error)"
          )
        }
        guard let match = entries.first(where: { $0.hasPrefix("kernelcache") }) else {
          throw SwiftPeripheralParserError.kernelError("Could not find kernelcache")
        }
        do {
          im4p = try SwiftBoundedFileReader.readRegularFileAt(
            dirFD: dirFD,
            name: match,
            logicalPath: sourcePath.appendingPathComponent(match).path,
            maxBytes: 256 * 1024 * 1024,
            reader: reader
          )
        } catch {
          throw SwiftPeripheralParserError.kernelError("cannot read kernelcache: \(error)")
        }
      } else {
        do {
          im4p = try SwiftBoundedFileReader.readRegularFile(
            at: sourcePath,
            maxBytes: 256 * 1024 * 1024,
            reader: reader
          )
        } catch {
          throw SwiftPeripheralParserError.kernelError("cannot read kernelcache: \(error)")
        }
      }
      return try collect(fromKernelIM4PData: im4p)
    }

    public static func collect(fromKernelIM4PData im4p: Data) throws -> [(
      String, SwiftFirmwareFile
    )] {
      let extracted = try IMG4PayloadExtractor.extract(from: im4p)
      let asmedia = try SwiftASMediaExtractor.extract(from: extracted.data)
      return [(asmedia.name, asmedia)]
    }
  }

  // MARK: - ALS (exact port of .28/asahi_firmware/als.py + omarchy_als.py)

  public enum SwiftALSFirmwareParser {
    public static let legacyFirmwareName = "apple/aop-als-cal.bin"
    public static let neoFirmwareName = "apple/j700-aop-als-cal.bin"
    public static let lsciSize = 156
    public static let neoSetupOpcode: UInt64 = 0x0746_B8D6_6515_2E31

    /// Exact port of `omarchy_als.calibration`: converts a 156-byte LSCI 4.5 record
    /// into the 80-byte J700 CT817 AOP setup ABI (`<QQ14f8x`).
    public static func compileNeoCalibration(lsci raw: Data) throws -> Data {
      let lsci = raw.startIndex == 0 ? raw : Data(raw)
      guard lsci.count == lsciSize else {
        throw SwiftPeripheralParserError.alsError("expected a 156-byte exbright LSCI record")
      }
      guard lsci[0] == 0x05 && lsci[1] == 0x04 else {
        throw SwiftPeripheralParserError.alsError(
          "unsupported exbright LSCI version (expected 4.5)")
      }
      guard Int(readLittleEndianUInt16(lsci, at: 4)) == lsciSize else {
        throw SwiftPeripheralParserError.alsError(
          "exbright LSCI size field disagrees with its record")
      }

      var floats: [Float] = []
      floats.reserveCapacity(14)
      for idx in 0..<5 {
        let rawCoeff = readLittleEndianInt32(lsci, at: 28 + idx * 4)
        floats.append(Float(Double(rawCoeff) / 65536.0))
      }
      floats.append(1.0)

      let gainGroups = [[58, 62, 66], [60, 64, 68]]
      for offsets in gainGroups {
        let values = offsets.map { readLittleEndianUInt16(lsci, at: $0) }
        if values.contains(0) {
          throw SwiftPeripheralParserError.alsError("exbright LSCI contains a zero gain ratio")
        }
        floats.append(1.0)
        for value in values {
          floats.append(Float(Double(value) / 255.0))
        }
      }

      var out = Data()
      out.reserveCapacity(80)
      appendLittleEndianUInt64(neoSetupOpcode, to: &out)
      appendLittleEndianUInt64(56, to: &out)
      for value in floats {
        appendLittleEndianUInt32(value.bitPattern, to: &out)
      }
      out.append(Data(count: 8))
      return out
    }

    /// Exact port of `omarchy_als.from_ioreg`: locates exactly one `exbright` node's
    /// `LSCI` property anywhere in the IORegistry plist tree and validates it.
    public static func parseExbrightLSCI(fromIORegPlist data: Data) throws -> Data {
      let plistObject: Any
      do {
        plistObject = try PropertyListSerialization.propertyList(
          from: data,
          options: [],
          format: nil
        )
      } catch {
        throw SwiftPeripheralParserError.alsError(
          "invalid exbright IORegistry property list: \(error)"
        )
      }
      guard let roots = plistObject as? [Any] else {
        throw SwiftPeripheralParserError.alsError(
          "expected IORegistry roots in the exbright property list"
        )
      }

      var found: [Data] = []
      var pending = roots
      while let current = pending.popLast() {
        guard let node = current as? [String: Any] else {
          throw SwiftPeripheralParserError.alsError(
            "invalid IORegistry entry in exbright property list"
          )
        }
        if (node["IORegistryEntryName"] as? String) == "exbright",
          let rawLSCI = node["LSCI"]
        {
          guard let lsciData = rawLSCI as? Data else {
            throw SwiftPeripheralParserError.alsError("expected a 156-byte exbright LSCI record")
          }
          found.append(lsciData)
        }
        if let rawChildren = node["IORegistryEntryChildren"] {
          guard let children = rawChildren as? [Any] else {
            throw SwiftPeripheralParserError.alsError(
              "invalid IORegistry children in exbright property list"
            )
          }
          pending.append(contentsOf: children)
        }
      }

      guard found.count == 1 else {
        throw SwiftPeripheralParserError.alsError(
          "expected one exbright LSCI record, found \(found.count)"
        )
      }
      _ = try compileNeoCalibration(lsci: found[0])
      return found[0]
    }

    /// Collects J700 Neo ALS firmware (`apple/j700-aop-als-cal.bin`) and raw 156-byte LSCI
    /// from pre-acquired `exbright` IORegistry plist bytes.
    public static func collectNeo(
      fromExbrightIORegPlist data: Data
    ) throws -> (file: SwiftFirmwareFile, rawLSCI: Data) {
      let rawLSCI = try parseExbrightLSCI(fromIORegPlist: data)
      let compiled = try compileNeoCalibration(lsci: rawLSCI)
      return (SwiftFirmwareFile(name: neoFirmwareName, data: compiled), rawLSCI)
    }

    /// Exact port of `.28/asahi_firmware/als.py`: parses pre-acquired `als` IORegistry
    /// plist bytes and optional pre-acquired `HmCA*` raw factorydata files.
    public static func collectLegacy(
      fromALSIORegPlist plistData: Data?,
      factoryDataDirectory: URL? = nil,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) throws -> [(String, SwiftFirmwareFile)] {
      guard let plistData, !plistData.isEmpty else {
        return []
      }
      let plistObject: Any
      do {
        plistObject = try PropertyListSerialization.propertyList(
          from: plistData,
          options: [],
          format: nil
        )
      } catch {
        return []
      }
      guard let tree = plistObject as? [[String: Any]],
        let level0 = tree.first,
        let c1 = level0["IORegistryEntryChildren"] as? [[String: Any]],
        let level1 = c1.first,
        let c2 = level1["IORegistryEntryChildren"] as? [[String: Any]],
        let level2 = c2.first,
        let c3 = level2["IORegistryEntryChildren"] as? [[String: Any]],
        let level3 = c3.first,
        let calData = level3["CalibrationData"] as? Data
      else {
        return []
      }

      var output: [(String, SwiftFirmwareFile)] = [
        (legacyFirmwareName, SwiftFirmwareFile(name: legacyFirmwareName, data: calData))
      ]

      if let factoryDataDirectory {
        output.append(contentsOf: collectRawHmCA(from: factoryDataDirectory, reader: reader))
      }
      return output.sorted(by: { $0.0 < $1.0 })
    }

    /// FD-confined scan of `HmCA*` regular files ONLY (never opens `MSRk-*` or other files).
    public static func collectRawHmCA(
      from factoryDirectory: URL,
      reader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    ) -> [(String, SwiftFirmwareFile)] {
      guard let dirFD = try? SwiftBoundedFileReader.openConfinedDirectory(at: factoryDirectory)
      else {
        return []
      }
      defer { close(dirFD) }
      guard
        let entries = try? SwiftBoundedFileReader.listDirectoryEntries(
          dirFD: dirFD,
          label: factoryDirectory.path
        )
      else {
        return []
      }
      var results: [(String, SwiftFirmwareFile)] = []
      for name in entries where name.hasPrefix("HmCA") {
        var st = stat()
        guard fstatat(dirFD, name, &st, AT_SYMLINK_NOFOLLOW) == 0,
          (st.st_mode & S_IFMT) == S_IFREG
        else { continue }
        guard
          let data = try? SwiftBoundedFileReader.readRegularFileAt(
            dirFD: dirFD,
            name: name,
            logicalPath: factoryDirectory.appendingPathComponent(name).path,
            reader: reader
          )
        else { continue }
        let fwName = "apple/\(name)"
        results.append((fwName, SwiftFirmwareFile(name: fwName, data: data)))
      }
      return results
    }
  }
#endif
