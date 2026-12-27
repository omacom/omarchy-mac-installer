// SPDX-License-Identifier: MIT
// Ported from aurora-silicon/aurora-installer FirmwareDER.swift, FirmwareImage.swift,
// Compression.swift (LZFSE), OrderedFirmwarePlist.swift, and NeoFirmwareConversions.swift.
#if os(macOS)
  import Compression
  import CryptoKit
  import Darwin
  import Foundation

  public struct Wave2FirmwareError: Error, LocalizedError, Equatable, Sendable {
    public let message: String

    public init(_ message: String) {
      self.message = message
    }

    public var errorDescription: String? { message }
  }

  func wave2Require(_ valid: Bool, _ message: String) throws {
    if !valid { throw Wave2FirmwareError(message) }
  }

  extension Data {
    func wave2Part(_ offset: Int, _ count: Int) throws -> Data {
      try wave2Require(
        offset >= 0 && count >= 0 && offset <= self.count - count, "Truncated input.")
      return subdata(in: offset..<(offset + count))
    }

    func wave2Little(_ offset: Int, _ count: Int) throws -> Int {
      let bytes = try wave2Part(offset, count)
      var value: UInt64 = 0
      for (index, byte) in bytes.enumerated() {
        value |= UInt64(byte) << (index * 8)
      }
      try wave2Require(value <= UInt64(Int.max), "Integer exceeds supported bounds.")
      return Int(value)
    }

    var wave2SHA256Hex: String {
      SHA256.hash(data: self).map { String(format: "%02x", $0) }.joined()
    }
  }

  func wave2LittleBytes(_ value: Int, count: Int) -> Data {
    Data((0..<count).map { UInt8(truncatingIfNeeded: UInt64(value) >> ($0 * 8)) })
  }

  func wave2IsValidSHA256Hex(_ value: String) -> Bool {
    value.utf8.count == 64
      && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
  }

  func wave2IsExactInt64(_ raw: Any?) -> Int64? {
    guard let num = raw as? NSNumber,
      CFGetTypeID(num) != CFBooleanGetTypeID(),
      !CFNumberIsFloatType(num)
    else {
      return nil
    }
    return num.int64Value
  }

  func wave2IsExactUInt64(_ raw: Any?) -> UInt64? {
    guard let num = raw as? NSNumber,
      CFGetTypeID(num) != CFBooleanGetTypeID(),
      !CFNumberIsFloatType(num)
    else {
      return nil
    }
    let signed = num.int64Value
    guard signed >= 0 else { return nil }
    return num.uint64Value
  }

  /// Writes data to a new private `0o600` file using `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`.
  func wave2WritePrivateFile(at url: URL, data: Data) throws {
    let fd = Darwin.open(
      url.path,
      O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
      0o600
    )
    guard fd >= 0 else {
      throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
    do {
      _ = fchmod(fd, 0o600)
      try PayloadZIPArchive.writeAll(fd: fd, data: data)
      _ = fsync(fd)
      Darwin.close(fd)
    } catch {
      Darwin.close(fd)
      throw error
    }
  }

  /// Reads a regular file relative to an open directory descriptor using `O_NOFOLLOW`
  /// and post-open `fstat` verification matching `SafeTree`.
  func wave2ReadConfinedFile(
    root: URL,
    relativePath: String,
    maximumBytes: Int
  ) throws -> Data {
    guard !relativePath.isEmpty,
      !relativePath.hasPrefix("/"),
      !relativePath.hasSuffix("/"),
      !relativePath.contains("\\"),
      !relativePath.contains("//"),
      relativePath.utf8.allSatisfy({ $0 >= 0x21 && $0 < 0x7F })
    else {
      throw Wave2FirmwareError("Unsafe relative path: \(relativePath)")
    }
    let parts = relativePath.split(separator: "/", omittingEmptySubsequences: false).map(
      String.init)
    guard !parts.contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) else {
      throw Wave2FirmwareError("Unsafe relative path component: \(relativePath)")
    }
    var dirFD = Darwin.open(root.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard dirFD >= 0 else {
      throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .ENOENT)
    }
    var rootStat = stat()
    guard fstat(dirFD, &rootStat) == 0 else {
      Darwin.close(dirFD)
      throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
    for part in parts.dropLast() {
      let nextFD = openat(dirFD, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      Darwin.close(dirFD)
      guard nextFD >= 0 else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .ENOENT)
      }
      var dirStat = stat()
      guard fstat(nextFD, &dirStat) == 0, dirStat.st_dev == rootStat.st_dev else {
        Darwin.close(nextFD)
        throw Wave2FirmwareError("Directory escaped root device: \(relativePath)")
      }
      dirFD = nextFD
    }
    defer { Darwin.close(dirFD) }
    let leaf = parts[parts.count - 1]
    var before = stat()
    guard fstatat(dirFD, leaf, &before, AT_SYMLINK_NOFOLLOW) == 0,
      before.st_dev == rootStat.st_dev,
      (before.st_mode & S_IFMT) == S_IFREG,
      before.st_nlink == 1,
      before.st_size > 0,
      before.st_size <= Int64(maximumBytes)
    else {
      throw Wave2FirmwareError("Unsafe or oversized file: \(relativePath)")
    }
    let fileFD = openat(dirFD, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard fileFD >= 0 else {
      throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .ENOENT)
    }
    defer { Darwin.close(fileFD) }
    var opened = stat()
    guard fstat(fileFD, &opened) == 0,
      opened.st_dev == before.st_dev,
      opened.st_ino == before.st_ino,
      (opened.st_mode & S_IFMT) == S_IFREG,
      opened.st_nlink == 1,
      opened.st_size > 0,
      opened.st_size <= Int64(maximumBytes)
    else {
      throw Wave2FirmwareError("File identity or size changed: \(relativePath)")
    }
    var data = Data()
    data.reserveCapacity(Int(opened.st_size))
    var buffer = [UInt8](repeating: 0, count: 65_536)
    while true {
      let n = Darwin.read(fileFD, &buffer, buffer.count)
      if n < 0 {
        if errno == EINTR { continue }
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
      }
      if n == 0 { break }
      guard data.count + n <= maximumBytes else {
        throw Wave2FirmwareError("File exceeded read budget: \(relativePath)")
      }
      data.append(contentsOf: buffer[0..<n])
    }
    guard !data.isEmpty, data.count == Int(opened.st_size) else {
      throw Wave2FirmwareError("File size changed during read: \(relativePath)")
    }
    return data
  }

  /// Bounded LZFSE decoder verifying block sizes before calling libcompression.
  enum Wave2LZFSE {
    private static let segmentBytes = 262_144

    static func decode(_ data: Data, maximum: Int) throws -> Data {
      var offset = 0
      var total = 0
      while true {
        let magic = try data.wave2Part(offset, 4)
        if magic == Data("bvx$".utf8) {
          try wave2Require(
            offset + 4 == data.count && total <= maximum,
            "Invalid LZFSE termination."
          )
          return try nativeDecode(data, expected: total)
        }
        let raw = try data.wave2Little(offset + 4, 4)
        total += raw
        try wave2Require(raw <= maximum && total <= maximum, "LZFSE output budget exceeded.")
        let header: Int
        let payload: Int
        switch String(data: magic, encoding: .ascii) {
        case "bvx-":
          header = 8
          payload = raw
        case "bvxn":
          header = 12
          payload = try data.wave2Little(offset + 8, 4)
        case "bvx1":
          _ = try data.wave2Part(offset, 772)
          try wave2Require(
            try data.wave2Little(offset + 12, 4) <= segmentBytes + 4,
            "LZFSE literal budget exceeded."
          )
          header = 772
          payload = try data.wave2Little(offset + 20, 4) + data.wave2Little(offset + 24, 4)
        case "bvx2":
          _ = try data.wave2Part(offset, 32)
          func packed(_ start: Int) throws -> UInt64 {
            try data.wave2Part(start, 8).enumerated().reduce(0) {
              $0 | UInt64($1.element) << ($1.offset * 8)
            }
          }
          let v0 = try packed(offset + 8)
          let v1 = try packed(offset + 16)
          header = try data.wave2Little(offset + 24, 4)
          payload = Int((v0 >> 20) & 0xFFFFF) + Int((v1 >> 40) & 0xFFFFF)
          try wave2Require(header >= 32, "Invalid LZFSE V2 header length.")
        default:
          throw Wave2FirmwareError("Unsupported LZFSE block.")
        }
        try wave2Require(
          header + payload <= data.count - offset,
          "LZFSE payload bounds exceeded."
        )
        offset += header + payload
      }
    }

    private static func nativeDecode(_ data: Data, expected: Int) throws -> Data {
      var output = Data(count: expected + 1)
      let capacity = output.count
      let count = output.withUnsafeMutableBytes { out in
        data.withUnsafeBytes { input in
          compression_decode_buffer(
            out.bindMemory(to: UInt8.self).baseAddress!,
            capacity,
            input.bindMemory(to: UInt8.self).baseAddress!,
            data.count,
            nil,
            COMPRESSION_LZFSE
          )
        }
      }
      try wave2Require(count == expected, "LZFSE output length mismatch.")
      output.count = count
      return output
    }
  }

  /// Bounded canonical DER reader shared by Wave 2 firmware decoders.
  enum Wave2FirmwareDER {
    struct Element {
      let tag: UInt8
      let content: Range<Int>
      let whole: Range<Int>
    }

    static func element(_ data: Data, at start: Int, limit: Int) throws -> Element {
      try wave2Require(
        start >= 0 && limit <= data.count && start <= limit - 2,
        "Truncated firmware record."
      )
      let tag = data[start]
      var length = Int(data[start + 1])
      var content = start + 2
      if length >= 128 {
        let count = length & 127
        try wave2Require(
          (1...4).contains(count) && content <= limit - count && data[content] != 0,
          "Invalid firmware record length."
        )
        length = data[content..<(content + count)].reduce(0) { ($0 << 8) | Int($1) }
        content += count
        try wave2Require(length >= 128, "Noncanonical firmware record length.")
      }
      try wave2Require(length <= limit - content, "Firmware record escapes its enclosing record.")
      return Element(
        tag: tag,
        content: content..<(content + length),
        whole: start..<(content + length)
      )
    }

    static func children(_ data: Data, _ element: Element) throws -> [Element] {
      var at = element.content.lowerBound
      var result = [Element]()
      while at < element.content.upperBound {
        try wave2Require(result.count < 1024, "Too many firmware record fields.")
        let child = try self.element(data, at: at, limit: element.content.upperBound)
        result.append(child)
        at = child.whole.upperBound
      }
      return result
    }

    static func text(_ data: Data, _ element: Element, _ expected: String) -> Bool {
      element.tag == 0x16 && data[element.content].elementsEqual(expected.utf8)
    }

    /// Extracts little-endian 4CC tagged OCTET STRING fields from an `IMG4 { IM4P <type> ... }`
    /// factory calibration record (used by `BWCl-*` Bluetooth calibration).
    static func factoryFields(_ data: Data, type: String) throws -> [String: Data] {
      let bytes = Data(data)
      try wave2Require(
        !bytes.isEmpty && bytes.count <= 32 << 20,
        "Factory input exceeds its budget."
      )
      var budget = 65_536
      func boundedElement(at start: Int, limit: Int) throws -> Element {
        try wave2Require(
          start >= 0 && limit <= bytes.count && start <= limit - 2,
          "Truncated factory record."
        )
        let tag = bytes[start]
        var content = start + 1
        if tag & 0x1F == 0x1F {
          var tagBytes = 0
          repeat {
            try wave2Require(content < limit && tagBytes < 5, "Invalid factory record tag.")
            tagBytes += 1
            content += 1
          } while bytes[content - 1] & 0x80 != 0
        }
        try wave2Require(content < limit, "Truncated factory record length.")
        var length = Int(bytes[content])
        content += 1
        if length >= 128 {
          let count = length & 127
          try wave2Require(
            (1...4).contains(count) && content <= limit - count && bytes[content] != 0,
            "Invalid factory record length."
          )
          length = bytes[content..<(content + count)].reduce(0) { ($0 << 8) | Int($1) }
          content += count
          try wave2Require(length >= 128, "Noncanonical factory record length.")
        }
        try wave2Require(length <= limit - content, "Factory record escapes enclosing element.")
        return Element(
          tag: tag,
          content: content..<(content + length),
          whole: start..<(content + length)
        )
      }
      func boundedChildren(_ start: Int, _ end: Int) throws -> [Element] {
        var at = start
        var result = [Element]()
        while at < end {
          budget -= 1
          try wave2Require(budget >= 0, "Too many factory elements.")
          let item = try boundedElement(at: at, limit: end)
          result.append(item)
          at = item.whole.upperBound
        }
        return result
      }
      let top = try boundedElement(at: 0, limit: bytes.count)
      try wave2Require(
        top.tag == 0x30 && top.whole.upperBound == bytes.count, "Invalid factory envelope.")
      let outer = try boundedChildren(top.content.lowerBound, top.content.upperBound)
      try wave2Require(
        outer.count >= 2 && text(bytes, outer[0], "IMG4"), "Invalid factory envelope type.")
      let payload = try boundedChildren(outer[1].content.lowerBound, outer[1].content.upperBound)
      try wave2Require(
        payload.count >= 4 && text(bytes, payload[0], "IM4P")
          && text(bytes, payload[1], type) && payload[3].tag == 4,
        "Invalid factory payload type."
      )
      var pending = [(payload[3].content.lowerBound, payload[3].content.upperBound, 0)]
      var fields = [String: Data]()
      while let (start, end, depth) = pending.popLast() {
        try wave2Require(depth <= 32, "Factory nesting exceeds its budget.")
        for item in try boundedChildren(start, end) where item.tag & 0x20 != 0 {
          let inner = try boundedChildren(item.content.lowerBound, item.content.upperBound)
          if item.tag == 0x30 && inner.count == 3 && inner[0].tag == 2
            && inner[0].content.count == 4 && inner[1].tag == 0x16 && inner[2].tag == 4
          {
            let code = bytes[inner[0].content].reversed()
            guard code.allSatisfy({ (33...126).contains($0) }) else { continue }
            let name = String(decoding: code, as: UTF8.self)
            try wave2Require(fields[name] == nil, "Duplicate factory field.")
            fields[name] = bytes.subdata(in: inner[2].content)
          } else {
            pending.append((item.content.lowerBound, item.content.upperBound, depth + 1))
          }
        }
      }
      return fields
    }
  }

  /// Decodes an admitted IM4P member (uncompressed or LZFSE) strictly within DER bounds.
  public enum Wave2FirmwareImage {
    public static func decode(_ input: Data, maximumBytes: Int = 512 << 20) throws
      -> (type: String, bytes: Data)
    {
      let data = Data(input)
      try wave2Require(
        !data.isEmpty && data.count <= 256 << 20 && maximumBytes > 0
          && maximumBytes <= 512 << 20,
        "Firmware image exceeds its budget."
      )
      let outer = try Wave2FirmwareDER.element(data, at: 0, limit: data.count)
      try wave2Require(
        outer.tag == 0x30 && outer.whole.count == data.count,
        "Invalid firmware image envelope."
      )
      let fields = try Wave2FirmwareDER.children(data, outer)
      try wave2Require(
        (4...6).contains(fields.count) && Wave2FirmwareDER.text(data, fields[0], "IM4P")
          && fields[1].tag == 0x16 && fields[1].content.count == 4
          && fields[2].tag == 0x16 && fields[3].tag == 4,
        "Invalid firmware image fields."
      )
      var trailing = fields.dropFirst(4)
      if trailing.last?.tag == 0xA0 { trailing = trailing.dropLast() }
      try wave2Require(trailing.count <= 1, "Invalid firmware image fields.")
      let typeBytes = data[fields[1].content]
      try wave2Require(
        typeBytes.allSatisfy { (33...126).contains($0) },
        "Invalid firmware image type."
      )
      let type = String(decoding: typeBytes, as: UTF8.self)
      let payload = data.subdata(in: fields[3].content)
      guard let metadata = trailing.first else {
        try wave2Require(payload.count <= maximumBytes, "Firmware payload exceeds its budget.")
        return (type, payload)
      }
      try wave2Require(metadata.tag == 0x30, "Invalid firmware compression metadata.")
      let compression = try Wave2FirmwareDER.children(data, metadata)
      try wave2Require(
        compression.count == 2 && compression.allSatisfy { $0.tag == 2 },
        "Invalid firmware compression fields."
      )
      func integer(_ field: Wave2FirmwareDER.Element) throws -> Int {
        let bytes = data[field.content]
        try wave2Require(
          !bytes.isEmpty && bytes.count <= 5 && bytes.first! < 128
            && (bytes.count == 1 || bytes.first! != 0 || bytes.dropFirst().first! >= 128),
          "Invalid firmware compression integer."
        )
        return bytes.reduce(0) { ($0 << 8) | Int($1) }
      }
      let kind = try integer(compression[0])
      let count = try integer(compression[1])
      try wave2Require(
        kind == 1 && count > 0 && count <= maximumBytes,
        "Unsupported firmware compression or decoded length."
      )
      let decoded = try Wave2LZFSE.decode(payload, maximum: count)
      try wave2Require(
        decoded.count == count,
        "Firmware decoded length differs from its declaration."
      )
      return (type, decoded)
    }
  }

  /// Order-preserving XML property list decoder for HIDF/Kiwi firmware containers.
  indirect enum Wave2OrderedPlist {
    struct Entry {
      let key: String
      var value: Wave2OrderedPlist
    }
    case dictionary([Entry])
    case array([Wave2OrderedPlist])
    case string(String)
    case integer(UInt32)
    case bytes(Data)
    case boolean(Bool)
    case interface

    subscript(_ key: String) -> Wave2OrderedPlist? {
      guard case .dictionary(let entries) = self else { return nil }
      return entries.first { $0.key == key }?.value
    }
    var string: String? {
      if case .string(let value) = self { return value }
      return nil
    }
    var integer: UInt32? {
      if case .integer(let value) = self { return value }
      return nil
    }
    var data: Data? {
      if case .bytes(let value) = self { return value }
      return nil
    }
    var array: [Self]? {
      if case .array(let value) = self { return value }
      return nil
    }

    static func decode(_ input: Data) throws -> Self {
      try wave2Require(
        input.count <= 16 << 20 && input.allSatisfy { $0 < 128 },
        "Firmware property list exceeds its input budget or encoding."
      )
      let text = String(decoding: input, as: UTF8.self)
      let markup = text.replacingOccurrences(
        of: #"(?s)<!--.*?-->|<!\[CDATA\[.*?\]\]>"#,
        with: "",
        options: .regularExpression
      )
      try wave2Require(
        !markup.contains("<!ENTITY")
          && markup.range(
            of: #"&(?!(?:amp|lt|gt|quot|apos|#[0-9]+|#x[0-9a-fA-F]+);)"#,
            options: .regularExpression
          ) == nil,
        "Firmware XML cannot define or reference custom entities."
      )
      let delegate = Wave2XMLParserDelegate()
      let parser = XMLParser(data: input)
      parser.delegate = delegate
      parser.shouldResolveExternalEntities = false
      parser.externalEntityResolvingPolicy = .never
      try wave2Require(
        parser.parse() && !delegate.failed && delegate.stack.isEmpty && delegate.root != nil,
        "Malformed firmware property list."
      )
      var ids = [String: Wave2XMLParserDelegate.Node]()
      var resolved = [ObjectIdentifier: Self]()
      var budget = 100_000
      func value(_ node: Wave2XMLParserDelegate.Node, active: Set<ObjectIdentifier>) throws -> Self
      {
        let decoded = try decodeNode(node, active: active)
        if node.attributes["ID"] != nil { resolved[ObjectIdentifier(node)] = decoded }
        return decoded
      }
      func decodeNode(
        _ node: Wave2XMLParserDelegate.Node,
        active: Set<ObjectIdentifier>
      ) throws -> Self {
        budget -= 1
        try wave2Require(
          budget >= 0 && !active.contains(ObjectIdentifier(node)),
          "Cyclic or oversized firmware property list."
        )
        var active = active
        active.insert(ObjectIdentifier(node))
        if let id = node.attributes["ID"] {
          try wave2Require(
            ids[id] == nil || ids[id] === node,
            "Duplicate firmware property identifier."
          )
          ids[id] = node
        }
        if let ref = node.attributes["IDREF"] {
          guard let target = ids[ref], target.tag == node.tag, node.children.isEmpty else {
            throw Wave2FirmwareError("Unknown firmware property reference.")
          }
          return try resolved[ObjectIdentifier(target)] ?? value(target, active: active)
        }
        switch node.tag {
        case "plist":
          try wave2Require(node.children.count == 1, "Invalid firmware plist root.")
          return try value(node.children[0], active: active)
        case "dict":
          try wave2Require(node.children.count % 2 == 0, "Incomplete firmware property dictionary.")
          var entries = [Entry]()
          var keys = Set<String>()
          for index in stride(from: 0, to: node.children.count, by: 2) {
            let key = node.children[index]
            try wave2Require(
              key.tag == "key" && key.children.isEmpty,
              "Invalid firmware property key."
            )
            guard let keyText = try value(key, active: active).string,
              keys.insert(keyText).inserted
            else {
              throw Wave2FirmwareError("Duplicate firmware property key.")
            }
            entries.append(
              Entry(key: keyText, value: try value(node.children[index + 1], active: active))
            )
          }
          return .dictionary(entries)
        case "array":
          return .array(try node.children.map { try value($0, active: active) })
        case "string", "key":
          try wave2Require(node.children.isEmpty, "Invalid firmware property string.")
          return .string(node.text)
        case "integer":
          let trimmed = node.text.trimmingCharacters(in: .whitespacesAndNewlines)
          let number =
            trimmed.hasPrefix("0x") ? UInt32(trimmed.dropFirst(2), radix: 16) : UInt32(trimmed)
          guard let number, node.children.isEmpty else {
            throw Wave2FirmwareError("Invalid firmware integer.")
          }
          return .integer(number)
        case "data":
          let stripped = node.text.filter { !$0.isWhitespace }
          guard let data = Data(base64Encoded: stripped), node.children.isEmpty else {
            throw Wave2FirmwareError("Invalid firmware property data.")
          }
          return .bytes(data)
        case "true", "false":
          try wave2Require(node.children.isEmpty, "Invalid firmware property boolean.")
          return .boolean(node.tag == "true")
        default:
          throw Wave2FirmwareError("Unsupported firmware property type.")
        }
      }
      return try value(delegate.root!, active: [])
    }
  }

  private final class Wave2XMLParserDelegate: NSObject, XMLParserDelegate {
    final class Node {
      let tag: String
      let attributes: [String: String]
      var text = ""
      var children = [Node]()
      init(_ tag: String, _ attributes: [String: String]) {
        self.tag = tag
        self.attributes = attributes
      }
    }
    var stack = [Node]()
    var root: Node?
    var failed = false
    private var count = 0
    private var textBytes = 0

    func parser(
      _ parser: XMLParser,
      didStartElement name: String,
      namespaceURI: String?,
      qualifiedName: String?,
      attributes: [String: String]
    ) {
      count += 1
      guard count <= 100_000, stack.count < 64 else {
        failed = true
        parser.abortParsing()
        return
      }
      let node = Node(name, attributes)
      if let parent = stack.last {
        parent.children.append(node)
      } else {
        guard root == nil else {
          failed = true
          parser.abortParsing()
          return
        }
        root = node
      }
      stack.append(node)
    }

    func parser(_ parser: XMLParser, foundCharacters text: String) {
      textBytes += text.utf8.count
      guard textBytes <= 16 << 20 else {
        failed = true
        parser.abortParsing()
        return
      }
      stack.last?.text += text
    }

    func parser(_ parser: XMLParser, foundCDATA data: Data) {
      self.parser(parser, foundCharacters: String(decoding: data, as: UTF8.self))
    }

    func parser(
      _ parser: XMLParser,
      didEndElement name: String,
      namespaceURI: String?,
      qualifiedName: String?
    ) {
      guard stack.last?.tag == name else {
        failed = true
        parser.abortParsing()
        return
      }
      stack.removeLast()
    }

    func parser(
      _ parser: XMLParser,
      foundInternalEntityDeclarationWithName name: String,
      value: String?
    ) {
      failed = true
      parser.abortParsing()
    }

    func parser(
      _ parser: XMLParser,
      foundExternalEntityDeclarationWithName name: String,
      publicID: String?,
      systemID: String?
    ) {
      failed = true
      parser.abortParsing()
    }
  }
#endif
