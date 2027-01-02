#if os(macOS)
  import Compression
  import CryptoKit
  import Darwin
  import Foundation
  import zlib

  /// Errors thrown by the pure-Swift offline firmware core primitives
  /// (ASN.1 DER, IMG4/IM4P/LZSS/LZFSE, TAR, CPIO, GZIP, and archive builders).
  public enum SwiftFirmwareCoreError: Error, Equatable, Sendable {
    case truncatedInput(String)
    case invalidASN1(String)
    case asn1DepthLimitExceeded(Int)
    case invalidIMG4(String)
    case invalidLZSS(String)
    case invalidLZFSE(String)
    case outputLimitExceeded(Int)
    case invalidArchivePath(String)
    case duplicateArchiveEntry(String)
    case missingHardlinkTarget(name: String, target: String)
    case invalidSymlinkTarget(name: String, target: String)
    case emptyArchive(String)
    case gzipFailed(String)
    case ioFailed(String)
  }

  // MARK: - Injectable Confined File Reader (FD-Relative openat + O_NOFOLLOW)

  /// Abstraction over regular file reads so callers and unit tests can audit every
  /// opened path (e.g. proving zero `MSRk-*` opens at runtime).
  /// Implementations are unconditionally symlink-free (`O_NOFOLLOW` + ancestor confinement).
  public protocol SwiftFirmwareFileReading: Sendable {
    func readRegularFile(at url: URL, maxBytes: Int) throws -> Data
    func readRegularFile(
      inDirectoryFD dirFD: Int32,
      name: String,
      logicalPath: String,
      maxBytes: Int
    ) throws -> Data
  }

  /// Default descriptor-confined file reader enforcing component-by-component `O_NOFOLLOW`
  /// from `/` (allowing only verified macOS system root symlinks `/var`, `/tmp`, `/etc`).
  public struct SwiftConfinedFileReader: SwiftFirmwareFileReading, Sendable {
    public static let defaultMaxFileBytes = 64 * 1024 * 1024

    public init() {}

    public func readRegularFile(
      at url: URL,
      maxBytes: Int = SwiftConfinedFileReader.defaultMaxFileBytes
    ) throws -> Data {
      try SwiftBoundedFileReader.readRegularFileDirect(
        at: url,
        maxBytes: maxBytes
      )
    }

    public func readRegularFile(
      inDirectoryFD dirFD: Int32,
      name: String,
      logicalPath: String,
      maxBytes: Int = SwiftConfinedFileReader.defaultMaxFileBytes
    ) throws -> Data {
      try SwiftBoundedFileReader.readRegularFileAtDirect(
        dirFD: dirFD,
        name: name,
        logicalPath: logicalPath,
        maxBytes: maxBytes
      )
    }
  }

  // MARK: - ASN.1 DER Decoder & Encoder (port of asahi_firmware/asn1.py + strict DER bounds)

  public enum ASN1TagClass: UInt8, Equatable, Hashable, Sendable {
    case universal = 0x00
    case application = 0x40
    case contextSpecific = 0x80
    case `private` = 0xC0
  }

  public enum ASN1UniversalTag: UInt64, Equatable, Hashable, Sendable {
    case boolean = 0x01
    case integer = 0x02
    case bitString = 0x03
    case octetString = 0x04
    case null = 0x05
    case objectIdentifier = 0x06
    case enumerated = 0x0A
    case utf8String = 0x0C
    case sequence = 0x10
    case set = 0x11
    case printableString = 0x13
    case ia5String = 0x16
    case utcTime = 0x17
    case unicodeString = 0x1E
  }

  public struct ASN1Tag: Equatable, Hashable, Sendable {
    public let number: UInt64
    public let isConstructed: Bool
    public let tagClass: ASN1TagClass
    public let firstByte: UInt8

    public init(
      number: UInt64,
      isConstructed: Bool,
      tagClass: ASN1TagClass,
      firstByte: UInt8? = nil
    ) {
      self.number = number
      self.isConstructed = isConstructed
      self.tagClass = tagClass
      if let firstByte {
        self.firstByte = firstByte
      } else {
        let lowBits: UInt8 = number < 31 ? UInt8(number) : 0x1F
        self.firstByte = tagClass.rawValue | (isConstructed ? 0x20 : 0x00) | lowBits
      }
    }

    public func isUniversal(_ tag: ASN1UniversalTag, constructed: Bool) -> Bool {
      tagClass == .universal && isConstructed == constructed && number == tag.rawValue
    }

    public func isContextSpecific(_ tagNumber: UInt64, constructed: Bool) -> Bool {
      tagClass == .contextSpecific && isConstructed == constructed && number == tagNumber
    }
  }

  public struct ASN1Element: Equatable, Sendable {
    public let tag: ASN1Tag
    public let headerStart: Int
    public let contentStart: Int
    public let end: Int

    public var contentLength: Int {
      end - contentStart
    }

    public var totalLength: Int {
      end - headerStart
    }

    public func contentSlice(in data: Data) -> Data {
      let base = data.startIndex
      return data.subdata(in: (base + contentStart)..<(base + end))
    }

    public func rawSlice(in data: Data) -> Data {
      let base = data.startIndex
      return data.subdata(in: (base + headerStart)..<(base + end))
    }
  }

  /// Strict, bounded ASN.1 DER decoder immune to OOM and stack-overflow inputs.
  public enum ASN1DERDecoder {
    public static let defaultMaxDepth = 64
    public static let defaultMaxChildren = 4096

    /// Decodes a single DER TLV starting at `offset` within `0..<limit`.
    public static func decodeElement(
      in data: Data,
      at offset: Int,
      limit: Int? = nil,
      allowHighTagNumbers: Bool = true,
      strictDERLength: Bool = true
    ) throws -> ASN1Element {
      let endLimit = limit ?? data.count
      guard offset >= 0, endLimit <= data.count, offset < endLimit else {
        throw SwiftFirmwareCoreError.truncatedInput("truncated DER header")
      }
      let base = data.startIndex
      var cursor = offset
      let firstByte = data[base + cursor]
      cursor += 1

      let clsRaw = firstByte & 0xC0
      guard let tagClass = ASN1TagClass(rawValue: clsRaw) else {
        throw SwiftFirmwareCoreError.invalidASN1("invalid DER tag class")
      }
      let isConstructed = (firstByte & 0x20) != 0
      var tagNumber = UInt64(firstByte & 0x1F)

      if tagNumber == 0x1F {
        guard allowHighTagNumbers else {
          throw SwiftFirmwareCoreError.invalidASN1("high-tag-number form not allowed")
        }
        tagNumber = 0
        var octetsRead = 0
        while true {
          guard cursor < endLimit else {
            throw SwiftFirmwareCoreError.truncatedInput("truncated high-tag-number DER tag")
          }
          let nextByte = data[base + cursor]
          cursor += 1
          octetsRead += 1
          if octetsRead == 1 && strictDERLength && nextByte == 0x80 {
            throw SwiftFirmwareCoreError.invalidASN1("non-minimal high-tag-number DER tag")
          }
          if tagNumber > (UInt64.max >> 7) || octetsRead > 10 {
            throw SwiftFirmwareCoreError.invalidASN1("DER tag number overflow")
          }
          tagNumber = (tagNumber << 7) | UInt64(nextByte & 0x7F)
          if (nextByte & 0x80) == 0 {
            break
          }
        }
        if strictDERLength && tagNumber < 31 {
          throw SwiftFirmwareCoreError.invalidASN1("high-tag-number form used for tag < 31")
        }
      }

      guard cursor < endLimit else {
        throw SwiftFirmwareCoreError.truncatedInput("truncated DER length")
      }
      let lengthByte = data[base + cursor]
      cursor += 1

      let length: Int
      if (lengthByte & 0x80) == 0 {
        length = Int(lengthByte)
      } else {
        let count = Int(lengthByte & 0x7F)
        if count == 0 {
          throw SwiftFirmwareCoreError.invalidASN1("indefinite DER length is forbidden")
        }
        if count == 0x7F || count > 4 {
          throw SwiftFirmwareCoreError.invalidASN1("DER length byte count out of bounds: \(count)")
        }
        guard count <= endLimit - cursor else {
          throw SwiftFirmwareCoreError.truncatedInput("truncated multi-byte DER length")
        }
        if strictDERLength && data[base + cursor] == 0 {
          throw SwiftFirmwareCoreError.invalidASN1("non-minimal leading zero in DER length")
        }
        var parsedLength: UInt64 = 0
        for index in 0..<count {
          parsedLength = (parsedLength << 8) | UInt64(data[base + cursor + index])
        }
        cursor += count
        if strictDERLength && parsedLength < 0x80 {
          throw SwiftFirmwareCoreError.invalidASN1("non-minimal long-form DER length")
        }
        guard parsedLength <= UInt64(endLimit - cursor) else {
          throw SwiftFirmwareCoreError.truncatedInput("DER element runs past container")
        }
        length = Int(parsedLength)
      }

      guard length <= endLimit - cursor else {
        throw SwiftFirmwareCoreError.truncatedInput("DER element runs past container")
      }

      let tag = ASN1Tag(
        number: tagNumber,
        isConstructed: isConstructed,
        tagClass: tagClass,
        firstByte: firstByte
      )
      return ASN1Element(
        tag: tag,
        headerStart: offset,
        contentStart: cursor,
        end: cursor + length
      )
    }

    /// Decodes all direct child TLVs of a constructed element within strict bounds.
    public static func decodeChildren(
      in data: Data,
      of element: ASN1Element,
      depth: Int = 0,
      maxDepth: Int = defaultMaxDepth,
      maxChildren: Int = defaultMaxChildren,
      allowHighTagNumbers: Bool = true,
      strictDERLength: Bool = true
    ) throws -> [ASN1Element] {
      guard depth <= maxDepth else {
        throw SwiftFirmwareCoreError.asn1DepthLimitExceeded(depth)
      }
      guard element.tag.isConstructed else {
        throw SwiftFirmwareCoreError.invalidASN1("cannot enumerate children of primitive element")
      }
      var children: [ASN1Element] = []
      var cursor = element.contentStart
      while cursor < element.end {
        guard children.count < maxChildren else {
          throw SwiftFirmwareCoreError.invalidASN1("too many ASN.1 child elements")
        }
        let child = try decodeElement(
          in: data,
          at: cursor,
          limit: element.end,
          allowHighTagNumbers: allowHighTagNumbers,
          strictDERLength: strictDERLength
        )
        if child.end > element.end || child.end <= cursor {
          throw SwiftFirmwareCoreError.invalidASN1("ASN.1 child exceeds parent bounds")
        }
        children.append(child)
        cursor = child.end
      }
      return children
    }

    public static func decodeIntegerBytes(in data: Data, element: ASN1Element) throws -> Data {
      guard
        element.tag.isUniversal(.integer, constructed: false)
          || element.tag.isUniversal(.enumerated, constructed: false)
      else {
        throw SwiftFirmwareCoreError.invalidASN1("expected DER INTEGER")
      }
      let length = element.contentLength
      guard length > 0 else {
        throw SwiftFirmwareCoreError.invalidASN1("empty DER INTEGER")
      }
      if length > 1 {
        let base = data.startIndex
        let first = data[base + element.contentStart]
        let second = data[base + element.contentStart + 1]
        if (first == 0x00 && (second & 0x80) == 0) || (first == 0xFF && (second & 0x80) != 0) {
          throw SwiftFirmwareCoreError.invalidASN1("non-minimal DER INTEGER encoding")
        }
      }
      return element.contentSlice(in: data)
    }

    public static func decodeInt64(in data: Data, element: ASN1Element) throws -> Int64 {
      let bytes = try decodeIntegerBytes(in: data, element: element)
      guard bytes.count <= 8 else {
        throw SwiftFirmwareCoreError.invalidASN1("DER INTEGER exceeds Int64 range")
      }
      let isNegative = (bytes[0] & 0x80) != 0
      var accumulator: UInt64 = isNegative ? UInt64.max : 0
      for byte in bytes {
        accumulator = (accumulator << 8) | UInt64(byte)
      }
      return Int64(bitPattern: accumulator)
    }

    public static func decodeOctetString(in data: Data, element: ASN1Element) throws -> Data {
      guard element.tag.isUniversal(.octetString, constructed: false) else {
        throw SwiftFirmwareCoreError.invalidASN1("expected DER OCTET STRING")
      }
      return element.contentSlice(in: data)
    }

    public static func decodeIA5String(in data: Data, element: ASN1Element) throws -> String {
      guard element.tag.isUniversal(.ia5String, constructed: false) else {
        throw SwiftFirmwareCoreError.invalidASN1("expected DER IA5String")
      }
      let slice = element.contentSlice(in: data)
      guard slice.allSatisfy({ $0 <= 0x7F }),
        let text = String(data: slice, encoding: .ascii)
      else {
        throw SwiftFirmwareCoreError.invalidASN1("invalid ASCII in DER IA5String")
      }
      return text
    }

    public static func decodeUTF8String(in data: Data, element: ASN1Element) throws -> String {
      guard
        element.tag.isUniversal(.utf8String, constructed: false)
          || element.tag.isUniversal(.printableString, constructed: false)
          || element.tag.isUniversal(.ia5String, constructed: false)
      else {
        throw SwiftFirmwareCoreError.invalidASN1("expected DER string")
      }
      let slice = element.contentSlice(in: data)
      guard let text = String(data: slice, encoding: .utf8) else {
        throw SwiftFirmwareCoreError.invalidASN1("invalid UTF-8 in DER string")
      }
      return text
    }

    public static func decodeBoolean(
      in data: Data,
      element: ASN1Element,
      strictDER: Bool = true
    ) throws -> Bool {
      guard element.tag.isUniversal(.boolean, constructed: false),
        element.contentLength == 1
      else {
        throw SwiftFirmwareCoreError.invalidASN1("invalid DER BOOLEAN")
      }
      let raw = data[data.startIndex + element.contentStart]
      if strictDER && raw != 0x00 && raw != 0xFF {
        throw SwiftFirmwareCoreError.invalidASN1("non-canonical DER BOOLEAN byte \(raw)")
      }
      return raw != 0
    }

    public static func decodeNull(in data: Data, element: ASN1Element) throws {
      guard element.tag.isUniversal(.null, constructed: false),
        element.contentLength == 0
      else {
        throw SwiftFirmwareCoreError.invalidASN1("invalid DER NULL")
      }
    }

    public static func decodeBitString(in data: Data, element: ASN1Element) throws -> Data {
      guard element.tag.isUniversal(.bitString, constructed: false),
        element.contentLength >= 1
      else {
        throw SwiftFirmwareCoreError.invalidASN1("invalid DER BIT STRING")
      }
      let base = data.startIndex
      let unusedBits = data[base + element.contentStart]
      guard unusedBits <= 7 else {
        throw SwiftFirmwareCoreError.invalidASN1("invalid DER BIT STRING unused bits")
      }
      if element.contentLength == 1 {
        guard unusedBits == 0 else {
          throw SwiftFirmwareCoreError.invalidASN1("empty DER BIT STRING has non-zero unused bits")
        }
        return Data()
      }
      if unusedBits == 0 {
        return data.subdata(in: (base + element.contentStart + 1)..<(base + element.end))
      }
      var remaining = Array(data[(base + element.contentStart + 1)..<(base + element.end)])
      let bitmask = UInt8((1 << unusedBits) - 1)
      guard (remaining[remaining.count - 1] & bitmask) == 0 else {
        throw SwiftFirmwareCoreError.invalidASN1("non-canonical DER BIT STRING trailing bits")
      }
      var removedBits: UInt8 = 0
      for index in remaining.indices {
        let byte = remaining[index]
        remaining[index] = (byte >> unusedBits) | (removedBits << (8 - unusedBits))
        removedBits = byte & bitmask
      }
      return Data(remaining)
    }

    /// Decodes a DER Object Identifier following X.690 §8.19 (handles arc 2 second component >= 40).
    public static func decodeObjectIdentifier(in data: Data, element: ASN1Element) throws -> String
    {
      guard element.tag.isUniversal(.objectIdentifier, constructed: false),
        element.contentLength > 0
      else {
        throw SwiftFirmwareCoreError.invalidASN1("invalid DER OID")
      }
      let base = data.startIndex
      var arcs: [UInt64] = []
      var current: UInt64 = 0
      var inArc = false
      for index in element.contentStart..<element.end {
        let byte = data[base + index]
        if !inArc && byte == 0x80 {
          throw SwiftFirmwareCoreError.invalidASN1("non-minimal DER OID subidentifier")
        }
        inArc = true
        if current > (UInt64.max >> 7) {
          throw SwiftFirmwareCoreError.invalidASN1("DER OID subidentifier overflow")
        }
        current = (current << 7) | UInt64(byte & 0x7F)
        if (byte & 0x80) == 0 {
          arcs.append(current)
          current = 0
          inArc = false
        }
      }
      guard !inArc, !arcs.isEmpty else {
        throw SwiftFirmwareCoreError.invalidASN1("malformed DER OID")
      }
      let first: UInt64
      let second: UInt64
      if arcs[0] < 40 {
        first = 0
        second = arcs[0]
      } else if arcs[0] < 80 {
        first = 1
        second = arcs[0] - 40
      } else {
        first = 2
        second = arcs[0] - 80
      }
      return ([first, second] + arcs.dropFirst()).map(String.init).joined(separator: ".")
    }

    public static func ia5Bytes(in data: Data, element: ASN1Element) -> Data? {
      guard element.tag.isUniversal(.ia5String, constructed: false) else {
        return nil
      }
      return element.contentSlice(in: data)
    }
  }

  /// Minimal DER encoder matching `omarchy_mesa._der` and `asn1.Encoder`.
  public enum ASN1DEREncoder {
    public static func encodeLength(_ length: Int) -> Data {
      precondition(length >= 0)
      if length < 0x80 {
        return Data([UInt8(length)])
      }
      var bytes: [UInt8] = []
      var remaining = UInt64(length)
      while remaining > 0 {
        bytes.append(UInt8(remaining & 0xFF))
        remaining >>= 8
      }
      bytes.reverse()
      return Data([UInt8(0x80 | bytes.count)] + bytes)
    }

    public static func encode(tag: UInt8, content: Data) -> Data {
      var out = Data()
      out.reserveCapacity(1 + 5 + content.count)
      out.append(tag)
      out.append(encodeLength(content.count))
      out.append(content)
      return out
    }

    public static func encode(tagBytes: Data, content: Data) -> Data {
      var out = Data()
      out.reserveCapacity(tagBytes.count + 5 + content.count)
      out.append(tagBytes)
      out.append(encodeLength(content.count))
      out.append(content)
      return out
    }

    public static func encodeSequence(_ elements: [Data]) -> Data {
      var body = Data()
      for element in elements {
        body.append(element)
      }
      return encode(tag: 0x30, content: body)
    }

    public static func encodeSet(_ elements: [Data]) -> Data {
      var body = Data()
      for element in elements {
        body.append(element)
      }
      return encode(tag: 0x31, content: body)
    }

    public static func encodeIA5String(_ text: String) throws -> Data {
      guard let raw = text.data(using: .ascii) else {
        throw SwiftFirmwareCoreError.invalidASN1("non-ASCII text cannot be encoded as IA5String")
      }
      return encode(tag: 0x16, content: raw)
    }

    public static func encodeUTF8String(_ text: String) -> Data {
      encode(tag: 0x0C, content: Data(text.utf8))
    }

    public static func encodeOctetString(_ data: Data) -> Data {
      encode(tag: 0x04, content: data)
    }

    public static func encodeInteger(_ value: Int64) -> Data {
      var bytes = withUnsafeBytes(of: value.bigEndian) { Array($0) }
      while bytes.count > 1 {
        if bytes[0] == 0x00 && (bytes[1] & 0x80) == 0 {
          bytes.removeFirst()
        } else if bytes[0] == 0xFF && (bytes[1] & 0x80) != 0 {
          bytes.removeFirst()
        } else {
          break
        }
      }
      return encode(tag: 0x02, content: Data(bytes))
    }

    /// Encodes a DER identifier in canonical short (< 31) or base-128 high-tag (>= 31) form.
    public static func encodeTag(
      tagClass: ASN1TagClass,
      isConstructed: Bool,
      number: UInt64
    ) -> Data {
      let prefix = tagClass.rawValue | (isConstructed ? 0x20 : 0x00)
      if number < 31 {
        return Data([prefix | UInt8(number)])
      }
      var septets: [UInt8] = []
      var remaining = number
      while remaining > 0 {
        septets.append(UInt8(remaining & 0x7F))
        remaining >>= 7
      }
      septets.reverse()
      var bytes: [UInt8] = [prefix | 0x1F]
      for idx in septets.indices {
        let isLast = idx == septets.count - 1
        bytes.append(isLast ? septets[idx] : (septets[idx] | 0x80))
      }
      return Data(bytes)
    }

    public static func encode(
      tagClass: ASN1TagClass,
      isConstructed: Bool,
      number: UInt64,
      content: Data
    ) -> Data {
      encode(
        tagBytes: encodeTag(tagClass: tagClass, isConstructed: isConstructed, number: number),
        content: content
      )
    }

    public static func encodeContextConstructed(tagNumber: UInt64, content: Data) -> Data {
      encode(tagClass: .contextSpecific, isConstructed: true, number: tagNumber, content: content)
    }
  }

  // MARK: - Apple IMG4 / IM4P Unwrapper (Uncompressed, complzss LZSS, Streaming Darwin LZFSE)

  public enum IMG4PayloadExtractor {
    public static let defaultMaxOutputBytes = 256 * 1024 * 1024
    private static let complzssMagic = Data("complzss".utf8)
    private static let complzssHeaderSize = 0x180
    private static let lzssRingSize = 4096
    private static let lzssMaxMatch = 18
    private static let lzssThreshold = 2

    public struct ExtractedPayload: Equatable, Sendable {
      public let type: String
      public let description: String
      public let data: Data

      public init(type: String, description: String, data: Data) {
        self.type = type
        self.description = description
        self.data = data
      }
    }

    /// Extracts raw payload bytes from either a standalone IM4P or an IMG4 container.
    /// Enforces `maxOutputBytes` across uncompressed, `complzss` LZSS, and streaming LZFSE paths.
    public static func extract(
      from data: Data,
      maxOutputBytes: Int = defaultMaxOutputBytes
    ) throws -> ExtractedPayload {
      guard maxOutputBytes >= 0 else {
        throw SwiftFirmwareCoreError.outputLimitExceeded(maxOutputBytes)
      }
      let outer = try ASN1DERDecoder.decodeElement(in: data, at: 0)
      guard outer.tag.isUniversal(.sequence, constructed: true), outer.end == data.count else {
        throw SwiftFirmwareCoreError.invalidIMG4("outer envelope is not a complete DER SEQUENCE")
      }
      let outerChildren = try ASN1DERDecoder.decodeChildren(in: data, of: outer, depth: 0)
      guard !outerChildren.isEmpty else {
        throw SwiftFirmwareCoreError.invalidIMG4("empty outer SEQUENCE")
      }
      let magic = try ASN1DERDecoder.decodeIA5String(in: data, element: outerChildren[0])

      let im4pChildren: [ASN1Element]
      if magic == "IMG4" {
        guard outerChildren.count >= 2,
          outerChildren[1].tag.isUniversal(.sequence, constructed: true)
        else {
          throw SwiftFirmwareCoreError.invalidIMG4("IMG4 envelope missing IM4P SEQUENCE")
        }
        im4pChildren = try ASN1DERDecoder.decodeChildren(in: data, of: outerChildren[1], depth: 1)
      } else if magic == "IM4P" {
        im4pChildren = outerChildren
      } else {
        throw SwiftFirmwareCoreError.invalidIMG4("expected IMG4 or IM4P magic, got \(magic)")
      }

      guard im4pChildren.count >= 4 else {
        throw SwiftFirmwareCoreError.invalidIMG4("IM4P SEQUENCE requires at least 4 elements")
      }
      let im4pMagic = try ASN1DERDecoder.decodeIA5String(in: data, element: im4pChildren[0])
      guard im4pMagic == "IM4P" else {
        throw SwiftFirmwareCoreError.invalidIMG4("embedded payload is not IM4P")
      }
      let payloadType = try ASN1DERDecoder.decodeIA5String(in: data, element: im4pChildren[1])
      let description = try ASN1DERDecoder.decodeIA5String(in: data, element: im4pChildren[2])
      let payloadBytes = try ASN1DERDecoder.decodeOctetString(in: data, element: im4pChildren[3])

      if im4pChildren.count >= 5 {
        let compElement = im4pChildren[4]
        guard compElement.tag.isUniversal(.sequence, constructed: true) else {
          throw SwiftFirmwareCoreError.invalidIMG4("IM4P compression descriptor is not a SEQUENCE")
        }
        let compFields = try ASN1DERDecoder.decodeChildren(in: data, of: compElement, depth: 2)
        guard compFields.count >= 2 else {
          throw SwiftFirmwareCoreError.invalidIMG4("IM4P compression descriptor truncated")
        }
        let compressionType = try ASN1DERDecoder.decodeInt64(in: data, element: compFields[0])
        let rawSize = try ASN1DERDecoder.decodeInt64(in: data, element: compFields[1])
        guard rawSize >= 0, rawSize <= Int64(maxOutputBytes) else {
          throw SwiftFirmwareCoreError.outputLimitExceeded(maxOutputBytes)
        }
        let expectedSize = Int(rawSize)
        switch compressionType {
        case 1:
          let decoded = try decompressLZFSE(
            payloadBytes,
            expectedSize: expectedSize,
            maxOutputBytes: maxOutputBytes
          )
          return ExtractedPayload(type: payloadType, description: description, data: decoded)
        case 0:
          if isComplzss(payloadBytes) {
            let decoded = try decompressComplzss(
              payloadBytes,
              expectedSize: expectedSize,
              maxOutputBytes: maxOutputBytes
            )
            return ExtractedPayload(type: payloadType, description: description, data: decoded)
          }
          guard payloadBytes.count <= maxOutputBytes else {
            throw SwiftFirmwareCoreError.outputLimitExceeded(maxOutputBytes)
          }
          guard payloadBytes.count == expectedSize else {
            throw SwiftFirmwareCoreError.invalidIMG4("uncompressed IM4P size mismatch")
          }
          return ExtractedPayload(type: payloadType, description: description, data: payloadBytes)
        default:
          throw SwiftFirmwareCoreError.invalidIMG4(
            "unsupported IM4P compression type \(compressionType)"
          )
        }
      }

      if isComplzss(payloadBytes) {
        let decoded = try decompressComplzss(
          payloadBytes,
          expectedSize: nil,
          maxOutputBytes: maxOutputBytes
        )
        return ExtractedPayload(type: payloadType, description: description, data: decoded)
      }

      if let framedLZFSE = try tryDecodeFramedLZFSE(payloadBytes, maxOutputBytes: maxOutputBytes) {
        return ExtractedPayload(type: payloadType, description: description, data: framedLZFSE)
      }

      guard payloadBytes.count <= maxOutputBytes else {
        throw SwiftFirmwareCoreError.outputLimitExceeded(maxOutputBytes)
      }
      return ExtractedPayload(type: payloadType, description: description, data: payloadBytes)
    }

    public static func isComplzss(_ data: Data) -> Bool {
      data.count >= complzssHeaderSize && data.prefix(8) == complzssMagic
    }

    /// Exact port of Apple XNU `complzss` (0x180 header + Haruhiko Okumura 4096-byte ring LZSS).
    /// Accepts Apple `prelinkVersion` 0 and 1, checks exact compressed extent consumption,
    /// enforces `maxOutputBytes`, and verifies Adler-32.
    public static func decompressComplzss(
      _ rawData: Data,
      expectedSize: Int? = nil,
      maxOutputBytes: Int = defaultMaxOutputBytes
    ) throws -> Data {
      let data = rawData.startIndex == 0 ? rawData : Data(rawData)
      guard data.count >= complzssHeaderSize, data.prefix(8) == complzssMagic else {
        throw SwiftFirmwareCoreError.invalidLZSS("missing complzss header")
      }
      let expectedAdler = readBigEndianUInt32(data, at: 8)
      let uncompressedSize = Int(readBigEndianUInt32(data, at: 12))
      let compressedSize = Int(readBigEndianUInt32(data, at: 16))
      let version = readBigEndianUInt32(data, at: 20)

      guard version == 0 || version == 1 else {
        throw SwiftFirmwareCoreError.invalidLZSS("unsupported complzss version \(version)")
      }
      if let expectedSize, expectedSize != uncompressedSize {
        throw SwiftFirmwareCoreError.invalidLZSS("complzss uncompressed size disagrees with IM4P")
      }
      guard uncompressedSize >= 0, uncompressedSize <= maxOutputBytes else {
        throw SwiftFirmwareCoreError.outputLimitExceeded(maxOutputBytes)
      }
      guard compressedSize >= 0, compressedSize <= data.count - complzssHeaderSize else {
        throw SwiftFirmwareCoreError.invalidLZSS("complzss compressed stream truncated")
      }

      var output = [UInt8]()
      output.reserveCapacity(min(uncompressedSize, 65536))
      var ring = [UInt8](repeating: 0x20, count: lzssRingSize + lzssMaxMatch - 1)
      var ringPos = lzssRingSize - lzssMaxMatch
      var src = complzssHeaderSize
      let srcEnd = complzssHeaderSize + compressedSize
      var flags: UInt32 = 0

      while src < srcEnd && output.count < uncompressedSize {
        flags >>= 1
        if (flags & 0x100) == 0 {
          flags = UInt32(data[src]) | 0xFF00
          src += 1
        }
        if (flags & 1) != 0 {
          guard src < srcEnd else {
            throw SwiftFirmwareCoreError.invalidLZSS("truncated complzss literal")
          }
          let byte = data[src]
          src += 1
          output.append(byte)
          ring[ringPos] = byte
          ringPos = (ringPos + 1) & (lzssRingSize - 1)
        } else {
          guard src + 1 < srcEnd else {
            throw SwiftFirmwareCoreError.invalidLZSS("truncated complzss backreference")
          }
          let low = Int(data[src])
          let high = Int(data[src + 1])
          src += 2
          let matchOffset = low | ((high & 0xF0) << 4)
          let matchLength = (high & 0x0F) + lzssThreshold + 1
          guard output.count + matchLength <= uncompressedSize else {
            throw SwiftFirmwareCoreError.invalidLZSS("complzss expansion exceeds header size")
          }
          for step in 0..<matchLength {
            let byte = ring[(matchOffset + step) & (lzssRingSize - 1)]
            output.append(byte)
            ring[ringPos] = byte
            ringPos = (ringPos + 1) & (lzssRingSize - 1)
          }
        }
      }

      guard src == srcEnd else {
        throw SwiftFirmwareCoreError.invalidLZSS(
          "complzss stream left \(srcEnd - src) unconsumed compressed bytes"
        )
      }
      guard output.count == uncompressedSize else {
        throw SwiftFirmwareCoreError.invalidLZSS(
          "complzss decoded \(output.count) bytes, expected \(uncompressedSize)"
        )
      }
      let result = Data(output)
      let actualAdler = adler32(result)
      guard actualAdler == expectedAdler else {
        throw SwiftFirmwareCoreError.invalidLZSS("complzss Adler-32 checksum mismatch")
      }
      return result
    }

    /// Deterministic Apple `complzss` encoder emitting literal + non-overlapping ring backreferences.
    public static func compressComplzss(_ input: Data, version: UInt32 = 1) -> Data {
      let bytes = Array(input)
      var ring = [UInt8](repeating: 0x20, count: lzssRingSize)
      var ringPos = lzssRingSize - lzssMaxMatch
      var compressed = [UInt8]()
      var cursor = 0

      while cursor < bytes.count {
        let flagIndex = compressed.count
        compressed.append(0)
        var flagByte: UInt8 = 0

        for bit in 0..<8 {
          if cursor >= bytes.count {
            break
          }
          let maxCandidateLen = min(lzssMaxMatch, bytes.count - cursor)
          var bestLen = 0
          var bestPos = 0
          if maxCandidateLen >= lzssThreshold + 1 {
            let searchWindow = min(256, lzssRingSize - 1)
            for distance in 1...searchWindow {
              let pos = (ringPos - distance) & (lzssRingSize - 1)
              // Stop before overlapping ringPos to keep simple greedy search strictly non-overlapping.
              let maxNonOverlap = min(maxCandidateLen, distance)
              var matched = 0
              while matched < maxNonOverlap
                && ring[(pos + matched) & (lzssRingSize - 1)] == bytes[cursor + matched]
              {
                matched += 1
              }
              if matched > bestLen {
                bestLen = matched
                bestPos = pos
                if bestLen == maxCandidateLen {
                  break
                }
              }
            }
          }

          if bestLen >= lzssThreshold + 1 {
            let low = UInt8(bestPos & 0xFF)
            let high = UInt8(((bestPos >> 4) & 0xF0) | ((bestLen - lzssThreshold - 1) & 0x0F))
            compressed.append(low)
            compressed.append(high)
            for step in 0..<bestLen {
              ring[ringPos] = bytes[cursor + step]
              ringPos = (ringPos + 1) & (lzssRingSize - 1)
            }
            cursor += bestLen
          } else {
            flagByte |= UInt8(1 << bit)
            let literal = bytes[cursor]
            compressed.append(literal)
            ring[ringPos] = literal
            ringPos = (ringPos + 1) & (lzssRingSize - 1)
            cursor += 1
          }
        }
        compressed[flagIndex] = flagByte
      }

      var header = Data(count: complzssHeaderSize)
      header.replaceSubrange(0..<8, with: complzssMagic)
      writeBigEndianUInt32(adler32(input), to: &header, at: 8)
      writeBigEndianUInt32(UInt32(bytes.count), to: &header, at: 12)
      writeBigEndianUInt32(UInt32(compressed.count), to: &header, at: 16)
      writeBigEndianUInt32(version, to: &header, at: 20)
      header.append(contentsOf: compressed)
      return header
    }

    public static func adler32(_ data: Data) -> UInt32 {
      var checksum = zlib.adler32(0, nil, 0)
      for region in data.regions {
        region.withUnsafeBytes { raw in
          guard let base = raw.bindMemory(to: Bytef.self).baseAddress else { return }
          var offset = 0
          while offset < raw.count {
            let chunkLen = min(raw.count - offset, Int(uInt.max))
            checksum = zlib.adler32(checksum, base.advanced(by: offset), uInt(chunkLen))
            offset += chunkLen
          }
        }
      }
      return UInt32(truncatingIfNeeded: checksum)
    }

    /// Decodes an LZFSE buffer (`bvx2`/`bvxn`/`bvx-`/`bvx1`..`bvx$`) via streaming Darwin `Compression`.
    /// Validates block headers first and streams in bounded 64 KiB chunks so untrusted inputs
    /// cannot trigger unchecked single-shot allocations.
    public static func decompressLZFSE(
      _ rawData: Data,
      expectedSize: Int,
      maxOutputBytes: Int = defaultMaxOutputBytes
    ) throws -> Data {
      let data = rawData.startIndex == 0 ? rawData : Data(rawData)
      guard expectedSize >= 0, expectedSize <= maxOutputBytes else {
        throw SwiftFirmwareCoreError.outputLimitExceeded(maxOutputBytes)
      }
      if expectedSize == 0 {
        guard data == Data("bvx$".utf8) || data.isEmpty else {
          throw SwiftFirmwareCoreError.invalidLZFSE("non-empty LZFSE stream for zero expected size")
        }
        return Data()
      }
      guard !data.isEmpty else {
        throw SwiftFirmwareCoreError.invalidLZFSE("empty LZFSE buffer")
      }
      let declaredSize = try validateLZFSEStreamHeaders(data, maxOutputBytes: maxOutputBytes)
      guard declaredSize == expectedSize else {
        throw SwiftFirmwareCoreError.invalidLZFSE(
          "LZFSE stream declares \(declaredSize) bytes, expected \(expectedSize)"
        )
      }

      let streamPtr = UnsafeMutablePointer<compression_stream>.allocate(capacity: 1)
      defer { streamPtr.deallocate() }
      memset(streamPtr, 0, MemoryLayout<compression_stream>.size)

      guard
        compression_stream_init(streamPtr, COMPRESSION_STREAM_DECODE, COMPRESSION_LZFSE)
          == COMPRESSION_STATUS_OK
      else {
        throw SwiftFirmwareCoreError.invalidLZFSE("compression_stream_init failed")
      }
      defer { compression_stream_destroy(streamPtr) }

      let chunkSize = 65536
      var chunk = [UInt8](repeating: 0, count: chunkSize)
      var output = Data()
      output.reserveCapacity(min(expectedSize, chunkSize))

      var finalStatus: compression_status = COMPRESSION_STATUS_OK
      var overflow = false
      var remainingInput = 0

      data.withUnsafeBytes { rawIn in
        guard let inBase = rawIn.bindMemory(to: UInt8.self).baseAddress else {
          finalStatus = COMPRESSION_STATUS_ERROR
          return
        }
        streamPtr.pointee.src_ptr = inBase
        streamPtr.pointee.src_size = data.count

        repeat {
          let produced: Int = chunk.withUnsafeMutableBufferPointer { outBuf in
            streamPtr.pointee.dst_ptr = outBuf.baseAddress!
            streamPtr.pointee.dst_size = chunkSize
            finalStatus = compression_stream_process(
              streamPtr,
              Int32(COMPRESSION_STREAM_FINALIZE.rawValue)
            )
            return chunkSize - streamPtr.pointee.dst_size
          }
          if produced > 0 {
            if output.count + produced > expectedSize || output.count + produced > maxOutputBytes {
              overflow = true
              return
            }
            output.append(contentsOf: chunk[0..<produced])
          }
        } while finalStatus == COMPRESSION_STATUS_OK

        remainingInput = streamPtr.pointee.src_size
      }

      if overflow {
        throw SwiftFirmwareCoreError.outputLimitExceeded(expectedSize)
      }
      guard finalStatus == COMPRESSION_STATUS_END, remainingInput == 0 else {
        throw SwiftFirmwareCoreError.invalidLZFSE("LZFSE streaming decode did not reach clean EOF")
      }
      guard output.count == expectedSize else {
        throw SwiftFirmwareCoreError.invalidLZFSE(
          "LZFSE decoded \(output.count) bytes, expected \(expectedSize)"
        )
      }
      return output
    }

    /// Encodes bytes as an LZFSE stream via Darwin `Compression`.
    public static func compressLZFSE(_ data: Data) throws -> Data {
      if data.isEmpty {
        return Data("bvx$".utf8)
      }
      let capacity = max(data.count + 4096, data.count * 2)
      var output = Data(count: capacity)
      let encodedCount: Int = output.withUnsafeMutableBytes { outBuf in
        data.withUnsafeBytes { inBuf in
          guard let outBase = outBuf.bindMemory(to: UInt8.self).baseAddress,
            let inBase = inBuf.bindMemory(to: UInt8.self).baseAddress
          else {
            return 0
          }
          return compression_encode_buffer(
            outBase,
            capacity,
            inBase,
            data.count,
            nil,
            COMPRESSION_LZFSE
          )
        }
      }
      guard encodedCount > 0 else {
        throw SwiftFirmwareCoreError.invalidLZFSE("LZFSE compression failed")
      }
      return output.prefix(encodedCount)
    }

    private static func validateLZFSEStreamHeaders(
      _ data: Data,
      maxOutputBytes: Int
    ) throws -> Int {
      var offset = 0
      var totalRaw = 0

      while offset + 4 <= data.count {
        let magic = data.subdata(in: offset..<(offset + 4))
        if magic == Data("bvx$".utf8) {
          guard offset + 4 == data.count else {
            throw SwiftFirmwareCoreError.invalidLZFSE("trailing bytes after LZFSE bvx$ marker")
          }
          return totalRaw
        }
        guard offset + 8 <= data.count else {
          throw SwiftFirmwareCoreError.invalidLZFSE("truncated LZFSE block header")
        }
        let rawBytes = Int(readLittleEndianUInt32(data, at: offset + 4))
        guard rawBytes <= maxOutputBytes - totalRaw else {
          throw SwiftFirmwareCoreError.outputLimitExceeded(maxOutputBytes)
        }
        totalRaw += rawBytes
        let headerSize: Int
        let payloadSize: Int
        if magic == Data("bvx-".utf8) {
          headerSize = 8
          payloadSize = rawBytes
        } else if magic == Data("bvxn".utf8) {
          guard offset + 12 <= data.count else {
            throw SwiftFirmwareCoreError.invalidLZFSE("truncated bvxn header")
          }
          headerSize = 12
          payloadSize = Int(readLittleEndianUInt32(data, at: offset + 8))
        } else if magic == Data("bvx1".utf8) {
          guard offset + 772 <= data.count else {
            throw SwiftFirmwareCoreError.invalidLZFSE("truncated bvx1 header")
          }
          headerSize = 772
          let litSize = Int(readLittleEndianUInt32(data, at: offset + 20))
          let lmdSize = Int(readLittleEndianUInt32(data, at: offset + 24))
          guard litSize <= data.count - offset - headerSize,
            lmdSize <= data.count - offset - headerSize - litSize
          else {
            throw SwiftFirmwareCoreError.invalidLZFSE("LZFSE bvx1 block payload out of bounds")
          }
          payloadSize = litSize + lmdSize
        } else if magic == Data("bvx2".utf8) {
          guard offset + 32 <= data.count else {
            throw SwiftFirmwareCoreError.invalidLZFSE("truncated bvx2 header")
          }
          let v0 = readLittleEndianUInt64(data, at: offset + 8)
          let v1 = readLittleEndianUInt64(data, at: offset + 16)
          let headerLen = Int(readLittleEndianUInt32(data, at: offset + 24))
          guard headerLen >= 32 else {
            throw SwiftFirmwareCoreError.invalidLZFSE("invalid bvx2 header length")
          }
          headerSize = headerLen
          payloadSize = Int((v0 >> 20) & 0xFFFFF) + Int((v1 >> 40) & 0xFFFFF)
        } else {
          throw SwiftFirmwareCoreError.invalidLZFSE("unsupported LZFSE block magic")
        }
        guard headerSize <= data.count - offset,
          payloadSize <= data.count - offset - headerSize
        else {
          throw SwiftFirmwareCoreError.invalidLZFSE("LZFSE block bounds exceeded")
        }
        offset += headerSize + payloadSize
      }
      throw SwiftFirmwareCoreError.invalidLZFSE("unterminated LZFSE stream")
    }

    private static func tryDecodeFramedLZFSE(
      _ rawData: Data,
      maxOutputBytes: Int
    ) throws -> Data? {
      let data = rawData.startIndex == 0 ? rawData : Data(rawData)
      guard data.count >= 8 else { return nil }
      let head = data.prefix(4)
      let validHeads: [Data] = [
        Data("bvx2".utf8), Data("bvxn".utf8), Data("bvx-".utf8), Data("bvx1".utf8),
      ]
      guard validHeads.contains(head), data.suffix(4) == Data("bvx$".utf8) else {
        return nil
      }
      let totalRaw = try validateLZFSEStreamHeaders(data, maxOutputBytes: maxOutputBytes)
      return try decompressLZFSE(data, expectedSize: totalRaw, maxOutputBytes: maxOutputBytes)
    }
  }

  // MARK: - Firmware File Value (port of asahi_firmware/core.py:FWFile)

  /// A firmware blob whose equality and hashing match `asahi_firmware.core.FWFile`
  /// (content-addressed by lowercase SHA-256 hex digest).
  public struct SwiftFirmwareFile: Equatable, Hashable, Sendable {
    public let name: String
    public let data: Data
    public let sha256: String

    public init(name: String, data: Data) {
      self.name = name
      self.data = data
      self.sha256 = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    public static func == (lhs: SwiftFirmwareFile, rhs: SwiftFirmwareFile) -> Bool {
      lhs.sha256 == rhs.sha256
    }

    public func hash(into hasher: inout Hasher) {
      hasher.combine(sha256)
    }
  }

  // MARK: - Deterministic USTAR / PAX TAR Writer

  public enum SwiftTarEntryType: UInt8, Equatable, Sendable {
    case regularFile = 0x30  // '0'
    case hardlink = 0x31  // '1'
    case symlink = 0x32  // '2'
    case directory = 0x35  // '5'
    case paxHeader = 0x78  // 'x'
  }

  /// Deterministic USTAR/PAX tar writer with normalized uid/gid/mtime/modes and
  /// automatic PAX extended headers for paths/linknames > 100 bytes.
  public struct SwiftTarArchiveWriter: Sendable {
    private var buffer = Data()

    public init() {}

    public mutating func addRegularFile(
      path: String,
      data: Data,
      mode: UInt32 = 0o644
    ) throws {
      let cleanPath = try SwiftArchivePathValidator.validateMemberPath(path)
      try appendEntry(
        path: cleanPath,
        type: .regularFile,
        mode: mode,
        size: data.count,
        linkname: nil,
        payload: data
      )
    }

    public mutating func addHardlink(
      path: String,
      target: String,
      mode: UInt32 = 0o644
    ) throws {
      let cleanPath = try SwiftArchivePathValidator.validateMemberPath(path)
      let cleanTarget = try SwiftArchivePathValidator.validateMemberPath(target)
      try appendEntry(
        path: cleanPath,
        type: .hardlink,
        mode: mode,
        size: 0,
        linkname: cleanTarget,
        payload: Data()
      )
    }

    public mutating func addDirectory(path: String, mode: UInt32 = 0o755) throws {
      let cleanPath = try SwiftArchivePathValidator.validateMemberPath(path)
      try appendEntry(
        path: cleanPath,
        type: .directory,
        mode: mode,
        size: 0,
        linkname: nil,
        payload: Data()
      )
    }

    public mutating func addSymlink(
      path: String,
      target: String,
      mode: UInt32 = 0o777
    ) throws {
      let cleanPath = try SwiftArchivePathValidator.validateMemberPath(path)
      try SwiftArchivePathValidator.validateConfinedSymlink(memberPath: cleanPath, target: target)
      try appendEntry(
        path: cleanPath,
        type: .symlink,
        mode: mode,
        size: 0,
        linkname: target,
        payload: Data()
      )
    }

    public func finalize() -> Data {
      var out = buffer
      out.append(Data(count: 1024))
      return out
    }

    private mutating func appendEntry(
      path: String,
      type: SwiftTarEntryType,
      mode: UInt32,
      size: Int,
      linkname: String?,
      payload: Data
    ) throws {
      let pathBytes = Array(path.utf8)
      let linkBytes = linkname.map { Array($0.utf8) } ?? []
      let needsPAX =
        pathBytes.count > 100
        || linkBytes.count > 100
        || pathBytes.contains(where: { $0 >= 0x80 })
        || linkBytes.contains(where: { $0 >= 0x80 })
        || size > 0o77777777777

      if needsPAX {
        var paxRecords = Data()
        if pathBytes.count > 100 || pathBytes.contains(where: { $0 >= 0x80 }) {
          paxRecords.append(Self.makePAXRecord(key: "path", value: path))
        }
        if let linkname,
          linkBytes.count > 100 || linkBytes.contains(where: { $0 >= 0x80 })
        {
          paxRecords.append(Self.makePAXRecord(key: "linkpath", value: linkname))
        }
        if size > 0o77777777777 {
          paxRecords.append(Self.makePAXRecord(key: "size", value: String(size)))
        }
        let paxHeaderName = Self.truncateASCII(
          "PaxHeaders/" + String(path.prefix(80)),
          maxBytes: 100
        )
        let paxHeader = Self.makeUSTARHeader(
          name: paxHeaderName,
          mode: 0o644,
          size: paxRecords.count,
          type: .paxHeader,
          linkname: nil
        )
        buffer.append(paxHeader)
        buffer.append(paxRecords)
        let pad = (512 - (paxRecords.count % 512)) % 512
        if pad > 0 {
          buffer.append(Data(count: pad))
        }
      }

      let ustarName = Self.truncateASCII(path, maxBytes: 100)
      let ustarLink = linkname.map { Self.truncateASCII($0, maxBytes: 100) }
      let ustarSize = size <= 0o77777777777 ? size : 0
      let header = Self.makeUSTARHeader(
        name: ustarName,
        mode: mode,
        size: ustarSize,
        type: type,
        linkname: ustarLink
      )
      buffer.append(header)
      if !payload.isEmpty {
        buffer.append(payload)
        let pad = (512 - (payload.count % 512)) % 512
        if pad > 0 {
          buffer.append(Data(count: pad))
        }
      }
    }

    private static func makePAXRecord(key: String, value: String) -> Data {
      let body = " \(key)=\(value)\n"
      let bodyLen = body.utf8.count
      var total = bodyLen + 1
      while true {
        let candidate = "\(total)\(body)"
        if candidate.utf8.count == total {
          return Data(candidate.utf8)
        }
        total = candidate.utf8.count
      }
    }

    private static func truncateASCII(_ text: String, maxBytes: Int) -> String {
      let ascii = text.utf8.prefix(maxBytes).map { $0 < 0x80 ? $0 : UInt8(ascii: "_") }
      return String(decoding: ascii, as: UTF8.self)
    }

    private static func makeUSTARHeader(
      name: String,
      mode: UInt32,
      size: Int,
      type: SwiftTarEntryType,
      linkname: String?
    ) -> Data {
      var header = [UInt8](repeating: 0, count: 512)
      writeBytes(Array(name.utf8.prefix(100)), into: &header, offset: 0)
      writeOctal(UInt64(mode & 0o7777), width: 8, into: &header, offset: 100)
      writeOctal(0, width: 8, into: &header, offset: 108)  // uid
      writeOctal(0, width: 8, into: &header, offset: 116)  // gid
      writeOctal(UInt64(size), width: 12, into: &header, offset: 124)
      writeOctal(0, width: 12, into: &header, offset: 136)  // mtime
      for idx in 148..<156 {
        header[idx] = 0x20
      }
      header[156] = type.rawValue
      if let linkname {
        writeBytes(Array(linkname.utf8.prefix(100)), into: &header, offset: 157)
      }
      writeBytes(Array("ustar\0".utf8), into: &header, offset: 257)
      writeBytes(Array("00".utf8), into: &header, offset: 263)
      writeOctal(0, width: 8, into: &header, offset: 329)  // devmajor
      writeOctal(0, width: 8, into: &header, offset: 337)  // devminor

      var checksum: UInt64 = 0
      for byte in header {
        checksum += UInt64(byte)
      }
      let chkText = String(format: "%06llo", checksum)
      let chkBytes = Array(chkText.utf8.prefix(6))
      writeBytes(chkBytes, into: &header, offset: 148)
      header[154] = 0
      header[155] = 0x20
      return Data(header)
    }

    private static func writeBytes(_ bytes: [UInt8], into buffer: inout [UInt8], offset: Int) {
      for (index, byte) in bytes.enumerated() {
        buffer[offset + index] = byte
      }
    }

    private static func writeOctal(
      _ value: UInt64,
      width: Int,
      into buffer: inout [UInt8],
      offset: Int
    ) {
      let digits = width - 1
      let formatted = String(format: "%0*llo", digits, value)
      let bytes = Array(formatted.utf8.suffix(digits))
      writeBytes(bytes, into: &buffer, offset: offset)
      buffer[offset + digits] = 0
    }
  }

  // MARK: - Exact SVR4 newc (070701) CPIO Writer (port of asahi_firmware/cpio.py)

  /// Exact byte-for-byte port of `.28/asahi_firmware/cpio.py`.
  /// Preserves directory creation order, inode numbering, shared `(ino, nlink)`
  /// back-patching across hardlinked files, 4-byte alignment, and `TRAILER!!!`.
  public struct SwiftCPIOWriter: Sendable {
    public static let dirMode: UInt32 = 0o040755
    public static let fileMode: UInt32 = 0o100644

    private var buffer = Data()
    private var dirs = Set<String>()
    private var nextInode: UInt32 = 1
    private var nlink: [UInt32: UInt32] = [:]
    private var nlinkOffsets: [UInt32: [Int]] = [:]
    private var inodeMap: [String: UInt32] = [:]
    private var closed = false

    public init() {}

    public mutating func addRegularFile(name: String, data: Data) throws {
      precondition(!closed)
      guard data.count <= Int(UInt32.max) else {
        throw SwiftFirmwareCoreError.outputLimitExceeded(Int(UInt32.max))
      }
      let cleanName = try SwiftArchivePathValidator.validateMemberPath(name)
      try ensureParentDirectories(for: cleanName)
      try appendHeader(name: cleanName, mode: Self.fileMode, size: UInt32(data.count), target: nil)
      buffer.append(data)
    }

    public mutating func addHardlink(name: String, target: String) throws {
      precondition(!closed)
      let cleanName = try SwiftArchivePathValidator.validateMemberPath(name)
      let cleanTarget = try SwiftArchivePathValidator.validateMemberPath(target)
      guard inodeMap[cleanTarget] != nil else {
        throw SwiftFirmwareCoreError.missingHardlinkTarget(name: cleanName, target: cleanTarget)
      }
      try ensureParentDirectories(for: cleanName)
      try appendHeader(name: cleanName, mode: Self.fileMode, size: 0, target: cleanTarget)
    }

    public mutating func finish() throws -> Data {
      if !closed {
        closed = true
        try appendHeader(name: "TRAILER!!!", mode: Self.fileMode, size: 0, target: nil)
      }
      return buffer
    }

    private mutating func ensureParentDirectories(for path: String) throws {
      let components = path.split(separator: "/").dropLast()
      var current = ""
      for component in components {
        if component.isEmpty {
          continue
        }
        current = current.isEmpty ? String(component) : "\(current)/\(component)"
        if !dirs.contains(current) {
          try appendHeader(name: current, mode: Self.dirMode, size: 0, target: nil)
          dirs.insert(current)
        }
      }
    }

    private mutating func appendHeader(
      name: String,
      mode: UInt32,
      size: UInt32,
      target: String?
    ) throws {
      guard let nameBytes = name.data(using: .ascii) else {
        throw SwiftFirmwareCoreError.invalidArchivePath("non-ASCII CPIO name: \(name)")
      }
      let inode: UInt32
      if let target {
        guard let existingInode = inodeMap[target] else {
          throw SwiftFirmwareCoreError.missingHardlinkTarget(name: name, target: target)
        }
        inode = existingInode
        let updatedNlink = (nlink[inode] ?? 1) + 1
        nlink[inode] = updatedNlink
        let hexNlink = Self.hex8(updatedNlink)
        for patchOffset in nlinkOffsets[inode] ?? [] {
          buffer.replaceSubrange(patchOffset..<(patchOffset + 8), with: hexNlink)
        }
      } else {
        guard nextInode < UInt32.max else {
          throw SwiftFirmwareCoreError.outputLimitExceeded(Int(UInt32.max))
        }
        inode = nextInode
        nextInode += 1
        nlink[inode] = 1
        nlinkOffsets[inode] = []
      }

      inodeMap[name] = inode

      let prePad = (4 - (buffer.count & 3)) & 3
      if prePad > 0 {
        buffer.append(Data(count: prePad))
      }

      buffer.append(contentsOf: "070701".utf8)
      let fieldsStart = buffer.count
      nlinkOffsets[inode, default: []].append(fieldsStart + 8 * 4)

      let fields: [UInt32] = [
        inode,
        mode,
        0,  // uid
        0,  // gid
        nlink[inode] ?? 1,
        0,  // mtime
        size,
        0,  // devmajor
        0,  // devminor
        0,  // rdevmajor
        0,  // rdevminor
        UInt32(nameBytes.count + 1),
        0,  // checksum
      ]
      for field in fields {
        buffer.append(contentsOf: Self.hex8(field))
      }
      buffer.append(nameBytes)
      buffer.append(0)

      let postPad = (4 - (buffer.count & 3)) & 3
      if postPad > 0 {
        buffer.append(Data(count: postPad))
      }
    }

    private static func hex8(_ value: UInt32) -> [UInt8] {
      Array(String(format: "%08x", value).utf8)
    }
  }

  // MARK: - Deterministic GZIP Codec (zlib, lifetime-safe gz_header + chunked >4 GiB avail_in)

  public enum SwiftDeterministicGzip {
    public static let defaultMaxDecompressedBytes = 256 * 1024 * 1024
    private static let maxZlibInputChunk = 1 << 30  // 1 GiB (< UInt32.max)

    /// Deterministic RFC 1952 gzip compression (mtime=0, OS=Unix, no filename/comment).
    /// Keeps `gz_header` alive across `deflate()` via explicit `withUnsafeMutablePointer`.
    public static func compress(_ data: Data, level: Int32 = Z_DEFAULT_COMPRESSION) throws -> Data {
      var stream = z_stream()
      let initStatus = deflateInit2_(
        &stream,
        level,
        Z_DEFLATED,
        15 + 16,  // gzip wrapper
        8,
        Z_DEFAULT_STRATEGY,
        ZLIB_VERSION,
        Int32(MemoryLayout<z_stream>.size)
      )
      guard initStatus == Z_OK else {
        throw SwiftFirmwareCoreError.gzipFailed("deflateInit2 failed (\(initStatus))")
      }
      defer { deflateEnd(&stream) }

      var header = gz_header()
      header.time = 0
      header.os = 3  // Unix

      let chunkSize = 65536
      var output = Data()
      var chunk = [UInt8](repeating: 0, count: chunkSize)

      let finalStatus: Int32 = try withUnsafeMutablePointer(to: &header) { headerPtr in
        let headerStatus = deflateSetHeader(&stream, headerPtr)
        guard headerStatus == Z_OK else {
          throw SwiftFirmwareCoreError.gzipFailed("deflateSetHeader failed (\(headerStatus))")
        }

        return data.withUnsafeBytes { rawInput in
          let inputBase = rawInput.bindMemory(to: Bytef.self).baseAddress
          var consumed = 0
          let totalInput = data.count

          while consumed < totalInput {
            let take = min(maxZlibInputChunk, totalInput - consumed)
            let isLastSlice = (consumed + take) == totalInput
            let flushMode: Int32 = isLastSlice ? Z_FINISH : Z_NO_FLUSH
            stream.next_in = UnsafeMutablePointer<Bytef>(
              mutating: inputBase?.advanced(by: consumed))
            stream.avail_in = uInt(take)

            var ret: Int32 = Z_OK
            repeat {
              let produced: Int = chunk.withUnsafeMutableBufferPointer { outBuf in
                stream.next_out = outBuf.baseAddress
                stream.avail_out = uInt(chunkSize)
                ret = deflate(&stream, flushMode)
                return chunkSize - Int(stream.avail_out)
              }
              if produced > 0 {
                output.append(contentsOf: chunk[0..<produced])
              }
            } while ret == Z_OK && (isLastSlice || stream.avail_in > 0 || stream.avail_out == 0)

            consumed += take
            if isLastSlice {
              return ret
            }
            if ret != Z_OK {
              return ret
            }
          }

          // Empty input path: flush gzip header + empty stream + trailer.
          stream.next_in = nil
          stream.avail_in = 0
          var ret: Int32 = Z_OK
          repeat {
            let produced: Int = chunk.withUnsafeMutableBufferPointer { outBuf in
              stream.next_out = outBuf.baseAddress
              stream.avail_out = uInt(chunkSize)
              ret = deflate(&stream, Z_FINISH)
              return chunkSize - Int(stream.avail_out)
            }
            if produced > 0 {
              output.append(contentsOf: chunk[0..<produced])
            }
          } while ret == Z_OK
          return ret
        }
      }

      guard finalStatus == Z_STREAM_END else {
        throw SwiftFirmwareCoreError.gzipFailed(
          "deflate did not reach Z_STREAM_END (\(finalStatus))")
      }
      return output
    }

    public static func decompress(
      _ data: Data,
      maxOutputBytes: Int = defaultMaxDecompressedBytes
    ) throws -> Data {
      guard !data.isEmpty else {
        throw SwiftFirmwareCoreError.gzipFailed("empty gzip input")
      }
      var stream = z_stream()
      let initStatus = inflateInit2_(
        &stream,
        15 + 16,
        ZLIB_VERSION,
        Int32(MemoryLayout<z_stream>.size)
      )
      guard initStatus == Z_OK else {
        throw SwiftFirmwareCoreError.gzipFailed("inflateInit2 failed (\(initStatus))")
      }
      defer { inflateEnd(&stream) }

      let chunkSize = 65536
      var output = Data()
      var chunk = [UInt8](repeating: 0, count: chunkSize)

      var overflow = false
      let status: Int32 = data.withUnsafeBytes { rawInput in
        let inputBase = rawInput.bindMemory(to: Bytef.self).baseAddress
        var consumed = 0
        var ret: Int32 = Z_OK
        while consumed < data.count {
          let take = min(maxZlibInputChunk, data.count - consumed)
          stream.next_in = UnsafeMutablePointer<Bytef>(mutating: inputBase?.advanced(by: consumed))
          stream.avail_in = uInt(take)
          repeat {
            let produced: Int = chunk.withUnsafeMutableBufferPointer { outBuf in
              stream.next_out = outBuf.baseAddress
              stream.avail_out = uInt(chunkSize)
              ret = inflate(&stream, Z_NO_FLUSH)
              return chunkSize - Int(stream.avail_out)
            }
            if produced > 0 {
              if output.count + produced > maxOutputBytes {
                overflow = true
                return Z_BUF_ERROR
              }
              output.append(contentsOf: chunk[0..<produced])
            }
          } while ret == Z_OK && (stream.avail_in > 0 || stream.avail_out == 0)
          consumed += take
          if ret != Z_OK {
            break
          }
        }
        return ret
      }

      if overflow {
        throw SwiftFirmwareCoreError.outputLimitExceeded(maxOutputBytes)
      }
      guard status == Z_STREAM_END else {
        throw SwiftFirmwareCoreError.gzipFailed("inflate failed (\(status))")
      }
      return output
    }
  }

  // MARK: - Archive Path Safety Validator

  public enum SwiftArchivePathValidator {
    public static let maxPathBytes = 1024
    public static let maxComponentBytes = 255

    public static func validateMemberPath(_ raw: String) throws -> String {
      guard !raw.isEmpty,
        raw.utf8.count <= maxPathBytes,
        !raw.contains("\0"),
        !raw.contains("\\"),
        !raw.hasPrefix("/")
      else {
        throw SwiftFirmwareCoreError.invalidArchivePath(raw)
      }
      let parts = raw.split(separator: "/", omittingEmptySubsequences: false)
      guard !parts.isEmpty else {
        throw SwiftFirmwareCoreError.invalidArchivePath(raw)
      }
      for part in parts {
        if part.isEmpty || part == "." || part == ".." || part.utf8.count > maxComponentBytes {
          throw SwiftFirmwareCoreError.invalidArchivePath(raw)
        }
      }
      return raw
    }

    /// Returns `true` if `name` refers to a device-private Mesa root key (`MSRk-*`).
    public static func isForbiddenRootKeyBasename(_ name: String) -> Bool {
      let lower = name.lowercased()
      return lower == "msrk" || lower.hasPrefix("msrk-")
    }

    /// Rejects any archive path or symlink target referencing a forbidden `MSRk-*` root key.
    public static func rejectForbiddenRootKeyPath(_ path: String) throws {
      for component in path.split(separator: "/") {
        if isForbiddenRootKeyBasename(String(component)) {
          throw SwiftFirmwareCoreError.invalidArchivePath(
            "forbidden device-private root key path: \(path)"
          )
        }
      }
    }

    /// Strict validator for `vendorfw` manifest paths: rejects ASCII whitespace, control
    /// characters, and forbidden device-private `MSRk-*` names.
    public static func validateVendorFirmwarePath(_ raw: String) throws -> String {
      let clean = try validateMemberPath(raw)
      try rejectForbiddenRootKeyPath(clean)
      for byte in clean.utf8 {
        if byte <= 0x20 || byte >= 0x7F {
          throw SwiftFirmwareCoreError.invalidArchivePath(
            "vendorfw path contains whitespace or non-printable ASCII: \(raw)"
          )
        }
      }
      return clean
    }

    public static func validateConfinedSymlink(memberPath: String, target: String) throws {
      guard !target.isEmpty,
        target.utf8.count <= maxPathBytes,
        !target.contains("\0"),
        !target.contains("\\"),
        !target.hasPrefix("/")
      else {
        throw SwiftFirmwareCoreError.invalidSymlinkTarget(name: memberPath, target: target)
      }
      var stack = memberPath.split(separator: "/").dropLast().map(String.init)
      for component in target.split(separator: "/", omittingEmptySubsequences: false) {
        if component.isEmpty || component == "." {
          continue
        }
        if component == ".." {
          if stack.isEmpty {
            throw SwiftFirmwareCoreError.invalidSymlinkTarget(name: memberPath, target: target)
          }
          stack.removeLast()
        } else {
          stack.append(String(component))
        }
      }
      guard !stack.isEmpty else {
        throw SwiftFirmwareCoreError.invalidSymlinkTarget(name: memberPath, target: target)
      }
    }
  }

  // MARK: - 5-Artifact Firmware Archive Builder (port of asahi_firmware/core.py:FWPackage)

  public enum SwiftFallbackArchiveEntryKind: Equatable, Sendable {
    case directory(mode: UInt32)
    case regularFile(Data, mode: UInt32)
    case symlink(target: String)
  }

  public struct SwiftFallbackArchiveEntry: Equatable, Sendable {
    public let path: String
    public let kind: SwiftFallbackArchiveEntryKind

    public init(directoryPath: String, mode: UInt32 = 0o755) {
      self.path = directoryPath
      self.kind = .directory(mode: mode)
    }

    public init(path: String, data: Data, mode: UInt32 = 0o644) {
      self.path = path
      self.kind = .regularFile(data, mode: mode)
    }

    public init(path: String, symlinkTarget: String) {
      self.path = path
      self.kind = .symlink(target: symlinkTarget)
    }
  }

  public struct SwiftVendorFirmwareArtifacts: Equatable, Sendable {
    public let firmwareTar: Data
    public let firmwareCpio: Data
    public let manifestText: Data
    public let manifestLines: [String]
    public let ubootFiles: [String: Data]
  }

  public struct SwiftFirmwareArtifactSummary: Equatable, Sendable {
    public let relativePath: String
    public let sizeBytes: Int
    public let sha256: String

    public init(relativePath: String, sizeBytes: Int, sha256: String) {
      self.relativePath = relativePath
      self.sizeBytes = sizeBytes
      self.sha256 = sha256
    }
  }

  public struct SwiftFirmwareOutputArtifacts: Equatable, Sendable {
    public let outputDirectory: URL
    public let firmwareTar: SwiftFirmwareArtifactSummary
    public let firmwareCpio: SwiftFirmwareArtifactSummary
    public let manifestTxt: SwiftFirmwareArtifactSummary
    public let asmediaBinary: SwiftFirmwareArtifactSummary?
    public let allFirmwareTarGz: SwiftFirmwareArtifactSummary
    public let manifestLines: [String]
  }

  /// Deterministic emitter for the exact 5-artifact firmware output contract:
  /// 1. `vendorfw/firmware.tar` (USTAR/PAX with `LNKTYPE` hardlinks)
  /// 2. `vendorfw/firmware.cpio` (newc `070701` with patched `(ino, nlink)` + `vendorfw/.vendorfw.manifest` + `TRAILER!!!`)
  /// 3. `vendorfw/manifest.txt` (`FILE`/`LINK` lines)
  /// 4. Optional `vendorfw/u-boot/asmedia/asm2214a-apple.bin`
  /// 5. `asahi/all_firmware.tar.gz` (deterministic gzipped fallback tar preserving dirs & modes)
  public struct SwiftFirmwareArchiveBuilder: Sendable {
    public static let ubootFiles: Set<String> = ["asmedia/asm2214a-apple.bin"]
    public static let defaultMaxFallbackBytes = 512 * 1024 * 1024
    public static let defaultMaxFallbackEntries = 100_000

    private var tarWriter = SwiftTarArchiveWriter()
    private var cpioWriter = SwiftCPIOWriter()
    private var seenNames = Set<String>()
    private var hashesToCanonicalName: [String: String] = [:]
    private var manifest: [String] = []
    private var extractedUBoot: [String: Data] = [:]

    public init() {}

    public var manifestLines: [String] {
      manifest
    }

    public mutating func addFile(name: String, file: SwiftFirmwareFile) throws {
      let cleanName = try SwiftArchivePathValidator.validateVendorFirmwarePath(name)
      guard !seenNames.contains(cleanName) else {
        throw SwiftFirmwareCoreError.duplicateArchiveEntry(cleanName)
      }
      seenNames.insert(cleanName)

      if let canonicalTarget = hashesToCanonicalName[file.sha256] {
        manifest.append("LINK \(cleanName) \(canonicalTarget)")
        try tarWriter.addHardlink(path: cleanName, target: canonicalTarget)
        try cpioWriter.addHardlink(
          name: "vendorfw/\(cleanName)",
          target: "vendorfw/\(canonicalTarget)"
        )
      } else {
        hashesToCanonicalName[file.sha256] = cleanName
        manifest.append("FILE \(cleanName) SHA256 \(file.sha256)")
        try tarWriter.addRegularFile(path: cleanName, data: file.data)
        try cpioWriter.addRegularFile(name: "vendorfw/\(cleanName)", data: file.data)
      }

      if Self.ubootFiles.contains(cleanName) {
        extractedUBoot[cleanName] = file.data
      }
    }

    public mutating func addFiles(_ entries: [(String, SwiftFirmwareFile)]) throws {
      for (name, file) in entries {
        try addFile(name: name, file: file)
      }
    }

    public mutating func addFilesSorted(_ entries: [(String, SwiftFirmwareFile)]) throws {
      for (name, file) in entries.sorted(by: { $0.0 < $1.0 }) {
        try addFile(name: name, file: file)
      }
    }

    public func buildVendorArtifacts() throws -> SwiftVendorFirmwareArtifacts {
      guard !manifest.isEmpty else {
        throw SwiftFirmwareCoreError.emptyArchive("vendorfw manifest is empty")
      }
      let manifestString = manifest.joined(separator: "\n") + "\n"
      guard let manifestData = manifestString.data(using: .ascii) else {
        throw SwiftFirmwareCoreError.invalidArchivePath("manifest contains non-ASCII characters")
      }

      var finalCPIO = cpioWriter
      try finalCPIO.addRegularFile(name: "vendorfw/.vendorfw.manifest", data: manifestData)
      let cpioBytes = try finalCPIO.finish()
      let tarBytes = tarWriter.finalize()

      return SwiftVendorFirmwareArtifacts(
        firmwareTar: tarBytes,
        firmwareCpio: cpioBytes,
        manifestText: manifestData,
        manifestLines: manifest,
        ubootFiles: extractedUBoot
      )
    }

    public static func buildFallbackArchive(
      entries: [SwiftFallbackArchiveEntry],
      maxTotalBytes: Int = defaultMaxFallbackBytes,
      maxEntries: Int = defaultMaxFallbackEntries
    ) throws -> Data {
      guard !entries.isEmpty else {
        throw SwiftFirmwareCoreError.emptyArchive("all_firmware.tar.gz has no entries")
      }
      guard entries.count <= maxEntries else {
        throw SwiftFirmwareCoreError.outputLimitExceeded(maxEntries)
      }
      var seen = Set<String>()
      var emittedDirs = Set<String>()
      var writer = SwiftTarArchiveWriter()
      var regularCount = 0
      var totalBytes = 0

      // Sort deterministically; emit directory entries before children.
      let sortedEntries = entries.sorted { lhs, rhs in
        if lhs.path != rhs.path {
          return lhs.path < rhs.path
        }
        let lhsDir = if case .directory = lhs.kind { true } else { false }
        let rhsDir = if case .directory = rhs.kind { true } else { false }
        return lhsDir && !rhsDir
      }

      for entry in sortedEntries {
        let cleanPath = try SwiftArchivePathValidator.validateMemberPath(entry.path)
        try SwiftArchivePathValidator.rejectForbiddenRootKeyPath(cleanPath)
        guard !seen.contains(cleanPath) else {
          throw SwiftFirmwareCoreError.duplicateArchiveEntry(cleanPath)
        }
        seen.insert(cleanPath)

        // Ensure parent directory entries exist in deterministic order.
        let components = cleanPath.split(separator: "/").dropLast()
        var prefix = ""
        for comp in components {
          prefix = prefix.isEmpty ? String(comp) : "\(prefix)/\(comp)"
          if !emittedDirs.contains(prefix) && !seen.contains(prefix) {
            emittedDirs.insert(prefix)
            try writer.addDirectory(path: prefix, mode: 0o755)
          }
        }

        switch entry.kind {
        case .directory(let mode):
          if !emittedDirs.contains(cleanPath) {
            emittedDirs.insert(cleanPath)
            try writer.addDirectory(path: cleanPath, mode: mode & 0o777)
          }
        case .regularFile(let data, let mode):
          guard data.count <= maxTotalBytes - totalBytes else {
            throw SwiftFirmwareCoreError.outputLimitExceeded(maxTotalBytes)
          }
          totalBytes += data.count
          try writer.addRegularFile(path: cleanPath, data: data, mode: mode & 0o777)
          regularCount += 1
        case .symlink(let target):
          try SwiftArchivePathValidator.rejectForbiddenRootKeyPath(target)
          try writer.addSymlink(path: cleanPath, target: target)
        }
      }
      guard regularCount > 0 else {
        throw SwiftFirmwareCoreError.emptyArchive("all_firmware.tar.gz contains no regular files")
      }
      return try SwiftDeterministicGzip.compress(writer.finalize())
    }

    /// Atomically publishes the exact 5-artifact contract into `outputDirectory` (`0700`),
    /// using component-by-component FD-confined `mkdirat`/`openat` + `O_NOFOLLOW` + checked `fsync`,
    /// followed by ONE single atomic `renameat` replacing either an absent slot or an empty directory.
    ///
    /// Fails closed if any non-system ancestor or `outputDirectory` itself is a symlink, or if
    /// `outputDirectory` already contains entries. Cleans up its private staging tree on any error.
    public func writeOutputContract(
      to outputDirectory: URL,
      fallbackEntries: [SwiftFallbackArchiveEntry]
    ) throws -> SwiftFirmwareOutputArtifacts {
      try writeOutputContract(
        to: outputDirectory, fallbackEntries: fallbackEntries, beforePublish: nil)
    }

    internal func writeOutputContract(
      to outputDirectory: URL,
      fallbackEntries: [SwiftFallbackArchiveEntry],
      beforePublish: ((_ stagingFD: Int32) throws -> Void)?
    ) throws -> SwiftFirmwareOutputArtifacts {
      let vendorArtifacts = try buildVendorArtifacts()
      let fallbackTarGz = try Self.buildFallbackArchive(entries: fallbackEntries)

      let (parentFD, targetName) = try SwiftBoundedFileReader.openParentAndLeaf(
        for: outputDirectory,
        createMissingParents: true
      )
      defer { close(parentFD) }

      // Determine whether outputDirectory already exists without following symlinks.
      var existingStat = stat()
      let targetExists = fstatat(parentFD, targetName, &existingStat, AT_SYMLINK_NOFOLLOW) == 0
      if targetExists {
        guard (existingStat.st_mode & S_IFMT) == S_IFDIR else {
          throw SwiftFirmwareCoreError.ioFailed(
            "output directory slot is not a real directory: \(outputDirectory.path)"
          )
        }
        // Fail closed on non-empty outputDirectory to prevent stale/mixed artifacts!
        let isEmpty: Bool = try {
          let existingFD = openat(
            parentFD, targetName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
          guard existingFD >= 0 else {
            throw SwiftFirmwareCoreError.ioFailed(
              "cannot open existing output directory \(outputDirectory.path) (errno \(errno))"
            )
          }
          defer { close(existingFD) }
          return try Self.directoryIsEmpty(dirFD: existingFD)
        }()
        guard isEmpty else {
          throw SwiftFirmwareCoreError.ioFailed(
            "output directory is not empty (refusing to mix with stale artifacts): \(outputDirectory.path)"
          )
        }
      } else if errno != ENOENT {
        throw SwiftFirmwareCoreError.ioFailed(
          "cannot stat output slot \(outputDirectory.path) (errno \(errno))"
        )
      }

      // Stage all artifacts inside a private 0700 sibling directory first.
      let stagingName = ".\(targetName).staging-\(UUID().uuidString)"
      guard mkdirat(parentFD, stagingName, 0o700) == 0 else {
        throw SwiftFirmwareCoreError.ioFailed(
          "failed to create staging directory \(stagingName) (errno \(errno))"
        )
      }
      var stagingCommitted = false
      defer {
        if !stagingCommitted {
          Self.removeTreeAt(parentFD: parentFD, name: stagingName)
        }
      }

      let stagingFD = openat(
        parentFD, stagingName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard stagingFD >= 0 else {
        throw SwiftFirmwareCoreError.ioFailed("failed to open staging directory (errno \(errno))")
      }
      defer { close(stagingFD) }
      guard fchmod(stagingFD, 0o700) == 0 else {
        throw SwiftFirmwareCoreError.ioFailed("failed to chmod 0700 staging directory")
      }

      let vendorFD = try Self.createAndOpenSubdir(parentFD: stagingFD, name: "vendorfw")
      defer { close(vendorFD) }
      let asahiFD = try Self.createAndOpenSubdir(parentFD: stagingFD, name: "asahi")
      defer { close(asahiFD) }

      let tarSummary = try Self.writePrivateFileAt(
        vendorArtifacts.firmwareTar,
        dirFD: vendorFD,
        name: "firmware.tar",
        relativePath: "vendorfw/firmware.tar"
      )
      let cpioSummary = try Self.writePrivateFileAt(
        vendorArtifacts.firmwareCpio,
        dirFD: vendorFD,
        name: "firmware.cpio",
        relativePath: "vendorfw/firmware.cpio"
      )
      let manifestSummary = try Self.writePrivateFileAt(
        vendorArtifacts.manifestText,
        dirFD: vendorFD,
        name: "manifest.txt",
        relativePath: "vendorfw/manifest.txt"
      )
      let fallbackSummary = try Self.writePrivateFileAt(
        fallbackTarGz,
        dirFD: asahiFD,
        name: "all_firmware.tar.gz",
        relativePath: "asahi/all_firmware.tar.gz"
      )

      var asmediaSummary: SwiftFirmwareArtifactSummary?
      if let asmediaBytes = vendorArtifacts.ubootFiles["asmedia/asm2214a-apple.bin"] {
        let ubootFD = try Self.createAndOpenSubdir(parentFD: vendorFD, name: "u-boot")
        defer { close(ubootFD) }
        let asmediaFD = try Self.createAndOpenSubdir(parentFD: ubootFD, name: "asmedia")
        defer { close(asmediaFD) }
        asmediaSummary = try Self.writePrivateFileAt(
          asmediaBytes,
          dirFD: asmediaFD,
          name: "asm2214a-apple.bin",
          relativePath: "vendorfw/u-boot/asmedia/asm2214a-apple.bin"
        )
        try Self.checkedFsync(asmediaFD, label: "vendorfw/u-boot/asmedia")
        try Self.checkedFsync(ubootFD, label: "vendorfw/u-boot")
      }
      try Self.checkedFsync(vendorFD, label: "vendorfw")
      try Self.checkedFsync(asahiFD, label: "asahi")
      try Self.checkedFsync(stagingFD, label: stagingName)

      if let beforePublish {
        try beforePublish(stagingFD)
      }

      // Single atomic renameat works identically for both absent target and existing empty directory
      // (POSIX/APFS atomically replaces an empty target dir and rejects non-empty targets with ENOTEMPTY).
      guard renameat(parentFD, stagingName, parentFD, targetName) == 0 else {
        throw SwiftFirmwareCoreError.ioFailed(
          "failed to atomically publish output directory \(targetName) (errno \(errno))"
        )
      }
      stagingCommitted = true
      try Self.checkedFsync(parentFD, label: "output parent")

      return SwiftFirmwareOutputArtifacts(
        outputDirectory: outputDirectory,
        firmwareTar: tarSummary,
        firmwareCpio: cpioSummary,
        manifestTxt: manifestSummary,
        asmediaBinary: asmediaSummary,
        allFirmwareTarGz: fallbackSummary,
        manifestLines: vendorArtifacts.manifestLines
      )
    }

    private static func checkedFsync(_ fd: Int32, label: String) throws {
      guard fsync(fd) == 0 else {
        throw SwiftFirmwareCoreError.ioFailed("fsync failed for \(label) (errno \(errno))")
      }
    }

    private static func createAndOpenSubdir(parentFD: Int32, name: String) throws -> Int32 {
      guard mkdirat(parentFD, name, 0o700) == 0 else {
        throw SwiftFirmwareCoreError.ioFailed("mkdirat \(name) failed (errno \(errno))")
      }
      let fd = openat(parentFD, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw SwiftFirmwareCoreError.ioFailed("openat \(name) failed (errno \(errno))")
      }
      guard fchmod(fd, 0o700) == 0 else {
        close(fd)
        throw SwiftFirmwareCoreError.ioFailed("fchmod 0700 \(name) failed")
      }
      return fd
    }

    private static func writePrivateFileAt(
      _ data: Data,
      dirFD: Int32,
      name: String,
      relativePath: String
    ) throws -> SwiftFirmwareArtifactSummary {
      let fd = openat(dirFD, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
      guard fd >= 0 else {
        throw SwiftFirmwareCoreError.ioFailed("openat \(relativePath) failed (errno \(errno))")
      }
      defer { close(fd) }

      try data.withUnsafeBytes { rawBuffer in
        guard let base = rawBuffer.baseAddress else { return }
        var written = 0
        while written < rawBuffer.count {
          let step = Darwin.write(fd, base.advanced(by: written), rawBuffer.count - written)
          if step < 0 {
            if errno == EINTR { continue }
            throw SwiftFirmwareCoreError.ioFailed(
              "write failed for \(relativePath) (errno \(errno))"
            )
          }
          written += step
        }
      }
      guard fsync(fd) == 0 else {
        throw SwiftFirmwareCoreError.ioFailed("fsync failed for \(relativePath) (errno \(errno))")
      }
      let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
      return SwiftFirmwareArtifactSummary(
        relativePath: relativePath,
        sizeBytes: data.count,
        sha256: digest
      )
    }

    private static func directoryIsEmpty(dirFD: Int32) throws -> Bool {
      let dupFD = dup(dirFD)
      guard dupFD >= 0, let dir = fdopendir(dupFD) else {
        if dupFD >= 0 { close(dupFD) }
        throw SwiftFirmwareCoreError.ioFailed("fdopendir failed (errno \(errno))")
      }
      defer { closedir(dir) }
      while true {
        errno = 0
        guard let entry = readdir(dir) else {
          if errno != 0 {
            throw SwiftFirmwareCoreError.ioFailed("readdir failed (errno \(errno))")
          }
          return true
        }
        let name = SwiftBoundedFileReader.decodeDirentName(entry.pointee)
        if name != "." && name != ".." {
          return false
        }
      }
    }

    private static func removeTreeAt(parentFD: Int32, name: String) {
      var st = stat()
      guard fstatat(parentFD, name, &st, AT_SYMLINK_NOFOLLOW) == 0 else { return }
      if (st.st_mode & S_IFMT) != S_IFDIR {
        _ = unlinkat(parentFD, name, 0)
        return
      }
      let subFD = openat(parentFD, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      if subFD >= 0 {
        let dupFD = dup(subFD)
        if dupFD >= 0, let dir = fdopendir(dupFD) {
          defer { closedir(dir) }
          while let entry = readdir(dir) {
            let childName = SwiftBoundedFileReader.decodeDirentName(entry.pointee)
            if childName != "." && childName != ".." {
              removeTreeAt(parentFD: subFD, name: childName)
            }
          }
        } else if dupFD >= 0 {
          close(dupFD)
        }
        close(subFD)
      }
      _ = unlinkat(parentFD, name, AT_REMOVEDIR)
    }
  }

  // MARK: - Internal Endian & FD-Confined File Reading Helpers

  @inline(__always)
  func readBigEndianUInt32(_ data: Data, at offset: Int) -> UInt32 {
    let base = data.startIndex + offset
    return (UInt32(data[base]) << 24)
      | (UInt32(data[base + 1]) << 16)
      | (UInt32(data[base + 2]) << 8)
      | UInt32(data[base + 3])
  }

  @inline(__always)
  func writeBigEndianUInt32(_ value: UInt32, to data: inout Data, at offset: Int) {
    let base = data.startIndex + offset
    data[base] = UInt8((value >> 24) & 0xFF)
    data[base + 1] = UInt8((value >> 16) & 0xFF)
    data[base + 2] = UInt8((value >> 8) & 0xFF)
    data[base + 3] = UInt8(value & 0xFF)
  }

  @inline(__always)
  func readBigEndianUInt16(_ data: Data, at offset: Int) -> UInt16 {
    let base = data.startIndex + offset
    return (UInt16(data[base]) << 8) | UInt16(data[base + 1])
  }

  @inline(__always)
  func readLittleEndianUInt16(_ data: Data, at offset: Int) -> UInt16 {
    let base = data.startIndex + offset
    return UInt16(data[base]) | (UInt16(data[base + 1]) << 8)
  }

  @inline(__always)
  func readLittleEndianUInt32(_ data: Data, at offset: Int) -> UInt32 {
    let base = data.startIndex + offset
    return UInt32(data[base])
      | (UInt32(data[base + 1]) << 8)
      | (UInt32(data[base + 2]) << 16)
      | (UInt32(data[base + 3]) << 24)
  }

  @inline(__always)
  func readLittleEndianInt32(_ data: Data, at offset: Int) -> Int32 {
    Int32(bitPattern: readLittleEndianUInt32(data, at: offset))
  }

  @inline(__always)
  func readLittleEndianUInt64(_ data: Data, at offset: Int) -> UInt64 {
    let base = data.startIndex + offset
    var result: UInt64 = 0
    for idx in 0..<8 {
      result |= UInt64(data[base + idx]) << (idx * 8)
    }
    return result
  }

  @inline(__always)
  func appendLittleEndianUInt16(_ value: UInt16, to data: inout Data) {
    data.append(UInt8(value & 0xFF))
    data.append(UInt8((value >> 8) & 0xFF))
  }

  @inline(__always)
  func appendLittleEndianUInt32(_ value: UInt32, to data: inout Data) {
    data.append(UInt8(value & 0xFF))
    data.append(UInt8((value >> 8) & 0xFF))
    data.append(UInt8((value >> 16) & 0xFF))
    data.append(UInt8((value >> 24) & 0xFF))
  }

  @inline(__always)
  func appendLittleEndianUInt64(_ value: UInt64, to data: inout Data) {
    for shift in stride(from: 0, to: 64, by: 8) {
      data.append(UInt8((value >> shift) & 0xFF))
    }
  }

  @inline(__always)
  func appendBigEndianUInt16(_ value: UInt16, to data: inout Data) {
    data.append(UInt8((value >> 8) & 0xFF))
    data.append(UInt8(value & 0xFF))
  }

  @inline(__always)
  func appendBigEndianUInt32(_ value: UInt32, to data: inout Data) {
    data.append(UInt8((value >> 24) & 0xFF))
    data.append(UInt8((value >> 16) & 0xFF))
    data.append(UInt8((value >> 8) & 0xFF))
    data.append(UInt8(value & 0xFF))
  }

  /// Bounded, FD-confined, symlink-safe file reader used across all pure-Swift firmware parsers.
  /// Walks every path component from `/` with `O_NOFOLLOW`, permitting ONLY verified macOS
  /// system root symlinks (`/var -> private/var`, `/tmp -> private/tmp`, `/etc -> private/etc`)
  /// matching `omarchy_stub_worker.py:_reject_symlink_ancestors`.
  enum SwiftBoundedFileReader {
    static let defaultMaxFileBytes = 64 * 1024 * 1024
    static let defaultReader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()
    private static let allowedSystemRootSymlinks: [String: String] = [
      "var": "private/var",
      "tmp": "private/tmp",
      "etc": "private/etc",
    ]

    static func validateSingleBasename(_ name: String) throws {
      guard !name.isEmpty,
        name != ".",
        name != "..",
        !name.contains("/"),
        !name.contains("\\"),
        !name.utf8.contains(where: { $0 < 0x20 || $0 == 0x7F })
      else {
        throw SwiftFirmwareCoreError.invalidArchivePath(
          "invalid single filename component: \(name)")
      }
      if SwiftArchivePathValidator.isForbiddenRootKeyBasename(name) {
        throw SwiftFirmwareCoreError.invalidArchivePath(
          "forbidden device-private root key filename: \(name)"
        )
      }
    }

    static func readRegularFile(
      at url: URL,
      maxBytes: Int = defaultMaxFileBytes,
      reader: any SwiftFirmwareFileReading = defaultReader
    ) throws -> Data {
      try SwiftArchivePathValidator.rejectForbiddenRootKeyPath(url.path)
      return try reader.readRegularFile(at: url, maxBytes: maxBytes)
    }

    static func readRegularFileAt(
      dirFD: Int32,
      name: String,
      logicalPath: String,
      maxBytes: Int = defaultMaxFileBytes,
      reader: any SwiftFirmwareFileReading = defaultReader
    ) throws -> Data {
      try validateSingleBasename(name)
      try SwiftArchivePathValidator.rejectForbiddenRootKeyPath(logicalPath)
      return try reader.readRegularFile(
        inDirectoryFD: dirFD,
        name: name,
        logicalPath: logicalPath,
        maxBytes: maxBytes
      )
    }

    static func readRegularFileDirect(
      at url: URL,
      maxBytes: Int = defaultMaxFileBytes
    ) throws -> Data {
      try SwiftArchivePathValidator.rejectForbiddenRootKeyPath(url.path)
      let (parentFD, leafName) = try openParentAndLeaf(for: url, createMissingParents: false)
      defer { close(parentFD) }
      return try readRegularFileAtDirect(
        dirFD: parentFD,
        name: leafName,
        logicalPath: url.path,
        maxBytes: maxBytes
      )
    }

    static func readRegularFileAtDirect(
      dirFD: Int32,
      name: String,
      logicalPath: String,
      maxBytes: Int = defaultMaxFileBytes
    ) throws -> Data {
      try validateSingleBasename(name)
      try SwiftArchivePathValidator.rejectForbiddenRootKeyPath(logicalPath)
      let fd = openat(dirFD, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw SwiftFirmwareCoreError.ioFailed("cannot openat \(logicalPath) (errno \(errno))")
      }
      defer { close(fd) }
      return try readBoundedFromFD(fd, label: logicalPath, maxBytes: maxBytes)
    }

    /// Validates `url` path syntax and splits into raw components (rejecting `..`, `\0`, `\\`,
    /// control characters, or empty paths).
    private static func validatedAbsoluteComponents(of url: URL) throws -> [String] {
      let raw = url.path
      guard !raw.isEmpty,
        raw.hasPrefix("/"),
        !raw.contains("\\"),
        !raw.utf8.contains(where: { $0 < 0x20 || $0 == 0x7F })
      else {
        throw SwiftFirmwareCoreError.invalidArchivePath("invalid filesystem path: \(raw)")
      }
      var parts: [String] = []
      for sub in raw.split(separator: "/") {
        if sub == "." { continue }
        if sub == ".." {
          throw SwiftFirmwareCoreError.invalidArchivePath("path traversal forbidden: \(raw)")
        }
        parts.append(String(sub))
      }
      return parts
    }

    /// Opens a directory chain component-by-component from `/` using `O_NOFOLLOW` on every
    /// non-system path component. If `createMissing` is `true`, creates absent intermediate
    /// directories with `mkdirat(..., 0o700)` + `fchmod` + checked `fsync`.
    /// When `allowMissing` is `true`, returns `nil` on `ENOENT` instead of throwing (while
    /// still rejecting symlink ancestors, traversal, and non-directory components).
    static func openDirectoryChain(
      components: [String],
      originalPath: String,
      allowRootSystemSymlink: Bool,
      createMissing: Bool = false,
      allowMissing: Bool = false
    ) throws -> Int32? {
      var curFD = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
      guard curFD >= 0 else {
        throw SwiftFirmwareCoreError.ioFailed("cannot open root directory (errno \(errno))")
      }
      var success = false
      defer {
        if !success {
          close(curFD)
        }
      }

      // Expand only verified macOS system root symlinks (/var, /tmp, /etc -> private/<name>)
      // when they are ancestor components (never when they are the leaf itself).
      var expanded = components
      if allowRootSystemSymlink, !expanded.isEmpty,
        let expectedTarget = allowedSystemRootSymlinks[expanded[0]]
      {
        let first = expanded[0]
        var st = stat()
        if fstatat(curFD, first, &st, AT_SYMLINK_NOFOLLOW) == 0,
          (st.st_mode & S_IFMT) == S_IFLNK
        {
          var linkBuf = [CChar](repeating: 0, count: Int(PATH_MAX))
          let count = readlinkat(curFD, first, &linkBuf, linkBuf.count - 1)
          guard count > 0 else {
            throw SwiftFirmwareCoreError.ioFailed("cannot readlink /\(first)")
          }
          let actualTarget = decodeCStringBuffer(linkBuf, length: count)
          guard actualTarget == expectedTarget else {
            throw SwiftFirmwareCoreError.invalidArchivePath(
              "system symlink /\(first) points to unexpected target \(actualTarget)"
            )
          }
          expanded.removeFirst()
          expanded.insert(contentsOf: ["private", first], at: 0)
        }
      }

      for component in expanded {
        var nextFD = openat(curFD, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        if nextFD < 0 && errno == ENOENT {
          if allowMissing {
            return nil
          }
          if createMissing {
            if mkdirat(curFD, component, 0o700) == 0 {
              guard fsync(curFD) == 0 else {
                throw SwiftFirmwareCoreError.ioFailed(
                  "fsync parent of \(component) in \(originalPath) failed (errno \(errno))"
                )
              }
              nextFD = openat(curFD, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
              if nextFD >= 0 {
                guard fchmod(nextFD, 0o700) == 0 else {
                  close(nextFD)
                  throw SwiftFirmwareCoreError.ioFailed("fchmod 0700 \(component) failed")
                }
              }
            } else if errno == EEXIST {
              nextFD = openat(curFD, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            } else {
              throw SwiftFirmwareCoreError.ioFailed(
                "mkdirat \(component) in \(originalPath) failed (errno \(errno))"
              )
            }
          }
        }
        guard nextFD >= 0 else {
          let err = errno
          if err == ELOOP || err == ENOTDIR {
            throw SwiftFirmwareCoreError.invalidArchivePath(
              "symlink or non-directory ancestor forbidden in path: \(originalPath)"
            )
          }
          throw SwiftFirmwareCoreError.ioFailed(
            "cannot open directory component \(component) in \(originalPath) (errno \(err))"
          )
        }
        close(curFD)
        curFD = nextFD
      }

      success = true
      return curFD
    }

    /// Opens the confined parent directory FD of `url` (rejecting any non-system symlink ancestors)
    /// and returns `(parentFD, leafName)`.
    static func openParentAndLeaf(
      for url: URL,
      createMissingParents: Bool = false
    ) throws -> (parentFD: Int32, leafName: String) {
      let parts = try validatedAbsoluteComponents(of: url)
      guard let leafName = parts.last, !leafName.isEmpty else {
        throw SwiftFirmwareCoreError.invalidArchivePath("missing leaf component in \(url.path)")
      }
      let parentComponents = Array(parts.dropLast())
      guard
        let parentFD = try openDirectoryChain(
          components: parentComponents,
          originalPath: url.path,
          allowRootSystemSymlink: !parentComponents.isEmpty,
          createMissing: createMissingParents,
          allowMissing: false
        )
      else {
        throw SwiftFirmwareCoreError.ioFailed("missing parent directory for \(url.path)")
      }
      return (parentFD, leafName)
    }

    static func openConfinedDirectory(at url: URL) throws -> Int32 {
      try SwiftArchivePathValidator.rejectForbiddenRootKeyPath(url.path)
      let parts = try validatedAbsoluteComponents(of: url)
      guard
        let dirFD = try openDirectoryChain(
          components: parts,
          originalPath: url.path,
          allowRootSystemSymlink: parts.count >= 2,
          createMissing: false,
          allowMissing: false
        )
      else {
        throw SwiftFirmwareCoreError.ioFailed("missing directory \(url.path)")
      }
      return dirFD
    }

    /// Descriptor-confined `lstat` equivalent: walks every ancestor from `/` with `O_NOFOLLOW`
    /// (permitting only verified macOS system root symlinks) and stats the leaf via
    /// `fstatat(..., AT_SYMLINK_NOFOLLOW)`. Returns `nil` only when an ancestor or leaf is absent
    /// (`ENOENT`), while still throwing on symlink ancestors or non-directory ancestors.
    static func statConfinedLeaf(at url: URL) throws -> stat? {
      try SwiftArchivePathValidator.rejectForbiddenRootKeyPath(url.path)
      let parts = try validatedAbsoluteComponents(of: url)
      guard let leafName = parts.last, !leafName.isEmpty else {
        throw SwiftFirmwareCoreError.invalidArchivePath("missing leaf component in \(url.path)")
      }
      let parentComponents = Array(parts.dropLast())
      guard
        let parentFD = try openDirectoryChain(
          components: parentComponents,
          originalPath: url.path,
          allowRootSystemSymlink: !parentComponents.isEmpty,
          createMissing: false,
          allowMissing: true
        )
      else {
        return nil
      }
      defer { close(parentFD) }
      var st = stat()
      if fstatat(parentFD, leafName, &st, AT_SYMLINK_NOFOLLOW) != 0 {
        if errno == ENOENT {
          return nil
        }
        throw SwiftFirmwareCoreError.ioFailed("fstatat failed for \(url.path) (errno \(errno))")
      }
      return st
    }

    private static func readBoundedFromFD(
      _ fd: Int32,
      label: String,
      maxBytes: Int
    ) throws -> Data {
      var st = stat()
      guard fstat(fd, &st) == 0 else {
        throw SwiftFirmwareCoreError.ioFailed("cannot stat \(label) (errno \(errno))")
      }
      guard (st.st_mode & S_IFMT) == S_IFREG else {
        throw SwiftFirmwareCoreError.ioFailed("not a regular file: \(label)")
      }
      if st.st_size < 0 || st.st_size > Int64(maxBytes) {
        throw SwiftFirmwareCoreError.outputLimitExceeded(maxBytes)
      }

      var result = Data()
      result.reserveCapacity(Int(st.st_size))
      var chunk = [UInt8](repeating: 0, count: 65536)
      while true {
        let count = Darwin.read(fd, &chunk, chunk.count)
        if count < 0 {
          if errno == EINTR { continue }
          throw SwiftFirmwareCoreError.ioFailed("read failed for \(label) (errno \(errno))")
        }
        if count == 0 {
          break
        }
        if result.count + count > maxBytes {
          throw SwiftFirmwareCoreError.outputLimitExceeded(maxBytes)
        }
        result.append(contentsOf: chunk[0..<count])
      }
      return result
    }

    static func openConfinedSubdir(dirFD: Int32, name: String, label: String) throws -> Int32 {
      try validateSingleBasename(name)
      try SwiftArchivePathValidator.rejectForbiddenRootKeyPath(label)
      let fd = openat(dirFD, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw SwiftFirmwareCoreError.ioFailed("cannot openat subdir \(label) (errno \(errno))")
      }
      return fd
    }

    static func listDirectoryEntries(dirFD: Int32, label: String) throws -> [String] {
      let dupFD = dup(dirFD)
      guard dupFD >= 0, let dir = fdopendir(dupFD) else {
        if dupFD >= 0 { close(dupFD) }
        throw SwiftFirmwareCoreError.ioFailed("fdopendir failed for \(label) (errno \(errno))")
      }
      defer { closedir(dir) }
      var names: [String] = []
      while true {
        errno = 0
        guard let entry = readdir(dir) else {
          if errno != 0 {
            throw SwiftFirmwareCoreError.ioFailed("readdir failed for \(label) (errno \(errno))")
          }
          break
        }
        let name = decodeDirentName(entry.pointee)
        if name != "." && name != ".." {
          names.append(name)
        }
      }
      return names.sorted()
    }

    static func decodeDirentName(_ entry: dirent) -> String {
      var nameCopy = entry.d_name
      let maxLen = Int(entry.d_namlen)
      return withUnsafeBytes(of: &nameCopy) { raw in
        let bytes = raw.prefix(maxLen)
        return String(decoding: bytes, as: UTF8.self)
      }
    }

    static func decodeCStringBuffer(_ buffer: [CChar], length: Int? = nil) -> String {
      let count = length ?? (buffer.firstIndex(of: 0) ?? buffer.count)
      return String(decoding: buffer.prefix(count).map(UInt8.init(bitPattern:)), as: UTF8.self)
    }

    /// Descriptor-relative recursive verification that `root` and all non-system ancestors
    /// contain zero symlinks, special files, or unbounded nesting.
    static func ensureNoSymlinks(
      in root: URL,
      maxEntries: Int = 50_000,
      maxDepth: Int = 32
    ) throws {
      try SwiftArchivePathValidator.rejectForbiddenRootKeyPath(root.path)
      let (parentFD, leafName) = try openParentAndLeaf(for: root, createMissingParents: false)
      defer { close(parentFD) }

      var rootStat = stat()
      guard fstatat(parentFD, leafName, &rootStat, AT_SYMLINK_NOFOLLOW) == 0 else {
        throw SwiftFirmwareCoreError.ioFailed("missing input path: \(root.path)")
      }
      let rootFmt = rootStat.st_mode & S_IFMT
      if rootFmt == S_IFLNK {
        throw SwiftFirmwareCoreError.invalidArchivePath(
          "input root must not be a symlink: \(root.path)"
        )
      }
      if rootFmt == S_IFREG {
        return
      }
      guard rootFmt == S_IFDIR else {
        throw SwiftFirmwareCoreError.invalidArchivePath(
          "input path must be regular file or directory: \(root.path)"
        )
      }

      var visited = 0
      func walkFD(_ dirFD: Int32, pathLabel: String, depth: Int) throws {
        guard depth <= maxDepth else {
          throw SwiftFirmwareCoreError.outputLimitExceeded(maxDepth)
        }
        let entries = try listDirectoryEntries(dirFD: dirFD, label: pathLabel)
        for name in entries {
          // Never inspect, fstatat, or recurse into reserved device-private MSRk-* entries.
          if SwiftArchivePathValidator.isForbiddenRootKeyBasename(name) {
            continue
          }
          visited += 1
          guard visited <= maxEntries else {
            throw SwiftFirmwareCoreError.outputLimitExceeded(maxEntries)
          }
          let childLabel = "\(pathLabel)/\(name)"
          var st = stat()
          guard fstatat(dirFD, name, &st, AT_SYMLINK_NOFOLLOW) == 0 else {
            throw SwiftFirmwareCoreError.ioFailed("cannot fstatat \(childLabel)")
          }
          let fmt = st.st_mode & S_IFMT
          if fmt == S_IFLNK {
            throw SwiftFirmwareCoreError.invalidArchivePath(
              "symlink forbidden in pre-acquired input tree: \(childLabel)"
            )
          }
          if fmt == S_IFDIR {
            let subFD = try openConfinedSubdir(dirFD: dirFD, name: name, label: childLabel)
            defer { close(subFD) }
            try walkFD(subFD, pathLabel: childLabel, depth: depth + 1)
          } else if fmt != S_IFREG {
            throw SwiftFirmwareCoreError.invalidArchivePath(
              "non-regular file forbidden in pre-acquired input tree: \(childLabel)"
            )
          }
        }
      }

      let rootFD = try openConfinedSubdir(dirFD: parentFD, name: leafName, label: root.path)
      defer { close(rootFD) }
      try walkFD(rootFD, pathLabel: root.path, depth: 0)
    }
  }
#endif
