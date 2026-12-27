// SPDX-License-Identifier: MIT
// Ported from aurora-silicon/aurora-installer KiwiFirmware.swift.
#if os(macOS)
  import Foundation

  /// Touchscreen firmware for MacBook Pros with a touch panel
  /// (`mtp-transport/kiwi`): converts `Ap,TouchASICFW` (`tasf` IM4P XML plist)
  /// plus optional per-unit `GpCD-*` factory calibration into `HIDF` v1 CBOR
  /// at `apple/tpkiwifw-<machine>.bin`.
  public enum KiwiFirmware {
    public static func outputName(machine: String) -> String {
      "apple/tpkiwifw-" + machine + ".bin"
    }

    public struct Conversion: Equatable, Sendable {
      public let files: [String: Data]
      public let unitTags: [String]
      public let defaultTags: [String]
    }

    public static func convert(
      _ input: Data,
      machine: String,
      factory: [String: Data]
    ) throws -> Conversion {
      try wave2Require(
        machine.range(of: #"\A[jk][0-9]+[a-z]*\z"#, options: .regularExpression) != nil,
        "Invalid touchscreen firmware machine."
      )
      let (type, payload) = try Wave2FirmwareImage.decode(input, maximumBytes: 64 << 20)
      try wave2Require(type == "tasf", "Unexpected touchscreen firmware image type.")
      let xml = Data(payload.reversed().drop(while: { $0 == 0 }).reversed())
      let names = factory.keys.filter { $0.hasPrefix("GpCD-") && !$0.contains("/") }
      try wave2Require(names.count <= 1, "More than one touchscreen calibration record.")
      let unit = try names.first.map { try calibration(factory[$0]!) } ?? [:]
      return try convertPlist(xml, machine: machine, unit: unit)
    }

    static func convertPlist(
      _ xml: Data,
      machine: String,
      unit: [String: Data]
    ) throws -> Conversion {
      guard case .dictionary(let personalities) = try Wave2OrderedPlist.decode(xml) else {
        throw Wave2FirmwareError("Invalid touchscreen firmware dictionary.")
      }
      let loadable = personalities.filter { !$0.key.contains("-") }
      try wave2Require(loadable.count == 1, "Touchscreen firmware has no single personality.")
      guard case .array(let source) = loadable[0].value, !source.isEmpty, source.count <= 4096
      else {
        throw Wave2FirmwareError("Invalid touchscreen firmware records.")
      }

      var records = [Wave2OrderedPlist]()
      var unitTags = [String]()
      var defaultTags = [String]()
      for record in source {
        try Task.checkCancellation()
        guard case .dictionary(var entries) = record else {
          throw Wave2FirmwareError("Invalid touchscreen firmware record.")
        }
        if record["Type"]?.string == "Property" {
          guard let address = record["Address"]?.integer else {
            throw Wave2FirmwareError("Touchscreen firmware property without an address.")
          }
          if address == 0 {
            if case .boolean(true)? = record["Requirement"]?["Type"] {
              throw Wave2FirmwareError("Touchscreen firmware requires a host property.")
            }
            continue
          }
          let tag = record["Tag"]?.string ?? ""
          if let value = unit[tag], valid(value, for: record) {
            guard let index = entries.firstIndex(where: { $0.key == "Payload" }) else {
              throw Wave2FirmwareError("Touchscreen firmware property without a payload.")
            }
            entries[index].value = .bytes(value)
            unitTags.append(tag)
          } else {
            defaultTags.append(tag)
          }
        }
        if record["Type"]?.string == "Config" {
          entries = try interfacePlaceholder(entries)
        }
        records.append(.dictionary(entries))
      }
      let (blob, interfaceOffset) = try serialize(.array(records))
      guard let interfaceOffset else {
        throw Wave2FirmwareError("Missing touchscreen interface placeholder.")
      }
      var result = Data("HIDF".utf8)
      for value in [1, 32, blob.count, interfaceOffset] {
        result.append(wave2LittleBytes(value, count: 4))
      }
      result.append(Data(repeating: 0, count: 12))
      result.append(blob)
      return Conversion(
        files: [outputName(machine: machine): result],
        unitTags: unitTags,
        defaultTags: defaultTags
      )
    }

    static func valid(_ value: Data, for record: Wave2OrderedPlist) -> Bool {
      guard let maximum = record["MaxSize"]?.integer, !value.isEmpty, value.count <= maximum
      else {
        return false
      }
      func word(_ offset: UInt32, _ size: UInt32) -> UInt32? {
        let start = Int(offset)
        let count = Int(size)
        guard (1...4).contains(count), start <= value.count - count else { return nil }
        return value[start..<(start + count)].reversed().reduce(0) { ($0 << 8) | UInt32($1) }
      }
      var checks = [Wave2OrderedPlist]()
      switch record["Validation"] {
      case .array(let list)?: checks = list
      case .dictionary?: checks = [record["Validation"]!]
      case nil: break
      default: return false
      }
      for check in checks {
        guard let address = check["Address"]?.integer,
          let size = check["Size"]?.integer,
          let actual = word(address, size)
        else {
          return false
        }
        if let expected = check["Value"]?.integer, actual != expected { return false }
        if let low = check["MinValue"]?.integer,
          let high = check["MaxValue"]?.integer,
          low > high || !(low...high).contains(actual)
        {
          return false
        }
      }
      if let checksum = record["Checksum"],
        let footer = checksum["FooterSize"]?.integer,
        let offset = checksum["PayloadSize"]?["Offset"]?.integer,
        let size = checksum["PayloadSize"]?["Size"]?.integer
      {
        guard Int(footer) <= value.count,
          let stored = word(offset, size),
          Int(stored) == value.count - Int(footer)
        else {
          return false
        }
      }
      return true
    }

    static func calibration(_ record: Data) throws -> [String: Data] {
      let input = Data(record)
      let outer = try Wave2FirmwareDER.element(input, at: 0, limit: input.count)
      try wave2Require(outer.tag == 0x30, "Invalid touchscreen calibration record.")
      let fields = try Wave2FirmwareDER.children(input, outer)
      try wave2Require(
        fields.count >= 2 && Wave2FirmwareDER.text(input, fields[0], "IMG4")
          && fields[1].tag == 0x30,
        "Invalid touchscreen calibration envelope."
      )
      let (type, payload) = try Wave2FirmwareImage.decode(
        input.subdata(in: fields[1].whole),
        maximumBytes: 32 << 20
      )
      try wave2Require(type == "GpCD", "Unexpected touchscreen calibration type.")
      let body = try Wave2FirmwareDER.element(payload, at: 0, limit: payload.count)
      try wave2Require(body.tag == 0x30, "Invalid touchscreen calibration body.")
      var at = body.content.lowerBound
      for _ in 0..<2 {
        let field = try Wave2FirmwareDER.element(payload, at: at, limit: body.content.upperBound)
        try wave2Require(field.tag == 2, "Invalid touchscreen calibration header.")
        at = field.whole.upperBound
      }
      try wave2Require(
        at < body.content.upperBound && payload[at] & 0x1F == 0x1F,
        "Invalid touchscreen calibration directory."
      )
      at += 1
      var tagBytes = 0
      while at < body.content.upperBound && payload[at] & 0x80 != 0 {
        at += 1
        tagBytes += 1
        try wave2Require(tagBytes < 5, "Invalid touchscreen calibration directory tag.")
      }
      try wave2Require(at + 1 < body.content.upperBound, "Truncated touchscreen calibration.")
      let shifted = Data([0x30]) + payload.subdata(in: (at + 1)..<body.content.upperBound)
      let directory = try Wave2FirmwareDER.element(shifted, at: 0, limit: shifted.count)
      let sets = try Wave2FirmwareDER.children(shifted, directory)
      try wave2Require(
        sets.count == 1 && sets[0].tag == 0x31,
        "Invalid touchscreen calibration set."
      )
      var result = [String: Data]()
      for entry in try Wave2FirmwareDER.children(shifted, sets[0]) {
        let parts = try Wave2FirmwareDER.children(shifted, entry)
        try wave2Require(
          entry.tag == 0x30 && parts.count == 3 && parts[0].tag == 2
            && parts[0].content.count == 4 && parts[1].tag == 0x16 && parts[2].tag == 4,
          "Invalid touchscreen calibration entry."
        )
        let code = shifted[parts[0].content].reversed()
        try wave2Require(
          code.allSatisfy { (33...126).contains($0) },
          "Invalid touchscreen calibration tag."
        )
        let tag = String(decoding: code, as: UTF8.self)
        try wave2Require(result[tag] == nil, "Repeated touchscreen calibration tag.")
        result[tag] = shifted.subdata(in: parts[2].content)
      }
      return result
    }

    private static func interfacePlaceholder(_ source: [Wave2OrderedPlist.Entry]) throws
      -> [Wave2OrderedPlist.Entry]
    {
      var entries = source
      guard let index = entries.firstIndex(where: { $0.key == "Config" }),
        case .dictionary(var config) = entries[index].value,
        let interfaceIndex = config.firstIndex(where: { $0.key == "Interface Config" }),
        case .array(var interfaces) = config[interfaceIndex].value
      else {
        throw Wave2FirmwareError("Missing touchscreen interface configuration.")
      }
      for slot in interfaces.indices where interfaces[slot]["HIDRecorder Descriptor"] == nil {
        guard case .dictionary(var fields) = interfaces[slot] else {
          throw Wave2FirmwareError("Invalid touchscreen interface configuration.")
        }
        if let number = fields.firstIndex(where: { $0.key == "bInterfaceNumber" }) {
          fields[number].value = .interface
        } else {
          fields.append(.init(key: "bInterfaceNumber", value: .interface))
        }
        interfaces[slot] = .dictionary(fields)
      }
      config[interfaceIndex].value = .array(interfaces)
      entries[index].value = .dictionary(config)
      return entries
    }

    static func serialize(_ value: Wave2OrderedPlist) throws -> (Data, Int?) {
      var blob = Data()
      var interfaceOffset: Int?
      func big(_ value: Int, count: Int) -> Data {
        Data((0..<count).reversed().map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) })
      }
      let maxBlobBytes = 64 << 20
      func ensureBudget(_ added: Int) throws {
        try wave2Require(
          added >= 0 && added <= maxBlobBytes - blob.count,
          "Touchscreen serialization exceeds its budget."
        )
      }
      func head(_ major: UInt8, _ count: Int) throws {
        try wave2Require(
          count >= 0 && count <= Int(UInt32.max),
          "Touchscreen CBOR length overflow."
        )
        if count < 24 {
          try ensureBudget(1)
          blob.append(major | UInt8(count))
        } else if count <= 0xFF {
          try ensureBudget(2)
          blob.append(contentsOf: [major | 24, UInt8(count)])
        } else if count <= 0xFFFF {
          try ensureBudget(3)
          blob.append(major | 25)
          blob.append(big(count, count: 2))
        } else {
          try ensureBudget(5)
          blob.append(major | 26)
          blob.append(big(count, count: 4))
        }
      }
      func append(_ value: Wave2OrderedPlist, depth: Int) throws {
        try wave2Require(
          depth <= 64 && blob.count <= maxBlobBytes,
          "Touchscreen serialization exceeds its budget."
        )
        switch value {
        case .dictionary(let entries):
          try head(0xA0, entries.count)
          for entry in entries {
            try append(.string(entry.key), depth: depth + 1)
            try append(entry.value, depth: depth + 1)
          }
        case .array(let entries):
          try head(0x80, entries.count)
          for entry in entries { try append(entry, depth: depth + 1) }
        case .string(let text):
          let bytes = Data(text.utf8) + Data([0])
          try head(0x60, bytes.count)
          try ensureBudget(bytes.count)
          blob.append(bytes)
        case .integer(let number):
          try head(0x00, Int(number))
        case .boolean(let flag):
          try ensureBudget(1)
          blob.append(flag ? 0xF5 : 0xF4)
        case .bytes(let bytes):
          let long = bytes.count > 0xFFFF
          try wave2Require(bytes.count <= maxBlobBytes, "Touchscreen data exceeds its budget.")
          let header = long ? 5 : 3
          let pad = (4 - (blob.count + header) % 4) % 4
          try ensureBudget(pad + header + bytes.count)
          blob.append(Data(repeating: 0xD3, count: pad))
          blob.append(long ? 0x5A : 0x59)
          blob.append(big(bytes.count, count: long ? 4 : 2))
          blob.append(bytes)
        case .interface:
          try wave2Require(interfaceOffset == nil, "Multiple touchscreen interface placeholders.")
          try ensureBudget(1)
          interfaceOffset = blob.count
          blob.append(0)
        }
      }
      try append(value, depth: 0)
      return (blob, interfaceOffset)
    }
  }
#endif
