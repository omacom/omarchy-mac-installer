// SPDX-License-Identifier: MIT
// Ported from Chris Kearney's MIT MT7932 policy extractor.
// See PROVENANCE.md for the reference implementation and licence.
import CryptoKit
import Foundation

#if os(macOS)
  public enum Neo26B123RegulatoryPolicyError: Error, LocalizedError, Sendable {
    case invalid(String)
    public var errorDescription: String? {
      if case .invalid(let msg) = self { return msg }
      return nil
    }
  }

  private func require(_ valid: Bool, _ message: String) throws {
    if !valid { throw Neo26B123RegulatoryPolicyError.invalid(message) }
  }

  private func littleBytes(_ value: Int, count: Int) -> Data {
    Data((0..<count).map { UInt8(truncatingIfNeeded: UInt64(value) >> ($0 * 8)) })
  }

  extension Data {
    fileprivate func part(_ offset: Int, _ count: Int) throws -> Data {
      try require(offset >= 0 && count >= 0 && offset <= self.count - count, "Truncated input.")
      return subdata(in: offset..<(offset + count))
    }
    fileprivate func little(_ offset: Int, _ count: Int) throws -> Int {
      let bytes = try part(offset, count)
      var value: UInt64 = 0
      for (index, byte) in bytes.enumerated() { value |= UInt64(byte) << (index * 8) }
      try require(value <= UInt64(Int.max), "Integer exceeds supported bounds.")
      return Int(value)
    }
    fileprivate var sha256: String {
      SHA256.hash(data: self).map { String(format: "%02x", $0) }.joined()
    }
  }

  /// Derives country policies in process from the authenticated model-wide tables.
  public enum Neo26B123RegulatoryPolicy {
    public static let inputSHA256: [String: String] = [
      "IZUBA_TxPwrLimit6G_MT79x1.dat":
        "e774fd68c2b4bebfce5d729e63d3ece6513ca65a7350658ea5a0c6d63859cdab",
      "IZUBA_TxPwrLimit_MT79x1.dat":
        "03ee51df5231d131c1976f1d2ea7f81a1396988e63a132a318a9893e8ef5ec38",
      "IZUBA_TxPwrLimit_SAR.dat":
        "d8dc9dfff2ad2d1ddf301d892e60c93f476603992f71de9e742194a395ca850d",
      "IZUBA_TxPwrLimit_2gCommonPath.dat":
        "43185e334cb074b9c89b71aa6440d5d22cc45e9d8dc1fdc66c8a4933f2376b6c",
      "IZUBA_db.dat": "a2dbccb78b5fc6c75acd94cf020e8e4323a9696fa35762c10bdc4b0492fe819f",
      "IZUBA_TxPwrLimit_SDB.dat":
        "042906f4b23f05d82f211549b22f195a57d3437b137009fda0a0e40935abbfd0",
    ]
    static let versions: [String: String] = [
      "IZUBA_TxPwrLimit6G_MT79x1.dat":
        "{Ver:Izuba_WLAN_Final_dedicated_v8 Date:2026-08-31 11:52:01}",
      "IZUBA_TxPwrLimit_MT79x1.dat": "{Ver:Izuba_WLAN_Final_dedicated_v8 Date:2025-12-18 06:17:25}",
      "IZUBA_TxPwrLimit_SAR.dat":
        "{Ver:J700_Izuba_WLAN_EVT_SAR_Cap_Input_v3.00 Date:2025-10-30 03:06:21}",
      "IZUBA_TxPwrLimit_2gCommonPath.dat":
        "{Ver:Izuba_WLAN_Final_PT_common_path_v1 Date:2025-10-30 02:30:10}",
      "IZUBA_db.dat":
        "{Ver:2026 Spring_WiFi Channel Matrix_2.4GHz_5GHz_6GHz_Snrs India-Vietnam_V3.0 Date:2026-08-31 11:27:31}",
      "IZUBA_TxPwrLimit_SDB.dat": "{Ver:Izuba_SDB_WLAN_P2_PT_v1 Date:2025-08-09 05:19:31}",
    ]
    private static let formats: [String: String] = [
      "IZUBA_TxPwrLimit6G_MT79x1.dat": "<Ver:03>",
      "IZUBA_TxPwrLimit_MT79x1.dat": "<Ver:03>", "IZUBA_TxPwrLimit_SAR.dat": "<Ver:01>",
    ]
    private static let outputSHA256: [String: String] = [
      "mediatek/mt7932/policy/world-XZ.bin":
        "cbc887013ca6cc31ea1a326cba485a2c89c70ad6d3f85bbf4bbda65f60ebb97b",
      "mediatek/mt7932/policy/US.bin":
        "9e519590d4a66972cfd7909132f3567c7b47a5252f89d345c1e7083a7d5bb9fe",
      "mediatek/mt7932/policy/CA.bin":
        "cf6f05261985ae48efa4c2802d645c26e6fb13d7eed3a5a64888ef372497f0da",
    ]
    // SHA-256 of sorted ASCII path<TAB>blob-sha256<LF> records for all 244 policies.
    static let outputInventorySHA256 =
      "c9ecf7c25735ea08616d315d6b49a9b75a5430609cd33a0d6fc6ee3195b89f3e"
    // Sorted policy-v2/CC.bin<TAB>sha256<LF>, without mediatek/mt7932/.
    static let outputV2InventorySHA256 =
      "f6f013718affa713e403fca0e90a5aede5d4f6cf716b673c9708114d259e44aa"
    // Unbound v3 archive inventory; these files are never part of deployment.
    static let outputV3ArchiveInventorySHA256 =
      "61ebb01881f1895b533626265ea6899bc4fe0bd3c057c8c5f119ebacd01969a2"
    static let outputV4InventorySHA256 =
      "cf135037073c756e0195164df6267d7d0ce9e4ab76484778909551af4ec71459"
    private static let groups: [String] = [
      "cck", "ofdm", "ht20", "ht40", "vht20", "vht40", "vht80", "vht160", "ru26", "ru52", "ru106",
      "ru242", "ru484", "ru996", "ru996X2",
    ]
    private static let columns: [String: [String]] = [
      "cck": ["c1", "c2", "c5", "c11"],
      "ofdm": ["o6", "o9", "o12", "o18", "o24", "o36", "o48", "o54"],
      "ht20": [
        "s_m0", "s_m1", "s_m2", "s_m3", "s_m4", "s_m5", "s_m6", "s_m7", "c_m0", "c_m1", "c_m2",
        "c_m3", "c_m4", "c_m5", "c_m6", "c_m7", "m_m0", "m_m1", "m_m2", "m_m3", "m_m4", "m_m5",
        "m_m6", "m_m7",
      ],
      "ht40": [
        "s_m0", "s_m1", "s_m2", "s_m3", "s_m4", "s_m5", "s_m6", "s_m7", "c_m0", "c_m1", "c_m2",
        "c_m3", "c_m4", "c_m5", "c_m6", "c_m7", "m_m0", "m_m1", "m_m2", "m_m3", "m_m4", "m_m5",
        "m_m6", "m_m7",
      ],
      "vht20": [
        "s_m0", "s_m1", "s_m2", "s_m3", "s_m4", "s_m5", "s_m6", "s_m7", "s_m8", "s_m9", "c_m0",
        "c_m1", "c_m2", "c_m3", "c_m4", "c_m5", "c_m6", "c_m7", "c_m8", "c_m9", "m_m0", "m_m1",
        "m_m2", "m_m3", "m_m4", "m_m5", "m_m6", "m_m7", "m_m8", "m_m9",
      ],
      "vht40": [
        "s_m0", "s_m1", "s_m2", "s_m3", "s_m4", "s_m5", "s_m6", "s_m7", "s_m8", "s_m9", "c_m0",
        "c_m1", "c_m2", "c_m3", "c_m4", "c_m5", "c_m6", "c_m7", "c_m8", "c_m9", "m_m0", "m_m1",
        "m_m2", "m_m3", "m_m4", "m_m5", "m_m6", "m_m7", "m_m8", "m_m9",
      ],
      "vht80": [
        "s_m0", "s_m1", "s_m2", "s_m3", "s_m4", "s_m5", "s_m6", "s_m7", "s_m8", "s_m9", "c_m0",
        "c_m1", "c_m2", "c_m3", "c_m4", "c_m5", "c_m6", "c_m7", "c_m8", "c_m9", "m_m0", "m_m1",
        "m_m2", "m_m3", "m_m4", "m_m5", "m_m6", "m_m7", "m_m8", "m_m9",
      ],
      "vht160": [
        "s_m0", "s_m1", "s_m2", "s_m3", "s_m4", "s_m5", "s_m6", "s_m7", "s_m8", "s_m9", "c_m0",
        "c_m1", "c_m2", "c_m3", "c_m4", "c_m5", "c_m6", "c_m7", "c_m8", "c_m9", "m_m0", "m_m1",
        "m_m2", "m_m3", "m_m4", "m_m5", "m_m6", "m_m7", "m_m8", "m_m9",
      ],
      "ru26": [
        "s_m0", "s_m1", "s_m2", "s_m3", "s_m4", "s_m5", "s_m6", "s_m7", "s_m8", "s_m9", "s_m10",
        "s_m11", "c_m0", "c_m1", "c_m2", "c_m3", "c_m4", "c_m5", "c_m6", "c_m7", "c_m8", "c_m9",
        "c_m10", "c_m11", "m_m0", "m_m1", "m_m2", "m_m3", "m_m4", "m_m5", "m_m6", "m_m7", "m_m8",
        "m_m9", "m_m10", "m_m11",
      ],
      "ru52": [
        "s_m0", "s_m1", "s_m2", "s_m3", "s_m4", "s_m5", "s_m6", "s_m7", "s_m8", "s_m9", "s_m10",
        "s_m11", "c_m0", "c_m1", "c_m2", "c_m3", "c_m4", "c_m5", "c_m6", "c_m7", "c_m8", "c_m9",
        "c_m10", "c_m11", "m_m0", "m_m1", "m_m2", "m_m3", "m_m4", "m_m5", "m_m6", "m_m7", "m_m8",
        "m_m9", "m_m10", "m_m11",
      ],
      "ru106": [
        "s_m0", "s_m1", "s_m2", "s_m3", "s_m4", "s_m5", "s_m6", "s_m7", "s_m8", "s_m9", "s_m10",
        "s_m11", "c_m0", "c_m1", "c_m2", "c_m3", "c_m4", "c_m5", "c_m6", "c_m7", "c_m8", "c_m9",
        "c_m10", "c_m11", "m_m0", "m_m1", "m_m2", "m_m3", "m_m4", "m_m5", "m_m6", "m_m7", "m_m8",
        "m_m9", "m_m10", "m_m11",
      ],
      "ru242": [
        "s_m0", "s_m1", "s_m2", "s_m3", "s_m4", "s_m5", "s_m6", "s_m7", "s_m8", "s_m9", "s_m10",
        "s_m11", "c_m0", "c_m1", "c_m2", "c_m3", "c_m4", "c_m5", "c_m6", "c_m7", "c_m8", "c_m9",
        "c_m10", "c_m11", "m_m0", "m_m1", "m_m2", "m_m3", "m_m4", "m_m5", "m_m6", "m_m7", "m_m8",
        "m_m9", "m_m10", "m_m11",
      ],
      "ru484": [
        "s_m0", "s_m1", "s_m2", "s_m3", "s_m4", "s_m5", "s_m6", "s_m7", "s_m8", "s_m9", "s_m10",
        "s_m11", "c_m0", "c_m1", "c_m2", "c_m3", "c_m4", "c_m5", "c_m6", "c_m7", "c_m8", "c_m9",
        "c_m10", "c_m11", "m_m0", "m_m1", "m_m2", "m_m3", "m_m4", "m_m5", "m_m6", "m_m7", "m_m8",
        "m_m9", "m_m10", "m_m11",
      ],
      "ru996": [
        "s_m0", "s_m1", "s_m2", "s_m3", "s_m4", "s_m5", "s_m6", "s_m7", "s_m8", "s_m9", "s_m10",
        "s_m11", "c_m0", "c_m1", "c_m2", "c_m3", "c_m4", "c_m5", "c_m6", "c_m7", "c_m8", "c_m9",
        "c_m10", "c_m11", "m_m0", "m_m1", "m_m2", "m_m3", "m_m4", "m_m5", "m_m6", "m_m7", "m_m8",
        "m_m9", "m_m10", "m_m11",
      ],
      "ru996X2": [
        "s_m0", "s_m1", "s_m2", "s_m3", "s_m4", "s_m5", "s_m6", "s_m7", "s_m8", "s_m9", "s_m10",
        "s_m11", "c_m0", "c_m1", "c_m2", "c_m3", "c_m4", "c_m5", "c_m6", "c_m7", "c_m8", "c_m9",
        "c_m10", "c_m11", "m_m0", "m_m1", "m_m2", "m_m3", "m_m4", "m_m5", "m_m6", "m_m7", "m_m8",
        "m_m9", "m_m10", "m_m11",
      ],
    ]
    private static let sarColumns: [String] = ["siso_wf0", "siso_wf1", "mimo_wf0", "mimo_wf1"]
    private static let sdbColumns: [String] = [
      "cck_siso_wf0", "cck_siso_wf1", "ofdm_siso_wf0", "ofdm_siso_wf1", "ofdma_siso_wf0",
      "ofdma_siso_wf1", "cck_mimo_wf0", "cck_mimo_wf1", "ofdm_mimo_wf0", "ofdm_mimo_wf1",
      "ofdma_mimo_wf0", "ofdma_mimo_wf1",
    ]
    private static let channels2: [Int] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]
    private static let channels5: [Int] = [
      36, 38, 40, 42, 44, 46, 48, 50, 52, 54, 56, 58, 60, 62, 64, 100, 102, 104, 106, 108, 110, 112,
      114, 116, 118, 120, 122, 124, 126, 128, 132, 134, 136, 138, 140, 142, 144, 149, 151, 153, 155,
      157, 159, 161, 163, 165, 167, 169, 171, 173, 175, 177, 181,
    ]
    private static let descriptors: [[Int]] = [
      [0, 0, 4], [4, 1, 8], [13, 1, 8], [37, 1, 8], [60, 2, 10], [90, 2, 10], [120, 2, 10],
      [150, 2, 10], [180, 2, 12], [216, 2, 12], [252, 2, 12], [288, 2, 12], [324, 2, 12],
      [360, 2, 12], [396, 2, 12],
    ]
    private static let centerRows: [[Int]] = [
      [1, 0, 0, 0], [2, 0, 0, 0], [3, 0, 0, 0], [4, 0, 0, 0], [5, 0, 0, 0], [6, 0, 0, 0],
      [7, 0, 0, 0], [8, 0, 0, 0], [9, 0, 0, 0], [10, 0, 0, 0], [11, 0, 0, 0], [12, 0, 0, 0],
      [13, 0, 0, 0], [14, 0, 0, 0], [36, 38, 42, 50], [40, 38, 42, 50], [44, 46, 42, 50],
      [48, 46, 42, 50], [52, 54, 58, 50], [56, 54, 58, 50], [60, 62, 58, 50], [64, 62, 58, 50],
      [100, 102, 106, 114], [104, 102, 106, 114], [108, 110, 106, 114], [112, 110, 106, 114],
      [116, 118, 122, 114], [120, 118, 122, 114], [124, 126, 122, 114], [128, 126, 122, 114],
      [132, 134, 138, 0], [136, 134, 138, 0], [140, 142, 138, 0], [144, 142, 138, 0],
      [149, 151, 155, 163], [153, 151, 155, 163], [157, 159, 155, 163], [161, 159, 155, 163],
      [165, 167, 171, 163], [169, 167, 171, 163], [173, 175, 171, 163], [177, 175, 171, 163],
      [181, 0, 0, 0],
    ]
    private static let rejectedCountries: Set<String> = [
      "00", "MH", "X0", "X2", "X3", "A1", "A3", "A6", "AQ", "CU", "IR", "KP",
    ]

    private struct Row {
      let label: String
      let cells: [String]
    }
    private struct Group {
      let name: String
      var rows: [Row]
      var columns: [String] = []
    }
    private typealias Sections = [String: [Group]]
    private static func check(_ value: Bool) throws {
      try require(value, "Invalid regulatory table schema.")
    }
    private static func fields(_ text: String) -> [String] {
      text.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
    }
    private static func integer(_ text: String) -> Bool {
      let body = text.hasPrefix("-") ? String(text.dropFirst()) : text
      return !body.isEmpty && body.utf8.allSatisfy { (48...57).contains($0) }
    }
    private static func lines(_ data: Data, name: String) throws -> [String] {
      try check(data.count <= 32 << 20 && !data.contains(0))
      guard let text = String(data: data, encoding: .ascii) else {
        throw Neo26B123RegulatoryPolicyError.invalid("Regulatory input must be ASCII.")
      }
      var result = text.components(separatedBy: .newlines).map {
        $0.trimmingCharacters(in: .whitespacesAndNewlines)
      }.filter { !$0.isEmpty && !$0.hasPrefix("#") }
      try check(result.first == versions[name])
      result.removeFirst()
      let format = result.first?.hasPrefix("<Ver:") == true ? result.removeFirst() : nil
      try check(format == formats[name])
      return result
    }
    private static func sections(
      _ data: Data, name: String, expected: [String: [String]]?, allowY: Bool, sixGHz: Bool = false
    ) throws -> Sections {
      var result = Sections()
      var section: String?
      var active: String?
      var width = 0
      for line in try lines(data, name: name) {
        if line.hasPrefix("[") && line.hasSuffix("]") {
          let key = String(line.dropFirst().dropLast())
          let parts = fields(key)
          let validKey =
            sixGHz
            ? parts.count == 2 && parts[0].utf8.count == 2
              && parts[0].utf8.allSatisfy { (65...90).contains($0) || (48...57).contains($0) }
              && ["VLP", "LP", "SP"].contains(parts[1])
            : !key.isEmpty && !key.contains(",")
          try check(active == nil && validKey && result[key] == nil)
          section = key
          result[key] = []
          continue
        }
        if line.hasPrefix("</") && line.hasSuffix(">") {
          let closer = String(line.dropFirst(2).dropLast())
          try check(active != nil && (closer == active || (sixGHz && closer == "end")))
          active = nil
          continue
        }
        if line.hasPrefix("<") && line.hasSuffix(">") {
          guard let section else {
            throw Neo26B123RegulatoryPolicyError.invalid("Missing regulatory section.")
          }
          let row = fields(String(line.dropFirst().dropLast()))
          try check(active == nil && row.allSatisfy { !$0.isEmpty })
          let key = row[0]
          let names = Array(row.dropFirst())
          try check(!(result[section] ?? []).contains { $0.name == key })
          if let expected {
            try check(expected[key] == names)
          } else {
            try check(key == "common_path_backoff" && names.count == 1)
          }
          active = key
          width = names.count
          result[section]!.append(Group(name: key, rows: []))
          continue
        }
        guard let section, active != nil else {
          throw Neo26B123RegulatoryPolicyError.invalid("Unscoped regulatory row.")
        }
        let row = fields(line)
        try check(row.count == width + 1 && !row[0].isEmpty)
        try check(
          row.dropFirst().allSatisfy {
            if sixGHz {
              return ["X", "x", "Y"].contains($0)
                || (integer($0) && Int($0).map { (-128...127).contains($0) } == true)
            }
            return (allowY && $0 == "Y") || integer($0)
          })
        let index = result[section]!.count - 1
        result[section]![index].rows.append(Row(label: row[0], cells: Array(row.dropFirst())))
      }
      try check(active == nil && !result.isEmpty)
      let required = Set(expected?.keys.map { $0 } ?? ["common_path_backoff"])
      for value in result.values { try check(Set(value.map(\.name)) == required) }
      return result
    }
    private static func database(_ data: Data) throws -> [Group] {
      var result = [Group]()
      var active: Int?
      var width = 0
      for line in try lines(data, name: "IZUBA_db.dat") {
        if line.hasPrefix("</") && line.hasSuffix(">") {
          let closer = String(line.dropFirst(2).dropLast())
          guard let current = active else {
            throw Neo26B123RegulatoryPolicyError.invalid("Unexpected regulatory group end.")
          }
          try check(closer == "end" || closer == result[current].name)
          active = nil
          continue
        }
        if line.hasPrefix("<") && line.hasSuffix(">") {
          let row = fields(String(line.dropFirst().dropLast()))
          try check(
            active == nil && ["2gCC", "6gCC"].contains(row[0]) && row.allSatisfy { !$0.isEmpty })
          try check(!result.contains { $0.name == row[0] })
          width = row[0] == "2gCC" ? 76 : 116
          try check(row.count == width + 1)
          active = result.count
          result.append(Group(name: row[0], rows: [], columns: Array(row.dropFirst())))
          continue
        }
        guard let active else {
          throw Neo26B123RegulatoryPolicyError.invalid("Unscoped regulatory database row.")
        }
        let row = fields(line)
        try check(
          row.count == width + 2 && row.last == "" && row.dropLast().allSatisfy { !$0.isEmpty })
        try check(!result[active].rows.contains { $0.label == row[0] })
        result[active].rows.append(Row(label: row[0], cells: Array(row.dropFirst().dropLast())))
      }
      try check(active == nil && Set(result.map(\.name)) == ["2gCC", "6gCC"])
      return result
    }
    private static func subband(_ label: String, count: Int) throws -> Int {
      guard label.hasPrefix("subband"), !label.dropFirst(7).isEmpty,
        label.dropFirst(7).utf8.allSatisfy({ (48...57).contains($0) }),
        let number = Int(label.dropFirst(7)),
        (1...count).contains(number)
      else {
        throw Neo26B123RegulatoryPolicyError.invalid("Invalid regulatory subband.")
      }
      return number - 1
    }
    private static func simultaneous(_ data: Data) throws -> [[String]] {
      let input = try lines(data, name: "IZUBA_TxPwrLimit_SDB.dat")
      try check(input.first?.hasPrefix("<") == true && input.first?.hasSuffix(">") == true)
      try check(fields(String(input[0].dropFirst().dropLast())) == ["sdb"] + sdbColumns)
      var result = Array(repeating: Array(repeating: "x", count: 12), count: 17)
      var closed = false
      for line in input.dropFirst() {
        try check(!closed)
        if line == "</sdb>" {
          closed = true
          continue
        }
        let row = fields(line)
        try check(
          row.count == 13 && row.dropFirst().allSatisfy { ["X", "x"].contains($0) || integer($0) })
        result[try subband(row[0], count: 17)] = Array(row.dropFirst())
      }
      try check(closed)
      return result
    }

    // Numeric cells are byte stores; long signed decimal strings wrap modulo 256.
    static func cell(_ text: String, power: Bool = true) -> UInt8 {
      if text == "Y" { return power ? 127 : 0 }
      if ["X", "x"].contains(text) { return power ? 196 : 127 }
      var value: UInt8 = 0
      for c in text.utf8 where (48...57).contains(c) { value = value &* 10 &+ (c - 48) }
      return text.hasPrefix("-") ? 0 &- value : value
    }
    static func octal(_ token: String) -> UInt8 {
      let piece = String(token.components(separatedBy: "/").last ?? "").trimmingCharacters(
        in: .whitespacesAndNewlines)
      var digits = Array(piece.utf8)
      let negative = digits.first == 45
      if digits.first == 43 || negative { digits.removeFirst() }
      var value: UInt32 = 0
      for byte in digits {
        if !(48...55).contains(byte) { break }
        value = value &* 8 &+ UInt32(byte - 48)
      }
      return UInt8(truncatingIfNeeded: negative ? 0 &- value : value)
    }
    static func bandwidth(_ channel: Int) -> Int {
      if channel == 0 { return 255 }
      if channel < 15 { return 0 }
      let base = channel < 149 ? 36 : 149
      if channel < base { return 255 }
      let delta = channel - base
      if delta & 3 == 0 { return 0 }
      if delta & 7 == 2 { return 1 }
      if delta & 15 == 6 { return 2 }
      if delta & 31 == 14 { return 3 }
      return 255
    }
    private static func centerWidth(_ channel: Int) -> Int {
      for row in centerRows {
        for i in 1...3 where row[i] == channel { return i }
      }
      return 255
    }
    private static func center(_ width: Int, _ channel: Int) -> Int {
      let base = channel < 149 ? 36 : 149
      if channel < base { return 0 }
      let delta = channel - base
      if width == 1 { return (delta & 7 == 0 ? channel + 2 : channel - 2) & 255 }
      return (base + (delta & (width == 2 ? ~15 : ~31)) + (width == 2 ? 6 : 14)) & 255
    }
    // Each row holds fifteen padded 36-byte groups, in template channel order.
    static func powerRows(_ records: [(Int, String, [String])]) throws -> [[UInt8]] {
      let channels = channels2 + channels5
      var rows = Array(repeating: Array(repeating: UInt8(196), count: 540), count: channels.count)
      for (group, label, cells) in records {
        let parts = label.components(separatedBy: "-")
        try check(
          parts.count <= 3 && parts[0].hasPrefix("ch") && parts[0].count == 5
            && parts[0].dropFirst(2).utf8.allSatisfy({ (48...57).contains($0) }))
        guard let start = Int(parts[0].dropFirst(2)) else {
          throw Neo26B123RegulatoryPolicyError.invalid("Invalid regulatory channel.")
        }
        let bonded = parts.count > 1
        let cdd = parts.last == "cdd"
        try check(parts.count != 3 || (cdd && parts[1] != "cdd"))
        let end: Int
        if parts.count > 1 && parts[1] != "cdd" {
          try check(parts[1].count == 3 && parts[1].utf8.allSatisfy({ (48...57).contains($0) }))
          guard let value = Int(parts[1]) else {
            throw Neo26B123RegulatoryPolicyError.invalid("Invalid bonded channel.")
          }
          end = value
        } else {
          end = start
        }
        let bwStart = centerWidth(start)
        let bwEnd = centerWidth(end)
        var dest = group
        var offset = 0
        var channel = start
        if bonded && bwStart != 255 {
          channel = end
          if [4, 5, 6].contains(group) {
            dest = bwStart + 4
          } else if [11, 12, 13].contains(group) {
            dest = bwStart + 11
          } else if group == 1 {
            if bwStart == bwEnd {
              dest = 2
              offset = 8
            } else if bwStart == 2 && bwEnd == 1 {
              dest = cdd ? 3 : 2
              offset = cdd ? 0 : 16
            } else if bwStart == 3 && bwEnd == 1 {
              dest = 3
              offset = cdd ? 16 : 8
            } else if bwStart == 3 && bwEnd == 2 {
              dest = cdd ? 3 : 2
              offset = cdd ? 0 : 16
            } else {
              dest = 2
              offset = (bwStart - 1) * 8
            }
          }
        }
        guard let index = channels.firstIndex(of: channel) else { continue }
        try check(
          (0..<groups.count).contains(dest) && offset >= 0
            && offset + cells.count <= columns[groups[dest]]!.count)
        rows[index].replaceSubrange(
          dest * 36 + offset..<dest * 36 + offset + cells.count, with: cells.map { cell($0) })
        if !bonded && group == 1 && bwStart != 255 {
          try check(cells.count == 8)
          rows[index].replaceSubrange(72..<80, with: cells.map { cell($0) })
        }
      }
      return rows
    }
    private static func write(_ bytes: [UInt8], _ offset: Int, _ value: inout [UInt8]) {
      value.replaceSubrange(offset..<offset + bytes.count, with: bytes)
    }
    private static func little(_ number: Int, _ count: Int) -> [UInt8] {
      (0..<count).map { UInt8(truncatingIfNeeded: number >> ($0 * 8)) }
    }
    private static func padded(_ rows: [[UInt8]]) -> [UInt8] {
      var pad = Array(repeating: UInt8(0), count: 32)
      for (channel, row) in zip(channels2 + channels5, rows) {
        let bw = bandwidth(channel)
        if bw <= 3
          && (4...4 + bw).allSatisfy({
            Int(Int8(bitPattern: row[$0 * 36])) - Int(Int8(bitPattern: row[$0 * 36 + 10])) >= 10
          })
        {
          pad[channel >> 3] |= UInt8(1 << (channel & 7))
        }
      }
      return pad
    }
    private static let passRates = [1, 2, 3, 4, 11, 12, 13, 14]
    static func bitmap(_ rows: [[UInt8]]) -> [UInt8] {
      let channels = channels2 + channels5
      var words = Array(repeating: UInt32(0), count: 90)
      func find(_ channel: Int) -> [UInt8]? {
        channels.firstIndex(of: channel).flatMap { $0 < rows.count ? rows[$0] : nil }
      }
      for (index, row) in rows.prefix(67).enumerated() {
        let channel = channels[index]
        let bw = bandwidth(channel)
        if bw > 3 { continue }
        let slot = channel <= 14 ? channel : (channel >> 1) - 1
        var word = words[slot]
        passOne: for rate in 8..<bw + 12 {
          for group in 0..<3 {
            for column in 0..<12 {
              let byte = row[rate * 36 + group * 12 + column]
              if byte == 127 { break passOne }
              if byte == 196 {
                if rate == 8 {
                  word |= 0x3000_0000
                } else if rate == bw + 10 && rate > 10 {
                  word |= 0x5000_0000
                } else if (9...14).contains(rate) {
                  word |= 0x1000_0000
                }
                break
              }
            }
          }
        }
        subchannels: for subIndex in 0..<(1 << bw) {
          let subChannel = (channel - [0, 2, 6, 14][bw] + 4 * subIndex) & 255
          guard let sub = find(subChannel) else { continue }
          var c40 = Array(repeating: UInt8(0), count: 540)
          var c80 = c40
          if bw >= 2 {
            guard let found = find(center(1, subChannel)) else { break }
            c40 = found
          }
          if bw == 3 {
            guard let found = find(center(2, subChannel)) else { break }
            c80 = found
          }
          var image = Array(repeating: UInt8(0), count: 540)
          func paint(
            _ rate: Int, _ offset: Int, _ source: [UInt8], _ src: Int, _ srcOffset: Int,
            _ count: Int
          ) {
            write(
              Array(source[src * 36 + srcOffset..<src * 36 + srcOffset + count]),
              rate * 36 + offset,
              &image)
          }
          func substitute(
            _ rate: Int, _ offset: Int, _ source: [UInt8], _ src: Int, _ srcOffset: Int
          ) {
            if image[rate * 36 + offset] == 127 { paint(rate, offset, source, src, srcOffset, 8) }
          }
          if bw == 0 {
            paint(1, 0, row, 1, 0, 8)
            paint(1, 8, row, 4, 10, 8)
            paint(11, 0, row, 11, 0, 36)
          } else {
            paint(1, 0, sub, 2, 8 * (bw - 1), 8)
            paint(1, 8, sub, bw + 4, 10, 8)
            if bw == 1 {
              paint(2, 0, row, 2, 0, 16)
              substitute(2, 0, row, 5, 0)
              substitute(2, 8, row, 5, 10)
              paint(11, 0, row, 11, 0, 36)
              paint(12, 0, row, 12, 0, 36)
            } else {
              paint(11, 0, sub, bw + 11, 0, 36)
              if bw == 2 {
                paint(2, 0, c40, 2, 16, 8)
                paint(2, 8, c40, 3, 0, 8)
              } else {
                paint(2, 0, c40, 3, 8, 8)
                paint(2, 8, c40, 3, 16, 8)
                paint(12, 0, c40, 14, 0, 36)
                paint(3, 0, c80, 2, 16, 8)
                paint(3, 8, c80, 3, 0, 8)
                substitute(3, 0, c80, 7, 0)
                substitute(3, 8, c80, 7, 10)
              }
              substitute(2, 0, c40, bw + 4, 0)
              substitute(2, 8, c40, bw + 4, 10)
              paint(bw + 1, 0, row, 2, 0, 16)
              substitute(bw + 1, 0, row, bw + 4, 0)
              substitute(bw + 1, 8, row, bw + 4, 10)
              paint(bw + 10, 0, row, bw + 10, 0, 36)
              paint(bw + 11, 0, row, bw + 11, 0, 36)
            }
          }
          for (rate, size) in zip(passRates, [8, 8, 8, 8, 12, 12, 12, 12]) {
            for group in 0..<3 {
              for column in 0..<size {
                let byte = image[rate * 36 + group * size + column]
                if byte == 127 { break subchannels }
                if byte == 196 {
                  if rate <= 4 && group < 2 {
                    word |= 1 << (rate * 3 + group - 3)
                  } else if rate >= 11 {
                    word |= 1 << (rate * 3 + group - 21)
                  }
                  break
                }
              }
            }
          }
        }
        for rate in Array(passRates.prefix(bw + 1)) + Array(passRates[4..<5 + bw]) {
          let shift = rate <= 4 ? rate * 3 - 2 : rate * 3 - 20
          if (word >> shift) & 1 != 0 { word |= 0x8000_0000 }
        }
        words[slot] = word
      }
      return words.flatMap { little(Int($0), 4) }
    }

    private static func record(_ size: Int, count: Int, band: Int, last: Int, kind: Int) -> [UInt8]
    {
      var bytes = Array(repeating: UInt8(0), count: size)
      bytes[1] = 2
      write(little(size, 2), 2, &bytes)
      bytes[4] = UInt8(count)
      bytes[5] = UInt8(band)
      bytes[6] = UInt8(last)
      bytes[7] = UInt8(kind)
      return bytes
    }
    private static func modes(_ country: String, dsa: UInt8) -> [[UInt8]] {
      var texts =
        dsa == 1
        ? ["SarEnableConfig 0", "coex tasar_set 0 1"] : ["SarEnableConfig 1", "coex tasar_set 0 0"]
      if dsa == 1 {
        let sets = [
          "US,CA,MX,SV,CO,PR,CR,EC,AR,VI,GT,BR,UM",
          "AT,BE,BG,CY,CZ,DK,EE,FR,FI,DE,GR,HU,IS,IT,IE,LV,LI,LT,LU,MT,NL,NO,PL,PT,RO,SK,SI,ES,SE,CH,GB,ZA,TR,AE,SA,HR,RS,XK",
          "JP", "KR", "AU,HK,NZ,SG,MY,VN,BN,TH,KH,LA,MM,CN",
          "TW,PK,NP,BD,CL,PA,VE,UY,LK,MV,AF,MN,BT,MO,PH,PE,DO,GU,FJ,NC,PG,WS,VU", "IN",
        ]
        if let index = sets.firstIndex(where: { $0.components(separatedBy: ",").contains(country) })
        {
          let arg = country == "CA" ? 1 : index == 1 ? 2 : index == 3 ? 3 : 0
          texts.append("coex tasar_set 13 \(arg)")
        }
      }
      return texts.map { text in
        var bytes = Array(repeating: UInt8(0), count: 328)
        write(little(text.utf8.count, 2), 4, &bytes)
        write(Array(text.utf8), 8, &bytes)
        return bytes
      }
    }
    private static func build(
      _ country: String, power: [Group], sar: [Group], common: [Group], db: [Group], sdb: [[String]]
    ) throws -> Data {
      let records = power.flatMap { group in
        group.rows.map { (groups.firstIndex(of: group.name)!, $0.label, $0.cells) }
      }
      let rows = try powerRows(records)
      var tables = [record(532, count: 4, band: 2, last: 0, kind: 5)]
      write(bitmap(rows), 44, &tables[0])
      let pad = padded(rows)
      for (band, channels, offset) in [(1, channels2, 0), (2, channels5, channels2.count)] {
        for start in stride(from: 0, to: channels.count, by: 8) {
          var count = min(8, channels.count - start)
          if country != "XZ" && band == 1 && start == 8 { count = 5 }
          var command = record(
            44 + count * 122, count: count, band: band, last: start + 8 >= channels.count ? 1 : 0,
            kind: 0)
          command[0] = 3
          command[1] = 10
          write(Array(country.utf8), 8, &command)
          write(pad, 12, &command)
          for slot in 0..<count {
            let row = rows[offset + start + slot]
            let dense = groups.enumerated().flatMap { i, group in
              Array(row[i * 36..<i * 36 + columns[group]!.count])
            }
            var expanded = [UInt8]()
            for descriptor in descriptors {
              let src = descriptor[0]
              let kind = descriptor[1]
              let stride = descriptor[2]
              if kind == 0 {
                expanded.append(dense[src])
              } else {
                let steps = kind == 1 && src == 4 ? 1 : 3
                let deltas = kind == 1 ? [0, 4, 6] : [0, 3, 5]
                for step in 0..<steps { expanded += deltas.map { dense[src + step * stride + $0] } }
              }
            }
            try check(expanded.count == 121)
            command[44 + slot * 122] = UInt8(channels[start + slot])
            write(expanded, 45 + slot * 122, &command)
          }
          tables.append(command)
        }
      }
      var sarCommand = record(144, count: 20, band: 1, last: 1, kind: 1)
      write(Array(country.utf8), 8, &sarCommand)
      var sarRows = Array(repeating: Array(repeating: "x", count: 4), count: 20)
      for row in sar[0].rows { sarRows[try subband(row.label, count: 20)] = row.cells }
      for (index, cells) in sarRows.enumerated() {
        sarCommand[44 + index * 5] = UInt8(index)
        write(cells.map { cell($0, power: false) }, 45 + index * 5, &sarCommand)
      }
      tables.append(sarCommand)
      var commonCommand = record(58, count: 13, band: 1, last: 1, kind: 4)
      for row in common[0].rows {
        guard row.label.count == 5, row.label.hasPrefix("ch"),
          row.label.dropFirst(2).utf8.allSatisfy({ (48...57).contains($0) }),
          let channel = Int(row.label.dropFirst(2)), (1...13).contains(channel)
        else {
          throw Neo26B123RegulatoryPolicyError.invalid("Invalid common-path regulatory channel.")
        }
        commonCommand[43 + channel] = cell(row.cells[0], power: false)
      }
      tables.append(commonCommand)
      var sdbCommand = record(265, count: 17, band: 1, last: 1, kind: 2)
      for (index, cells) in sdb.enumerated() {
        sdbCommand[44 + index * 13] = UInt8(index)
        write(cells.map { cell($0, power: false) }, 45 + index * 13, &sdbCommand)
      }
      tables.append(sdbCommand)
      var dsa: UInt8 = 0
      for group in db {
        for row in group.rows where row.label == country { dsa = octal(row.cells[75]) }
      }
      let modeRecords = modes(country, dsa: dsa)
      var result =
        Array("J7RP".utf8) + little(1, 2) + Array(country.utf8) + [
          UInt8(modeRecords.count), 13, 0, 0, 0, 0, 0, 0,
        ]
      result += modeRecords.flatMap { $0 }
      result += tables.flatMap { $0 }
      write(little(result.count, 4), 12, &result)
      return try Self.validatePolicy(Data(result), country: country)
    }

    // Independently implemented from the CP2 J7RP v1/v2 byte-format contract.
    // No Python producer or GPL driver implementation is incorporated here.
    private static let sixGroups = [
      "ofdm", "ru26", "ru52", "ru106", "ru242", "ru484", "ru996", "ru996X2",
    ]
    private static let channels6 =
      [2] + (1...233).filter { $0 != 231 && $0 & 1 == 1 && width6($0) != 255 }

    static func width6(_ channel: Int) -> Int {
      if channel == 2 { return 0 }
      guard (1...233).contains(channel) else { return 255 }
      let delta = channel - 1
      if delta & 3 == 0 { return 0 }
      if delta & 7 == 2 { return 1 }
      if delta & 15 == 6 { return 2 }
      if delta & 31 == 14 { return 3 }
      return 255
    }

    private static func projection(_ row: [UInt8]) -> [UInt8] {
      let dense = groups.enumerated().flatMap { i, group in
        Array(row[i * 36..<i * 36 + columns[group]!.count])
      }
      var result = [UInt8]()
      for descriptor in descriptors {
        let source = descriptor[0]
        let kind = descriptor[1]
        let stride = descriptor[2]
        if kind == 0 {
          result.append(dense[source])
          continue
        }
        let deltas = kind == 1 ? [0, 4, 6] : [0, 3, 5]
        for repeatIndex in 0..<(source == 4 ? 1 : 3) {
          result += deltas.map { dense[source + repeatIndex * stride + $0] }
        }
      }
      return result
    }

    private static func sixRows(_ power: [Group]) throws -> [[UInt8]] {
      var rows = Array(repeating: Array(repeating: UInt8(196), count: 540), count: channels6.count)
      for group in power {
        let source = groups.firstIndex(of: group.name)!
        for row in group.rows {
          let pieces = row.label.components(separatedBy: "-")
          try check(
            (1...3).contains(pieces.count) && pieces[0].hasPrefix("ch") && pieces[0].count == 5
              && pieces[0].dropFirst(2).utf8.allSatisfy { (48...57).contains($0) })
          let start = Int(pieces[0].dropFirst(2))!
          let cdd = pieces.last == "cdd"
          try check(pieces.count != 3 || (cdd && pieces[1] != "cdd"))
          let end: Int
          if pieces.count > 1 && pieces[1] != "cdd" {
            try check(pieces[1].count == 3 && pieces[1].utf8.allSatisfy { (48...57).contains($0) })
            end = Int(pieces[1])!
          } else {
            end = start
          }
          try check(channels6.contains(start) && channels6.contains(end))
          let ws = width6(start)
          let we = width6(end)
          var channel = start
          var destination = source
          var offset = 0
          if pieces.count > 1 && ws != 0 {
            channel = end
            if [11, 12, 13].contains(source) {
              destination = ws + 11
            } else if source == 1 {
              if ws == we {
                destination = 2
                offset = 8
              } else if (ws == 2 && we == 1) || (ws == 3 && we == 2) {
                destination = cdd ? 3 : 2
                offset = cdd ? 0 : 16
              } else if ws == 3 && we == 1 {
                destination = 3
                offset = cdd ? 16 : 8
              } else {
                destination = 2
                offset = (ws - 1) * 8
              }
            }
          }
          try check(offset + row.cells.count <= columns[groups[destination]]!.count)
          let index = channels6.firstIndex(of: channel)!
          write(row.cells.map { cell($0) }, destination * 36 + offset, &rows[index])
          if source == 1 && (pieces.count == 1 || ws == 0) && (ws > 0 || start == 2) {
            write(row.cells.map { cell($0) }, 72, &rows[index])
          }
        }
      }
      return rows
    }

    private static func validateSixMatrix(_ matrix: Group) throws {
      try check(
        matrix.columns.count == 116
          && Array(matrix.columns.suffix(6)) == [
            "vht40", "vht80", "vht160", "c2clpi", "vlpp2p", "flag",
          ])
      let channelNames = matrix.columns.prefix(110)
      let channelOrder = try channelNames.map { name -> Int in
        try check(name.hasPrefix("6g") && integer(String(name.dropFirst(2))))
        guard let channel = Int(name.dropFirst(2)) else {
          throw Neo26B123RegulatoryPolicyError.invalid("Invalid 6 GHz matrix channel.")
        }
        return channel
      }
      try check(channelOrder == channels6)
      // Validate every matrix mode set, including countries which have no VLP power section.
      for row in matrix.rows {
        for token in row.cells.prefix(110) {
          let parts = token.components(separatedBy: "/")
          try check(
            !parts.isEmpty && ["0", "1", "2", "3"].contains(parts[0])
              && parts.dropFirst().allSatisfy { ["1", "2", "3"].contains($0) }
              && Set(parts).count == parts.count)
        }
      }
    }

    private static func extend(
      _ baseline: Data, country: String, power: [Group], matrix: Group
    ) throws -> Data? {
      _ = try Self.validatePolicy(baseline, country: country)
      try validateSixMatrix(matrix)
      guard let permission = matrix.rows.first(where: { $0.label == country }) else { return nil }
      let rows = try sixRows(power)
      let projected = rows.map(projection)
      var mask: UInt64 = 0
      for (index, channel) in channels6.enumerated() where channel != 2 && (channel - 1) & 3 == 0 {
        if permission.cells[index].components(separatedBy: "/").contains("2")
          && projected[index].contains(where: { $0 != 196 && $0 != 127 })
        {
          mask |= UInt64(1) << ((channel - 1) / 4)
        }
      }
      guard mask != 0 else { return nil }
      var pad = Array(repeating: UInt8(0), count: 32)
      for (channel, row) in zip(channels6, rows) {
        if (4...4 + width6(channel)).allSatisfy({
          Int(Int8(bitPattern: row[$0 * 36])) - Int(Int8(bitPattern: row[$0 * 36 + 10])) >= 10
        }) {
          pad[channel >> 3] |= UInt8(1 << (channel & 7))
        }
      }
      var extensionBytes = Array("6GRP".utf8) + [1, 14, 28, 0]
      extensionBytes += (0..<8).map { UInt8(truncatingIfNeeded: mask >> ($0 * 8)) }
      extensionBytes += Array(country.utf8) + [1, 0, 0, 0, 0, 0]
      for cid: UInt8 in [0x5d, 0x95] {
        for start in stride(from: 0, to: channels6.count, by: 8) {
          let count = min(8, channels6.count - start)
          let size = 44 + count * (cid == 0x5d ? 122 : 33)
          var body = Array(repeating: UInt8(0), count: size)
          body[4] = UInt8(count)
          body[5] = 3
          body[6] = start + count == channels6.count ? 1 : 0
          if cid == 0x5d {
            body[0] = 3
            body[1] = 0x2a
            write(little(size, 2), 2, &body)
            write(Array(country.utf8), 8, &body)
            write(pad, 12, &body)
          }
          for slot in 0..<count {
            let at = 44 + slot * (cid == 0x5d ? 122 : 33)
            body[at] = UInt8(channels6[start + slot])
            write(
              cid == 0x5d ? projected[start + slot] : Array(repeating: 127, count: 32), at + 1,
              &body)
          }
          extensionBytes += [cid, 0] + little(size, 2) + body
        }
      }
      try check(extensionBytes.count == 18418)
      var result = Array(baseline) + extensionBytes
      write(little(2, 2), 4, &result)
      write(little(result.count, 4), 12, &result)
      return try Self.validatePolicy(Data(result), country: country)
    }

    /// Opt-in host archives only. Binding revision zero is not a firmware command ABI.
    /// The installer deployment path continues to use derive(), which emits only v1/v2.
    public static func archiveLPIInputs(_ inputs: [String: Data]) throws -> [String: Data] {
      try archiveLPIInputs(inputs, authenticated: true)
    }

    static func archiveLPIInputs(
      _ inputs: [String: Data],
      authenticated: Bool,
      baseline providedBaseline: [String: Data]? = nil
    ) throws -> [String: Data] {
      let baseline = try providedBaseline ?? deriveLegacy(inputs, authenticated: authenticated)
      let powers = try sections(
        inputs["IZUBA_TxPwrLimit6G_MT79x1.dat"]!, name: "IZUBA_TxPwrLimit6G_MT79x1.dat",
        expected: columns.filter { sixGroups.contains($0.key) }, allowY: true, sixGHz: true)
      // Legacy-only inputs may have an empty LP section. They grant no LPI
      // authority and do not need a 6 GHz matrix to remain usable as v1.
      guard
        powers.contains(where: { key, groups in
          key.hasSuffix(",LP") && groups.contains { !$0.rows.isEmpty }
        })
      else { return [:] }
      let matrix = try database(inputs["IZUBA_db.dat"]!).first { $0.name == "6gCC" }!
      try validateSixMatrix(matrix)
      var outputs = [String: Data]()
      for permission in matrix.rows.sorted(by: { $0.label < $1.label }) {
        try Task.checkCancellation()
        let country = permission.label
        guard country != "XZ", country.utf8.count == 2,
          country.utf8.allSatisfy({ (65...90).contains($0) }),
          let v1 = baseline["mediatek/mt7932/policy/" + country + ".bin"]
        else { continue }
        var sections = [[UInt8]]()
        for (name, classID, mode) in [("VLP", 1, "2"), ("LP", 2, "1")] {
          guard let power = powers[country + "," + name] else { continue }
          let rows = try sixRows(power)
          let values = rows.map(projection)
          var mask: UInt64 = 0
          for (index, channel) in channels6.enumerated()
          where channel != 2 && (channel - 1) & 3 == 0 {
            if permission.cells[index].components(separatedBy: "/").contains(mode)
              && values[index].contains(where: { $0 != 196 && $0 != 127 })
            {
              mask |= UInt64(1) << ((channel - 1) / 4)
            }
          }
          guard mask != 0 else { continue }
          var pad = Array(repeating: UInt8(0), count: 32)
          for (channel, row) in zip(channels6, rows) {
            if (4...4 + width6(channel)).allSatisfy({
              Int(Int8(bitPattern: row[$0 * 36])) - Int(Int8(bitPattern: row[$0 * 36 + 10])) >= 10
            }) {
              pad[channel >> 3] |= UInt8(1 << (channel & 7))
            }
          }
          var section = [UInt8(classID), classID == 2 ? 1 : 0, 1, 110]
          section += little(13476, 4)
          section += (0..<8).map { UInt8(truncatingIfNeeded: mask >> ($0 * 8)) }
          section += Array(country.utf8) + Array(repeating: UInt8(0), count: 6) + pad
          for (channel, projected) in zip(channels6, values) {
            section.append(UInt8(channel))
            section += projected
          }
          try check(section.count == 13476)
          sections.append(section)
        }
        guard sections.contains(where: { $0[0] == 2 }) else { continue }
        var directory = Array("6GCL".utf8) + [1, UInt8(sections.count), 0, 0]
        directory += little(16 + 13476 * sections.count, 4) + [0, 0, 0, 0]
        var archive = Array(v1) + directory + sections.flatMap { $0 }
        write(little(3, 2), 4, &archive)
        write(little(archive.count, 4), 12, &archive)
        outputs["mediatek/mt7932/policy-v3/" + country + ".bin"] = Data(archive)
      }
      if authenticated {
        try check(outputs.count == 144)
        let relative = Dictionary(
          uniqueKeysWithValues: outputs.map {
            (String($0.key.dropFirst("mediatek/mt7932/".count)), $0.value)
          })
        try verifyOutputs(relative, pins: [:], inventory: outputV3ArchiveInventorySHA256)
      }
      return outputs
    }

    public static func derive(_ inputs: [String: Data]) throws -> [String: Data] {
      try derive(inputs, authenticated: true)
    }
    static func inventoryDigest(_ outputs: [String: Data]) -> String {
      let records = outputs.keys.sorted().map { "\($0)\t\(outputs[$0]!.sha256)\n" }.joined()
      return Data(records.utf8).sha256
    }
    static func verifyOutputs(
      _ outputs: [String: Data], pins: [String: String], inventory: String
    ) throws {
      for (name, expected) in pins {
        try check(outputs[name]?.sha256 == expected)
      }
      try check(inventoryDigest(outputs) == inventory)
    }
    // Internal entry point permits synthetic grammar fixtures; production always pins inputs.
    static func derive(_ inputs: [String: Data], authenticated: Bool) throws -> [String: Data] {
      var result = try deriveLegacy(inputs, authenticated: authenticated)
      // v3 remains an opt-in unbound archive. Bind only authenticated LP/VLP
      // records under a new path that older kernels never open.
      for (path, archive) in try archiveLPIInputs(
        inputs, authenticated: authenticated, baseline: result)
      {
        var bytes = Array(archive)
        var at = 16 + Int(bytes[8]) * 328
        for _ in 0..<13 { at += Int(bytes[at + 2]) | (Int(bytes[at + 3]) << 8) }
        write(little(4, 2), 4, &bytes)
        bytes[at + 6] = 1  // SPEC 2026-10-31 binding revision
        let country = String(path.suffix(6).prefix(2))
        let data = try Self.validatePolicy(Data(bytes), country: country)
        result[path.replacingOccurrences(of: "policy-v3/", with: "policy-v4/")] = data
      }
      if authenticated {
        let bound = result.filter { $0.key.hasPrefix("mediatek/mt7932/policy-v4/") }
        let relative = Dictionary(
          uniqueKeysWithValues: bound.map {
            (String($0.key.dropFirst("mediatek/mt7932/".count)), $0.value)
          })
        try verifyOutputs(relative, pins: [:], inventory: outputV4InventorySHA256)
      }
      return result
    }
    private static func deriveLegacy(_ inputs: [String: Data], authenticated: Bool) throws
      -> [String:
      Data]
    {
      for (name, sha) in inputSHA256 {
        guard let data = inputs[name] else {
          throw Neo26B123RegulatoryPolicyError.invalid("Missing regulatory input: \(name)")
        }
        try check(!authenticated || data.sha256 == sha)
      }
      let power = try sections(
        inputs["IZUBA_TxPwrLimit_MT79x1.dat"]!, name: "IZUBA_TxPwrLimit_MT79x1.dat",
        expected: columns, allowY: true)
      let sar = try sections(
        inputs["IZUBA_TxPwrLimit_SAR.dat"]!, name: "IZUBA_TxPwrLimit_SAR.dat",
        expected: ["tab": sarColumns], allowY: false)
      let common = try sections(
        inputs["IZUBA_TxPwrLimit_2gCommonPath.dat"]!, name: "IZUBA_TxPwrLimit_2gCommonPath.dat",
        expected: nil, allowY: false)
      let db = try database(inputs["IZUBA_db.dat"]!)
      let sixPower = try sections(
        inputs["IZUBA_TxPwrLimit6G_MT79x1.dat"]!, name: "IZUBA_TxPwrLimit6G_MT79x1.dat",
        expected: columns.filter { sixGroups.contains($0.key) }, allowY: true, sixGHz: true)
      let sdb = try simultaneous(inputs["IZUBA_TxPwrLimit_SDB.dat"]!)
      let databaseCountries = Set(db.first { $0.name == "2gCC" }!.rows.map(\.label))
      let candidates = Set(power.keys).intersection(sar.keys).intersection(common.keys)
        .intersection(
          databaseCountries)
      let countries = candidates.filter { country in
        !rejectedCountries.contains(country) && country.utf8.count == 2
          && country.utf8.allSatisfy { (65...90).contains($0) }
      }.sorted()
      try check(countries.contains("XZ") && countries.contains("US"))
      var result = [String: Data]()
      for country in countries {
        try Task.checkCancellation()
        let name = "mediatek/mt7932/policy/" + (country == "XZ" ? "world-XZ" : country) + ".bin"
        let bytes = try build(
          country, power: power[country]!, sar: sar[country]!, common: common[country]!, db: db,
          sdb: sdb)
        result[name] = bytes
      }
      if authenticated {
        try check(result.count == 244)
        try verifyOutputs(result, pins: outputSHA256, inventory: outputInventorySHA256)
      }
      var v2 = [String: Data]()
      for country in countries where country != "XZ" {
        try Task.checkCancellation()
        guard let power = sixPower[country + ",VLP"] else { continue }
        if let bytes = try extend(
          result["mediatek/mt7932/policy/" + country + ".bin"]!,
          country: country, power: power, matrix: db.first { $0.name == "6gCC" }!)
        {
          v2["mediatek/mt7932/policy-v2/" + country + ".bin"] = bytes
        }
      }
      if authenticated {
        try check(v2.count == 133)
        let relative = Dictionary(
          uniqueKeysWithValues: v2.map {
            (String($0.key.dropFirst("mediatek/mt7932/".count)), $0.value)
          })
        try verifyOutputs(relative, pins: [:], inventory: outputV2InventorySHA256)
      }
      result.merge(v2) { _, new in new }
      return result
    }

    public static func validatePolicy(_ data: Data, country: String) throws -> Data {
      let alpha = Data(country.utf8)
      try require(
        data.startIndex == 0 && alpha.count == 2 && alpha.allSatisfy { (65...90).contains($0) }
          && (16...65536).contains(data.count) && data.prefix(4) == Data("J7RP".utf8),
        "Invalid radio policy envelope.")
      let version = try data.little(4, 2)
      try require(
        [1, 2, 4].contains(version) && (version != 1 || data.count <= 16384),
        "Unsupported radio policy version or size.")
      try require(
        try data.part(6, 2) == alpha
          && (2...3).contains(Int(data[8])) && data.part(9, 3) == Data([13, 0, 0])
          && data.little(12, 4) == data.count, "Invalid radio policy header.")
      var at = 16
      for _ in 0..<Int(data[8]) {
        try require(at <= data.count - 328, "Truncated radio policy mode.")
        try require(
          try data.little(at, 4) == 0 && (1...320).contains(data.little(at + 4, 4)),
          "Invalid radio policy mode.")
        at += 328
      }
      var tables = [Data]()
      for index in 0..<13 {
        try require(at <= data.count - 44, "Truncated radio policy table.")
        let size = try data.little(at + 2, 2)
        try require(
          size >= 44 && size <= min(1020, data.count - at), "Invalid radio policy table length.")
        let table = try data.part(at, size)
        if (1...9).contains(index) {
          var count = [2, 9].contains(index) ? 5 : 8
          if index == 2 && country == "XZ" { count = 6 }
          try require(
            table.prefix(2) == Data([3, 10]) && table[4] == count
              && table[5] == (index <= 2 ? 1 : 2) && table[6] == ([2, 9].contains(index) ? 1 : 0)
              && table[7] == 0 && (try table.part(8, 4)) == alpha + Data([0, 0])
              && size == 44 + count * 122, "Invalid radio country power table.")
          if country == "XZ" {
            if index <= 2 {
              for row in 0..<count {
                try require(
                  Int(table[44 + row * 122]) == (index - 1) * 8 + row + 1,
                  "Invalid world-policy channel order.")
              }
            }
            if index > 1 {
              try require(
                try table.part(12, 32) == tables[1].part(12, 32),
                "Inconsistent world-policy identity.")
            }
          }
        } else {
          let k = index == 0 ? 0 : index - 9
          try require(
            size == [532, 144, 58, 265][k] && table.prefix(2) == Data([0, 2])
              && table[7] == [5, 1, 4, 2][k], "Invalid original radio policy record.")
          if index == 10 {
            try require(
              try table.part(8, 4) == alpha + Data([0, 0]), "Invalid radio policy country.")
          }
        }
        tables.append(table)
        at += size
      }
      if version == 2 { at = try policy6GHz(data, at: at, alpha: alpha) }
      if version == 4 { at = try policy6GHzClasses(data, at: at, alpha: alpha) }
      try require(at == data.count, "Trailing radio policy data.")
      return data
    }
    // J7RP v4: bound class records, never firmware envelopes or SP data.
    private static func policy6GHzClasses(_ data: Data, at start: Int, alpha: Data) throws -> Int {
      let directory = try data.part(start, 16)
      try require(
        directory.prefix(4) == Data("6GCL".utf8) && directory[4] == 1
          && (1...2).contains(directory[5]) && directory[6] == 1 && directory[7] == 0
          && (try directory.little(8, 4)) == data.count - start
          && directory[12..<16].allSatisfy { $0 == 0 }, "Invalid bound class directory.")
      let channels =
        [2]
        + (1...233).filter {
          $0 != 231 && $0 & 1 == 1 && Neo26B123RegulatoryPolicy.width6($0) != 255
        }
      var at = start + 16
      var previous: UInt8 = 0
      for _ in 0..<Int(directory[5]) {
        let section = try data.part(at, 13476)
        let id = section[0]
        try require(
          [1, 2].contains(id) && id > previous && section[1] == (id == 2 ? 1 : 0)
            && section[2] == 1 && section[3] == 110 && (try section.little(4, 4)) == 13476
            && section[15] & 0xf8 == 0 && section[8..<16].contains(where: { $0 != 0 })
            && section[16..<18] == alpha && section[18..<24].allSatisfy { $0 == 0 },
          "Invalid bound class section.")
        for (index, channel) in channels.enumerated() {
          let record = try section.part(56 + index * 122, 122)
          try require(record[0] == channel, "Invalid class channel order.")
          if channel & 3 == 1
            && section[8 + ((channel - 1) / 4) / 8]
              & UInt8(1 << (((channel - 1) / 4) % 8)) != 0
          {
            try require(
              record.dropFirst().contains { $0 != 196 && $0 != 127 },
              "Class primary has no power data.")
          }
        }
        previous = id
        at += 13476
      }
      try require(previous == 2, "Missing LPI class.")
      return at
    }
    // Swift validation of the CP2 v2 parser contract, independently written from its spec.
    private static func policy6GHz(_ data: Data, at start: Int, alpha: Data) throws -> Int {
      let header = try data.part(start, 24)
      try require(
        header.prefix(4) == Data("6GRP".utf8)
          && header[4] == 1 && header[5] == 14 && (1...32).contains(header[6])
          && header[7] == 0 && header[15] & 0xf8 == 0
          && header[8..<16].contains(where: { $0 != 0 })
          && header[16..<18] == alpha && header[18] == 1
          && header[19..<24].allSatisfy { $0 == 0 }, "Invalid 6 GHz policy header.")
      var at = start + 24
      var selectors = Set<UInt8>()
      for _ in 0..<Int(header[6]) {
        let wrapper = try data.part(at, 4)
        let size = try wrapper.little(2, 2)
        try require(
          [0x5d, 0x95].contains(wrapper[0]) && wrapper[1] == 0
            && (44...1020).contains(size), "Invalid 6 GHz policy record.")
        let body = try data.part(at + 4, size)
        let count = Int(body[4])
        try require(
          (1...8).contains(count) && body[5] == 3 && body[6] <= 1 && body[7] == 0,
          "Invalid 6 GHz page identity.")
        if wrapper[0] == 0x5d {
          try require(
            try body.prefix(2) == Data([3, 0x2a]) && body.little(2, 2) == size
              && body.part(8, 4) == alpha + Data([0, 0]) && size == 44 + 122 * count,
            "Invalid 6 GHz native page.")
          let selector = body[44]
          if [2, 15].contains(selector) {
            try require(
              count == 8 && size == 1020 && selectors.insert(selector).inserted,
              "Invalid or duplicate 6 GHz association page.")
          }
        } else {
          try require(
            body.prefix(4) == Data(repeating: 0, count: 4)
              && body[8..<44].allSatisfy { $0 == 0 } && size == 44 + 33 * count,
            "Invalid 6 GHz legacy page.")
          for index in 0..<count {
            try require(
              body[(45 + index * 33)..<(77 + index * 33)].allSatisfy { $0 == 127 },
              "Invalid 6 GHz legacy sentinel.")
          }
        }
        at += 4 + size
      }
      try require(selectors == [2, 15], "Missing 6 GHz association pages.")
      return at
    }

  }
#endif
