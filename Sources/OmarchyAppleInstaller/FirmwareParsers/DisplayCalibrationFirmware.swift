// SPDX-License-Identifier: MIT
// Ported from aurora-silicon/aurora-installer DisplayCalibrationFirmware.swift.
#if os(macOS)
  import Foundation

  /// Validation and extraction of per-panel and per-model Apple display
  /// calibration records (`ADCL`, `dCfg`, and `dven`).
  ///
  /// Raw records stay untouched in the fallback archive (`all_firmware.tar.gz`)
  /// while vendor firmware carries deterministic, serial-free paths under
  /// `apple/display/`.
  public enum DisplayCalibrationFirmware {
    public static let adclPackageName = "apple/display/adcl.bin"
    public static let dcfgPackageName = "apple/display/dcfg.bin"
    public static let maximumRecordBytes = 32 << 20
    public static let lcdaMagic = Data("LCDA".utf8)

    public static func dvenPackageName(machine: String) -> String {
      "apple/display/\(machine)/dven.bin"
    }

    public static func dvenFallbackName(machine: String) -> String {
      "display/\(machine)/\(machine)-dven.im4p"
    }

    /// Extract the `LCDA` payload from a factory `ADCL-*` IMG4 (or `comb`
    /// wrapping an `IMG4`) record.
    public static func extractADCL(_ record: Data) throws -> Data {
      let payload = try extractFactoryIM4P(record, expectedType: "ADCL")
      try wave2Require(
        payload.count >= 12 && payload.prefix(4) == lcdaMagic,
        "Display ADCL calibration payload lacks LCDA header."
      )
      return payload
    }

    /// Extract the DER payload from a factory `dCfg-*` IMG4 (or `comb`
    /// wrapping an `IMG4`) record.
    public static func extractDCfg(_ record: Data) throws -> Data {
      let payload = try extractFactoryIM4P(record, expectedType: "dCfg")
      try wave2Require(!payload.isEmpty, "Display dCfg calibration payload is empty.")
      let outer = try Wave2FirmwareDER.element(payload, at: 0, limit: payload.count)
      try wave2Require(
        outer.tag == 0x30 && outer.whole == 0..<payload.count,
        "Display dCfg calibration payload is not a complete DER sequence."
      )
      return payload
    }

    /// Decode an `Ap,DisplayVendorCalibration` (`*-dven.im4p`) component and
    /// verify its `dven` IM4P type and `LCDA` payload header.
    public static func extractVendorCalibration(_ image: Data) throws -> Data {
      let data = Data(image)
      try wave2Require(
        !data.isEmpty && data.count <= maximumRecordBytes,
        "Display vendor calibration image exceeds its budget."
      )
      let decoded = try Wave2FirmwareImage.decode(data, maximumBytes: maximumRecordBytes)
      try wave2Require(
        decoded.type == "dven" && decoded.bytes.count >= 12
          && decoded.bytes.prefix(4) == lcdaMagic,
        "Display vendor calibration is not a dven LCDA payload."
      )
      return decoded.bytes
    }

    /// Unwrap `IMG4 { IM4P, ... }` or `comb { fdrd: IMG4 { IM4P, ... }, ... }`
    /// and decode the inner `IM4P` matching `expectedType`.
    static func extractFactoryIM4P(_ input: Data, expectedType: String) throws -> Data {
      let data = Data(input)
      try wave2Require(
        !data.isEmpty && data.count <= maximumRecordBytes,
        "Display calibration record exceeds its budget."
      )
      let outer = try Wave2FirmwareDER.element(data, at: 0, limit: data.count)
      try wave2Require(
        outer.tag == 0x30 && outer.whole.count == data.count,
        "Invalid display calibration envelope."
      )
      let parts = try Wave2FirmwareDER.children(data, outer)
      guard let first = parts.first else {
        throw Wave2FirmwareError("Empty display calibration envelope.")
      }
      let img4Data: Data
      if Wave2FirmwareDER.text(data, first, "IMG4") {
        img4Data = data
      } else if Wave2FirmwareDER.text(data, first, "comb") {
        var found: Data?
        for part in parts.dropFirst() {
          guard part.tag == 0x30 else { continue }
          let pair = try Wave2FirmwareDER.children(data, part)
          if pair.count == 2 && Wave2FirmwareDER.text(data, pair[0], "fdrd")
            && pair[1].tag == 0x04
          {
            try wave2Require(found == nil, "Duplicate fdrd entry in display calibration record.")
            found = data.subdata(in: pair[1].content)
          }
        }
        guard let unwrapped = found else {
          throw Wave2FirmwareError("Missing fdrd entry in combined display calibration record.")
        }
        img4Data = unwrapped
      } else {
        throw Wave2FirmwareError("Display calibration record is neither IMG4 nor comb.")
      }

      let img4 = try Wave2FirmwareDER.element(img4Data, at: 0, limit: img4Data.count)
      try wave2Require(
        img4.tag == 0x30 && img4.whole.count == img4Data.count,
        "Invalid display calibration IMG4 envelope."
      )
      let img4Parts = try Wave2FirmwareDER.children(img4Data, img4)
      try wave2Require(
        img4Parts.count >= 2 && Wave2FirmwareDER.text(img4Data, img4Parts[0], "IMG4")
          && img4Parts[1].tag == 0x30,
        "Display calibration payload is not an IMG4."
      )
      let im4pBytes = img4Data.subdata(in: img4Parts[1].whole)
      let decoded = try Wave2FirmwareImage.decode(im4pBytes, maximumBytes: maximumRecordBytes)
      try wave2Require(
        decoded.type == expectedType && !decoded.bytes.isEmpty,
        "Display calibration IM4P type mismatch."
      )
      return decoded.bytes
    }
  }
#endif
