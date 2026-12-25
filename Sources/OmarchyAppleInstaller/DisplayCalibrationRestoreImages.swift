// SPDX-License-Identifier: MIT
// Ported from aurora-silicon/aurora-installer DisplayCalibrationRestoreImages.swift.
#if os(macOS)
  import Foundation

  /// Per-model display calibration tables (`System/Library/Display/<Model>/`)
  /// from the System volume of the stub's restore image.
  public struct DisplayCalibrationSource: Sendable {
    public static let displayPath = "System/Library/Display"

    public let build: String
    public let machine: String
    public let target: String
    public let recipeSHA256: String
    public let recipeData: Data
    public let sourceURL: URL
    public let sourceSizeBytes: UInt64
    public let sourceSHA256: String
    /// Expected relative paths inside the extracted recipe directory.
    public let outputPaths: [String]

    public func packageName(for fileName: String) -> String {
      "apple/display/\(machine)/\(fileName)"
    }

    public func fallbackName(for fileName: String) -> String {
      "display/\(machine)/\(fileName)"
    }
  }

  public enum DisplayCalibrationRestoreImages {
    struct Image: Codable, Equatable, Sendable {
      enum CodingKeys: String, CodingKey {
        case build, url, boards, recipes, sha256
        case sizeBytes = "size_bytes"
      }
      let build: String
      let url: String
      let sizeBytes: UInt64
      let sha256: String
      let boards: [String: String]
      let recipes: [String: String]
    }

    struct Index: Codable, Equatable, Sendable {
      let schema: Int
      let kind: String
      let images: [Image]
    }

    static func decodeIndex(_ bytes: Data) throws -> Index {
      let index = try JSONDecoder().decode(Index.self, from: bytes)
      try wave2Require(
        index.schema == 1 && index.kind == "aurora-display-calibration-restore-images"
          && index.images.count <= 64,
        "Invalid display calibration restore image list."
      )
      var urls = Set<String>()
      for image in index.images {
        guard let url = URL(string: image.url),
          CompiledHardwareCapabilityCeiling.isAllowedIPSWURL(url),
          image.build.range(of: #"\A[0-9A-Za-z]{1,16}\z"#, options: .regularExpression) != nil,
          urls.insert(image.url).inserted,
          image.sizeBytes > 0,
          wave2IsValidSHA256Hex(image.sha256),
          image.recipes.values.allSatisfy(wave2IsValidSHA256Hex),
          Set(image.boards.values) == Set(image.recipes.keys)
        else {
          throw Wave2FirmwareError("Invalid display calibration restore image entry.")
        }
      }
      return index
    }

    static func embeddedIndex() throws -> Data {
      let bytes = EmbeddedDisplayCalibrationRecipes.index
      try wave2Require(
        bytes.wave2SHA256Hex == EmbeddedDisplayCalibrationRecipes.indexSHA256,
        "Display calibration restore image list SHA-256 mismatch."
      )
      return bytes
    }

    public static func covers(stubSource: URL, machine: String) throws -> Bool {
      try covers(stubSource: stubSource, machine: machine, index: embeddedIndex())
    }

    static func covers(stubSource: URL, machine: String, index bytes: Data) throws -> Bool {
      guard
        let image = try decodeIndex(bytes).images.first(where: {
          $0.url == stubSource.absoluteString
        })
      else {
        return false
      }
      return image.boards[machine + "ap"] != nil
    }

    public static func source(stubSource: URL, machine: String) throws -> DisplayCalibrationSource {
      try source(
        stubSource: stubSource,
        machine: machine,
        index: embeddedIndex(),
        recipes: EmbeddedDisplayCalibrationRecipes.recipes
      )
    }

    static func source(
      stubSource: URL,
      machine: String,
      index bytes: Data,
      recipes: [String: Data]
    ) throws -> DisplayCalibrationSource {
      let pin = try decodeIndex(bytes)
      guard let image = pin.images.first(where: { $0.url == stubSource.absoluteString }) else {
        throw Wave2FirmwareError("No display calibration recipe for this stub's restore image.")
      }
      guard let target = image.boards[machine + "ap"] else {
        throw Wave2FirmwareError(
          "The restore image \(image.build) carries no display calibration tables for \(machine)."
        )
      }
      try wave2Require(
        machine.range(of: #"\A[a-z][a-z0-9]{0,31}\z"#, options: .regularExpression) != nil
          && target.range(of: #"\A[a-z][a-z0-9]{0,31}\z"#, options: .regularExpression) != nil,
        "Invalid display calibration board name."
      )
      guard let digest = image.recipes[target],
        let recipeBytes = recipes["\(image.build)-\(target).json"]
      else {
        throw Wave2FirmwareError("No display calibration recipe for \(target) in \(image.build).")
      }
      try wave2Require(
        recipeBytes.wave2SHA256Hex == digest,
        "Display calibration recipe SHA-256 mismatch."
      )
      let outputPaths = try validateRecipe(
        recipeBytes,
        expectedURL: image.url,
        expectedSizeBytes: image.sizeBytes,
        expectedSHA256: image.sha256,
        target: target
      )
      guard let sourceURL = URL(string: image.url) else {
        throw Wave2FirmwareError("Invalid display calibration URL.")
      }
      return DisplayCalibrationSource(
        build: image.build,
        machine: machine,
        target: target,
        recipeSHA256: digest,
        recipeData: recipeBytes,
        sourceURL: sourceURL,
        sourceSizeBytes: image.sizeBytes,
        sourceSHA256: image.sha256,
        outputPaths: outputPaths
      )
    }

    static func validateRecipe(
      _ data: Data,
      expectedURL: String,
      expectedSizeBytes: UInt64,
      expectedSHA256: String,
      target: String
    ) throws -> [String] {
      guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        let source = object["source"] as? [String: Any],
        let url = source["url"] as? String,
        let size = wave2IsExactUInt64(source["size_bytes"]),
        let sha = source["sha256"] as? String,
        let files = object["files"] as? [[String: Any]],
        !files.isEmpty
      else {
        throw Wave2FirmwareError("Malformed display calibration recipe structure.")
      }
      try wave2Require(
        url == expectedURL && size == expectedSizeBytes && sha == expectedSHA256,
        "Display calibration recipe names another restore image."
      )
      let prefix = DisplayCalibrationSource.displayPath + "/"
      var outputPaths = [String]()
      var seenNames = Set<String>()
      for entry in files {
        guard let name = entry["name"] as? String,
          let src = entry["source"] as? String,
          let transform = entry["transform"] as? String,
          let entrySize = wave2IsExactUInt64(entry["size"]),
          name == src,
          transform == "identity",
          entrySize > 0,
          name.hasPrefix(prefix)
        else {
          throw Wave2FirmwareError("Invalid display calibration recipe entry.")
        }
        let parts = name.dropFirst(prefix.count).split(
          separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2,
          parts[0].lowercased() == target,
          parts[1] != "dven.bin",
          !parts[1].hasSuffix(".im4p"),
          !parts[1].hasPrefix("."),
          String(parts[1]).range(
            of: #"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z"#, options: .regularExpression) != nil,
          seenNames.insert(name).inserted
        else {
          throw Wave2FirmwareError("Disallowed display calibration recipe output path: \(name)")
        }
        outputPaths.append(name)
      }
      return outputPaths.sorted()
    }
  }
#endif
