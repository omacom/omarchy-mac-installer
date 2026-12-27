// SPDX-License-Identifier: MIT
// Ported from aurora-silicon/aurora-installer ISPANERestoreImages.swift.
#if os(macOS)
  import Foundation

  /// Camera ANE networks (`ispane.afpp`) from the System volume of the stub's
  /// restore image.
  public struct ISPANESource: Sendable {
    public static let afppPath = "System/Library/Isp/afpp"
    public static let fileName = "ispane.afpp"

    public let build: String
    public let board: String
    public let recipeSHA256: String
    public let recipeData: Data
    public let sourceURL: URL
    public let sourceSizeBytes: UInt64
    public let sourceSHA256: String

    public var sourcePath: String { "\(Self.afppPath)/\(board)/\(Self.fileName)" }
    public var packageName: String { "apple/ispane-\(board).afpp" }
    public var fallbackName: String { "isp/afpp/\(board)/\(Self.fileName)" }
  }

  public enum ISPANERestoreImages {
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
        index.schema == 1 && index.kind == "aurora-isp-ane-restore-images"
          && index.images.count <= 64,
        "Invalid camera ANE restore image list."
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
          throw Wave2FirmwareError("Invalid camera ANE restore image entry.")
        }
      }
      return index
    }

    static func embeddedIndex() throws -> Data {
      let bytes = EmbeddedISPANERecipes.index
      try wave2Require(
        bytes.wave2SHA256Hex == EmbeddedISPANERecipes.indexSHA256,
        "Camera ANE restore image list SHA-256 mismatch."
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

    public static func source(stubSource: URL, machine: String) throws -> ISPANESource {
      try source(
        stubSource: stubSource,
        machine: machine,
        index: embeddedIndex(),
        recipes: EmbeddedISPANERecipes.recipes
      )
    }

    static func source(
      stubSource: URL,
      machine: String,
      index bytes: Data,
      recipes: [String: Data]
    ) throws -> ISPANESource {
      let pin = try decodeIndex(bytes)
      guard let image = pin.images.first(where: { $0.url == stubSource.absoluteString }) else {
        throw Wave2FirmwareError("No camera ANE recipe for this stub's restore image.")
      }
      guard let board = image.boards[machine + "ap"] else {
        throw Wave2FirmwareError(
          "The restore image \(image.build) carries no camera ANE networks for \(machine)."
        )
      }
      try wave2Require(
        board == machine
          && board.range(of: #"\A[a-z][a-z0-9]{0,31}\z"#, options: .regularExpression) != nil,
        "Invalid camera ANE board name."
      )
      guard let digest = image.recipes[board],
        let recipeBytes = recipes["\(image.build)-\(board).json"]
      else {
        throw Wave2FirmwareError("No camera ANE recipe for \(board) in \(image.build).")
      }
      try wave2Require(
        recipeBytes.wave2SHA256Hex == digest,
        "Camera ANE recipe SHA-256 mismatch."
      )
      try validateRecipe(
        recipeBytes,
        expectedURL: image.url,
        expectedSizeBytes: image.sizeBytes,
        expectedSHA256: image.sha256,
        board: board
      )
      guard let sourceURL = URL(string: image.url) else {
        throw Wave2FirmwareError("Invalid camera ANE URL.")
      }
      return ISPANESource(
        build: image.build,
        board: board,
        recipeSHA256: digest,
        recipeData: recipeBytes,
        sourceURL: sourceURL,
        sourceSizeBytes: image.sizeBytes,
        sourceSHA256: image.sha256
      )
    }

    static func validateRecipe(
      _ data: Data,
      expectedURL: String,
      expectedSizeBytes: UInt64,
      expectedSHA256: String,
      board: String
    ) throws {
      guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        let source = object["source"] as? [String: Any],
        let url = source["url"] as? String,
        let size = wave2IsExactUInt64(source["size_bytes"]),
        let sha = source["sha256"] as? String,
        let files = object["files"] as? [[String: Any]],
        files.count == 1
      else {
        throw Wave2FirmwareError("Malformed camera ANE recipe structure.")
      }
      try wave2Require(
        url == expectedURL && size == expectedSizeBytes && sha == expectedSHA256,
        "Camera ANE recipe names another restore image."
      )
      let expectedPath = "\(ISPANESource.afppPath)/\(board)/\(ISPANESource.fileName)"
      let entry = files[0]
      guard let name = entry["name"] as? String,
        let src = entry["source"] as? String,
        let transform = entry["transform"] as? String,
        let entrySize = wave2IsExactUInt64(entry["size"]),
        name == expectedPath,
        src == expectedPath,
        transform == "identity",
        entrySize > 0
      else {
        throw Wave2FirmwareError("Camera ANE recipe entry does not match \(expectedPath).")
      }
    }
  }
#endif
