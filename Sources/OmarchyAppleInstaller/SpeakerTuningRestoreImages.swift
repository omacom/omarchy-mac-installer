// SPDX-License-Identifier: MIT
// Ported from aurora-silicon/aurora-installer SpeakerTuningRestoreImages.swift.
#if os(macOS)
  import CryptoKit
  import Foundation

  /// Verified sealed range recipe for extracting one Mac's per-model speaker
  /// tuning and AudioDSP component from Apple's pinned macOS release.
  public struct SpeakerTuningSource: Sendable {
    public static let tuningsPath = "System/Library/Audio/Tunings"
    public static let componentPath =
      "System/Library/Components/AudioDSP.component/Contents/MacOS/AudioDSP"

    public let release: String
    public let build: String
    public let acousticID: UInt32
    public let recipeSHA256: String
    public let recipeData: Data
    public let sourceURL: URL
    public let sourceSizeBytes: UInt64
    public let sourceSHA256: String

    public init(
      release: String,
      build: String,
      acousticID: UInt32,
      recipeSHA256: String,
      recipeData: Data,
      sourceURL: URL,
      sourceSizeBytes: UInt64,
      sourceSHA256: String
    ) {
      self.release = release
      self.build = build
      self.acousticID = acousticID
      self.recipeSHA256 = recipeSHA256
      self.recipeData = recipeData
      self.sourceURL = sourceURL
      self.sourceSizeBytes = sourceSizeBytes
      self.sourceSHA256 = sourceSHA256
    }
  }

  public enum SpeakerTuningRestoreImageError: Error, LocalizedError, Equatable, Sendable {
    case invalidIndex(String)
    case invalidBoard(String)
    case boardNotCovered(release: String, board: String)
    case acousticIDMismatch(
      release: String, build: String, board: String, reported: UInt32, named: UInt32)
    case recipeMissing(build: String, acousticID: UInt32)
    case recipeDigestMismatch(build: String, acousticID: UInt32)
    case invalidRecipe(String)

    public var errorDescription: String? {
      switch self {
      case .invalidIndex(let detail):
        return "Invalid speaker tuning restore image index: \(detail)"
      case .invalidBoard(let board):
        return "Invalid board name for speaker tuning: \(board)"
      case .boardNotCovered(let release, let board):
        return "No pinned macOS \(release) restore image carries this Mac's board (\(board))."
      case .acousticIDMismatch(let release, let build, let board, let reported, let named):
        return "This Mac reports acoustic-id \(reported), but the macOS \(release) restore image "
          + "\(build) names \(named) for its board (\(board))."
      case .recipeMissing(let build, let acousticID):
        return "No speaker tuning recipe for AID\(acousticID) in \(build)."
      case .recipeDigestMismatch(let build, let acousticID):
        return "Speaker tuning recipe SHA-256 mismatch for \(build)-AID\(acousticID)."
      case .invalidRecipe(let detail):
        return "Invalid speaker tuning recipe: \(detail)"
      }
    }
  }

  /// Resolves sealed IPSW speaker-tuning range recipes embedded via
  /// `OmarchyFirmwareRecipePlugin` (45 AID recipes across `26B123`, `26B7124`,
  /// and `26B8125` covering 65 Mac boards).
  public enum SpeakerTuningRestoreImages {
    struct Image: Codable, Equatable, Sendable {
      enum CodingKeys: String, CodingKey {
        case build, url, boards, recipes, sha256
        case sizeBytes = "size_bytes"
      }

      let build: String
      let url: String
      let sizeBytes: UInt64
      let sha256: String
      /// BuildManifest `DeviceClass` (e.g. `j713ap`) to `acoustic-id`.
      let boards: [String: UInt32]
      /// Acoustic ID (decimal string) to lowercase SHA-256 of its recipe JSON.
      let recipes: [String: String]
    }

    struct Index: Codable, Equatable, Sendable {
      let schema: Int
      let kind: String
      let release: String
      let images: [Image]
    }

    public static func recipeName(build: String, acousticID: UInt32) -> String {
      "\(build)-AID\(acousticID).json"
    }

    static func sha256Hex(_ data: Data) -> String {
      SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private static func isLowercaseSHA256(_ value: String) -> Bool {
      value.utf8.count == 64
        && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    static func decodeIndex(_ bytes: Data) throws -> Index {
      let index: Index
      do {
        index = try JSONDecoder().decode(Index.self, from: bytes)
      } catch {
        throw SpeakerTuningRestoreImageError.invalidIndex("failed to decode index JSON: \(error)")
      }
      guard index.schema == 1,
        index.kind == "aurora-speaker-tuning-restore-images",
        !index.release.isEmpty,
        (1...8).contains(index.images.count)
      else {
        throw SpeakerTuningRestoreImageError.invalidIndex("unexpected schema, kind, or image count")
      }
      var builds = Set<String>()
      for image in index.images {
        guard image.build.range(of: #"\A[0-9A-Za-z]{1,16}\z"#, options: .regularExpression) != nil,
          !builds.contains(image.build),
          let parsedURL = URL(string: image.url),
          CompiledHardwareCapabilityCeiling.isAllowedIPSWURL(parsedURL),
          image.sizeBytes > 0,
          isLowercaseSHA256(image.sha256),
          image.recipes.values.allSatisfy(isLowercaseSHA256),
          Set(image.boards.values.map { String($0) }) == Set(image.recipes.keys)
        else {
          throw SpeakerTuningRestoreImageError.invalidIndex("invalid image entry \(image.build)")
        }
        builds.insert(image.build)
      }
      return index
    }

    static func embeddedIndexData() throws -> Data {
      let bytes = EmbeddedSpeakerTuningRecipes.index
      guard sha256Hex(bytes) == EmbeddedSpeakerTuningRecipes.indexSHA256 else {
        throw SpeakerTuningRestoreImageError.invalidIndex("embedded index SHA-256 mismatch")
      }
      return bytes
    }

    /// The compiled-in pinned macOS release (e.g. `"27.2"`).
    public static var release: String {
      get throws { try decodeIndex(embeddedIndexData()).release }
    }

    /// Resolves the verified sealed speaker-tuning recipe for `board` (e.g. `"j616s"`)
    /// and `acousticID` (e.g. `35`).
    public static func source(board: String, acousticID: UInt32) throws -> SpeakerTuningSource {
      try source(
        board: board,
        acousticID: acousticID,
        index: embeddedIndexData(),
        recipes: EmbeddedSpeakerTuningRecipes.recipes
      )
    }

    static func source(
      board: String,
      acousticID: UInt32,
      index bytes: Data,
      recipes: [String: Data]
    ) throws -> SpeakerTuningSource {
      let pin = try decodeIndex(bytes)
      guard board.range(of: #"\A[a-z0-9]{1,8}\z"#, options: .regularExpression) != nil else {
        throw SpeakerTuningRestoreImageError.invalidBoard(board)
      }
      guard let image = pin.images.first(where: { $0.boards[board + "ap"] != nil }),
        let named = image.boards[board + "ap"]
      else {
        throw SpeakerTuningRestoreImageError.boardNotCovered(release: pin.release, board: board)
      }
      guard named == acousticID else {
        throw SpeakerTuningRestoreImageError.acousticIDMismatch(
          release: pin.release,
          build: image.build,
          board: board,
          reported: acousticID,
          named: named
        )
      }
      let name = recipeName(build: image.build, acousticID: acousticID)
      guard let digest = image.recipes[String(acousticID)],
        let recipeBytes = recipes[name]
      else {
        throw SpeakerTuningRestoreImageError.recipeMissing(
          build: image.build,
          acousticID: acousticID
        )
      }
      guard sha256Hex(recipeBytes) == digest else {
        throw SpeakerTuningRestoreImageError.recipeDigestMismatch(
          build: image.build,
          acousticID: acousticID
        )
      }
      try validateRecipe(
        recipeBytes,
        expectedURL: image.url,
        expectedSizeBytes: image.sizeBytes,
        expectedSHA256: image.sha256,
        acousticID: acousticID
      )
      guard let sourceURL = URL(string: image.url) else {
        throw SpeakerTuningRestoreImageError.invalidIndex("invalid URL for \(image.build)")
      }
      return SpeakerTuningSource(
        release: pin.release,
        build: image.build,
        acousticID: acousticID,
        recipeSHA256: digest,
        recipeData: recipeBytes,
        sourceURL: sourceURL,
        sourceSizeBytes: image.sizeBytes,
        sourceSHA256: image.sha256
      )
    }

    private static func validateRecipe(
      _ data: Data,
      expectedURL: String,
      expectedSizeBytes: UInt64,
      expectedSHA256: String,
      acousticID: UInt32
    ) throws {
      guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        let source = object["source"] as? [String: Any],
        let url = source["url"] as? String,
        let sizeNumber = source["size_bytes"] as? NSNumber,
        CFGetTypeID(sizeNumber as CFTypeRef) != CFBooleanGetTypeID(),
        !CFNumberIsFloatType(sizeNumber),
        let sha = source["sha256"] as? String,
        let files = object["files"] as? [[String: Any]],
        !files.isEmpty
      else {
        throw SpeakerTuningRestoreImageError.invalidRecipe("malformed recipe structure")
      }
      guard url == expectedURL,
        sizeNumber.uint64Value == expectedSizeBytes,
        sha == expectedSHA256
      else {
        throw SpeakerTuningRestoreImageError.invalidRecipe(
          "speaker tuning recipe names another restore image"
        )
      }
      let folderPrefix = SpeakerTuningSource.tuningsPath + "/AID\(acousticID)/"
      let configPath = SpeakerTuningSource.tuningsPath + "/Config/AID\(acousticID).plist"
      var names = Set<String>()
      for entry in files {
        guard let name = entry["name"] as? String,
          let sourcePath = entry["source"] as? String,
          let transform = entry["transform"] as? String,
          name == sourcePath,
          transform == "identity",
          name == SpeakerTuningSource.componentPath
            || name.hasPrefix(SpeakerTuningSource.tuningsPath + "/"),
          !name.contains(".."),
          !name.contains("\\"),
          !name.hasPrefix("/")
        else {
          throw SpeakerTuningRestoreImageError.invalidRecipe(
            "speaker tuning recipe holds disallowed file entry"
          )
        }
        names.insert(name)
      }
      guard names.contains(SpeakerTuningSource.componentPath),
        names.contains(configPath),
        names.contains(where: { $0.hasPrefix(folderPrefix) })
      else {
        throw SpeakerTuningRestoreImageError.invalidRecipe(
          "speaker tuning recipe is missing AudioDSP, Config, or AID\(acousticID) entries"
        )
      }
    }
  }
#endif
