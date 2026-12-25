import CryptoKit
import Foundation

// Compiles Aurora's MIT-licensed sealed restore-image range recipes directly
// into OmarchyAppleInstallerTrustCore so the standalone launchd helper carries
// its verified inputs without relying on an app bundle or SwiftPM resource path.
//
// Usage:
//   OmarchyFirmwareRecipeGenerator neo26b123 RECIPE OUTPUT
//   OmarchyFirmwareRecipeGenerator radio-firmware INDEX OUTPUT RECIPE...
let arguments = CommandLine.arguments
let neo26B123RecipeDigest =
  "8193e36665cecc69b8e0bab16bc9310586f861dfd034d0b5ffb643c5ddf44d01"
let radioFirmwareIndexDigest =
  "eb1d2d606a11c3f02494ead0b67d262323ea9c468b97e71ed8b2efcabc4d49a5"
let speakerTuningIndexDigest =
  "647877c624aaf72ed650b57d389bd6b71c26a81b9e696531c97e6c9d01c5ccff"
let displayCalibrationIndexDigest =
  "1b5900ef4f48eb3d07f34fe38837d0b2196999086db6fd7ab2fbd84c36df1273"
let ispANEIndexDigest =
  "6fa792ad7cb72358ae1457def74a65a28d0cfbf38e9ed07bfa102f5c890087ce"

func emitRecipeBundle(
  enumName: String,
  expectedIndexDigest: String,
  indexPath: String,
  outputPath: String,
  recipePaths: ArraySlice<String>,
  recipeFileName: (_ build: String, _ key: String) -> String = { "\($0)-\($1).json" }
) throws {
  let index = try read(indexPath, maximum: 1_048_576)
  guard sha256(index) == expectedIndexDigest,
    let document = try JSONSerialization.jsonObject(with: index) as? [String: Any],
    let images = document["images"] as? [[String: Any]]
  else { throw CocoaError(.fileReadCorruptFile) }
  var pinned = [String: String]()
  for image in images {
    guard let build = image["build"] as? String,
      let recipes = image["recipes"] as? [String: String]
    else { throw CocoaError(.fileReadCorruptFile) }
    for (key, sha) in recipes { pinned[recipeFileName(build, key)] = sha }
  }
  var entries = [String]()
  for path in recipePaths {
    let name = URL(fileURLWithPath: path).lastPathComponent
    guard name != "index.json" else { continue }
    let bytes = try read(path, maximum: 1_048_576)
    guard pinned.removeValue(forKey: name) == sha256(bytes) else {
      throw CocoaError(.fileReadCorruptFile)
    }
    let compressed = try (bytes as NSData).compressed(using: .zlib) as Data
    entries.append("    \"\(name)\": \"\(compressed.base64EncodedString())\",")
  }
  guard pinned.isEmpty else { throw CocoaError(.fileNoSuchFile) }
  let source = """
    import Foundation

    enum \(enumName) {
      static let indexSHA256 = "\(expectedIndexDigest)"
      static let index = Data(base64Encoded: "\(index.base64EncodedString())")!
      private static let compressedRecipes: [String: String] = [
    \(entries.isEmpty ? "    :" : entries.sorted().joined(separator: "\n"))
      ]
      static let recipes: [String: Data] = compressedRecipes.mapValues {
        (try! (Data(base64Encoded: $0)! as NSData).decompressed(using: .zlib)) as Data
      }
    }

    """
  try source.write(to: URL(fileURLWithPath: outputPath), atomically: true, encoding: .utf8)
}

func sha256(_ bytes: Data) -> String {
  SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
}

func read(_ path: String, maximum: Int) throws -> Data {
  let bytes = try Data(contentsOf: URL(fileURLWithPath: path))
  guard bytes.count <= maximum else { throw CocoaError(.fileReadTooLarge) }
  return bytes
}

do {
  guard arguments.count >= 4 else { throw CocoaError(.fileReadInvalidFileName) }
  switch arguments[1] {
  case "neo26b123":
    guard arguments.count == 4 else { throw CocoaError(.fileReadInvalidFileName) }
    let bytes = try read(arguments[2], maximum: 1_048_576)
    guard sha256(bytes) == neo26B123RecipeDigest else {
      throw CocoaError(.fileReadCorruptFile)
    }
    let source = """
      import Foundation

      enum EmbeddedNeo26B123Recipe {
        static let sha256 = "\(neo26B123RecipeDigest)"
        static let sizeBytes = \(bytes.count)
        static let bytes = Data(base64Encoded: "\(bytes.base64EncodedString())")!
      }

      """
    try source.write(to: URL(fileURLWithPath: arguments[3]), atomically: true, encoding: .utf8)

  case "radio-firmware":
    let index = try read(arguments[2], maximum: 1_048_576)
    guard sha256(index) == radioFirmwareIndexDigest,
      let document = try JSONSerialization.jsonObject(with: index) as? [String: Any],
      let images = document["images"] as? [[String: Any]]
    else { throw CocoaError(.fileReadCorruptFile) }
    var pinned = [String: String]()
    for image in images {
      guard let build = image["build"] as? String,
        let recipes = image["recipes"] as? [String: String]
      else { throw CocoaError(.fileReadCorruptFile) }
      for (key, sha) in recipes { pinned["\(build)-\(key).json"] = sha }
    }
    var entries = [String]()
    for path in arguments[4...] {
      let name = URL(fileURLWithPath: path).lastPathComponent
      guard name != "index.json" else { continue }
      let bytes = try read(path, maximum: 1_048_576)
      guard pinned.removeValue(forKey: name) == sha256(bytes) else {
        throw CocoaError(.fileReadCorruptFile)
      }
      let compressed = try (bytes as NSData).compressed(using: .zlib) as Data
      entries.append("    \"\(name)\": \"\(compressed.base64EncodedString())\",")
    }
    guard pinned.isEmpty else { throw CocoaError(.fileNoSuchFile) }
    let source = """
      import Foundation

      enum EmbeddedRadioFirmwareRecipes {
        static let indexSHA256 = "\(radioFirmwareIndexDigest)"
        static let index = Data(base64Encoded: "\(index.base64EncodedString())")!
        private static let compressedRecipes: [String: String] = [
      \(entries.isEmpty ? "    :" : entries.sorted().joined(separator: "\n"))
        ]
        static let recipes: [String: Data] = compressedRecipes.mapValues {
          (try! (Data(base64Encoded: $0)! as NSData).decompressed(using: .zlib)) as Data
        }
      }

      """
    try source.write(to: URL(fileURLWithPath: arguments[3]), atomically: true, encoding: .utf8)

  case "speaker-tuning":
    let index = try read(arguments[2], maximum: 1_048_576)
    guard sha256(index) == speakerTuningIndexDigest,
      let document = try JSONSerialization.jsonObject(with: index) as? [String: Any],
      let images = document["images"] as? [[String: Any]]
    else { throw CocoaError(.fileReadCorruptFile) }
    var pinned = [String: String]()
    for image in images {
      guard let build = image["build"] as? String,
        let recipes = image["recipes"] as? [String: String]
      else { throw CocoaError(.fileReadCorruptFile) }
      for (aid, sha) in recipes { pinned["\(build)-AID\(aid).json"] = sha }
    }
    var entries = [String]()
    for path in arguments[4...] {
      let name = URL(fileURLWithPath: path).lastPathComponent
      guard name != "index.json" else { continue }
      let bytes = try read(path, maximum: 1_048_576)
      guard pinned.removeValue(forKey: name) == sha256(bytes) else {
        throw CocoaError(.fileReadCorruptFile)
      }
      let compressed = try (bytes as NSData).compressed(using: .zlib) as Data
      entries.append("    \"\(name)\": \"\(compressed.base64EncodedString())\",")
    }
    guard pinned.isEmpty else { throw CocoaError(.fileNoSuchFile) }
    let source = """
      import Foundation

      enum EmbeddedSpeakerTuningRecipes {
        static let indexSHA256 = "\(speakerTuningIndexDigest)"
        static let index = Data(base64Encoded: "\(index.base64EncodedString())")!
        private static let compressedRecipes: [String: String] = [
      \(entries.isEmpty ? "    :" : entries.sorted().joined(separator: "\n"))
        ]
        static let recipes: [String: Data] = compressedRecipes.mapValues {
          (try! (Data(base64Encoded: $0)! as NSData).decompressed(using: .zlib)) as Data
        }
      }

      """
    try source.write(to: URL(fileURLWithPath: arguments[3]), atomically: true, encoding: .utf8)

  case "display-calibration":
    try emitRecipeBundle(
      enumName: "EmbeddedDisplayCalibrationRecipes",
      expectedIndexDigest: displayCalibrationIndexDigest,
      indexPath: arguments[2],
      outputPath: arguments[3],
      recipePaths: arguments[4...]
    )

  case "isp-ane":
    try emitRecipeBundle(
      enumName: "EmbeddedISPANERecipes",
      expectedIndexDigest: ispANEIndexDigest,
      indexPath: arguments[2],
      outputPath: arguments[3],
      recipePaths: arguments[4...]
    )

  default:
    throw CocoaError(.fileReadInvalidFileName)
  }
} catch {
  FileHandle.standardError.write(
    Data("Cannot embed the sealed firmware recipes: \(error)\n".utf8))
  exit(1)
}
