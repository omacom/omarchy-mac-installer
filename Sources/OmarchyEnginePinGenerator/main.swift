import Foundation

// Turns Engine/source-lock.json into the engine pin compiled into the app:
// the inspection engine's version, archive name, size and digest. The lock is
// the only place the engine is pinned (docs/engine-versions.md), so nothing
// generated from it is committed.

func fail(_ message: String) -> Never {
  FileHandle.standardError.write(Data("engine pin generator: \(message)\n".utf8))
  exit(1)
}

func object(_ value: Any?, _ name: String) -> [String: Any] {
  guard let object = value as? [String: Any] else {
    fail("\(name) is not an object")
  }
  return object
}

func string(_ object: [String: Any], _ key: String, _ name: String) -> String {
  guard let value = object[key] as? String, !value.isEmpty else {
    fail("\(name).\(key) is not a non-empty string")
  }
  return value
}

func isHex(_ value: String, count: Int) -> Bool {
  value.count == count
    && value.allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) }
}

let versionCharacters = Set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.+-")

let arguments = CommandLine.arguments
guard arguments.count == 4 else {
  fail("usage: OmarchyEnginePinGenerator SOURCE_LOCK BOOTLOADER_MANIFEST OUTPUT")
}
let lockURL = URL(fileURLWithPath: arguments[1])
let bootloaderManifestURL = URL(fileURLWithPath: arguments[2])
let output = URL(fileURLWithPath: arguments[3])
let lock: [String: Any]
do {
  lock = object(
    try JSONSerialization.jsonObject(with: Data(contentsOf: lockURL)), "the source lock")
} catch {
  fail("cannot read \(lockURL.path): \(error)")
}
let overlay = object(lock["downstream_overlay"], "downstream_overlay")
let artifact = object(lock["validation_artifact"], "validation_artifact")
let version = string(overlay, "version", "downstream_overlay")
let fileName = string(artifact, "filename", "validation_artifact")
let digest = string(artifact, "sha256", "validation_artifact")
guard version.hasPrefix("v"), version.allSatisfy(versionCharacters.contains) else {
  fail("downstream_overlay.version is not an engine version: \(version)")
}
guard fileName == "installer-\(version).tar.gz" else {
  fail("validation_artifact.filename is \(fileName), expected installer-\(version).tar.gz")
}
guard isHex(digest, count: 64) else {
  fail("validation_artifact.sha256 is not a lowercase SHA-256")
}
guard let size = artifact["size_bytes"] as? NSNumber,
  CFGetTypeID(size) != CFBooleanGetTypeID(), size.int64Value > 0,
  size.stringValue == String(size.uint64Value)
else {
  fail("validation_artifact.size_bytes is not a positive integer")
}

let bootloaderManifest: [String: Any]
do {
  bootloaderManifest = object(
    try JSONSerialization.jsonObject(with: Data(contentsOf: bootloaderManifestURL)),
    "the bootloader update manifest")
} catch {
  fail("cannot read \(bootloaderManifestURL.path): \(error)")
}
guard let schema = bootloaderManifest["schema"] as? NSNumber,
  CFGetTypeID(schema) != CFBooleanGetTypeID(), schema.intValue == 1
else {
  fail("bootloader manifest schema must be 1")
}
let auraVersion = string(bootloaderManifest, "auraVersion", "bootloader_manifest")
guard auraVersion.allSatisfy(versionCharacters.contains) else {
  fail("bootloader_manifest.auraVersion has invalid characters: \(auraVersion)")
}
let compressedSHA = string(bootloaderManifest, "compressedSHA256", "bootloader_manifest")
let decompressedSHA = string(bootloaderManifest, "decompressedSHA256", "bootloader_manifest")
guard isHex(compressedSHA, count: 64), isHex(decompressedSHA, count: 64) else {
  fail("bootloader_manifest checksums must be lowercase SHA-256 hex")
}
guard let compressedBytes = bootloaderManifest["compressedBytes"] as? NSNumber,
  CFGetTypeID(compressedBytes) != CFBooleanGetTypeID(), compressedBytes.int64Value > 0,
  compressedBytes.stringValue == String(compressedBytes.uint64Value),
  let decompressedBytes = bootloaderManifest["decompressedBytes"] as? NSNumber,
  CFGetTypeID(decompressedBytes) != CFBooleanGetTypeID(), decompressedBytes.int64Value > 0,
  decompressedBytes.stringValue == String(decompressedBytes.uint64Value)
else {
  fail("bootloader_manifest byte sizes must be positive integers")
}

let rendered = """
  // Generated from Engine/source-lock.json and Packaging/bootloader-update/manifest.json.
  // Edit those files, not this one.
  #if os(macOS)
    extension ValidationEngineArtifactLocator {
      public static let version = "\(version)"
      public static let fileName = "\(fileName)"
      public static let expectedDigest = "sha256:\(digest)"
      public static let expectedSizeBytes: UInt64 = \(size.uint64Value)
    }

    struct BundledBootloaderUpdatePin: Equatable, Sendable {
      let auraVersion: String
      let compressedBytes: Int
      let compressedSHA256: String
      let decompressedBytes: Int
      let decompressedSHA256: String

      static let current = BundledBootloaderUpdatePin(
        auraVersion: "\(auraVersion)",
        compressedBytes: \(compressedBytes.uint64Value),
        compressedSHA256: "\(compressedSHA)",
        decompressedBytes: \(decompressedBytes.uint64Value),
        decompressedSHA256: "\(decompressedSHA)"
      )
    }
  #endif

  """
let data = Data(rendered.utf8)
if (try? Data(contentsOf: output)) != data {
  do {
    try data.write(to: output, options: .atomic)
  } catch {
    fail("cannot write \(output.path): \(error)")
  }
}
