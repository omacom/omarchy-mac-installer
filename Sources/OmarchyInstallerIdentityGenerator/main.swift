import Foundation

// Turns Packaging/identity.conf into Swift constants for the trust core. The
// shell side sources the same file, so the parser accepts only lines whose
// meaning is identical in both: NAME="value" with no quoting or expansion.

struct IdentityEntry {
  let name: String
  let value: String

  var propertyName: String {
    let words = name.dropFirst(namePrefix.count).lowercased().split(separator: "_")
    return words.enumerated().map { index, word in
      index == 0 ? String(word) : word.prefix(1).uppercased() + word.dropFirst()
    }.joined()
  }
}

let namePrefix = "INSTALLER_"
let forbiddenValueCharacters: Set<Character> = ["\"", "\\", "$", "`"]

func fail(_ message: String) -> Never {
  FileHandle.standardError.write(Data("identity generator: \(message)\n".utf8))
  exit(1)
}

// INSTALLER_ then words of A-Z and 0-9 joined by single underscores, the
// first starting with a letter, so every name maps to a distinct identifier.
func isValidName(_ name: Substring) -> Bool {
  guard name.hasPrefix(namePrefix) else {
    return false
  }
  let words = name.dropFirst(namePrefix.count)
    .split(separator: "_", omittingEmptySubsequences: false)
  guard let first = words.first?.first, ("A"..."Z").contains(first) else {
    return false
  }
  return words.allSatisfy { word in
    !word.isEmpty
      && word.allSatisfy { ("A"..."Z").contains($0) || ("0"..."9").contains($0) }
  }
}

func parse(_ source: String) -> [IdentityEntry] {
  var entries: [IdentityEntry] = []
  var seen: Set<String> = []
  for (index, line) in source.split(separator: "\n", omittingEmptySubsequences: false)
    .enumerated()
  {
    let lineNumber = index + 1
    if line.isEmpty || line.hasPrefix("#") {
      continue
    }
    guard let equals = line.firstIndex(of: "=") else {
      fail("line \(lineNumber) is not NAME=\"value\"")
    }
    let name = line[..<equals]
    let quoted = line[line.index(after: equals)...]
    guard isValidName(name) else {
      fail("line \(lineNumber) has an invalid name")
    }
    guard quoted.count >= 3, quoted.first == "\"", quoted.last == "\"" else {
      fail("line \(lineNumber) needs a non-empty double-quoted value")
    }
    let value = quoted.dropFirst().dropLast()
    guard !value.contains(where: forbiddenValueCharacters.contains) else {
      fail("line \(lineNumber) value contains a quote, backslash, dollar or backtick")
    }
    let entry = IdentityEntry(name: String(name), value: String(value))
    guard entry.propertyName != "entries" else {
      fail("line \(lineNumber) uses the reserved name \(name)")
    }
    guard seen.insert(entry.propertyName).inserted else {
      fail("line \(lineNumber) repeats \(name)")
    }
    entries.append(entry)
  }
  guard !entries.isEmpty else {
    fail("the configuration defines no values")
  }
  return entries
}

// Portable pure-Swift SHA-256 (FIPS 180-4) so the build-tool generator builds
// identically on macOS and Linux without external crypto dependencies.
func sha256Hex(_ data: Data) -> String {
  let k: [UInt32] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
  ]
  func rotr(_ value: UInt32, _ shift: UInt32) -> UInt32 {
    (value >> shift) | (value << (32 - shift))
  }

  var bytes = [UInt8](data)
  let bitLength = UInt64(bytes.count) &* 8
  bytes.append(0x80)
  while (bytes.count % 64) != 56 {
    bytes.append(0x00)
  }
  for shift in stride(from: 56, through: 0, by: -8) {
    bytes.append(UInt8(truncatingIfNeeded: bitLength >> UInt64(shift)))
  }

  var h0: UInt32 = 0x6a09_e667
  var h1: UInt32 = 0xbb67_ae85
  var h2: UInt32 = 0x3c6e_f372
  var h3: UInt32 = 0xa54f_f53a
  var h4: UInt32 = 0x510e_527f
  var h5: UInt32 = 0x9b05_688c
  var h6: UInt32 = 0x1f83_d9ab
  var h7: UInt32 = 0x5be0_cd19

  var w = [UInt32](repeating: 0, count: 64)
  for chunkStart in stride(from: 0, to: bytes.count, by: 64) {
    for i in 0..<16 {
      let base = chunkStart + i * 4
      w[i] =
        (UInt32(bytes[base]) << 24)
        | (UInt32(bytes[base + 1]) << 16)
        | (UInt32(bytes[base + 2]) << 8)
        | UInt32(bytes[base + 3])
    }
    for i in 16..<64 {
      let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
      let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
      w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
    }
    var a = h0
    var b = h1
    var c = h2
    var d = h3
    var e = h4
    var f = h5
    var g = h6
    var h = h7
    for i in 0..<64 {
      let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
      let ch = (e & f) ^ ((~e) & g)
      let temp1 = h &+ s1 &+ ch &+ k[i] &+ w[i]
      let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
      let maj = (a & b) ^ (a & c) ^ (b & c)
      let temp2 = s0 &+ maj
      h = g
      g = f
      f = e
      e = d &+ temp1
      d = c
      c = b
      b = a
      a = temp1 &+ temp2
    }
    h0 = h0 &+ a
    h1 = h1 &+ b
    h2 = h2 &+ c
    h3 = h3 &+ d
    h4 = h4 &+ e
    h5 = h5 &+ f
    h6 = h6 &+ g
    h7 = h7 &+ h
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map { String(format: "%08x", $0) }
    .joined()
}

func render(
  _ entries: [IdentityEntry],
  trustRootBytes: [UInt8],
  neoRecipeBase64: String,
  neoRecipeSHA256: String
) -> String {
  var lines = [
    "// Generated from Packaging/identity.conf, Release/trust-root.ed25519.pub,",
    "// Engine/bootloader-provenance.json, and j700-25G83-ranges.json.",
    "// Edit those files, not this generated source.",
    "enum InstallerBuildConfiguration {",
  ]
  for entry in entries {
    lines.append("  static let \(entry.propertyName) = \"\(entry.value)\"")
  }
  lines.append("")
  lines.append("  static let productionTrustRootPublicKeyBytes: [UInt8] = [")
  for chunkStart in stride(from: 0, to: trustRootBytes.count, by: 8) {
    let chunkEnd = min(chunkStart + 8, trustRootBytes.count)
    let formatted = trustRootBytes[chunkStart..<chunkEnd]
      .map { String(format: "0x%02x", $0) }
      .joined(separator: ", ")
    lines.append("    \(formatted),")
  }
  lines.append("  ]")
  lines.append("")
  lines.append("  static let pinnedNeo25G83RangesRecipeSHA256 = \"\(neoRecipeSHA256)\"")
  lines.append("  static let pinnedNeo25G83RangesRecipeBase64 = [")
  let chars = Array(neoRecipeBase64)
  for chunkStart in stride(from: 0, to: chars.count, by: 96) {
    let chunkEnd = min(chunkStart + 96, chars.count)
    let chunk = String(chars[chunkStart..<chunkEnd])
    lines.append("    \"\(chunk)\",")
  }
  lines.append("  ].joined()")
  lines.append("")
  lines.append("  static let entries: [String: String] = [")
  for entry in entries {
    lines.append("    \"\(entry.name)\": \(entry.propertyName),")
  }
  lines.append("  ]")
  lines.append("}")
  return lines.joined(separator: "\n") + "\n"
}

let arguments = CommandLine.arguments
guard arguments.count == 6 else {
  fail(
    "usage: OmarchyInstallerIdentityGenerator CONFIGURATION OUTPUT TRUST_ROOT PROVENANCE J700_RECIPE"
  )
}
let configuration = URL(fileURLWithPath: arguments[1])
let output = URL(fileURLWithPath: arguments[2])
let trustRoot = URL(fileURLWithPath: arguments[3])
let provenanceURL = URL(fileURLWithPath: arguments[4])
let neoRecipeURL = URL(fileURLWithPath: arguments[5])
let source: String
do {
  source = try String(contentsOf: configuration, encoding: .utf8)
} catch {
  fail("cannot read \(configuration.path): \(error)")
}
let trustRootData: Data
do {
  trustRootData = try Data(contentsOf: trustRoot)
} catch {
  fail("cannot read \(trustRoot.path): \(error)")
}
guard trustRootData.count == 32 else {
  fail("\(trustRoot.path) must contain exactly 32 bytes (found \(trustRootData.count))")
}
let provenanceData: Data
do {
  provenanceData = try Data(contentsOf: provenanceURL)
} catch {
  fail("cannot read \(provenanceURL.path): \(error)")
}
guard
  let provenanceJSON = try? JSONSerialization.jsonObject(with: provenanceData) as? [String: Any],
  let restoreDecoder = provenanceJSON["restore_image_decoder"] as? [String: Any],
  let recipeFixture = restoreDecoder["range_recipe_fixture"] as? [String: Any],
  let expectedRecipeSize = recipeFixture["size_bytes"] as? Int,
  let expectedRecipeSHA256 = recipeFixture["sha256"] as? String,
  expectedRecipeSize > 0,
  expectedRecipeSHA256.count == 64
else {
  fail("\(provenanceURL.path) missing valid restore_image_decoder.range_recipe_fixture entry")
}
let neoRecipeData: Data
do {
  neoRecipeData = try Data(contentsOf: neoRecipeURL)
} catch {
  fail("cannot read \(neoRecipeURL.path): \(error)")
}
guard neoRecipeData.count == expectedRecipeSize else {
  fail(
    "\(neoRecipeURL.path) size mismatch: expected \(expectedRecipeSize), found \(neoRecipeData.count)"
  )
}
let actualRecipeSHA256 = sha256Hex(neoRecipeData)
guard actualRecipeSHA256 == expectedRecipeSHA256 else {
  fail(
    "\(neoRecipeURL.path) sha256 mismatch: expected \(expectedRecipeSHA256), found \(actualRecipeSHA256)"
  )
}
let rendered = Data(
  render(
    parse(source),
    trustRootBytes: [UInt8](trustRootData),
    neoRecipeBase64: neoRecipeData.base64EncodedString(),
    neoRecipeSHA256: expectedRecipeSHA256
  ).utf8)
if (try? Data(contentsOf: output)) != rendered {
  do {
    try rendered.write(to: output, options: .atomic)
  } catch {
    fail("cannot write \(output.path): \(error)")
  }
}
