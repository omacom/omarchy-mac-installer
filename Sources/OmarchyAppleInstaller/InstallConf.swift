import Foundation

public enum InstallConfError: Error, Equatable, Sendable {
  case invalidLane
  case invalidDocument
  case invalidMacOSVMAccount
}

public struct MacOSVMAccount: Equatable, Sendable {
  public static let relativePath = "omarchy/macos-vm-credentials"
  public static let fileName = "macos-vm-credentials"
  public static let defaultUsername = "omarchy"
  public static let defaultPassword = "omarchy"
  public static let maximumUsernameLength = 20
  public static let maximumPasswordLength = 64

  public let username: String
  public let password: String

  public init(username: String, password: String) throws {
    guard Self.usernameIssue(username) == nil, Self.passwordIssue(password) == nil else {
      throw InstallConfError.invalidMacOSVMAccount
    }
    self.username = username
    self.password = password
  }

  public static let reservedUsernames: Set<String> = [
    "admin", "daemon", "everyone", "guest", "nobody", "operator", "root", "staff", "wheel",
  ]

  public static func usernameIssue(_ username: String) -> String? {
    if username.isEmpty { return "Enter a username for the macOS VM." }
    if username.utf8.count > maximumUsernameLength {
      return "Use at most \(maximumUsernameLength) characters."
    }
    guard username.range(of: "\\A[a-z][a-z0-9_-]*\\z", options: .regularExpression) != nil else {
      return "Use lowercase letters, digits, - or _, starting with a letter."
    }
    if reservedUsernames.contains(username) {
      return "“\(username)” is reserved by macOS. Choose another username."
    }
    return nil
  }

  public static func passwordIssue(_ password: String) -> String? {
    if password.isEmpty { return "Enter a password for the macOS VM." }
    if password.utf8.count > maximumPasswordLength {
      return "Use at most \(maximumPasswordLength) characters."
    }
    guard password.utf8.allSatisfy({ (0x20...0x7E).contains($0) && $0 != 0x27 }) else {
      return "Use letters, digits, spaces and symbols other than '."
    }
    return nil
  }

  public var serialized: String {
    "macos_vm_user=\(username)\nmacos_vm_password=\(password)\n"
  }

  public var serializedData: Data { Data(serialized.utf8) }

  public static func parse(_ data: Data) throws -> MacOSVMAccount {
    guard let text = String(data: data, encoding: .utf8) else {
      throw InstallConfError.invalidMacOSVMAccount
    }
    let lines = text.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
    let account = try parse(lines: lines)
    guard account.serialized == text else { throw InstallConfError.invalidMacOSVMAccount }
    return account
  }

  static func parse(lines: [String]) throws -> MacOSVMAccount {
    guard lines.count == 2, lines[0].hasPrefix("macos_vm_user="),
      lines[1].hasPrefix("macos_vm_password=")
    else {
      throw InstallConfError.invalidMacOSVMAccount
    }
    return try MacOSVMAccount(
      username: String(lines[0].dropFirst("macos_vm_user=".count)),
      password: String(lines[1].dropFirst("macos_vm_password=".count)))
  }
}

/// First-boot handover written to `omarchy/install.conf` on the target ESP
/// after the engine finishes. The signed payload zip is never modified.
public struct InstallConf: Equatable, Sendable {
  public static let relativePath = "omarchy/install.conf"
  public static let directoryName = "omarchy"
  public static let fileName = "install.conf"
  public static let allowedLanes: Set<String> = ["stable", "rc", "edge"]
  public static let macOSVMLine = "macos_vm=1"

  public let encrypt: Bool
  public let lane: String
  public let macOSVM: Bool
  public let macOSVMAccount: MacOSVMAccount?

  public init(
    encrypt: Bool, lane: String, macOSVM: Bool = false, macOSVMAccount: MacOSVMAccount? = nil
  ) throws {
    guard Self.allowedLanes.contains(lane) else {
      throw InstallConfError.invalidLane
    }
    guard macOSVM || macOSVMAccount == nil else {
      throw InstallConfError.invalidMacOSVMAccount
    }
    self.encrypt = encrypt
    self.lane = lane
    self.macOSVM = macOSVM
    self.macOSVMAccount = macOSVMAccount
  }

  public var serialized: String {
    """
    format=1
    encrypt=\(encrypt ? "1" : "0")
    lane=\(lane)

    """ + (macOSVM ? Self.macOSVMLine + "\n" : "")
  }

  public var serializedData: Data {
    Data(serialized.utf8)
  }

  public var transportData: Data {
    Data((serialized + (macOSVMAccount?.serialized ?? "")).utf8)
  }

  public static func parseTransport(_ data: Data) throws -> InstallConf {
    guard let text = String(data: data, encoding: .utf8) else {
      throw InstallConfError.invalidDocument
    }
    let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
    guard let split = lines.firstIndex(where: { $0.hasPrefix("macos_vm_user=") }) else {
      return try parse(text)
    }
    let conf = try parse(lines[..<split].joined(separator: "\n") + "\n")
    let account = try MacOSVMAccount.parse(
      Data(lines[split...].joined(separator: "\n").utf8))
    let transported = try InstallConf(
      encrypt: conf.encrypt, lane: conf.lane, macOSVM: conf.macOSVM,
      macOSVMAccount: account)
    guard transported.transportData == data else { throw InstallConfError.invalidDocument }
    return transported
  }

  public static func parse(_ text: String) throws -> InstallConf {
    let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
      .map(String.init)
    let body = lines.last == "" ? Array(lines.dropLast()) : lines
    guard body.count == 3 || (body.count == 4 && body[3] == macOSVMLine) else {
      throw InstallConfError.invalidDocument
    }
    guard body[0] == "format=1" else {
      throw InstallConfError.invalidDocument
    }
    let encrypt: Bool
    switch body[1] {
    case "encrypt=1":
      encrypt = true
    case "encrypt=0":
      encrypt = false
    default:
      throw InstallConfError.invalidDocument
    }
    guard body[2].hasPrefix("lane=") else {
      throw InstallConfError.invalidDocument
    }
    let lane = String(body[2].dropFirst("lane=".count))
    return try InstallConf(encrypt: encrypt, lane: lane, macOSVM: body.count == 4)
  }

  public static func parse(_ data: Data) throws -> InstallConf {
    guard let text = String(data: data, encoding: .utf8) else {
      throw InstallConfError.invalidDocument
    }
    return try parse(text)
  }
}
