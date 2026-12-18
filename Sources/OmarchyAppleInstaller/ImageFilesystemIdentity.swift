import Darwin
import Foundation

/// Whether an image can be installed beside another Omarchy install.
///
/// Images before the per-install identity contract give every install the
/// same ESP serial and Boot and Root UUIDs, so the engine refuses them next to
/// another Omarchy install (`omarchy_asahi.AsahiStage1Adapter._prepare_identity`).
/// An image opts in with `filesystem_identity: omarchy-per-install-v1` on its
/// full-OS target in `installer_data.json`; the engine then gives the new
/// install its own identities.
public enum ImageFilesystemIdentity {
  public static let templateKey = "filesystem_identity"
  public static let perInstallContract = "omarchy-per-install-v1"

  public enum Error: Swift.Error, Equatable, Sendable {
    /// The metadata isn't a bounded regular file with one full-OS target, or
    /// it names a contract this app doesn't know.
    case unreadableMetadata
  }

  /// True when the image under `metadataURL` declares per-install identities.
  public static func supportsSecondCopy(metadataURL: URL) throws -> Bool {
    var status = stat()
    guard metadataURL.isFileURL,
      lstat(metadataURL.path, &status) == 0,
      (status.st_mode & S_IFMT) == S_IFREG,
      status.st_size > 0, status.st_size <= 1 << 20,
      let bytes = try? Data(contentsOf: metadataURL), bytes.count == Int(status.st_size)
    else { throw Error.unreadableMetadata }
    return try supportsSecondCopy(metadata: bytes)
  }

  public static func supportsSecondCopy(metadata bytes: Data) throws -> Bool {
    guard let metadata = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any],
      let entries = metadata["os_list"] as? [[String: Any]]
    else { throw Error.unreadableMetadata }
    let targets = entries.filter { $0["omarchy_target"] as? String == "apple-silicon-full-os" }
    guard targets.count == 1 else { throw Error.unreadableMetadata }
    guard let contract = targets[0][templateKey] else { return false }
    // The engine refuses any other value; so does the app.
    guard contract as? String == perInstallContract else { throw Error.unreadableMetadata }
    return true
  }
}
