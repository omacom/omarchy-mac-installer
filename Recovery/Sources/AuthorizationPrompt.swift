import Foundation

/// The password request on the first screen. Installing asks the owner who
/// authorizes the boot policy; repairing the startup disk asks the same owner
/// before shutting down.
struct AuthorizationPrompt: Equatable {
  enum Purpose: Equatable {
    case install, repair, selectStartupDisk
  }

  struct UpgradeContext: Equatable {
    var targetVolumeName: String
    var targetFirmware: String
    var oldVolumeName: String
  }

  var purpose: Purpose
  var owner: String
  /// The original macOS owner authorizes: the bootstrap owner in Recovery, or
  /// the current user in the preview. A target owner such as the recovery
  /// account is not a macOS owner.
  var macOSOwner: Bool
  /// Why the last password was refused; shown in place of the request.
  var rejection: String?
  /// Non-nil only in firmware upgrade mode; nil keeps fresh-install copy unchanged.
  var upgrade: UpgradeContext? = nil

  var title: String {
    if purpose == .repair { return "Authorize startup disk" }
    if purpose == .selectStartupDisk { return "Set startup disk" }
    if upgrade != nil { return "Finish the upgrade" }
    return "Finish setup"
  }

  var message: String {
    if let upgrade {
      if let rejection {
        return rejection
          + "\nEnter it again, or choose Utilities → Show Details.\n\nmacOS password for \(owner)"
      }
      if purpose == .repair {
        return "macOS password for \(owner)"
      }
      if purpose == .selectStartupDisk {
        return
          "\(upgrade.targetVolumeName) isn’t selected as your startup disk yet.\n\nmacOS password for \(owner)"
      }
      return
        "Your current \(upgrade.oldVolumeName) stays as a backup.\n\nmacOS password for \(owner)"
    }
    if let rejection {
      var text = rejection + "\nEnter it again, or choose Utilities → Show Details."
      if purpose == .install && macOSOwner {
        text += "\n\nUse your existing macOS owner’s password to set up Omarchy."
      }
      return text
    }
    if purpose == .install && macOSOwner {
      return
        "Use your existing macOS owner’s password to set up Omarchy.\n\nEnter password for \(owner)."
    }
    return "Enter password for \(owner)."
  }

  var action: String {
    if purpose == .repair { return "Shut Down" }
    if purpose == .selectStartupDisk { return "Set Startup Disk" }
    return upgrade != nil ? "Upgrade" : "Install"
  }
}
