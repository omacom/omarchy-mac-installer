import Foundation

/// The password request on the first screen. Installing asks the owner who
/// authorizes the boot policy; repairing the startup disk asks the same owner
/// before shutting down.
struct AuthorizationPrompt: Equatable {
  enum Purpose: Equatable {
    case install, update, repair
  }

  var purpose: Purpose
  var owner: String
  /// The original macOS owner authorizes: the bootstrap owner in Recovery, or
  /// the current user in the preview. A target owner such as the recovery
  /// account is not a macOS owner.
  var macOSOwner: Bool
  /// Why the last password was refused; shown in place of the request.
  var rejection: String?

  var title: String {
    switch purpose {
    case .install: return "Finish setup"
    case .update: return "Update startup software"
    case .repair: return "Authorize startup disk"
    }
  }

  var message: String {
    var text =
      rejection.map { $0 + " Enter it again, or choose Utilities → Show Details." }
      ?? "Enter password for \(owner)."
    if macOSOwner {
      switch purpose {
      case .install:
        text += " Use your existing macOS owner’s password to set up Omarchy."
      case .update:
        text += " Use your existing macOS owner’s password to update Omarchy’s startup software."
      case .repair:
        break
      }
    }
    return text
  }

  var action: String {
    switch purpose {
    case .install: return "Install"
    case .update: return "Update"
    case .repair: return "Shut Down"
    }
  }
}
