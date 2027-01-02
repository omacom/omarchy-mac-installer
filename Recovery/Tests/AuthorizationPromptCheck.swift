import Foundation

@main struct Check {
  static func main() {
    let install = AuthorizationPrompt(
      purpose: .install, owner: "jane", macOSOwner: true, rejection: nil)
    precondition(install.title == "Finish setup")
    precondition(install.action == "Install")
    precondition(
      install.message
        == "Use your existing macOS owner’s password to set up Omarchy.\n\nEnter password for jane.",
      install.message)

    // A target owner, such as the recovery account, is not a macOS owner.
    var target = install
    target.macOSOwner = false
    precondition(target.message == "Enter password for jane.", target.message)

    // A refused password is asked for again in place, naming the menu item.
    let refused = RecoveryPasswordRejected(username: "jane").localizedDescription
    var rejected = install
    rejected.rejection = refused
    precondition(
      rejected.message
        == "The password for jane was not accepted.\nEnter it again, or choose Utilities → Show Details.\n\nUse your existing macOS owner’s password to set up Omarchy.",
      rejected.message)
    target.rejection = refused
    precondition(
      target.message
        == "The password for jane was not accepted.\nEnter it again, or choose Utilities → Show Details.",
      target.message)

    // Repairing the startup disk shuts down; the setup sentence does not apply.
    var repair = install
    repair.purpose = .repair
    precondition(repair.title == "Authorize startup disk")
    precondition(repair.action == "Shut Down")
    precondition(repair.message == "Enter password for jane.", repair.message)
    repair.rejection = refused
    precondition(
      repair.message
        == "The password for jane was not accepted.\nEnter it again, or choose Utilities → Show Details.",
      repair.message)

    // Upgrade copy: "Finish the upgrade", backup line, "macOS password for <user>",
    // button "Upgrade", avoiding internal jargon.
    let upgrade = AuthorizationPrompt(
      purpose: .install, owner: "jane", macOSOwner: true, rejection: nil,
      upgrade: .init(
        targetVolumeName: "Omarchy 27.2", targetFirmware: "27.2", oldVolumeName: "Omarchy"))
    precondition(upgrade.title == "Finish the upgrade", upgrade.title)
    precondition(upgrade.action == "Upgrade", upgrade.action)
    precondition(
      upgrade.message == "Your current Omarchy stays as a backup.\n\nmacOS password for jane",
      upgrade.message)
    for forbidden in ["macOS 27.2", "startup area", "boot files", "owner"] {
      precondition(!upgrade.message.lowercased().contains(forbidden.lowercased()), upgrade.message)
    }
    var upgradeRejected = upgrade
    upgradeRejected.rejection = refused
    precondition(upgradeRejected.message.contains("The password for jane was not accepted."))
    precondition(upgradeRejected.message.contains("macOS password for jane"))
    for forbidden in ["macOS 27.2", "startup area", "boot files", "owner"] {
      precondition(
        !upgradeRejected.message.lowercased().contains(forbidden.lowercased()),
        upgradeRejected.message)
    }

    // Repair startup disk in upgrade mode asks for macOS password and shuts down.
    var upgradeRepair = upgrade
    upgradeRepair.purpose = .repair
    precondition(upgradeRepair.title == "Authorize startup disk")
    precondition(upgradeRepair.action == "Shut Down")
    precondition(upgradeRepair.message == "macOS password for jane", upgradeRepair.message)

    // Second-run startup-disk selection prompt when target is approved but not yet default.
    var selectDisk = upgrade
    selectDisk.purpose = .selectStartupDisk
    precondition(selectDisk.title == "Set startup disk")
    precondition(selectDisk.action == "Set Startup Disk")
    precondition(selectDisk.message.contains("Omarchy 27.2"))
    precondition(selectDisk.message.contains("macOS password for jane"))
    print(
      "PASS authorization prompt: install, upgrade, target owner, rejection retry and startup-disk repair/select copy"
    )
  }
}
