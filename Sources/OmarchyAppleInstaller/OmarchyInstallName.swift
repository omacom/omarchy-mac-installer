import Foundation

/// Names Omarchy gives its startup volumes. The first copy is "Omarchy"; a
/// side-by-side copy takes the first free "Omarchy N" (N >= 2), so Startup
/// Options and `asahi-bless` can tell the copies apart. Mirrors the engine's
/// `omarchy_planner.is_install_label` and `next_install_name`.
public enum OmarchyInstallName {
  public static let base = "Omarchy"

  /// True for "Omarchy" or "Omarchy N" with N >= 2 and no leading zero.
  public static func isInstallName(_ name: String) -> Bool {
    if name == base { return true }
    let prefix = base + " "
    guard name.hasPrefix(prefix) else { return false }
    let number = name.dropFirst(prefix.count)
    guard let first = number.first, first != "0",
      number.allSatisfy({ $0.isASCII && $0.isNumber }),
      let value = Int(number)
    else { return false }
    return value >= 2
  }

  /// "Omarchy", or the first "Omarchy N" (N >= 2) not in `taken`.
  public static func next(taken: Set<String>) -> String {
    guard taken.contains(base) else { return base }
    var number = 2
    while taken.contains("\(base) \(number)") { number += 1 }
    return "\(base) \(number)"
  }
}
