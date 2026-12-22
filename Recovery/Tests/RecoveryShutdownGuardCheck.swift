import Foundation

private struct GuardTestError: Error {}

private func require(_ condition: @autoclosure () -> Bool, _ message: String) {
  if !condition() {
    fputs("FAIL: \(message)\n", stderr)
    exit(1)
  }
}

private func makeFixture() -> URL {
  let root = FileManager.default.temporaryDirectory.appendingPathComponent(
    "shutdown-guard-\(UUID().uuidString)", isDirectory: true)
  let core = root.appendingPathComponent("System/Library/CoreServices", isDirectory: true)
  try! FileManager.default.createDirectory(at: core, withIntermediateDirectories: true)
  return root
}

@main
enum RecoveryShutdownGuardCheck {
  static func main() {
    // 1. Armed + VolBootable == 0 + SystemVersion.plist still visible -> remounts and hides.
    do {
      let root = makeFixture()
      defer { try? FileManager.default.removeItem(at: root) }
      try! Data("m".utf8).write(to: root.appendingPathComponent(".IAPhysicalMedia"))
      try! Data("v".utf8).write(
        to: root.appendingPathComponent("System/Library/CoreServices/SystemVersion.plist"))
      var remounted = 0
      var hidden = 0
      try! RecoveryShutdownGuard.prepareInitialRecoveryBeforeShutdown(
        volume: root,
        getBootable: { _ in false },
        remountWritable: { _ in remounted += 1 },
        hideForInitialRecovery: { _ in hidden += 1 })
      require(
        remounted == 1 && hidden == 1,
        "armed + visible version must reconcile even if flag is 0")
    }

    // 2. Armed + VolBootable == 1 + SystemVersion-disabled.plist -> remounts and hides.
    do {
      let root = makeFixture()
      defer { try? FileManager.default.removeItem(at: root) }
      try! Data("m".utf8).write(to: root.appendingPathComponent(".IAPhysicalMedia"))
      try! Data("v".utf8).write(
        to: root.appendingPathComponent("System/Library/CoreServices/SystemVersion-disabled.plist"))
      var remounted = 0
      var hidden = 0
      try! RecoveryShutdownGuard.prepareInitialRecoveryBeforeShutdown(
        volume: root,
        getBootable: { _ in true },
        remountWritable: { _ in remounted += 1 },
        hideForInitialRecovery: { _ in hidden += 1 })
      require(remounted == 1 && hidden == 1, "armed + VolBootable == 1 must reconcile")
    }

    // 3. Armed + VolBootable == 0 + SystemVersion-disabled.plist only -> no-op.
    do {
      let root = makeFixture()
      defer { try? FileManager.default.removeItem(at: root) }
      try! Data("m".utf8).write(to: root.appendingPathComponent(".IAPhysicalMedia"))
      try! Data("v".utf8).write(
        to: root.appendingPathComponent("System/Library/CoreServices/SystemVersion-disabled.plist"))
      var remounted = 0
      var hidden = 0
      try! RecoveryShutdownGuard.prepareInitialRecoveryBeforeShutdown(
        volume: root,
        getBootable: { _ in false },
        remountWritable: { _ in remounted += 1 },
        hideForInitialRecovery: { _ in hidden += 1 })
      require(remounted == 0 && hidden == 0, "consistent armed stub must not remount or rewrite")
    }

    // 4. Armed + getBootable fails (nil) -> remounts and hides.
    do {
      let root = makeFixture()
      defer { try? FileManager.default.removeItem(at: root) }
      try! Data("m".utf8).write(to: root.appendingPathComponent(".IAPhysicalMedia"))
      try! Data("v".utf8).write(
        to: root.appendingPathComponent("System/Library/CoreServices/SystemVersion-disabled.plist"))
      var remounted = 0
      var hidden = 0
      try! RecoveryShutdownGuard.prepareInitialRecoveryBeforeShutdown(
        volume: root,
        getBootable: { _ in nil },
        remountWritable: { _ in remounted += 1 },
        hideForInitialRecovery: { _ in hidden += 1 })
      require(remounted == 1 && hidden == 1, "failed bootable query must fail safe and reconcile")
    }

    // 5. Symlink `.IAPhysicalMedia` -> throws (never shuts down).
    do {
      let root = makeFixture()
      defer { try? FileManager.default.removeItem(at: root) }
      let target = root.appendingPathComponent("target")
      try! Data("x".utf8).write(to: target)
      try! FileManager.default.createSymbolicLink(
        at: root.appendingPathComponent(".IAPhysicalMedia"), withDestinationURL: target)
      var threw = false
      do {
        try RecoveryShutdownGuard.prepareInitialRecoveryBeforeShutdown(
          volume: root,
          getBootable: { _ in false },
          remountWritable: { _ in },
          hideForInitialRecovery: { _ in })
      } catch {
        threw = true
      }
      require(threw, "symlink .IAPhysicalMedia must throw")
    }

    // 6. Disarmed (no .IAPhysicalMedia) -> no-op.
    do {
      let root = makeFixture()
      defer { try? FileManager.default.removeItem(at: root) }
      var remounted = 0
      var hidden = 0
      try! RecoveryShutdownGuard.prepareInitialRecoveryBeforeShutdown(
        volume: root,
        getBootable: { _ in true },
        remountWritable: { _ in remounted += 1 },
        hideForInitialRecovery: { _ in hidden += 1 })
      require(remounted == 0 && hidden == 0, "disarmed stub must be a no-op")
    }

    // 7. hideForInitialRecovery failure propagates (blocks shutdown).
    do {
      let root = makeFixture()
      defer { try? FileManager.default.removeItem(at: root) }
      try! Data("m".utf8).write(to: root.appendingPathComponent(".IAPhysicalMedia"))
      try! Data("v".utf8).write(
        to: root.appendingPathComponent("System/Library/CoreServices/SystemVersion.plist"))
      var threw = false
      do {
        try RecoveryShutdownGuard.prepareInitialRecoveryBeforeShutdown(
          volume: root,
          getBootable: { _ in true },
          remountWritable: { _ in },
          hideForInitialRecovery: { _ in throw GuardTestError() })
      } catch is GuardTestError {
        threw = true
      } catch {}
      require(threw, "hide failure must propagate")
    }

    print(
      "PASS shutdown guard: visible version with flag 0, armed flag 1, consistent no-op,"
        + " query failure, symlink refusal, disarmed no-op, hide failure propagation")
  }
}
