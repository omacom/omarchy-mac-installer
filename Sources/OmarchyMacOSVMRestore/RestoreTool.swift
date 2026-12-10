import Foundation
import OmarchyMacOSVM

struct Options {
  var command = ""
  var work: URL?
  var transfer: URL?
  var keepWork = false
  var followParent = false
  var replaceIncompatible = false
  var hardwareModel = MacOSVMHardwareModel.default
}

let usageText =
  "usage: omarchy-macos-vm-restore run|download|restore|stage --work DIR [--transfer DIR] [--keep-work] [--follow-parent] [--hardware-model factory|factory-v2|legacy] [--replace-incompatible]\n"

func usage() -> Never {
  FileHandle.standardError.write(Data(usageText.utf8))
  exit(64)
}

func errorMessage(_ error: any Error) -> String {
  if let localized = error as? any LocalizedError, let description = localized.errorDescription {
    return description
  }
  if let error = error as? StepError { return error.description }
  if let error = error as? MacOSVMBundleError { return error.description }
  return error.localizedDescription
}

struct UsageError: Error, Equatable {}

func parse(_ arguments: [String]) -> Options {
  do { return try parseOptions(arguments) } catch { usage() }
}

func parseOptions(_ arguments: [String]) throws(UsageError) -> Options {
  var options = Options()
  var iterator = arguments.makeIterator()
  guard let command = iterator.next(), ["run", "download", "restore", "stage"].contains(command)
  else {
    throw UsageError()
  }
  options.command = command
  while let argument = iterator.next() {
    switch argument {
    case "--work":
      guard let value = iterator.next() else { throw UsageError() }
      options.work = URL(fileURLWithPath: value, isDirectory: true)
    case "--transfer":
      guard let value = iterator.next() else { throw UsageError() }
      options.transfer = URL(fileURLWithPath: value, isDirectory: true)
    case "--keep-work":
      options.keepWork = true
    case "--follow-parent":
      options.followParent = true
    case "--replace-incompatible":
      options.replaceIncompatible = true
    case "--hardware-model":
      guard let value = iterator.next(), let model = MacOSVMHardwareModel(cliValue: value) else {
        throw UsageError()
      }
      options.hardwareModel = model
    default:
      throw UsageError()
    }
  }
  guard options.work != nil else { throw UsageError() }
  if ["run", "stage"].contains(options.command) && options.transfer == nil { throw UsageError() }
  return options
}

@main
struct OmarchyMacOSVMRestoreTool {
  @MainActor
  static func main() async {
    if getuid() == 0 {
      Reporter.fail("run this as the signed-in user, not as root")
    }
    let options = parse(Array(CommandLine.arguments.dropFirst()))
    Reporter.installTerminationHandler()
    if options.followParent { Reporter.stopWhenParentExits() }
    do {
      let lock = try WorkLock.acquire(options.work!)
      defer { withExtendedLifetime(lock) {} }
      let step = Step(
        work: options.work!, transfer: options.transfer, hardwareModel: options.hardwareModel)
      switch options.command {
      case "download":
        try await step.downloadOnly()
      case "restore":
        try await step.restoreIfNeeded(replaceIncompatible: options.replaceIncompatible)
      case "stage":
        try await step.stage(
          keepWork: options.keepWork, replaceIncompatible: options.replaceIncompatible)
      default:
        try await step.run(
          keepWork: options.keepWork, replaceIncompatible: options.replaceIncompatible)
      }
      if Reporter.lastStage != .done { Reporter.emit(MacOSVMProgress(stage: .done)) }
    } catch {
      Reporter.fail(errorMessage(error))
    }
  }
}
