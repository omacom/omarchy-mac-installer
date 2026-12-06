import Foundation
import PackagePlugin

@main
struct OmarchyEnginePinPlugin: BuildToolPlugin {
  func createBuildCommands(context: PluginContext, target: any Target) throws -> [Command] {
    let lock = context.package.directoryURL
      .appending(components: "Engine", "source-lock.json")
    let bootloaderManifest = context.package.directoryURL
      .appending(components: "Packaging", "bootloader-update", "manifest.json")
    let output = context.pluginWorkDirectoryURL
      .appending(component: "ValidationEnginePin.swift")
    return [
      .buildCommand(
        displayName: "Generating engine and bootloader update pins",
        executable: try context.tool(named: "OmarchyEnginePinGenerator").url,
        arguments: [
          lock.path(percentEncoded: false),
          bootloaderManifest.path(percentEncoded: false),
          output.path(percentEncoded: false),
        ],
        inputFiles: [lock, bootloaderManifest],
        outputFiles: [output]
      )
    ]
  }
}
