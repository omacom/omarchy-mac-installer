import Foundation
import PackagePlugin

@main
struct OmarchyInstallerIdentityPlugin: BuildToolPlugin {
  func createBuildCommands(context: PluginContext, target: any Target) throws -> [Command] {
    let configuration = context.package.directoryURL
      .appending(components: "Packaging", "identity.conf")
    let trustRoot = context.package.directoryURL
      .appending(components: "Release", "trust-root.ed25519.pub")
    let provenance = context.package.directoryURL
      .appending(components: "Engine", "bootloader-provenance.json")
    let neoRecipe = context.package.directoryURL
      .appending(
        components: "Engine", "RestoreImage", "Tests", "RestoreImageCoreTests", "Fixtures",
        "j700-25G83-ranges.json")
    let output = context.pluginWorkDirectoryURL
      .appending(component: "InstallerBuildConfiguration.swift")
    return [
      .buildCommand(
        displayName: "Generating installer identity from Packaging/identity.conf",
        executable: try context.tool(named: "OmarchyInstallerIdentityGenerator").url,
        arguments: [
          configuration.path(percentEncoded: false),
          output.path(percentEncoded: false),
          trustRoot.path(percentEncoded: false),
          provenance.path(percentEncoded: false),
          neoRecipe.path(percentEncoded: false),
        ],
        inputFiles: [configuration, trustRoot, provenance, neoRecipe],
        outputFiles: [output]
      )
    ]
  }
}
