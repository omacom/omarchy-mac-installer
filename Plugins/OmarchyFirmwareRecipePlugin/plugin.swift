import Foundation
import PackagePlugin

@main
struct OmarchyFirmwareRecipePlugin: BuildToolPlugin {
  func createBuildCommands(context: PluginContext, target: any Target) throws -> [Command] {
    let resources = context.package.directoryURL.appending(
      components: "Sources", "OmarchyFirmwareRecipes", "Resources")
    let generator = try context.tool(named: "OmarchyFirmwareRecipeGenerator").url

    let neoRecipe = resources.appending(component: "j700-26B123-ranges.json")
    let neoOutput = context.pluginWorkDirectoryURL.appending(
      component: "EmbeddedNeo26B123Recipe.swift")

    let radioDir = resources.appending(component: "radio-firmware")
    let radioIndex = radioDir.appending(component: "index.json")
    let radioRecipes = try FileManager.default.contentsOfDirectory(
      at: radioDir, includingPropertiesForKeys: nil
    )
    .filter { $0.pathExtension == "json" && $0.lastPathComponent != "index.json" }
    .sorted { $0.lastPathComponent < $1.lastPathComponent }
    let radioOutput = context.pluginWorkDirectoryURL.appending(
      component: "EmbeddedRadioFirmwareRecipes.swift")

    let speakerDir = resources.appending(component: "speaker-tuning")
    let speakerIndex = speakerDir.appending(component: "index.json")
    let speakerRecipes = try FileManager.default.contentsOfDirectory(
      at: speakerDir, includingPropertiesForKeys: nil
    )
    .filter { $0.pathExtension == "json" && $0.lastPathComponent != "index.json" }
    .sorted { $0.lastPathComponent < $1.lastPathComponent }
    let speakerOutput = context.pluginWorkDirectoryURL.appending(
      component: "EmbeddedSpeakerTuningRecipes.swift")

    let displayDir = resources.appending(component: "display-calibration")
    let displayIndex = displayDir.appending(component: "index.json")
    let displayRecipes = try FileManager.default.contentsOfDirectory(
      at: displayDir, includingPropertiesForKeys: nil
    )
    .filter { $0.pathExtension == "json" && $0.lastPathComponent != "index.json" }
    .sorted { $0.lastPathComponent < $1.lastPathComponent }
    let displayOutput = context.pluginWorkDirectoryURL.appending(
      component: "EmbeddedDisplayCalibrationRecipes.swift")

    let ispANEDir = resources.appending(component: "isp-ane")
    let ispANEIndex = ispANEDir.appending(component: "index.json")
    let ispANERecipes = try FileManager.default.contentsOfDirectory(
      at: ispANEDir, includingPropertiesForKeys: nil
    )
    .filter { $0.pathExtension == "json" && $0.lastPathComponent != "index.json" }
    .sorted { $0.lastPathComponent < $1.lastPathComponent }
    let ispANEOutput = context.pluginWorkDirectoryURL.appending(
      component: "EmbeddedISPANERecipes.swift")

    return [
      .buildCommand(
        displayName: "Embedding sealed Neo 26B123 firmware recipe",
        executable: generator,
        arguments: [
          "neo26b123",
          neoRecipe.path(percentEncoded: false),
          neoOutput.path(percentEncoded: false),
        ],
        inputFiles: [neoRecipe],
        outputFiles: [neoOutput]
      ),
      .buildCommand(
        displayName: "Embedding sealed Wi-Fi firmware restore image recipes",
        executable: generator,
        arguments: [
          "radio-firmware",
          radioIndex.path(percentEncoded: false),
          radioOutput.path(percentEncoded: false),
        ] + radioRecipes.map { $0.path(percentEncoded: false) },
        inputFiles: [radioIndex] + radioRecipes,
        outputFiles: [radioOutput]
      ),
      .buildCommand(
        displayName: "Embedding sealed speaker tuning restore image recipes",
        executable: generator,
        arguments: [
          "speaker-tuning",
          speakerIndex.path(percentEncoded: false),
          speakerOutput.path(percentEncoded: false),
        ] + speakerRecipes.map { $0.path(percentEncoded: false) },
        inputFiles: [speakerIndex] + speakerRecipes,
        outputFiles: [speakerOutput]
      ),
      .buildCommand(
        displayName: "Embedding sealed display calibration restore image recipes",
        executable: generator,
        arguments: [
          "display-calibration",
          displayIndex.path(percentEncoded: false),
          displayOutput.path(percentEncoded: false),
        ] + displayRecipes.map { $0.path(percentEncoded: false) },
        inputFiles: [displayIndex] + displayRecipes,
        outputFiles: [displayOutput]
      ),
      .buildCommand(
        displayName: "Embedding sealed camera ISP/ANE restore image recipes",
        executable: generator,
        arguments: [
          "isp-ane",
          ispANEIndex.path(percentEncoded: false),
          ispANEOutput.path(percentEncoded: false),
        ] + ispANERecipes.map { $0.path(percentEncoded: false) },
        inputFiles: [ispANEIndex] + ispANERecipes,
        outputFiles: [ispANEOutput]
      ),
    ]
  }
}
