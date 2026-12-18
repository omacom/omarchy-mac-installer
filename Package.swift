// swift-tools-version: 6.2

import PackageDescription

let package = Package(
  name: "OmarchyAppleInstallerTrustCore",
  platforms: [
    .macOS(.v15)
  ],
  products: [
    .library(
      name: "OmarchyAppleInstallerTrustCore",
      targets: ["OmarchyAppleInstallerTrustCore"]
    ),
    .library(
      name: "OmarchyInstallerUXCore",
      targets: ["OmarchyInstallerUXCore"]
    ),
    .executable(
      name: "OmarchyAppleInstallerApp",
      targets: ["OmarchyAppleInstallerApp"]
    ),
    .executable(
      name: "OmarchyAppleInstallerHelper",
      targets: ["OmarchyAppleInstallerHelper"]
    ),
    .executable(
      name: "omarchy-macos-vm-restore",
      targets: ["OmarchyMacOSVMRestore"]
    ),
    .executable(
      name: "OmarchyCanaryCandidateTool",
      targets: ["OmarchyCanaryCandidateTool"]
    ),
    .executable(
      name: "OmarchyCanaryPhysicalTool",
      targets: ["OmarchyCanaryPhysicalTool"]
    ),
  ],
  targets: [
    .target(name: "RecoveryAuthorization", path: "Recovery/Native", publicHeadersPath: "."),
    .target(
      name: "RecoveryAccountCore", dependencies: ["RecoveryAuthorization"],
      path: "Recovery/Sources/Account"),
    .target(
      name: "OmarchyInstallerSystem",
      path: "Sources/OmarchyInstallerSystem",
      publicHeadersPath: "include"
    ),
    .executableTarget(
      name: "RecoveryAccountQualification",
      dependencies: ["RecoveryAccountCore"],
      path: "Development/RecoveryAccountQualification"
    ),
    .executableTarget(
      name: "InstallerReadinessCheck",
      dependencies: ["OmarchyAppleInstallerTrustCore"],
      path: "Development/ReadinessCheck"
    ),
    .executableTarget(
      name: "OmarchyInstallerIdentityGenerator",
      path: "Sources/OmarchyInstallerIdentityGenerator"
    ),
    .plugin(
      name: "OmarchyInstallerIdentityPlugin",
      capability: .buildTool(),
      dependencies: ["OmarchyInstallerIdentityGenerator"]
    ),
    .executableTarget(
      name: "OmarchyEnginePinGenerator",
      path: "Sources/OmarchyEnginePinGenerator"
    ),
    .plugin(
      name: "OmarchyEnginePinPlugin",
      capability: .buildTool(),
      dependencies: ["OmarchyEnginePinGenerator"]
    ),
    .target(
      name: "OmarchyAppleInstallerTrustCore",
      dependencies: ["OmarchyInstallerSystem", "RecoveryAccountCore", "OmarchyMacOSVM"],
      path: "Sources/OmarchyAppleInstaller",
      plugins: ["OmarchyInstallerIdentityPlugin", "OmarchyEnginePinPlugin"]
    ),
    .target(
      name: "OmarchyMacOSVM",
      path: "Sources/OmarchyMacOSVM"
    ),
    .executableTarget(
      name: "OmarchyMacOSVMRestore",
      dependencies: ["OmarchyMacOSVM"],
      path: "Sources/OmarchyMacOSVMRestore"
    ),
    .target(
      name: "OmarchyInstallerUXCore",
      dependencies: ["OmarchyAppleInstallerTrustCore", "RecoveryAccountCore", "OmarchyMacOSVM"],
      path: "Sources/OmarchyInstallerUXCore"
    ),
    .executableTarget(
      name: "OmarchyAppleInstallerApp",
      dependencies: [
        "OmarchyAppleInstallerTrustCore",
        "OmarchyInstallerUXCore",
        "OmarchyMacOSVM",
        "RecoveryAccountCore",
      ],
      path: "Sources/OmarchyAppleInstallerApp"
    ),
    .executableTarget(
      name: "OmarchyAppleInstallerHelper",
      dependencies: ["OmarchyAppleInstallerTrustCore"],
      path: "Sources/OmarchyAppleInstallerHelper"
    ),
    .executableTarget(
      name: "OmarchyCanaryCandidateTool",
      dependencies: ["OmarchyAppleInstallerTrustCore"],
      path: "Sources/OmarchyCanaryCandidateTool"
    ),
    .executableTarget(
      name: "OmarchyCanaryPhysicalTool",
      dependencies: ["OmarchyAppleInstallerTrustCore"],
      path: "Sources/OmarchyCanaryPhysicalTool"
    ),
    .testTarget(
      name: "OmarchyAppleInstallerTrustCoreTests",
      dependencies: ["OmarchyAppleInstallerTrustCore", "RecoveryAccountCore", "OmarchyMacOSVM"],
      path: "Tests/OmarchyAppleInstallerTrustCoreTests",
      resources: [.copy("Fixtures")]
    ),
    .testTarget(
      name: "OmarchyInstallerLifecycleTests",
      dependencies: ["OmarchyAppleInstallerTrustCore"],
      path: "Tests/OmarchyInstallerLifecycleTests"
    ),
    .testTarget(
      name: "OmarchyAppleInstallerAppTests",
      dependencies: ["OmarchyAppleInstallerApp", "OmarchyMacOSVM"],
      path: "Tests/OmarchyAppleInstallerAppTests"
    ),
    .testTarget(
      name: "OmarchyMacOSVMTests",
      dependencies: ["OmarchyMacOSVM"],
      path: "Tests/OmarchyMacOSVMTests"
    ),
    .testTarget(
      name: "OmarchyMacOSVMRestoreTests",
      dependencies: ["OmarchyMacOSVMRestore", "OmarchyMacOSVM"],
      path: "Tests/OmarchyMacOSVMRestoreTests"
    ),
    .testTarget(
      name: "OmarchyInstallerUXCoreTests",
      dependencies: ["OmarchyInstallerUXCore"],
      path: "Tests/OmarchyInstallerUXCoreTests"
    ),
  ]
)
