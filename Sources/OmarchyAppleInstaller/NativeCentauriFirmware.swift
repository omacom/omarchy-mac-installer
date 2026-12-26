// SPDX-License-Identifier: MIT
// Ported from aurora-silicon/aurora-installer NativeCentauriFirmware.swift.
#if os(macOS)
  import Foundation

  /// Reads Apple N1 (Centauri) firmware image + per-model `IM4M` ticket from the
  /// stub's restore bundle using `O_NOFOLLOW` + post-open `fstat`.
  public enum NativeCentauriFirmware {
    public struct Plan: Equatable, Sendable {
      public let imageRelativePath: String
      public let ticketRelativePath: String
      public let firmwareName: String
    }

    public struct Resolution: Equatable, Sendable {
      public let plan: Plan?
      public let problem: String?
    }

    /// Resolves the single `Wireless1,*` image path from `StubBuildIdentity`.
    /// Non-N1 Macs return `Resolution(plan: nil, problem: nil)`.
    public static func resolve(identity: StubBuildIdentity) -> Resolution {
      let deviceClass = identity.deviceClass.lowercased()
      let machine = deviceClass.hasSuffix("ap") ? String(deviceClass.dropLast(2)) : deviceClass
      let wireless = Set(
        identity.manifestAssets
          .filter { $0.manifestKey.hasPrefix("Wireless1,") }
          .map(\.relativePath)
      )
      if wireless.isEmpty {
        return Resolution(plan: nil, problem: nil)
      }
      guard wireless.count == 1, let imagePath = wireless.first else {
        return Resolution(
          plan: nil,
          problem: "the build identity names \(wireless.count) different N1 images"
        )
      }
      return Resolution(
        plan: Plan(
          imageRelativePath: imagePath,
          ticketRelativePath: CentauriFirmware.ticketPath(deviceClass: deviceClass),
          firmwareName: CentauriFirmware.firmwareName(machine: machine)
        ),
        problem: nil
      )
    }

    /// Reads the Centauri FTAB image and per-model ticket from `restoreBundleURL`.
    /// Returns empty array if non-N1; returns warning if N1 inputs cannot be read.
    public static func readSources(
      restoreBundleURL: URL,
      identity: StubBuildIdentity
    ) throws -> (files: [LiveCapturedFileSource], warning: String?) {
      let resolved = resolve(identity: identity)
      guard let plan = resolved.plan else {
        return ([], resolved.problem.map(warningLine))
      }
      do {
        let image = try wave2ReadConfinedFile(
          root: restoreBundleURL,
          relativePath: plan.imageRelativePath,
          maximumBytes: CentauriFirmware.maximumBytes
        )
        let ticket = try wave2ReadConfinedFile(
          root: restoreBundleURL,
          relativePath: plan.ticketRelativePath,
          maximumBytes: CentauriFirmware.maximumTicketBytes
        )
        let ticketLeaf = String(plan.ticketRelativePath.split(separator: "/").last ?? "")
        return (
          [
            LiveCapturedFileSource(relativePath: "ftab.bin", data: image),
            LiveCapturedFileSource(relativePath: ticketLeaf, data: ticket),
          ],
          nil
        )
      } catch is CancellationError {
        throw CancellationError()
      } catch {
        return ([], warningLine(String(describing: error)))
      }
    }

    public static func warningLine(_ reason: String) -> String {
      "N1 Wi-Fi/Bluetooth firmware could not be prepared: \(reason); "
        + "installing without Wi-Fi and Bluetooth"
    }
  }
#endif
