// SPDX-License-Identifier: MIT
// Ported from aurora-silicon/aurora-installer CentauriFirmware.swift.
#if os(macOS)
  import Foundation

  /// Apple N1 (Centauri) Wi-Fi and Bluetooth firmware personalization.
  /// One FTAB image serves both radios; the model's `IM4M` ticket is appended
  /// and referenced via little-endian offset/size at `0x10`/`0x14`.
  public enum CentauriFirmware {
    public static let maximumBytes = 64 << 20
    public static let maximumTicketBytes = 1 << 20

    public static func ticketPath(deviceClass: String) -> String {
      "centauri/centauri." + deviceClass + ".im4m"
    }

    static let kernelModel = ["j873g": "j873"]

    public static func firmwareName(machine: String) -> String {
      "apple/centauri/" + (kernelModel[machine] ?? machine) + "-ftab.bin"
    }

    public static func fallback(machine: String, image: Data, ticket: Data) -> [String: Data] {
      let directory = "centauri/" + machine + "/"
      return [
        directory + "ftab.bin": image,
        directory + "centauri." + machine + "ap.im4m": ticket,
      ]
    }

    public static func personalize(image: Data, ticket: Data) throws -> Data {
      let image = Data(image)
      let ticket = Data(ticket)
      try validateTicket(ticket)
      try wave2Require(
        image.count >= 0x30 && image.count <= maximumBytes - ticket.count,
        "The N1 image is out of bounds."
      )
      try wave2Require(
        image[0x20..<0x28].elementsEqual("rkosftab".utf8),
        "The N1 image is not an FTAB."
      )
      let ticketOffset = try image.wave2Little(0x10, 4)
      let ticketSize = try image.wave2Little(0x14, 4)
      try wave2Require(
        ticketOffset == 0 && ticketSize == 0,
        "The N1 image already carries a ticket."
      )
      var output = image
      output.replaceSubrange(0x10..<0x14, with: wave2LittleBytes(image.count, count: 4))
      output.replaceSubrange(0x14..<0x18, with: wave2LittleBytes(ticket.count, count: 4))
      output.append(ticket)
      return output
    }

    static func validateTicket(_ ticket: Data) throws {
      let ticket = Data(ticket)
      try wave2Require(
        !ticket.isEmpty && ticket.count <= maximumTicketBytes && ticket[0] == 0x30,
        "The N1 ticket is not a manifest."
      )
      let manifest = try Wave2FirmwareDER.element(ticket, at: 0, limit: ticket.count)
      try wave2Require(manifest.whole == 0..<ticket.count, "The N1 ticket has trailing bytes.")
      let fields = try Wave2FirmwareDER.children(ticket, manifest)
      try wave2Require(
        !fields.isEmpty && Wave2FirmwareDER.text(ticket, fields[0], "IM4M"),
        "The N1 ticket is not a manifest."
      )
    }
  }
#endif
