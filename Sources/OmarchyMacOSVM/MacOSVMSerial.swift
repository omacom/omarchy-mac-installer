import Foundation

public enum MacOSVMSerial {
  static let alphabet = Array("012345679CDFGHJKLMNPQRTVWXY")

  public static func derive(ecid: UInt64) -> String {
    var generator = MersenneTwister64(seed: ecid)
    let limit: UInt64 = 7_625_597_484_987
    var value: UInt64
    repeat {
      value = generator.next() & ((1 << 43) - 1)
    } while value >= limit
    var serial = "Z"
    for _ in 0..<9 {
      serial.append(alphabet[Int(value % 27)])
      value /= 27
    }
    return serial
  }

  public static func ecid(machineIdentifier: Data) -> UInt64? {
    guard
      let plist = try? PropertyListSerialization.propertyList(from: machineIdentifier, format: nil)
        as? [String: Any],
      let number = plist["ECID"] as? NSNumber,
      CFGetTypeID(number) != CFBooleanGetTypeID(),
      !CFNumberIsFloatType(number),
      NSNumber(value: number.uint64Value) == number
    else { return nil }
    return number.uint64Value
  }
}

struct MersenneTwister64 {
  private var state = [UInt64](repeating: 0, count: 312)
  private var index = 0

  init(seed: UInt64) {
    state[0] = seed
    for i in 1..<312 {
      let previous = state[i - 1]
      state[i] = 6_364_136_223_846_793_005 &* (previous ^ (previous >> 62)) &+ UInt64(i)
    }
  }

  mutating func next() -> UInt64 {
    let i = index
    let j = (i + 1) % 312
    let mixed = (state[i] & 0xFFFF_FFFF_8000_0000) | (state[j] & 0x7FFF_FFFF)
    state[i] =
      state[(i + 156) % 312] ^ (mixed >> 1) ^ (state[j] & 1 == 0 ? 0 : 0xB502_6F5A_A966_19E9)
    index = j
    var y = state[i]
    y ^= (y >> 29) & 0x5555_5555_5555_5555
    y ^= (y << 17) & 0x71D6_7FFF_EDA6_0000
    y ^= (y << 37) & 0xFFF7_EEE0_0000_0000
    y ^= y >> 43
    return y
  }
}
