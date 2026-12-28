#if os(macOS)
  import Foundation
  import Network

  public struct InstallerNetworkPathSnapshot: Equatable, Sendable {
    public let isSatisfied: Bool
    public let isExpensive: Bool
    public let isConstrained: Bool

    public init(isSatisfied: Bool, isExpensive: Bool, isConstrained: Bool) {
      self.isSatisfied = isSatisfied
      self.isExpensive = isExpensive
      self.isConstrained = isConstrained
    }

    /// Wi-Fi/Ethernet only: cellular and Low Data Mode pause the kit update.
    public var allowsPrefetch: Bool {
      isSatisfied && !isExpensive && !isConstrained
    }
  }

  public protocol InstallerNetworkPathObserving: Sendable {
    func current() -> InstallerNetworkPathSnapshot
    func updates() -> AsyncStream<InstallerNetworkPathSnapshot>
  }

  public final class NWInstallerNetworkPathObserver:
    InstallerNetworkPathObserving, @unchecked Sendable
  {
    private let monitor = NWPathMonitor()
    private let lock = NSLock()
    private var last = InstallerNetworkPathSnapshot(
      isSatisfied: false,
      isExpensive: true,
      isConstrained: true
    )
    private var continuations: [UUID: AsyncStream<InstallerNetworkPathSnapshot>.Continuation] = [:]

    public init() {
      monitor.pathUpdateHandler = { [weak self] path in
        self?.publish(
          InstallerNetworkPathSnapshot(
            isSatisfied: path.status == .satisfied,
            isExpensive: path.isExpensive,
            isConstrained: path.isConstrained
          )
        )
      }
      monitor.start(queue: DispatchQueue(label: "omarchy.installer.trial.network"))
    }

    deinit {
      monitor.cancel()
    }

    public func current() -> InstallerNetworkPathSnapshot {
      lock.withLock { last }
    }

    public func updates() -> AsyncStream<InstallerNetworkPathSnapshot> {
      AsyncStream { continuation in
        let id = UUID()
        lock.lock()
        continuations[id] = continuation
        let snapshot = last
        lock.unlock()
        continuation.yield(snapshot)
        continuation.onTermination = { [weak self] _ in
          guard let self else { return }
          self.lock.withLock { self.continuations[id] = nil }
        }
      }
    }

    private func publish(_ snapshot: InstallerNetworkPathSnapshot) {
      lock.lock()
      last = snapshot
      let pending = Array(continuations.values)
      lock.unlock()
      for continuation in pending {
        continuation.yield(snapshot)
      }
    }
  }
#endif
