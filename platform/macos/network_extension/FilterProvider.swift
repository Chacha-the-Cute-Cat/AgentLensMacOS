import Foundation
import NetworkExtension

/// Observe-only NEFilterDataProvider scaffold.
///
/// The provider records flow metadata and allows traffic. Real blocking rules,
/// settings, and extension activation belong in a signed System Extension target
/// with the Network Extension entitlement and MDM pre-approval.
public final class AgentLensFilterProvider: NEFilterDataProvider {
    private let monitor = NetworkMonitor { _ in
        // A packaged System Extension should forward records to the host service
        // through an XPC bridge or a protected App Group container.
    }

    public override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        monitor.record(flow: flow)
        return .allow()
    }
}
