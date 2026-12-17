import Foundation
import NetworkExtension

/// Metadata-only view of a network flow. Payload bytes are never captured or exported.
public struct NetworkFlowRecord: Codable, Sendable {
    public let flowIdentifier: String
    public let sourceAppAuditToken: String?
    public let sourceProcessAuditToken: String?
    public let host: String?
    public let port: Int?
    public let scheme: String?
    public let direction: String
    public let observedAtUnixNanoseconds: UInt64

    public init(
        flowIdentifier: String,
        sourceAppAuditToken: String?,
        sourceProcessAuditToken: String?,
        host: String?,
        port: Int?,
        scheme: String?,
        direction: String,
        observedAtUnixNanoseconds: UInt64
    ) {
        self.flowIdentifier = flowIdentifier
        self.sourceAppAuditToken = sourceAppAuditToken
        self.sourceProcessAuditToken = sourceProcessAuditToken
        self.host = host
        self.port = port
        self.scheme = scheme
        self.direction = direction
        self.observedAtUnixNanoseconds = observedAtUnixNanoseconds
    }
}

/// Converts Network Extension flow objects into bounded metadata records.
///
/// The content filter provider runs in a privacy-restricted sandbox. This type
/// intentionally records only connection metadata and source audit tokens. It
/// does not read or export network payload bytes.
public final class NetworkMonitor: @unchecked Sendable {
    public typealias Sink = @Sendable (NetworkFlowRecord) -> Void

    private let sink: Sink
    private let clock: @Sendable () -> UInt64

    public init(sink: @escaping Sink) {
        self.sink = sink
        self.clock = { NetworkMonitor.systemClockNanoseconds() }
    }

    public init(sink: @escaping Sink, clock: @escaping @Sendable () -> UInt64) {
        self.sink = sink
        self.clock = clock
    }

    public func record(flow: NEFilterFlow) {
        let record = NetworkFlowRecord(
            flowIdentifier: flow.identifier.uuidString,
            sourceAppAuditToken: flow.sourceAppAuditToken.map { Self.hexString($0) },
            sourceProcessAuditToken: flow.sourceProcessAuditToken.map { Self.hexString($0) },
            host: flow.url?.host,
            port: flow.url?.port,
            scheme: flow.url?.scheme,
            direction: Self.directionName(flow.direction),
            observedAtUnixNanoseconds: clock()
        )
        sink(record)
    }

    public static func systemClockNanoseconds() -> UInt64 {
        let seconds = max(0.0, Date().timeIntervalSince1970)
        return UInt64(seconds * 1_000_000_000.0)
    }

    private static func directionName(_ direction: NETrafficDirection) -> String {
        switch direction {
        case .inbound:
            return "inbound"
        case .outbound:
            return "outbound"
        case .any:
            return "any"
        @unknown default:
            return "unknown"
        }
    }

    private static func hexString(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}
