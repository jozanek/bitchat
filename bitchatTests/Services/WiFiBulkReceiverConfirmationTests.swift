//
// WiFiBulkReceiverConfirmationTests.swift
// bitchatTests
//
// A Wi-Fi bulk transfer counts as sent only when the peer confirms it inside
// Noise. Whoever holds the socket can take the sealed stream and close it.
// The socket handshake runs here over real TCP connections on 127.0.0.1.
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import BitFoundation
import CryptoKit
import Foundation
import Network
import os
import Testing
@testable import bitchat

// MARK: - Sender and receiver services

@Suite("Wi-Fi bulk receiver confirmation")
@MainActor
struct WiFiBulkReceiverConfirmationTests {
    /// Another device answers the receiver's connection first, takes the
    /// stream from the real listener and closes both sockets.
    @Test func streamTakenByAnotherDeviceIsNotSentAndFallsBackToBLEWhenTheReceiverDeclines() async {
        let link = ScriptedLink(path: .interceptedThenClosed)
        let transfer = LinkedTransfer(link: link)

        let outcome = await firstValue(of: transfer.start())

        #expect(outcome == .fellBackToBLE)
        #expect(link.streamWasIntercepted)
        #expect(transfer.receivedFiles.isEmpty)
        #expect(transfer.receiverReplies.last?.accepted == false)
        #expect(transfer.receiverReplies.last?.declineReason == .transportUnavailable)
        #expect(transfer.sender.completedBurstCount == 0)
        #expect(transfer.sender.activeTransferCount == 0)
    }

    /// The other device keeps the receiver's socket open, so no decline comes.
    @Test func streamTakenByAnotherDeviceIsNotSentAndFallsBackToBLEAtTheTransferDeadline() async {
        let link = ScriptedLink(path: .interceptedThenHeldOpen)
        let transfer = LinkedTransfer(link: link, senderTransferTimeoutSeconds: 0.2)
        defer { transfer.receiver.cancelTransfer(LinkedTransfer.transferID) }

        let outcome = await firstValue(of: transfer.start())

        #expect(outcome == .fellBackToBLE)
        #expect(link.streamWasIntercepted)
        #expect(transfer.receivedFiles.isEmpty)
        #expect(transfer.receiverReplies.map(\.accepted) == [true])
        #expect(transfer.sender.completedBurstCount == 0)
        #expect(transfer.sender.activeTransferCount == 0)
    }

    @Test func transferIsSentOnlyWhenTheReceiverConfirmsThePayload() async throws {
        let transfer = LinkedTransfer(link: ScriptedLink(path: .direct), holdsConfirmation: true)
        _ = transfer.start()

        let confirmation = try #require(await firstValue(of: transfer.heldConfirmations))

        // The receiver has the file and the socket is done. The sender does
        // not have the confirmation yet.
        #expect(transfer.sentOffers.map(\.version) == [WiFiBulkOfferPayload.currentVersion])
        #expect(transfer.receivedFiles.count == 1)
        #expect(transfer.outcomes.isEmpty)
        #expect(transfer.sender.completedBurstCount == 0)
        #expect(transfer.sender.activeTransferCount == 1)

        transfer.deliverToSender(confirmation)

        #expect(transfer.outcomes == [.sent])
        #expect(transfer.sender.completedBurstCount == 1)
        #expect(transfer.sender.lastTransferStats?.direction == .sent)
        #expect(transfer.sender.activeTransferCount == 0)
    }

    /// The accept can still be on its way over BLE when the socket is done.
    /// The sender then waits for the confirmation under the transfer deadline
    /// and no longer under the offer timeout.
    @Test func streamThatEndsBeforeTheAcceptArrivesWaitsUnderTheTransferDeadline() async {
        let link = ScriptedLink(path: .interceptedThenHeldOpen)
        let transfer = LinkedTransfer(
            link: link,
            senderOfferTimeoutSeconds: 600,
            senderTransferTimeoutSeconds: 0.2,
            losesAccept: true
        )
        defer { transfer.receiver.cancelTransfer(LinkedTransfer.transferID) }

        let outcome = await firstValue(of: transfer.start())

        #expect(outcome == .fellBackToBLE)
        #expect(link.streamWasIntercepted)
        #expect(transfer.sender.completedBurstCount == 0)
        #expect(transfer.sender.activeTransferCount == 0)
    }

    @Test func transferIsSentWhenOnlyTheConfirmationArrives() async {
        let transfer = LinkedTransfer(link: ScriptedLink(path: .direct), losesAccept: true)

        let outcome = await firstValue(of: transfer.start())

        #expect(outcome == .sent)
        #expect(transfer.receivedFiles.count == 1)
        #expect(transfer.sender.completedBurstCount == 1)
    }

    @Test func confirmationOfAnotherPayloadIsNotSentAndFallsBackToBLE() async throws {
        let transfer = LinkedTransfer(link: ScriptedLink(path: .direct), holdsConfirmation: true)
        _ = transfer.start()
        _ = try #require(await firstValue(of: transfer.heldConfirmations))

        let otherPayload = try #require(WiFiBulkAcceptPayload(
            transferID: LinkedTransfer.transferID,
            accepted: true,
            selectedTransportKind: .awdlBonjour,
            receivedPayloadSHA256: Data(repeating: 0xEE, count: 32)
        ))
        transfer.deliverToSender(otherPayload.encode())

        #expect(transfer.outcomes == [.fellBackToBLE])
        #expect(transfer.sender.completedBurstCount == 0)
        #expect(transfer.sender.activeTransferCount == 0)
    }

    /// A version 1 sender accepts the same proof on every connection. The
    /// decline makes it send over BLE at once.
    @Test func offerFromASenderWithoutTheChallengeIsDeclinedAtOnce() throws {
        let transfer = LinkedTransfer(link: ScriptedLink(path: .direct))
        let offer = try #require(WiFiBulkOfferPayload(
            version: WiFiBulkOfferPayload.legacyVersion,
            transferID: "version-1-offer",
            serviceToken: "bc-0102030405060708",
            transportKind: .awdlBonjour,
            payloadSize: 24_000,
            payloadSHA256: Data(repeating: 0x33, count: 32),
            transferKey: Data(repeating: 0x44, count: 32)
        ))

        transfer.receiver.handleInboundOfferPayload(offer.encode(), from: LinkedTransfer.alice)

        #expect(transfer.receiverReplies.count == 1)
        #expect(transfer.receiverReplies.first?.accepted == false)
        #expect(transfer.receiverReplies.first?.declineReason == .transportUnavailable)
        #expect(transfer.receiver.activeTransferCount == 0)
    }
}

// MARK: - Socket handshake and wire format

@Suite("Wi-Fi bulk socket handshake")
struct WiFiBulkSocketHandshakeTests {
    private static let transferKey = Data((0..<32).map { UInt8($0) })
    private static let transferID = "tx-vec-0001"
    private static let serviceToken = "bc-0102030405060708"
    private static let authKey = WiFiBulkFrameCrypto.receiverAuthKey(
        transferKey: transferKey,
        transferID: transferID,
        serviceToken: serviceToken
    )

    /// The proof that a version 1 receiver sent on every connection.
    private static var versionOneProof: Data {
        var message = Data("bitchat-wifi-bulk-auth-v1".utf8)
        message.append(0x00)
        message.append(Data(transferID.utf8))
        message.append(0x00)
        message.append(Data(serviceToken.utf8))
        return Data(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: transferKey)))
    }

    @Test func receiverThatAnswersTheChallengeIsAuthenticated() async throws {
        let sockets = try #require(await LoopbackSockets.open())
        defer { sockets.close() }
        let (senderResults, senderResult) = AsyncStream<Bool>.makeStream()
        let (receiverResults, receiverResult) = AsyncStream<Bool>.makeStream()

        LiveNetworkWiFiBulkBackend.challengeReceiver(on: sockets.accepted, receiverAuthKey: Self.authKey) {
            senderResult.yield($0)
        }
        LiveNetworkWiFiBulkBackend.answerSenderChallenge(on: sockets.dialed, receiverAuthKey: Self.authKey) {
            receiverResult.yield($0 == nil)
        }

        #expect(await firstValue(of: senderResults) == true)
        #expect(await firstValue(of: receiverResults) == true)
    }

    /// Another device answers the receiver's connection first with a
    /// challenge of its own, and passes the receiver's answer on to the
    /// sender's listener.
    @Test func answerGivenOnAnotherConnectionIsRefused() async throws {
        let toReceiver = try #require(await LoopbackSockets.open())
        defer { toReceiver.close() }
        let toSender = try #require(await LoopbackSockets.open())
        defer { toSender.close() }
        let (senderResults, senderResult) = AsyncStream<Bool>.makeStream()
        let otherDeviceToSender = toSender.dialed

        LiveNetworkWiFiBulkBackend.answerSenderChallenge(on: toReceiver.dialed, receiverAuthKey: Self.authKey) { _ in }
        toReceiver.accepted.send(
            content: WiFiBulkFrameCrypto.makeReceiverChallenge(),
            completion: .contentProcessed { _ in }
        )
        toReceiver.accepted.receive(
            minimumIncompleteLength: WiFiBulkFrameCrypto.receiverAuthTagBytes,
            maximumLength: WiFiBulkFrameCrypto.receiverAuthTagBytes
        ) { answer, _, _, _ in
            otherDeviceToSender.send(content: answer, completion: .contentProcessed { _ in })
        }
        LiveNetworkWiFiBulkBackend.challengeReceiver(on: toSender.accepted, receiverAuthKey: Self.authKey) {
            senderResult.yield($0)
        }

        #expect(await firstValue(of: senderResults) == false)
    }

    /// A version 1 receiver speaks first, with a proof that does not depend
    /// on the connection.
    @Test func proofSentBeforeTheChallengeIsRefused() async throws {
        let sockets = try #require(await LoopbackSockets.open())
        defer { sockets.close() }
        let (senderResults, senderResult) = AsyncStream<Bool>.makeStream()

        sockets.dialed.send(content: Self.versionOneProof, completion: .contentProcessed { _ in })
        LiveNetworkWiFiBulkBackend.challengeReceiver(on: sockets.accepted, receiverAuthKey: Self.authKey) {
            senderResult.yield($0)
        }

        #expect(await firstValue(of: senderResults) == false)
    }

    @Test func receiverFailsWhenTheSocketClosesBeforeAChallenge() async throws {
        let sockets = try #require(await LoopbackSockets.open())
        defer { sockets.close() }
        let (receiverResults, receiverResult) = AsyncStream<Bool>.makeStream()

        LiveNetworkWiFiBulkBackend.answerSenderChallenge(on: sockets.dialed, receiverAuthKey: Self.authKey) {
            receiverResult.yield($0 == nil)
        }
        sockets.accepted.cancel()

        #expect(await firstValue(of: receiverResults) == false)
    }

    @Test func answerDependsOnTheChallengeAndTheTransfer() {
        let first = WiFiBulkFrameCrypto.makeReceiverChallenge()
        let second = WiFiBulkFrameCrypto.makeReceiverChallenge()
        #expect(first.count == WiFiBulkFrameCrypto.receiverChallengeBytes)
        #expect(first != second)

        let answer = WiFiBulkFrameCrypto.receiverAuthProof(authKey: Self.authKey, challenge: first)
        #expect(answer.count == WiFiBulkFrameCrypto.receiverAuthTagBytes)
        #expect(answer != WiFiBulkFrameCrypto.receiverAuthProof(authKey: Self.authKey, challenge: second))

        #expect(Self.authKey != WiFiBulkFrameCrypto.receiverAuthKey(
            transferKey: Self.transferKey,
            transferID: "tx-vec-0002",
            serviceToken: Self.serviceToken
        ))
        #expect(Self.authKey != WiFiBulkFrameCrypto.receiverAuthKey(
            transferKey: Self.transferKey,
            transferID: Self.transferID,
            serviceToken: "bc-0102030405060709"
        ))
        // Version 1 receivers sent this value in the clear. It must not be the key.
        #expect(Self.authKey != Self.versionOneProof)
    }

    /// Bytes as a version 1 device writes them.
    @Test func versionOneOfferAndAcceptKeepTheirBytes() throws {
        let versionOneOfferHex = "0100010102000b74782d7665632d30303031"
            + "03001362632d30313032303330343035303630373038"
            + "040002a5b4050001020600040000c000"
            + "0700203333333333333333333333333333333333333333333333333333333333333333"
            + "080020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            + "090008636c69702e6a7067"
        let versionOneOffer = try #require(Data(hexString: versionOneOfferHex))
        func offer(version: UInt8) -> WiFiBulkOfferPayload? {
            WiFiBulkOfferPayload(
                version: version,
                transferID: Self.transferID,
                serviceToken: Self.serviceToken,
                port: 42420,
                transportKind: .awdlBonjour,
                payloadSize: 49152,
                payloadSHA256: Data(repeating: 0x33, count: 32),
                transferKey: Self.transferKey,
                filenameHint: "clip.jpg"
            )
        }

        let legacy = try #require(offer(version: WiFiBulkOfferPayload.legacyVersion))
        #expect(legacy.encode() == versionOneOffer)
        #expect(WiFiBulkOfferPayload.decode(versionOneOffer) == legacy)

        // Only the version byte differs, and a version 1 decoder drops it.
        var versionTwoOffer = versionOneOffer
        versionTwoOffer[3] = WiFiBulkOfferPayload.currentVersion
        let current = try #require(offer(version: WiFiBulkOfferPayload.currentVersion))
        #expect(current.encode() == versionTwoOffer)
        #expect(WiFiBulkOfferPayload.decode(versionTwoOffer) == current)
        #expect(offer(version: 3) == nil)

        let acceptBytes = try #require(Data(hexString: "0100010102000b74782d7665632d303030310300010104000102"))
        let accept = try #require(WiFiBulkAcceptPayload(
            transferID: Self.transferID,
            accepted: true,
            selectedTransportKind: .awdlBonjour
        ))
        #expect(accept.encode() == acceptBytes)
        #expect(WiFiBulkAcceptPayload.decode(acceptBytes) == accept)
        #expect(accept.receivedPayloadSHA256 == nil)
    }

    @Test func confirmationRoundTripsAndNeedsAFullDigest() throws {
        let digest = Data(repeating: 0x33, count: 32)
        let confirmation = try #require(WiFiBulkAcceptPayload(
            transferID: Self.transferID,
            accepted: true,
            selectedTransportKind: .awdlBonjour,
            receivedPayloadSHA256: digest
        ))
        var confirmationBytes = try #require(Data(hexString: "0100010102000b74782d7665632d303030310300010104000102"))
        confirmationBytes.append(contentsOf: [0x06, 0x00, 0x20])
        confirmationBytes.append(digest)

        #expect(confirmation.encode() == confirmationBytes)
        #expect(WiFiBulkAcceptPayload.decode(confirmationBytes) == confirmation)

        let shortDigest = Data(repeating: 0x33, count: 31)
        var shortConfirmationBytes = try #require(Data(hexString: "0100010102000b74782d7665632d303030310300010104000102"))
        shortConfirmationBytes.append(contentsOf: [0x06, 0x00, 0x1F])
        shortConfirmationBytes.append(shortDigest)

        #expect(WiFiBulkAcceptPayload(
            transferID: Self.transferID,
            accepted: true,
            receivedPayloadSHA256: shortDigest
        ) == nil)
        #expect(WiFiBulkAcceptPayload.decode(shortConfirmationBytes) == nil)
    }
}

// MARK: - Test doubles

private enum SendOutcome: Equatable, Sendable {
    case sent
    case fellBackToBLE
}

/// The sockets between one sender and one receiver. The handshake passes on
/// every path: on the intercepted paths, the other device hands both sides of
/// it through untouched. That device never holds the transfer key.
private final class ScriptedLink: WiFiBulkLinkBackend, @unchecked Sendable {
    enum Path: Sendable {
        /// The receiver's connection reaches the sender's listener.
        case direct
        /// Another device answers the receiver's connection first and reads
        /// the whole stream. The receiver's socket closes with no data, so
        /// the receiver declines.
        case interceptedThenClosed
        /// As above, but the receiver's socket stays open and silent until
        /// the receiver gives up.
        case interceptedThenHeldOpen
    }

    private struct Listener: Sendable {
        let receiverAuthKey: Data
        let sealedStream: Data
        let onTransferCompleted: @Sendable (Result<Void, Error>) -> Void
    }

    private struct State: Sendable {
        var listeners: [String: Listener] = [:]
        var streamWasIntercepted = false
    }

    let isWiFiAwareSupported = false
    let preferredTransportKind = WiFiBulkTransportKind.awdlBonjour

    private let path: Path
    private let state = OSAllocatedUnfairLock(initialState: State())
    private let silence: AsyncStream<Void>
    /// Kept so that `silence` never ends by itself.
    private let silenceContinuation: AsyncStream<Void>.Continuation

    init(path: Path) {
        self.path = path
        (silence, silenceContinuation) = AsyncStream<Void>.makeStream()
    }

    var streamWasIntercepted: Bool {
        state.withLock { $0.streamWasIntercepted }
    }

    func startSenderListener(
        transferID: String,
        serviceToken: String,
        receiverAuthKey: Data,
        sealedStream: Data,
        onProgress: @escaping @Sendable (Double) -> Void,
        onTransferCompleted: @escaping @Sendable (Result<Void, Error>) -> Void
    ) async throws -> UInt16 {
        state.withLock {
            $0.listeners[serviceToken] = Listener(
                receiverAuthKey: receiverAuthKey,
                sealedStream: sealedStream,
                onTransferCompleted: onTransferCompleted
            )
        }
        return 42420
    }

    func receiveFromPeer(
        transferID: String,
        serviceToken: String,
        receiverAuthKey: Data,
        maxEncryptedBytes: Int,
        onConnected: @escaping @Sendable () -> Void,
        onProgress: @escaping @Sendable (Double) -> Void
    ) async throws -> Data {
        let listener = state.withLock { $0.listeners.removeValue(forKey: serviceToken) }
        guard let listener else {
            throw WiFiBulkLinkError.connectionFailed
        }
        guard listener.receiverAuthKey == receiverAuthKey else {
            throw WiFiBulkLinkError.authenticationFailed
        }
        // The receiver's socket is ready and its side of the handshake is out.
        onConnected()
        // The sender's stack hands over every byte and sees a clean close.
        listener.onTransferCompleted(.success(()))

        switch path {
        case .direct:
            return listener.sealedStream
        case .interceptedThenClosed:
            state.withLock { $0.streamWasIntercepted = true }
            throw WiFiBulkLinkError.connectionFailed
        case .interceptedThenHeldOpen:
            state.withLock { $0.streamWasIntercepted = true }
            // Ends when the receiver cancels its receive task.
            for await _ in silence {}
            throw WiFiBulkLinkError.cancelled
        }
    }

    func cancel(transferID: String) {}

    func cancelAll() {}
}

/// A sender and a receiver joined by a Noise session, with `link` between
/// their sockets.
@MainActor
private final class LinkedTransfer {
    static let transferID = "burst-1"
    static let alice = PeerID(str: "1111111111111111")
    static let bob = PeerID(str: "2222222222222222")

    let sender: WiFiBulkTransferService
    let receiver: WiFiBulkTransferService
    /// Confirmations that the receiver sent and that did not reach the sender.
    let heldConfirmations: AsyncStream<Data>
    private(set) var sentOffers: [WiFiBulkOfferPayload] = []
    private(set) var receivedFiles: [BitchatFilePacket] = []
    private(set) var receiverReplies: [WiFiBulkAcceptPayload] = []
    private(set) var outcomes: [SendOutcome] = []

    /// - Parameters:
    ///   - losesAccept: The receiver's first accept does not reach the sender.
    ///   - holdsConfirmation: The receiver's confirmation goes to
    ///     `heldConfirmations` and not to the sender.
    init(
        link: ScriptedLink,
        senderOfferTimeoutSeconds: TimeInterval = WiFiBulkTransferService.Limits.offerTimeoutSeconds,
        senderTransferTimeoutSeconds: TimeInterval = WiFiBulkTransferService.Limits.transferTimeoutSeconds,
        losesAccept: Bool = false,
        holdsConfirmation: Bool = false
    ) {
        let (heldConfirmations, heldConfirmation) = AsyncStream<Data>.makeStream()
        self.heldConfirmations = heldConfirmations
        sender = WiFiBulkTransferService(
            backend: link,
            userDefaults: makeEverydayDefaults(),
            offerTimeoutSeconds: senderOfferTimeoutSeconds,
            transferTimeoutSeconds: senderTransferTimeoutSeconds,
            transferProgressManager: TransferProgressManager()
        )
        receiver = WiFiBulkTransferService(
            backend: link,
            userDefaults: makeEverydayDefaults(),
            transferProgressManager: TransferProgressManager()
        )
        receiver.isPeerAuthorizedForAutoAccept = { _ in true }
        receiver.onReceivedPrivateFile = { [weak self] file, _, _ in
            self?.receivedFiles.append(file)
        }
        sender.sendOfferPayload = { [weak self, weak receiver] offer, _ in
            if let decoded = WiFiBulkOfferPayload.decode(offer) {
                self?.sentOffers.append(decoded)
            }
            receiver?.handleInboundOfferPayload(offer, from: Self.alice)
        }
        receiver.sendAcceptPayload = { [weak self, weak sender] reply, _ in
            let decoded = WiFiBulkAcceptPayload.decode(reply)
            if let decoded {
                self?.receiverReplies.append(decoded)
            }
            let isConfirmation = decoded?.receivedPayloadSHA256 != nil
            if holdsConfirmation, isConfirmation {
                heldConfirmation.yield(reply)
                return
            }
            if losesAccept, decoded?.accepted == true, !isConfirmation {
                return
            }
            sender?.handleInboundAcceptPayload(reply, from: Self.bob)
        }
    }

    func deliverToSender(_ reply: Data) {
        sender.handleInboundAcceptPayload(reply, from: Self.bob)
    }

    /// Starts to send one file. The stream gives how the sender ends the
    /// transfer.
    func start() -> AsyncStream<SendOutcome> {
        let (ends, end) = AsyncStream<SendOutcome>.makeStream()
        let file = BitchatFilePacket(
            fileName: "photo.jpg",
            fileSize: 24_000,
            mimeType: "image/jpeg",
            content: Data(repeating: 0x42, count: 24_000)
        )
        let started = sender.startBulkSend(
            file,
            to: Self.bob,
            transferID: Self.transferID,
            onSucceeded: { [weak self] in
                self?.outcomes.append(.sent)
                end.yield(.sent)
            },
            onFallbackToBLE: { [weak self] in
                self?.outcomes.append(.fellBackToBLE)
                end.yield(.fellBackToBLE)
            }
        )
        if !started {
            end.finish()
        }
        return ends
    }
}

/// One TCP connection on 127.0.0.1, seen from both ends.
private struct LoopbackSockets {
    let listener: NWListener
    /// The end that the listener accepted.
    let accepted: NWConnection
    /// The end that connected to the listener.
    let dialed: NWConnection

    static func open() async -> LoopbackSockets? {
        let queue = DispatchQueue(label: "chat.bitchat.wifibulk.handshake.tests")
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        guard let listener = try? NWListener(using: parameters) else { return nil }

        let (ports, port) = AsyncStream<UInt16>.makeStream()
        let (acceptedConnections, acceptedConnection) = AsyncStream<NWConnection>.makeStream()
        listener.stateUpdateHandler = { [weak listener] state in
            if case .ready = state, let listeningPort = listener?.port {
                port.yield(listeningPort.rawValue)
            }
        }
        listener.newConnectionHandler = { connection in
            connection.start(queue: queue)
            acceptedConnection.yield(connection)
        }
        listener.start(queue: queue)

        guard let listeningPort = await firstValue(of: ports).flatMap(NWEndpoint.Port.init(rawValue:)) else {
            listener.cancel()
            return nil
        }
        let dialed = NWConnection(host: .ipv4(.loopback), port: listeningPort, using: .tcp)
        dialed.start(queue: queue)
        guard let accepted = await firstValue(of: acceptedConnections) else {
            listener.cancel()
            dialed.cancel()
            return nil
        }
        return LoopbackSockets(listener: listener, accepted: accepted, dialed: dialed)
    }

    func close() {
        listener.cancel()
        accepted.cancel()
        dialed.cancel()
    }
}

private func makeEverydayDefaults() -> UserDefaults {
    let suite = "chat.bitchat.wifibulk.confirmation.tests.\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suite)!
    defaults.removePersistentDomain(forName: suite)
    PrivacyModeSettings.setMode(.everyday, in: defaults)
    return defaults
}

/// The first value on `stream`. The sleep is not the wait: it only makes a
/// signal that never comes fail the test, and returns `nil` then.
private func firstValue<Value: Sendable>(of stream: AsyncStream<Value>) async -> Value? {
    await withTaskGroup(of: Value?.self) { group in
        group.addTask {
            for await value in stream {
                return value
            }
            return nil
        }
        group.addTask {
            try? await Task.sleep(nanoseconds: UInt64(TestConstants.settleTimeout * 1_000_000_000))
            return nil
        }
        let first = await group.next() ?? nil
        group.cancelAll()
        return first
    }
}
