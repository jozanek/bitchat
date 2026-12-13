import BitFoundation
import Foundation

extension ChatViewModel {
    /// Whether this conversation's history policy permits durable copies.
    /// Callers can impose additional rules for media files or notification previews.
    func allowsConversationPersistence(for peerID: PeerID) -> Bool {
        guard PrivacyModeSettings.shouldPersistPrivateHistory(in: userDefaults) else {
            return false
        }
        // Fails closed while history load is in flight or unavailable, and
        // short-circuits immediately when `peerID` itself is `.ephemeral`.
        if encryptedHistoryStore.requiresMemoryOnlyRetention(for: peerID) {
            return false
        }
        guard participatesInAccountRetention(peerID) else { return true }
        guard let candidates = ephemeralAccountCandidates() else { return false }
        guard !candidates.isEmpty else { return true }
        let aliases = retentionAliases(for: peerID, ephemeralCandidates: candidates)
        return aliases.peerIDs.isDisjoint(with: candidates)
    }

    private func participatesInAccountRetention(_ peerID: PeerID) -> Bool {
        !peerID.isGroup && !peerID.isGeoChat && !peerID.isBridge
            && !(peerID.isGeoDM && geoDMGeohashByPeerID[peerID] != nil)
    }

    /// Empty means no account needs a lookup. If the snapshot is unavailable,
    /// withhold local copies and preserve the previous push filter.
    private func ephemeralAccountCandidates() -> [PeerID]? {
        guard !encryptedHistoryStore.isLoadInFlight, !encryptedHistoryStore.isLoadUnavailable else {
            return nil
        }
        let candidates = encryptedHistoryStore.timers.compactMap { peerID, timer in
            timer == .ephemeral && participatesInAccountRetention(peerID) ? peerID : nil
        }
        guard candidates.isEmpty || nostrBindingStoresLoaded else { return nil }
        return candidates
    }

    /// Resolves per-conversation `DisappearingTimer.ephemeral` ("RAM only")
    /// direct chats to their linked 64-hex Nostr pubkeys and Noise fingerprint
    /// / peer-ID aliases for `PushNotificationExtensionBridge`, while keeping
    /// location GeoDMs isolated. Returns `nil` while timer or alias stores are
    /// still loading or unavailable so cold-launch syncs never clobber
    /// previously sealed `ephemeralPubkeys`.
    func ephemeralPushFilterForBridge() -> PushWakeupService.EphemeralPushFilter? {
        guard !isInitialPrivateHistoryRestorePending,
              let ephemeralCandidates = ephemeralAccountCandidates() else { return nil }

        var nostrPubkeys: Set<String> = []
        var peerKeys: Set<String> = []
        var unresolvedAccountNostrPeerIDs: Set<String> = []
        for candidate in ephemeralCandidates {
            let aliases = retentionAliases(for: candidate, ephemeralCandidates: ephemeralCandidates)
            var candidateNostrPubkeys = aliases.nostrHexes
            for alias in aliases.peerIDs {
                guard !(alias.isGeoDM && geoDMGeohashByPeerID[alias] != nil) else { continue }
                peerKeys.insert(alias.id)
                if let fp = getFingerprint(for: alias) ?? storedFingerprint(for: alias) ?? alias.noiseKey?.sha256Fingerprint() {
                    peerKeys.insert(fp)
                }
                if let mapped = nostrKeyMapping[alias],
                   let hex = FavoritesPersistenceService.nostrPubkeyHex(from: mapped) {
                    candidateNostrPubkeys.insert(hex)
                }
            }
            if let resolvedNoiseKey = aliases.noiseKey,
               resolvedNoiseKey.count == FavoritesPersistenceService.expectedNoiseKeyLength {
                peerKeys.insert(resolvedNoiseKey.sha256Fingerprint())
                peerKeys.insert(PeerID(hexData: resolvedNoiseKey).id)
                peerKeys.insert(PeerID(publicKey: resolvedNoiseKey).id)
            }
            if candidate.isGeoDM,
               geoDMGeohashByPeerID[candidate] == nil,
               nostrKeyMapping[candidate] == nil {
                for (mappedPeer, mapped) in nostrKeyMapping {
                    guard !(mappedPeer.isGeoDM && geoDMGeohashByPeerID[mappedPeer] != nil) else { continue }
                    if let hex = FavoritesPersistenceService.nostrPubkeyHex(from: mapped),
                       PeerID(nostr_: hex) == candidate {
                        candidateNostrPubkeys.insert(hex)
                    }
                }
            }
            nostrPubkeys.formUnion(candidateNostrPubkeys)
            if candidate.isGeoDM,
               geoDMGeohashByPeerID[candidate] == nil,
               candidateNostrPubkeys.isEmpty,
               aliases.noiseKey == nil,
               candidate.bare.count == 16,
               candidate.bare.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) }) {
                unresolvedAccountNostrPeerIDs.insert(candidate.id)
            }
        }
        return PushWakeupService.EphemeralPushFilter(
            nostrPubkeys: nostrPubkeys,
            noiseFingerprintsAndPeerIDs: peerKeys,
            unresolvedAccountNostrPeerIDs: unresolvedAccountNostrPeerIDs
        )
    }

    /// Resolves every conversation peer ID alias that shares this peer's
    /// identity (16-hex short ID, 64-hex Noise key, and linked account Nostr DM
    /// ID) while keeping location-bound GeoDMs isolated. A retention lookup must
    /// consider all linked identities, not select a destination for routing.
    private func retentionAliases(
        for peerID: PeerID,
        ephemeralCandidates: [PeerID]
    ) -> (peerIDs: Set<PeerID>, nostrHexes: Set<String>, noiseKey: Data?) {
        var aliases: Set<PeerID> = [peerID]
        var resolvedNoiseKey = resolveNoiseKeyForPrivacyAliases(
            peerID,
            ephemeralCandidates: ephemeralCandidates,
            allowGroupLookup: true
        )
        var targetFingerprint = getFingerprint(for: peerID)
            ?? storedFingerprint(for: peerID)
            ?? resolvedNoiseKey?.sha256Fingerprint()

        if resolvedNoiseKey == nil, let fingerprint = targetFingerprint {
            resolvedNoiseKey = FavoritesPersistenceService.shared.favorite(forFingerprint: fingerprint)?.noiseKey
                ?? nostrPeerRouteStore.route(forFingerprint: fingerprint)?.peerNoisePublicKey
                ?? identityManager.getCryptoIdentitiesByPeerIDPrefix(
                    PeerID(str: String(fingerprint.prefix(16)))
                ).first(where: { $0.fingerprint == fingerprint })?.publicKey
        }
        if targetFingerprint == nil, let noiseKey = resolvedNoiseKey {
            targetFingerprint = noiseKey.sha256Fingerprint()
        }

        if let noiseKey = resolvedNoiseKey,
           noiseKey.count == FavoritesPersistenceService.expectedNoiseKeyLength {
            let stablePeerID = PeerID(hexData: noiseKey)
            aliases.insert(stablePeerID)
            aliases.insert(PeerID(publicKey: noiseKey))
            if let mappedShort = peerIdentityStore.shortPeerID(forStablePeerID: stablePeerID) {
                aliases.insert(mappedShort)
            }
        }

        let linkedNostrHexes = addLinkedNostrAliases(
            resolvedNoiseKey: resolvedNoiseKey,
            fingerprint: targetFingerprint,
            into: &aliases
        )

        for candidate in ephemeralCandidates where !aliases.contains(candidate) {
            if !linkedNostrHexes.isEmpty,
               let mapped = nostrKeyMapping[candidate],
               let candidateNostrHex = FavoritesPersistenceService.nostrPubkeyHex(from: mapped),
               linkedNostrHexes.contains(candidateNostrHex) {
                aliases.insert(candidate)
                continue
            }
            if peerID.isGeoDM,
               nostrKeyMapping[peerID] == nil,
               let mapped = nostrKeyMapping[candidate],
               let candidateNostrHex = FavoritesPersistenceService.nostrPubkeyHex(from: mapped),
               PeerID(nostr_: candidateNostrHex) == peerID {
                aliases.insert(candidate)
                continue
            }
            if let targetFingerprint {
                let candidateFP = getFingerprint(for: candidate)
                    ?? candidate.noiseKey?.sha256Fingerprint()
                    ?? storedFingerprint(for: candidate)
                    ?? resolveNoiseKeyForPrivacyAliases(
                        candidate,
                        ephemeralCandidates: nil,
                        allowGroupLookup: false
                    )?.sha256Fingerprint()
                if candidateFP == targetFingerprint {
                    aliases.insert(candidate)
                }
            } else if (peerID.prefix == .empty && peerID.isShort
                && (candidate.prefix == .empty || candidate.prefix == .noise)
                && candidate.isNoiseKeyHex && candidate.toShort() == peerID)
                || (candidate.prefix == .empty && candidate.isShort
                    && (peerID.prefix == .empty || peerID.prefix == .noise)
                    && peerID.isNoiseKeyHex && peerID.toShort() == candidate) {
                aliases.insert(candidate)
            }
        }

        return (aliases, linkedNostrHexes, resolvedNoiseKey)
    }

    private func resolveNoiseKeyForPrivacyAliases(
        _ peerID: PeerID,
        ephemeralCandidates: [PeerID]?,
        allowGroupLookup: Bool
    ) -> Data? {
        if peerID.isGeoDM {
            guard let nostrHex = resolvedNostrHexForAccountAlias(
                peerID,
                ephemeralCandidates: ephemeralCandidates
            ) else {
                return allowGroupLookup ? resolveUniqueNoiseKeyForUnmappedAccountAlias(peerID) : nil
            }
            return resolveNoiseKey(
                forNostrPubkeyHex: nostrHex,
                ephemeralCandidates: ephemeralCandidates,
                allowGroupLookup: allowGroupLookup
            )
        }
        if let direct = peerID.noiseKey
            ?? noisePublicKey(for: peerID)
            ?? cachedStablePeerID(for: peerID)?.noiseKey
            ?? offlineStablePeerID(for: peerID)?.noiseKey {
            return direct
        }
        if let known = peerIdentityCoordinator.offlineNoiseKey(forShortAlias: peerID) {
            return known
        }
        if let mapped = nostrKeyMapping[peerID],
           let nostrHex = FavoritesPersistenceService.nostrPubkeyHex(from: mapped),
           let mappedKey = resolveNoiseKey(
               forNostrPubkeyHex: nostrHex,
               ephemeralCandidates: ephemeralCandidates,
               allowGroupLookup: allowGroupLookup
           ) {
            return mappedKey
        }
        if let ephemeralCandidates, peerID.prefix == .empty, peerID.isShort {
            let matchingKeys = Set(ephemeralCandidates.compactMap { candidate -> Data? in
                guard (candidate.prefix == .empty || candidate.prefix == .noise),
                      candidate.isNoiseKeyHex,
                      candidate.toShort() == peerID,
                      let noiseKey = candidate.noiseKey,
                      noiseKey.count == FavoritesPersistenceService.expectedNoiseKeyLength else {
                    return nil
                }
                return noiseKey
            })
            if matchingKeys.count == 1 {
                return matchingKeys.first
            }
        }
        return nil
    }

    private func resolvedNostrHexForAccountAlias(
        _ peerID: PeerID,
        ephemeralCandidates: [PeerID]?
    ) -> String? {
        if let mapped = nostrKeyMapping[peerID] {
            return FavoritesPersistenceService.nostrPubkeyHex(from: mapped)
        }
        guard let ephemeralCandidates else { return nil }
        var matchingHexes: Set<String> = []
        for candidate in ephemeralCandidates {
            if let mapped = nostrKeyMapping[candidate],
               let hex = FavoritesPersistenceService.nostrPubkeyHex(from: mapped),
               PeerID(nostr_: hex) == peerID {
                matchingHexes.insert(hex)
            }
            if !candidate.isGeoDM,
               let noiseKey = resolveNoiseKeyForPrivacyAliases(
                   candidate,
                   ephemeralCandidates: nil,
                   allowGroupLookup: false
               ),
               noiseKey.count == FavoritesPersistenceService.expectedNoiseKeyLength,
               let mapped = nostrKeyMapping[PeerID(hexData: noiseKey)],
               let hex = FavoritesPersistenceService.nostrPubkeyHex(from: mapped),
               PeerID(nostr_: hex) == peerID {
                matchingHexes.insert(hex)
            }
        }
        return matchingHexes.count == 1 ? matchingHexes.first : nil
    }

    private func resolveNoiseKey(
        forNostrPubkeyHex nostrHex: String,
        ephemeralCandidates: [PeerID]?,
        allowGroupLookup: Bool
    ) -> Data? {
        if let favKey = FavoritesPersistenceService.shared.noisePublicKey(forNostrPubkey: nostrHex) {
            return favKey
        }
        if allowGroupLookup {
            if let hybridKey = hybridAccountDMConversationKey(forNostrPubkey: nostrHex)?.noiseKey {
                return hybridKey
            }
        } else if let routeKey = nostrPeerRouteStore.noisePublicKey(forNostrPubkey: nostrHex) {
            return routeKey
        }
        guard let ephemeralCandidates else { return nil }
        let matchingKeys = Set(ephemeralCandidates.compactMap { candidate -> Data? in
            guard !candidate.isGeoDM,
                  let noiseKey = resolveNoiseKeyForPrivacyAliases(
                      candidate,
                      ephemeralCandidates: nil,
                      allowGroupLookup: false
                  ),
                  noiseKey.count == FavoritesPersistenceService.expectedNoiseKeyLength else {
                return nil
            }
            let stablePeerID = PeerID(hexData: noiseKey)
            let matchesHex = [nostrKeyMapping[stablePeerID], nostrKeyMapping[candidate]].contains {
                guard let mapped = $0 else { return false }
                return FavoritesPersistenceService.nostrPubkeyHex(from: mapped) == nostrHex
            }
            guard matchesHex else {
                return nil
            }
            return noiseKey
        })
        return matchingKeys.count == 1 ? matchingKeys.first : nil
    }

    private func resolveUniqueNoiseKeyForUnmappedAccountAlias(_ peerID: PeerID) -> Data? {
        guard peerID.isGeoDM,
              geoDMGeohashByPeerID[peerID] == nil,
              nostrKeyMapping[peerID] == nil else {
            return nil
        }
        var matches: Set<Data> = []
        for (noiseKey, rel) in FavoritesPersistenceService.shared.favorites {
            if let hex = FavoritesPersistenceService.nostrPubkeyHex(from: rel.peerNostrPublicKey),
               PeerID(nostr_: hex) == peerID {
                matches.insert(noiseKey)
            }
        }
        for (noiseKey, route) in nostrPeerRouteStore.routes {
            if let hex = FavoritesPersistenceService.nostrPubkeyHex(from: route.nostrPubkeyHex),
               PeerID(nostr_: hex) == peerID {
                matches.insert(noiseKey)
            }
        }
        for group in groupStore.groups {
            for member in group.members {
                if let verified = verifiedGroupMemberDirectNostrRoute(for: member, in: group),
                   PeerID(nostr_: verified.pubkeyHex) == peerID {
                    matches.insert(verified.noisePublicKey)
                }
            }
        }
        return matches.count == 1 ? matches.first : nil
    }

    private func addLinkedNostrAliases(
        resolvedNoiseKey: Data?,
        fingerprint: String?,
        into aliases: inout Set<PeerID>
    ) -> Set<String> {
        var nostrHexes: Set<String> = []
        for alias in aliases {
            guard !(alias.isGeoDM && geoDMGeohashByPeerID[alias] != nil) else { continue }
            if let mapped = nostrKeyMapping[alias],
               let hex = FavoritesPersistenceService.nostrPubkeyHex(from: mapped) {
                nostrHexes.insert(hex)
            }
        }
        if let noiseKey = resolvedNoiseKey,
           let groupNostr = verifiedGroupMemberNostrPubkeyHex(forNoiseKey: noiseKey),
           let hex = FavoritesPersistenceService.nostrPubkeyHex(from: groupNostr) {
            nostrHexes.insert(hex)
        }
        if let fingerprint {
            if let favNostr = FavoritesPersistenceService.shared.favorite(forFingerprint: fingerprint)?.relationship.peerNostrPublicKey,
               let hex = FavoritesPersistenceService.nostrPubkeyHex(from: favNostr) {
                nostrHexes.insert(hex)
            }
            if let routeNostr = nostrPeerRouteStore.route(forFingerprint: fingerprint)?.nostrPubkeyHex,
               let hex = FavoritesPersistenceService.nostrPubkeyHex(from: routeNostr) {
                nostrHexes.insert(hex)
            }
        }
        for hex in nostrHexes {
            if let account = peerIdentityCoordinator.validatedAccountAlias(forNostrHex: hex) {
                aliases.insert(account)
            }
        }
        return nostrHexes
    }
}
