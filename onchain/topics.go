/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package onchain

// TopicBlobChallenge is the RequestResponse topic on which proof-of-
// storage challenges are exchanged.
const TopicBlobChallenge = "plutus.blob.challenge"

// TopicPinRequest / TopicPinAccept are the BroadcastOnly topics for
// paid pinning.
// The paid-pinning topics, in the order a pin moves through them: the
// seller's request, replicators' offers, the seller's award naming the
// escrows it funded, and each awarded replicator's acceptance once bonded.
const (
	TopicPinRequest = "plutus.blob.pin.request"
	TopicPinOffer   = "plutus.blob.pin.offer"
	TopicPinAward   = "plutus.blob.pin.award"
	TopicPinAccept  = "plutus.blob.pin.accept"
)
