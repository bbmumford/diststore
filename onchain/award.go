/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package onchain

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// AwardedEscrow names one chosen replicator and the escrow the seller's
// factory created and funded for it.
type AwardedEscrow struct {
	ReplicatorPub []byte `json:"replicatorPub"`
	PayoutAddress string `json:"payoutAddress"`
	EscrowAddress string `json:"escrowAddress"`
}

// PinAward is the seller's signed list of the replicators it picked for a
// request and their funded escrows on EscrowChain, with the Merkle root
// (ContentRoot) of the content every one of those escrows committed to. An
// awarded replicator's PinAcceptor checks its escrow and the content against
// that root, bonds the escrow named for it and publishes its acceptance; a
// replicator not named does nothing.
type PinAward struct {
	RequestID       string          `json:"requestId"`
	CID             string          `json:"cid"`
	EscrowChain     string          `json:"escrowChain"`
	ContentRoot     []byte          `json:"contentRoot"`
	Escrows         []AwardedEscrow `json:"escrows"`
	SellerPubKey    []byte          `json:"sellerPubKey"`
	AwardedAtUnixMs int64           `json:"awardedAtMs"`
	SellerSig       []byte          `json:"sellerSig,omitempty"`
}

const awardDomain = "diststore/pin-award/v1"

func (a PinAward) signBytes() []byte {
	b := appendField(nil, []byte(awardDomain))
	for _, f := range []string{a.RequestID, a.CID, a.EscrowChain} {
		b = appendField(b, []byte(f))
	}
	b = appendField(b, a.ContentRoot)
	b = binary.BigEndian.AppendUint32(b, uint32(len(a.Escrows)))
	for _, e := range a.Escrows {
		b = appendField(b, e.ReplicatorPub)
		b = appendField(b, []byte(e.PayoutAddress))
		b = appendField(b, []byte(e.EscrowAddress))
	}
	b = appendField(b, a.SellerPubKey)
	return binary.BigEndian.AppendUint64(b, uint64(a.AwardedAtUnixMs))
}

// Sign sets SellerPubKey to key's public half and signs the award.
func (a *PinAward) Sign(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("onchain: bad signer key")
	}
	a.SellerPubKey = append([]byte(nil), key.Public().(ed25519.PublicKey)...)
	a.SellerSig = ed25519.Sign(key, a.signBytes())
	return nil
}

// Verify checks the award's signature under SellerPubKey.
func (a PinAward) Verify() error {
	if len(a.SellerPubKey) != ed25519.PublicKeySize {
		return errors.New("onchain: bad seller pubkey")
	}
	if len(a.SellerSig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(a.SellerPubKey), a.signBytes(), a.SellerSig) {
		return errors.New("onchain: award sig verification failed")
	}
	return nil
}

// EscrowFor returns the escrow the award names for replicator pub.
func (a PinAward) EscrowFor(pub ed25519.PublicKey) (AwardedEscrow, bool) {
	for _, e := range a.Escrows {
		if bytes.Equal(e.ReplicatorPub, pub) {
			return e, true
		}
	}
	return AwardedEscrow{}, false
}

// DecodePinAward parses a PinAward payload.
func DecodePinAward(b []byte) (PinAward, error) {
	var a PinAward
	if err := json.Unmarshal(b, &a); err != nil {
		return PinAward{}, fmt.Errorf("onchain: pin-award decode: %w", err)
	}
	return a, nil
}
