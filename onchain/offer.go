/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package onchain

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// PinOffer is a replicator's signed answer to a pin request its operator's
// policy admits: it offers to hold CID on EscrowChain, bonding and being
// paid at PayoutAddress. The seller's Pinner collects offers and funds an
// escrow for each one it picks; the award then names them.
type PinOffer struct {
	RequestID       string `json:"requestId"`
	CID             string `json:"cid"`
	ReplicatorID    string `json:"replicatorId"`
	ReplicatorPub   []byte `json:"replicatorPub"`
	EscrowChain     string `json:"escrowChain"`
	PayoutAddress   string `json:"payoutAddress"`
	OfferedAtUnixMs int64  `json:"offeredAtMs"`
	Sig             []byte `json:"sig,omitempty"`
}

const offerDomain = "diststore/pin-offer/v1"

// appendField length-prefixes v, so no field's bytes can pass for another's.
func appendField(b, v []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
	return append(b, v...)
}

func (o PinOffer) signBytes() []byte {
	b := appendField(nil, []byte(offerDomain))
	for _, f := range []string{o.RequestID, o.CID, o.ReplicatorID, o.EscrowChain, o.PayoutAddress} {
		b = appendField(b, []byte(f))
	}
	b = appendField(b, o.ReplicatorPub)
	return binary.BigEndian.AppendUint64(b, uint64(o.OfferedAtUnixMs))
}

// Sign sets ReplicatorPub to key's public half and signs the offer.
func (o *PinOffer) Sign(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("onchain: bad signer key")
	}
	o.ReplicatorPub = append([]byte(nil), key.Public().(ed25519.PublicKey)...)
	o.Sig = ed25519.Sign(key, o.signBytes())
	return nil
}

// Verify checks the offer's signature under ReplicatorPub.
func (o PinOffer) Verify() error {
	if len(o.ReplicatorPub) != ed25519.PublicKeySize {
		return errors.New("onchain: bad replicator pubkey")
	}
	if len(o.Sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(o.ReplicatorPub), o.signBytes(), o.Sig) {
		return errors.New("onchain: offer sig verification failed")
	}
	return nil
}

// DecodePinOffer parses a PinOffer payload.
func DecodePinOffer(b []byte) (PinOffer, error) {
	var o PinOffer
	if err := json.Unmarshal(b, &o); err != nil {
		return PinOffer{}, fmt.Errorf("onchain: pin-offer decode: %w", err)
	}
	return o, nil
}
