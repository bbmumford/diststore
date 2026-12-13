/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package onchain

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
)

// PinRequest is the seller's broadcast payload.
type PinRequest struct {
	RequestID             string   `json:"requestId"`
	CID                   string   `json:"cid"`
	DurationSeconds       int64    `json:"durationSeconds"`
	ReplicationFactor     int      `json:"replicationFactor"`
	FeePerReplicator      string   `json:"feePerReplicator"`
	TotalEscrowed         string   `json:"totalEscrowed"`
	AcceptedPaymentChains []string `json:"acceptedPaymentChains"`
	RecordType            string   `json:"recordType"`
	SellerPubKey          []byte   `json:"sellerPubKey"`
	SellerSig             []byte   `json:"sellerSig,omitempty"`
	IssuedAtUnixMs        int64    `json:"issuedAtMs"`
	// SizeBytes is the content's whole size and PieceSizeBytes the size of
	// its pieces, which a replicator's policy checks against its capacity,
	// fee rate and piece bounds. A replicator learns a seller's standing
	// from the reputation its own node holds, never from the request.
	SizeBytes      int64 `json:"sizeBytes"`
	PieceSizeBytes int64 `json:"pieceSizeBytes"`
}

// PinAcceptance is a replicator's signed statement that it has bonded the
// escrow at EscrowAddress and holds CID: it publishes one after the award
// names it and its bond is posted. Every node's holder record and escrow
// resolver read it, so a storage challenge knows whom to ask and which
// escrow to report a miss to.
type PinAcceptance struct {
	RequestID        string `json:"requestId"`
	CID              string `json:"cid"`
	ReplicatorID     string `json:"replicatorId"`
	ReplicatorPub    []byte `json:"replicatorPub"`
	EscrowChain      string `json:"escrowChain"`
	EscrowAddress    string `json:"escrowAddress"`
	AcceptedAtUnixMs int64  `json:"acceptedAtMs"`
	Sig              []byte `json:"sig,omitempty"`
}

// ReplicatorID is a lightweight alias.
type ReplicatorID = string

func (r PinRequest) signPayload() []byte {
	buf := bytes.NewBuffer(nil)
	buf.WriteString(r.RequestID)
	buf.WriteByte('\n')
	buf.WriteString(r.CID)
	buf.WriteByte('\n')
	fmt.Fprintf(buf, "%d\n%d\n", r.DurationSeconds, r.ReplicationFactor)
	buf.WriteString(r.FeePerReplicator)
	buf.WriteByte('\n')
	buf.WriteString(r.TotalEscrowed)
	buf.WriteByte('\n')
	for _, c := range r.AcceptedPaymentChains {
		buf.WriteString(c)
		buf.WriteByte(',')
	}
	buf.WriteByte('\n')
	buf.WriteString(r.RecordType)
	buf.WriteByte('\n')
	buf.Write(r.SellerPubKey)
	buf.WriteByte('\n')
	fmt.Fprintf(buf, "%d\n%d\n%d", r.IssuedAtUnixMs, r.SizeBytes, r.PieceSizeBytes)
	return buf.Bytes()
}

// Sign fills in r.SellerSig.
func (r *PinRequest) Sign(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("onchain: bad signer key")
	}
	r.SellerPubKey = key.Public().(ed25519.PublicKey)
	r.SellerSig = ed25519.Sign(key, r.signPayload())
	return nil
}

// Verify checks r.SellerSig.
func (r PinRequest) Verify() error {
	if len(r.SellerPubKey) != ed25519.PublicKeySize {
		return errors.New("onchain: bad seller pubkey")
	}
	if len(r.SellerSig) == 0 {
		return errors.New("onchain: request not signed")
	}
	if !ed25519.Verify(ed25519.PublicKey(r.SellerPubKey), r.signPayload(), r.SellerSig) {
		return errors.New("onchain: seller sig verification failed")
	}
	return nil
}

func (a PinAcceptance) signBytes() []byte {
	buf := bytes.NewBuffer(nil)
	buf.WriteString(a.RequestID)
	buf.WriteByte('\n')
	buf.WriteString(a.CID)
	buf.WriteByte('\n')
	buf.WriteString(a.ReplicatorID)
	buf.WriteByte('\n')
	buf.Write(a.ReplicatorPub)
	buf.WriteByte('\n')
	buf.WriteString(a.EscrowChain)
	buf.WriteByte('\n')
	buf.WriteString(a.EscrowAddress)
	buf.WriteByte('\n')
	fmt.Fprintf(buf, "%d", a.AcceptedAtUnixMs)
	return buf.Bytes()
}

// Sign fills in a.Sig.
func (a *PinAcceptance) Sign(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("onchain: bad signer key")
	}
	a.ReplicatorPub = key.Public().(ed25519.PublicKey)
	a.Sig = ed25519.Sign(key, a.signBytes())
	return nil
}

// Verify checks a.Sig.
func (a PinAcceptance) Verify() error {
	if len(a.ReplicatorPub) != ed25519.PublicKeySize {
		return errors.New("onchain: bad replicator pubkey")
	}
	if len(a.Sig) == 0 {
		return errors.New("onchain: acceptance not signed")
	}
	if !ed25519.Verify(ed25519.PublicKey(a.ReplicatorPub), a.signBytes(), a.Sig) {
		return errors.New("onchain: acceptance sig verification failed")
	}
	return nil
}

// DecodePinRequest parses a PinRequest payload.
func DecodePinRequest(b []byte) (PinRequest, error) {
	var r PinRequest
	if err := json.Unmarshal(b, &r); err != nil {
		return PinRequest{}, fmt.Errorf("onchain: pin-request decode: %w", err)
	}
	return r, nil
}

// DecodePinAcceptance parses a PinAcceptance payload.
func DecodePinAcceptance(b []byte) (PinAcceptance, error) {
	var a PinAcceptance
	if err := json.Unmarshal(b, &a); err != nil {
		return PinAcceptance{}, fmt.Errorf("onchain: pin-acceptance decode: %w", err)
	}
	return a, nil
}
