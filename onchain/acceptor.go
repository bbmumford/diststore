/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package onchain

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"math/big"
	"time"
)

// PinPolicyConfig is a replicator operator's policy. Pinning is off unless
// Enabled; every non-zero limit is enforced on each request.
// MinFeeRatePerMBMonth is in the payment token's smallest unit per 10^6
// bytes per 30 days; MinSellerReputation is compared with the reputation
// this node holds for the seller's key, never with anything the request
// states.
type PinPolicyConfig struct {
	Enabled              bool
	MaxTotalPinnedBytes  int64
	MinFeeRatePerMBMonth float64
	MaxCommitmentWeeks   int
	AllowedRecordTypes   []string
	MinSellerReputation  float64
	PreferredChains      []string
	PreferredChainID     string
	MinPieceSizeBytes    int64
	MaxPieceSizeBytes    int64
}

// PinAcceptorConfig ties identity, policy, payout addresses and the hooks a
// replicator's host supplies. PayoutAddresses is this replicator's address
// per chain (it bonds and is paid there); a chain with none is never
// offered. SellerReputation returns the reputation this node holds for a
// seller and whether it holds any. Fetch fetches the content and returns
// only once the node's store holds it; Content reads the held content back,
// so the acceptor checks it is the file the award's root names before it
// bonds.
type PinAcceptorConfig struct {
	PeerID             string
	IdentityKey        ed25519.PrivateKey
	Policy             PinPolicyConfig
	PayoutAddresses    map[string]string
	CurrentPinnedBytes func() int64
	SellerReputation   func(seller ed25519.PublicKey) (float64, bool)
	Fetch              func(ctx context.Context, cid string) error
	Now                func() time.Time
	// Journal keeps open offers and awarded work across restarts; nil keeps
	// them in memory only.
	Journal PinJournal
	// Holds reports whether the node's store already holds a CID, so work
	// resumed after its fetch reserves no capacity for bytes already held.
	Holds func(ctx context.Context, cid string) (bool, error)
	// BondConfirmPoll and BondConfirmWithin pace the wait for a posted bond
	// to show on the escrow (defaults 5 s and 3 min).
	BondConfirmPoll   time.Duration
	BondConfirmWithin time.Duration
	Content           func(ctx context.Context, cid string) ([]byte, error)
	// Holdings keeps what this replicator holds under a published acceptance
	// and until when, across restarts; nil keeps it in memory only.
	Holdings HoldingStore
}

// PolicyRejectError carries a reason string for diagnostic surfacing.
type PolicyRejectError struct {
	Reason string
}

// Error implements error.
func (e *PolicyRejectError) Error() string { return "onchain: policy reject: " + e.Reason }

func reject(format string, a ...any) error {
	return &PolicyRejectError{Reason: fmt.Sprintf(format, a...)}
}

// chainFor picks the chain this replicator offers on: PreferredChainID, then
// PreferredChains in order, then (with no preference) the request's own
// order; only a chain the request accepts and this replicator has a payout
// address for.
func (a *PinAcceptor) chainFor(req PinRequest) (string, string, bool) {
	accepted := make(map[string]bool, len(req.AcceptedPaymentChains))
	for _, c := range req.AcceptedPaymentChains {
		accepted[c] = true
	}
	p := a.cfg.Policy
	order := p.PreferredChains
	if p.PreferredChainID != "" {
		order = append([]string{p.PreferredChainID}, order...)
	}
	if len(order) == 0 {
		order = req.AcceptedPaymentChains
	}
	for _, c := range order {
		if addr := a.cfg.PayoutAddresses[c]; accepted[c] && addr != "" {
			return c, addr, true
		}
	}
	return "", "", false
}

// EvaluatePolicy runs every check of the operator's policy with no side
// effects.
func (a *PinAcceptor) EvaluatePolicy(req PinRequest) error { return a.evaluatePolicy(req, true) }

// evaluatePolicy is EvaluatePolicy; withCapacity false leaves out the
// capacity check, which awarded work makes through its reservation instead
// (content it already fetched is counted once, by the store).
func (a *PinAcceptor) evaluatePolicy(req PinRequest, withCapacity bool) error {
	p := a.cfg.Policy
	if !p.Enabled {
		return reject("acceptor disabled")
	}
	if err := req.Verify(); err != nil {
		return reject("bad signature: %v", err)
	}
	const week = int64(7 * 24 * 3600)
	if req.DurationSeconds < week {
		return reject("duration %ds under one week", req.DurationSeconds)
	}
	if weeks := (req.DurationSeconds + week - 1) / week; p.MaxCommitmentWeeks > 0 && weeks > int64(p.MaxCommitmentWeeks) {
		return reject("duration %dw > max %dw", weeks, p.MaxCommitmentWeeks)
	}
	if p.MinSellerReputation > 0 {
		if a.cfg.SellerReputation == nil {
			return reject("no seller reputation source for a minimum of %.3f", p.MinSellerReputation)
		}
		rep, known := a.cfg.SellerReputation(ed25519.PublicKey(req.SellerPubKey))
		if !known || rep < p.MinSellerReputation {
			return reject("seller reputation %.3f (known %t) < min %.3f", rep, known, p.MinSellerReputation)
		}
	}
	if len(p.AllowedRecordTypes) > 0 && !contains(p.AllowedRecordTypes, req.RecordType) {
		return reject("record type not allowed: %s", req.RecordType)
	}
	if _, _, ok := a.chainFor(req); !ok {
		return reject("no accepted chain this replicator is paid on")
	}
	if req.SizeBytes <= 0 {
		return reject("content size not stated")
	}
	if p.MaxTotalPinnedBytes > 0 && withCapacity {
		if a.cfg.CurrentPinnedBytes == nil {
			return reject("pinned bytes unknown under a capacity of %d", p.MaxTotalPinnedBytes)
		}
		a.mu.Lock()
		reserved := a.reserved
		a.mu.Unlock()
		if cur := a.cfg.CurrentPinnedBytes(); cur+reserved+req.SizeBytes > p.MaxTotalPinnedBytes {
			return reject("at pin capacity: %d held + %d reserved + %d > %d", cur, reserved, req.SizeBytes, p.MaxTotalPinnedBytes)
		}
	}
	if (p.MinPieceSizeBytes > 0 || p.MaxPieceSizeBytes > 0) && req.PieceSizeBytes <= 0 {
		return reject("piece size not stated")
	}
	if p.MinPieceSizeBytes > 0 && req.PieceSizeBytes < p.MinPieceSizeBytes {
		return reject("piece size %d < min %d", req.PieceSizeBytes, p.MinPieceSizeBytes)
	}
	if p.MaxPieceSizeBytes > 0 && req.PieceSizeBytes > p.MaxPieceSizeBytes {
		return reject("piece size %d > max %d", req.PieceSizeBytes, p.MaxPieceSizeBytes)
	}
	fee, ok := new(big.Int).SetString(req.FeePerReplicator, 10)
	if !ok || fee.Sign() <= 0 {
		return reject("bad fee %q", req.FeePerReplicator)
	}
	if p.MinFeeRatePerMBMonth > 0 {
		// rate = fee / (size in 10^6 bytes x duration in 30-day months)
		const month = 30 * 24 * 3600
		num := new(big.Float).Mul(new(big.Float).SetInt(fee), big.NewFloat(1e6*month))
		den := new(big.Float).Mul(big.NewFloat(float64(req.SizeBytes)), big.NewFloat(float64(req.DurationSeconds)))
		rate, _ := new(big.Float).Quo(num, den).Float64()
		if rate < p.MinFeeRatePerMBMonth {
			return reject("fee rate %.4f per MB-month < min %.4f", rate, p.MinFeeRatePerMBMonth)
		}
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}
