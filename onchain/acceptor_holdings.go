/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package onchain

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Holding is content a replicator holds under a published acceptance: CID is
// kept until Until and answers the storage challenges of EscrowChain's escrow
// at EscrowAddress. The host protects it from eviction until then and runs
// the challenge responder over it.
type Holding struct {
	CID           string    `json:"cid"`
	EscrowChain   string    `json:"escrowChain"`
	EscrowAddress string    `json:"escrowAddress"`
	Until         time.Time `json:"until"`
}

// HoldingStore keeps a replicator's holdings across restarts.
type HoldingStore interface {
	Load() ([]Holding, error)
	Save([]Holding) error
}

// ErrContentMismatch: the content held for an award is not the file its root
// and the request's size name, so no challenge could be answered from it and
// the escrow is not bonded.
var ErrContentMismatch = errors.New("onchain: held content is not the file the award's root names")

func (a *PinAcceptor) loadHoldings() error {
	if a.cfg.Holdings == nil {
		return nil
	}
	held, err := a.cfg.Holdings.Load()
	if err != nil {
		return fmt.Errorf("onchain: load holdings: %w", err)
	}
	for _, h := range held {
		a.holdings[strings.ToLower(h.EscrowAddress)] = h
	}
	return nil
}

// Holdings returns what this replicator holds whose term has not ended,
// ordered by end then escrow.
func (a *PinAcceptor) Holdings() []Holding {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Holding, 0, len(a.holdings))
	for _, h := range a.holdings {
		if h.Until.After(now) {
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Until.Equal(out[j].Until) {
			return out[i].Until.Before(out[j].Until)
		}
		return out[i].EscrowAddress < out[j].EscrowAddress
	})
	return out
}

// recordHolding records work's content as held for its escrow's term and
// drops holdings whose term has ended, saving the record before the
// acceptance is published. The term runs from the later of the award's time
// and now: the award follows the escrow's creation, and the acceptance
// follows both, so the term never ends before the escrow's even when the
// seller's award time is missing or stale.
func (a *PinAcceptor) recordHolding(work PinWork) error {
	if work.Award == nil {
		return fmt.Errorf("onchain: %s has no award to hold under", work.Request.RequestID)
	}
	now := a.now()
	start := now
	if at := time.UnixMilli(work.Award.AwardedAtUnixMs); at.After(start) {
		start = at
	}
	h := Holding{CID: work.Request.CID, EscrowChain: work.Offer.EscrowChain, EscrowAddress: work.Escrow,
		Until: start.Add(time.Duration(work.Request.DurationSeconds) * time.Second)}
	key := strings.ToLower(work.Escrow)
	a.mu.Lock()
	defer a.mu.Unlock()
	prev := make(map[string]Holding, len(a.holdings))
	for k, v := range a.holdings {
		prev[k] = v
		if !v.Until.After(now) {
			delete(a.holdings, k)
		}
	}
	a.holdings[key] = h
	if a.cfg.Holdings == nil {
		return nil
	}
	out := make([]Holding, 0, len(a.holdings))
	for _, v := range a.holdings {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EscrowAddress < out[j].EscrowAddress })
	if err := a.cfg.Holdings.Save(out); err != nil {
		a.holdings = prev
		return fmt.Errorf("onchain: record holding of %s: %w", work.Request.CID, err)
	}
	return nil
}

// checkContent reads the content held for cid and refuses it unless it has
// want's size and Merkle root: a bond on other bytes would lose every
// challenge. A mismatch closes work id, since no retry can change it.
func (a *PinAcceptor) checkContent(ctx context.Context, id, cid string, want CreateEscrowParams) error {
	content, err := a.cfg.Content(ctx, cid)
	if err != nil {
		return fmt.Errorf("onchain: read held %s: %w", cid, err)
	}
	root, err := ContentRoot(content)
	if err == nil && uint64(len(content)) == want.ContentSize && root == want.ContentRoot {
		return nil
	}
	return errors.Join(fmt.Errorf("%w: %s", ErrContentMismatch, cid), a.close(id))
}
