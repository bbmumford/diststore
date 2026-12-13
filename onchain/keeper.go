/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package onchain

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"
)

// WeeklyReleaser sends an escrow's releaseWeekly, which pays its replicator
// one week's fee; anyone may call it once each week has ended.
type WeeklyReleaser interface {
	ReleaseWeekly(ctx context.Context, escrowAddress string) (string, error)
}

// KeeperGrace is how long after a week's end the keeper waits before
// releasing it: the escrow measures weeks from its creation block, which
// lands after the award's clock reading, and a release sent early reverts.
const KeeperGrace = 10 * time.Minute

// KeptEscrow is one escrow the keeper releases: created at Start, lasting
// Weeks weeks, Released of them paid so far.
type KeptEscrow struct {
	Address  string    `json:"address"`
	Start    time.Time `json:"start"`
	Weeks    int       `json:"weeks"`
	Released int       `json:"released"`
}

// KeeperStore keeps the keeper's escrows across restarts: a seller's node
// that restarts mid-term still owes its replicators every remaining week.
type KeeperStore interface {
	Load() ([]KeptEscrow, error)
	Save([]KeptEscrow) error
}

// Keeper releases each tracked escrow's weekly fee once the week has ended,
// until every week is released. The seller's node tracks the escrows its
// award funded. A release that fails is tried again on the next tick; one
// the chain refuses because the escrow is finished (every week released, or
// slashed or refunded) ends the tracking.
type Keeper struct {
	releaser WeeklyReleaser
	now      func() time.Time
	store    KeeperStore

	mu      sync.Mutex
	tracked map[string]*KeptEscrow
	dirty   bool
}

// NewKeeper returns a keeper sending releases through r, resuming every
// escrow store holds (a nil store keeps nothing across a restart).
func NewKeeper(r WeeklyReleaser, now func() time.Time, store KeeperStore) (*Keeper, error) {
	if now == nil {
		now = time.Now
	}
	k := &Keeper{releaser: r, now: now, store: store, tracked: make(map[string]*KeptEscrow)}
	if store != nil {
		kept, err := store.Load()
		if err != nil {
			return nil, err
		}
		for i := range kept {
			e := kept[i]
			k.tracked[e.Address] = &e
		}
	}
	return k, nil
}

// Track adds an escrow created at start lasting weeks weeks and saves the
// set. Tracking an escrow already tracked changes nothing.
func (k *Keeper) Track(escrowAddress string, start time.Time, weeks int) error {
	if escrowAddress == "" || weeks <= 0 {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.tracked[escrowAddress]; !ok {
		k.tracked[escrowAddress] = &KeptEscrow{Address: escrowAddress, Start: start, Weeks: weeks}
		k.dirty = true
	}
	return k.saveLocked()
}

func (k *Keeper) saveLocked() error {
	if k.store == nil || !k.dirty {
		return nil
	}
	out := make([]KeptEscrow, 0, len(k.tracked))
	for _, e := range k.tracked {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	if err := k.store.Save(out); err != nil {
		return err
	}
	k.dirty = false
	return nil
}

// escrowFinished reports a release the escrow refuses for good: every week
// released, or no longer active (completed, slashed or refunded).
func escrowFinished(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "AllWeeksReleased") || strings.Contains(msg, "InvalidStatus")
}

// Tracked returns the escrows still being kept, sorted.
func (k *Keeper) Tracked() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]string, 0, len(k.tracked))
	for a := range k.tracked {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// Tick releases every week that has ended (plus KeeperGrace) on each tracked
// escrow, one release per escrow per tick, stops tracking an escrow once all
// its weeks are released or the chain says it is finished, and saves the
// set (a failed save is tried again on the next tick). Returns how many
// releases succeeded.
func (k *Keeper) Tick(ctx context.Context) int {
	now := k.now()
	k.mu.Lock()
	var due []string
	for addr, e := range k.tracked {
		weekEnd := e.Start.Add(time.Duration(e.Released+1) * 7 * 24 * time.Hour)
		if !now.Before(weekEnd.Add(KeeperGrace)) {
			due = append(due, addr)
		}
	}
	k.mu.Unlock()
	sort.Strings(due)
	ok := 0
	for _, addr := range due {
		_, err := k.releaser.ReleaseWeekly(ctx, addr)
		if err != nil && !escrowFinished(err) {
			continue
		}
		k.mu.Lock()
		if e := k.tracked[addr]; e != nil {
			k.dirty = true
			if err != nil {
				delete(k.tracked, addr)
			} else {
				ok++
				e.Released++
				if e.Released >= e.Weeks {
					delete(k.tracked, addr)
				}
			}
		}
		k.mu.Unlock()
	}
	k.mu.Lock()
	_ = k.saveLocked()
	k.mu.Unlock()
	return ok
}

// Run ticks every interval until ctx ends.
func (k *Keeper) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			k.Tick(ctx)
		}
	}
}
