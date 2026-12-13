/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package onchain

import (
	"context"
	"errors"
	"testing"
	"time"
)

// memKeeperStore is a KeeperStore that outlives the keepers built on it.
type memKeeperStore struct{ kept []KeptEscrow }

func (m *memKeeperStore) Load() ([]KeptEscrow, error) {
	return append([]KeptEscrow(nil), m.kept...), nil
}
func (m *memKeeperStore) Save(k []KeptEscrow) error {
	m.kept = append([]KeptEscrow(nil), k...)
	return nil
}

func newKeeper(t *testing.T, r WeeklyReleaser, now func() time.Time, s KeeperStore) *Keeper {
	t.Helper()
	k, err := NewKeeper(r, now, s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestKeeperReleasesEachEndedWeekOnceAndStops: nothing is released before a
// week has ended plus the grace, one release per ended week, and the escrow
// leaves the keeper after its last week.
func TestKeeperReleasesEachEndedWeekOnceAndStops(t *testing.T) {
	esc := &fakeEscrow{}
	start := time.Unix(1_800_000_000, 0)
	now := start
	k := newKeeper(t, esc, func() time.Time { return now }, nil)
	_ = k.Track("0xe1", start, 2)
	_ = k.Track("0xe1", start.Add(time.Hour), 9) // tracked already: unchanged
	week := 7 * 24 * time.Hour
	steps := []struct {
		at   time.Duration
		want int
	}{
		{week - time.Minute, 0},
		{week + KeeperGrace - time.Second, 0},
		{week + KeeperGrace, 1},
		{week + 2*KeeperGrace, 0},
		{2*week + KeeperGrace, 1},
	}
	for i, s := range steps {
		now = start.Add(s.at)
		if got := k.Tick(context.Background()); got != s.want {
			t.Fatalf("step %d at %s: %d releases, want %d", i, s.at, got, s.want)
		}
	}
	if len(esc.released) != 2 || len(k.Tracked()) != 0 {
		t.Fatalf("released %v, still tracked %v", esc.released, k.Tracked())
	}
}

// TestKeeperRetriesAFailedRelease: a release that fails is sent again on the
// next tick and counts only once it succeeds.
func TestKeeperRetriesAFailedRelease(t *testing.T) {
	esc := &fakeEscrow{failRelease: errors.New("rpc down")}
	start := time.Unix(1_800_000_000, 0)
	now := start.Add(7*24*time.Hour + KeeperGrace)
	k := newKeeper(t, esc, func() time.Time { return now }, nil)
	_ = k.Track("0xe1", start, 1)
	if k.Tick(context.Background()) != 0 || len(k.Tracked()) != 1 {
		t.Fatal("a failed release was counted")
	}
	esc.failRelease = nil
	if k.Tick(context.Background()) != 1 || len(k.Tracked()) != 0 {
		t.Fatalf("retry: released %v, tracked %v", esc.released, k.Tracked())
	}
}

// TestKeeperResumesAfterARestart: a keeper built again on the same store
// resumes every tracked escrow at the week it reached, and releases the rest.
func TestKeeperResumesAfterARestart(t *testing.T) {
	store := &memKeeperStore{}
	esc := &fakeEscrow{}
	start := time.Unix(1_800_000_000, 0)
	week := 7 * 24 * time.Hour
	now := start.Add(week + KeeperGrace)
	first := newKeeper(t, esc, func() time.Time { return now }, store)
	if err := first.Track("0xe1", start, 3); err != nil {
		t.Fatal(err)
	}
	if first.Tick(context.Background()) != 1 {
		t.Fatal("week 1 not released")
	}
	second := newKeeper(t, esc, func() time.Time { return now }, store) // the node restarted
	if got := second.Tick(context.Background()); got != 0 {
		t.Fatalf("the restarted keeper released week 1 again (%d)", got)
	}
	now = start.Add(3*week + KeeperGrace)
	second.Tick(context.Background())
	second.Tick(context.Background())
	if len(esc.released) != 3 || len(second.Tracked()) != 0 || len(store.kept) != 0 {
		t.Fatalf("released %v, tracked %v, stored %v", esc.released, second.Tracked(), store.kept)
	}
}

// TestKeeperDropsAnEscrowTheChainHasFinished: a release refused because the
// escrow is finished (slashed, refunded or fully paid) ends its tracking.
func TestKeeperDropsAnEscrowTheChainHasFinished(t *testing.T) {
	esc := &fakeEscrow{failRelease: errors.New("execution reverted: InvalidStatus(3, 1)")}
	start := time.Unix(1_800_000_000, 0)
	now := start.Add(7*24*time.Hour + KeeperGrace)
	k := newKeeper(t, esc, func() time.Time { return now }, nil)
	_ = k.Track("0xe1", start, 4)
	k.Tick(context.Background())
	if len(k.Tracked()) != 0 {
		t.Fatal("a finished escrow is still tracked")
	}
}
