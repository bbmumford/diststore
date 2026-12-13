/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package cache

import (
	"context"
	"errors"
	"time"
)

// ErrPinned: Delete refused a blob pinned until a time not yet reached.
var ErrPinned = errors.New("cache: blob is pinned")

// Pin protects cid from Delete until until: a replicator holds content it
// bonded for until its escrow's term ends, and answers that escrow's
// challenges from it. A later Pin extends the protection, never shortens it.
// Pins live in memory; the host pins its holdings again after a restart.
func (s *Store) Pin(cid string, until time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.pins[cid]; !ok || until.After(cur) {
		s.pins[cid] = until
	}
}

// Unpin lifts cid's protection.
func (s *Store) Unpin(cid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pins, cid)
}

// PinnedUntil reports when cid's protection ends, when it has not yet.
func (s *Store) PinnedUntil(cid string) (time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pinnedLocked(cid)
}

// pinnedLocked is PinnedUntil with s.mu held.
func (s *Store) pinnedLocked(cid string) (time.Time, bool) {
	until, ok := s.pins[cid]
	if !ok || !s.now().Before(until) {
		return time.Time{}, false
	}
	return until, true
}

// DropCorrupt removes cid whether pinned or not: bytes that no longer hash
// to cid answer no challenge, and only once they are gone can the content be
// fetched and stored again. The pin is kept, so the new copy is protected.
func (s *Store) DropCorrupt(ctx context.Context, cid string) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deleteLocked(ctx, cid)
}
