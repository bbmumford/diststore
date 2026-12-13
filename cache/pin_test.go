/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package cache

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestAPinnedBlobOutlivesDeleteUntilItsTermEnds: Delete refuses a pinned blob
// and keeps it; a later Pin extends the term, an earlier one does not shorten
// it; past the term, or after Unpin, Delete removes it.
func TestAPinnedBlobOutlivesDeleteUntilItsTermEnds(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t, true)
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return now }
	cid, err := s.Put(ctx, []byte("bonded content"))
	if err != nil {
		t.Fatal(err)
	}
	s.Pin(cid, now.Add(time.Hour))
	s.Pin(cid, now.Add(time.Minute))
	if until, ok := s.PinnedUntil(cid); !ok || !until.Equal(now.Add(time.Hour)) {
		t.Fatalf("pinned until %s %v, want an hour on", until, ok)
	}
	if err := s.Delete(ctx, cid); !errors.Is(err, ErrPinned) {
		t.Fatalf("Delete of a pinned blob: %v, want ErrPinned", err)
	}
	if held, _ := s.Has(ctx, cid); !held {
		t.Fatal("a refused Delete removed the blob")
	}
	if n, b, _ := s.Size(ctx); n != 1 || b != int64(len("bonded content")) {
		t.Fatalf("size %d/%d after a refused Delete", n, b)
	}
	now = now.Add(time.Hour)
	if _, ok := s.PinnedUntil(cid); ok {
		t.Fatal("a pin outlived its term")
	}
	if err := s.Delete(ctx, cid); err != nil {
		t.Fatalf("Delete past the term: %v", err)
	}
	other, _ := s.Put(ctx, []byte("other content"))
	s.Pin(other, now.Add(time.Hour))
	s.Unpin(other)
	if err := s.Delete(ctx, other); err != nil {
		t.Fatalf("Delete after Unpin: %v", err)
	}
	if held, _ := s.Has(ctx, other); held {
		t.Fatal("Delete after Unpin kept the blob")
	}
}

// TestCorruptPinnedBytesAreDroppedAndThePinKept: the verifier removes bytes
// that no longer hash to their CID even when pinned, so the content can be
// stored again, and the new copy is protected by the same pin.
func TestCorruptPinnedBytesAreDroppedAndThePinKept(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t, true)
	data := []byte("bonded content")
	cid, err := s.Put(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	s.Pin(cid, time.Now().Add(time.Hour))
	if err := s.cfg.Backend.Put(ctx, cid, []byte("not the ciphertext of anything")); err != nil {
		t.Fatal(err)
	}
	if err := NewVerifier(s, VerifierConfig{}).Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if held, _ := s.Has(ctx, cid); held {
		t.Fatal("corrupt pinned bytes were kept")
	}
	if _, ok := s.PinnedUntil(cid); !ok {
		t.Fatal("dropping corrupt bytes lifted the pin")
	}
	if again, err := s.Put(ctx, data); err != nil || again != cid {
		t.Fatalf("stored again as %s, %v", again, err)
	}
	if err := s.Delete(ctx, cid); !errors.Is(err, ErrPinned) {
		t.Fatalf("Delete of the new copy: %v, want ErrPinned", err)
	}
}
