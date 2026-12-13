/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package onchain

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	heldOnce  sync.Once
	heldBytes []byte
	heldTree  [32]byte
)

// heldContent is the 5 MiB file every test request's SizeBytes names.
func heldContent() []byte {
	heldOnce.Do(func() {
		heldBytes = pattern(5 << 20)
		heldTree, _ = ContentRoot(heldBytes)
	})
	return heldBytes
}

func heldRoot() [32]byte {
	heldContent()
	return heldTree
}

var (
	sizedMu    sync.Mutex
	sizedRoots = map[int64][32]byte{}
)

// contentOfSize is the test file of size bytes (heldContent at 5 MiB), for a
// request that names another size.
func contentOfSize(size int64) []byte {
	if size == 5<<20 {
		return heldContent()
	}
	return pattern(int(size))
}

// rootOfSize is contentOfSize(size)'s Merkle root.
func rootOfSize(size int64) [32]byte {
	if size == 5<<20 {
		return heldRoot()
	}
	sizedMu.Lock()
	defer sizedMu.Unlock()
	r, ok := sizedRoots[size]
	if !ok {
		r, _ = ContentRoot(contentOfSize(size))
		sizedRoots[size] = r
	}
	return r
}

type memHoldings struct {
	mu      sync.Mutex
	held    []Holding
	saveErr error
}

func (m *memHoldings) Load() ([]Holding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Holding(nil), m.held...), nil
}

func (m *memHoldings) Save(h []Holding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.saveErr != nil {
		return m.saveErr
	}
	m.held = append([]Holding(nil), h...)
	return nil
}

func holdingsFor(t *testing.T) HoldingStore {
	t.Helper()
	return &memHoldings{}
}

// awardOne offers on a fresh request and returns it with this rig's award.
func awardOne(t *testing.T, r *acceptorRig, seller ed25519.PrivateKey, id, escrow string) (PinRequest, PinAward) {
	t.Helper()
	req := sellerRequest(t, seller, func(q *PinRequest) { q.RequestID = id })
	if _, err := r.a.HandlePinRequest(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	return req, awardFor(t, seller, req, r.key.Public().(ed25519.PublicKey), "0xmine", escrow)
}

// TestAReplicatorRefusesContentTheAwardRootDoesNotName: content whose root or
// size is not the award's is never bonded for, and the work closes.
func TestAReplicatorRefusesContentTheAwardRootDoesNotName(t *testing.T) {
	seller := mustPrivKey(t)
	for name, held := range map[string][]byte{
		"other bytes":  pattern(5<<20 + 1)[1:],
		"shorter file": heldContent()[:5<<20-1],
	} {
		r := newAcceptorRig(t, openPolicy(), nil)
		r.content["bafy-good"] = held
		_, award := awardOne(t, r, seller, "req-1", "0xescrow1")
		if _, err := r.a.HandleAward(context.Background(), award); !errors.Is(err, ErrContentMismatch) {
			t.Fatalf("%s: HandleAward = %v, want the content mismatch", name, err)
		}
		for _, c := range r.escrow.calls {
			if strings.HasPrefix(c, "bond") {
				t.Fatalf("%s: bonded for content the award's root does not name (%v)", name, r.escrow.calls)
			}
		}
		if errs := r.a.Resume(context.Background()); len(errs) != 0 {
			t.Fatalf("%s: the refused award stayed open: %v", name, errs)
		}
	}
	// The held file is the one the award's root names, but the request (and
	// so the escrow) states a size with another leaf count: the escrow would
	// challenge leaves the file does not have.
	r := newAcceptorRig(t, openPolicy(), nil)
	req := sellerRequest(t, seller, func(q *PinRequest) { q.SizeBytes = 5<<20 + ContentLeafSize })
	if _, err := r.a.HandlePinRequest(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	award := awardForRoot(t, seller, req, r.key.Public().(ed25519.PublicKey), "0xmine", "0xescrow1", heldRoot())
	if _, err := r.a.HandleAward(context.Background(), award); !errors.Is(err, ErrContentMismatch) {
		t.Fatalf("a size the held file does not have: HandleAward = %v, want the content mismatch", err)
	}
}

// TestAnAwardWithoutAContentRootIsRefused: nothing is verified, fetched or
// bonded for an award that names no root.
func TestAnAwardWithoutAContentRootIsRefused(t *testing.T) {
	seller := mustPrivKey(t)
	r := newAcceptorRig(t, openPolicy(), nil)
	req, award := awardOne(t, r, seller, "req-1", "0xescrow1")
	award.ContentRoot = nil
	if err := award.Sign(seller); err != nil {
		t.Fatal(err)
	}
	if _, err := r.a.HandleAward(context.Background(), award); err == nil || !strings.Contains(err.Error(), "no content root") {
		t.Fatalf("HandleAward = %v", err)
	}
	if len(r.escrow.calls) != 0 {
		t.Fatalf("calls %v for a rootless award of %s", r.escrow.calls, req.RequestID)
	}
}

// TestAcceptanceRecordsTheHoldingForTheEscrowTerm: the published acceptance
// leaves a holding of the CID for the escrow's term, kept across a restart
// and gone from Holdings once the term ends; a later record drops it.
func TestAcceptanceRecordsTheHoldingForTheEscrowTerm(t *testing.T) {
	seller := mustPrivKey(t)
	r := newAcceptorRig(t, openPolicy(), nil)
	req, award := awardOne(t, r, seller, "req-1", "0xescrow1")
	award.AwardedAtUnixMs = pinNow.Add(-time.Hour).UnixMilli()
	if err := award.Sign(seller); err != nil {
		t.Fatal(err)
	}
	if _, err := r.a.HandleAward(context.Background(), award); err != nil {
		t.Fatal(err)
	}
	// The award an hour old, the term runs from the acceptance (now).
	until := pinNow.Add(time.Duration(req.DurationSeconds) * time.Second)
	want := Holding{CID: "bafy-good", EscrowChain: "polygon", EscrowAddress: "0xescrow1", Until: until}
	if got := r.a.Holdings(); len(got) != 1 || got[0] != want {
		t.Fatalf("holdings %+v, want %+v", got, want)
	}
	again, err := NewPinAcceptor(PinAcceptorConfig{IdentityKey: r.key, Fetch: func(context.Context, string) error { return nil },
		Content: func(context.Context, string) ([]byte, error) { return heldContent(), nil }, Holdings: r.holdings,
		Now: func() time.Time { return pinNow }}, r.escrow, r.verifier, r.pub)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Holdings(); len(got) != 1 || got[0] != want {
		t.Fatalf("after a restart: holdings %+v", got)
	}
	r.now = until
	if got := r.a.Holdings(); len(got) != 0 {
		t.Fatalf("at the term's end: holdings %+v", got)
	}
	r.now = until.Add(time.Second)
	_, second := awardOne(t, r, seller, "req-2", "0xescrow2")
	if _, err := r.a.HandleAward(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	saved, _ := r.holdings.Load()
	if len(saved) != 1 || saved[0].EscrowAddress != "0xescrow2" {
		t.Fatalf("saved %+v, want only the live holding", saved)
	}
}

// TestAHoldingThatCannotBeSavedPublishesNoAcceptance: the acceptance waits for
// the record of what is held, so the work stays open for Resume.
func TestAHoldingThatCannotBeSavedPublishesNoAcceptance(t *testing.T) {
	seller := mustPrivKey(t)
	r := newAcceptorRig(t, openPolicy(), nil)
	r.holdings.(*memHoldings).saveErr = errors.New("disk full")
	_, award := awardOne(t, r, seller, "req-1", "0xescrow1")
	if _, err := r.a.HandleAward(context.Background(), award); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("HandleAward = %v", err)
	}
	for _, m := range r.pub.messages {
		if m.Topic == TopicPinAccept {
			t.Fatal("an acceptance was published with no record of the holding")
		}
	}
	if got := r.a.Holdings(); len(got) != 0 {
		t.Fatalf("an unsaved holding is listed: %+v", got)
	}
	r.holdings.(*memHoldings).saveErr = nil
	if errs := r.a.Resume(context.Background()); len(errs) != 0 {
		t.Fatalf("Resume: %v", errs)
	}
	if got := r.a.Holdings(); len(got) != 1 {
		t.Fatalf("after Resume: holdings %+v", got)
	}
}
