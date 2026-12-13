/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package onchain

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"testing"
	"time"
)

// pinningPublisher captures published topic/payload pairs for inspection.
type pinningPublisher struct {
	mu       sync.Mutex
	messages []struct {
		Topic   string
		Payload []byte
	}
	fail error
}

func (f *pinningPublisher) Publish(topic string, payload []byte) error {
	if f.fail != nil {
		return f.fail
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.messages = append(f.messages, struct {
		Topic   string
		Payload []byte
	}{topic, append([]byte(nil), payload...)})
	return nil
}

// offerRouter is a test-only PinOfferSubscriber holding one handler per
// requestID; Deliver injects an offer synchronously.
type offerRouter struct {
	mu       sync.Mutex
	handlers map[string]func(PinOffer)
	onSub    func(string)
}

func newOfferRouter() *offerRouter {
	return &offerRouter{handlers: map[string]func(PinOffer){}}
}

func (s *offerRouter) SubscribeOffers(reqID string, h func(PinOffer)) {
	s.mu.Lock()
	s.handlers[reqID] = h
	on := s.onSub
	s.mu.Unlock()
	if on != nil {
		on(reqID)
	}
}

func (s *offerRouter) UnsubscribeOffers(reqID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.handlers, reqID)
}

func (s *offerRouter) Deliver(o PinOffer) {
	s.mu.Lock()
	h := s.handlers[o.RequestID]
	s.mu.Unlock()
	if h != nil {
		h(o)
	}
}

// fakeEscrow records every escrow call in order (calls), shared with the
// acceptor's fetch so a test can read the order of verify, fetch and bond.
type fakeEscrow struct {
	failBond    error
	failRelease error
	dropBonds   bool // a bond is sent but never lands on the escrow
	mu          sync.Mutex
	calls       []string
	posted      []string
	bonded      []string
	released    []string
}

func (f *fakeEscrow) note(c string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, c)
}

func (f *fakeEscrow) PostBond(_ context.Context, addr string) (string, error) {
	f.note("bond " + addr)
	if f.failBond != nil {
		return "", f.failBond
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.posted = append(f.posted, addr)
	if !f.dropBonds {
		f.bonded = append(f.bonded, addr)
	}
	return "tx-" + addr, nil
}

func (f *fakeEscrow) OpenChallengeAt(_ context.Context, addr string) (string, error) {
	f.note("open " + addr)
	return "", nil
}

func (f *fakeEscrow) ExpireChallengeAt(_ context.Context, addr string) (string, error) {
	f.note("expire " + addr)
	return "", nil
}

func (f *fakeEscrow) ReleaseWeekly(_ context.Context, addr string) (string, error) {
	f.note("release " + addr)
	if f.failRelease != nil {
		return "", f.failRelease
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.released = append(f.released, addr)
	return "tx-r-" + addr, nil
}

// fakeFactory records authorisations and created escrows, handing out
// deterministic addresses; failCreate fails every creation.
type fakeFactory struct {
	failCreate error
	mu         sync.Mutex
	authorised []*big.Int
	created    []CreateEscrowParams
}

func (f *fakeFactory) AuthoriseFactory(_ context.Context, amount *big.Int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.authorised = append(f.authorised, new(big.Int).Set(amount))
	return "tx-approve", nil
}

func (f *fakeFactory) CreateEscrow(_ context.Context, p CreateEscrowParams) (string, error) {
	if f.failCreate != nil {
		return "", f.failCreate
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = append(f.created, p)
	return fmt.Sprintf("0xescrow%d", len(f.created)), nil
}

// fakeVerifier admits the escrows in ok on the terms it records, noting each
// check in the shared escrow's call list.
type fakeVerifier struct {
	escrow *fakeEscrow
	ok     map[string]bool
	bonded map[string]bool
	got    []CreateEscrowParams
}

func (v *fakeVerifier) Bonded(_ context.Context, addr string) (bool, error) {
	if v.bonded[addr] {
		return true, nil
	}
	v.escrow.mu.Lock()
	defer v.escrow.mu.Unlock()
	for _, b := range v.escrow.bonded {
		if b == addr {
			return true, nil
		}
	}
	return false, nil
}

// memJournal is a PinJournal that outlives the acceptors built on it.
type memJournal struct {
	mu   sync.Mutex
	work []PinWork
}

func (m *memJournal) Load() ([]PinWork, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]PinWork(nil), m.work...), nil
}

func (m *memJournal) Save(w []PinWork) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.work = append([]PinWork(nil), w...)
	return nil
}

func (v *fakeVerifier) VerifyEscrow(_ context.Context, addr string, want CreateEscrowParams) error {
	v.escrow.note("verify " + addr)
	v.escrow.mu.Lock()
	v.got = append(v.got, want)
	v.escrow.mu.Unlock()
	if !v.ok[addr] {
		return errors.New("not an escrow of this factory")
	}
	return nil
}

func mustPrivKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	return priv
}

func TestPinRequest_SignVerifyRoundtrip(t *testing.T) {
	key := mustPrivKey(t)
	req := PinRequest{
		RequestID:             "req-1",
		CID:                   "bafy-example",
		DurationSeconds:       int64((7 * 24 * time.Hour).Seconds()),
		ReplicationFactor:     3,
		FeePerReplicator:      "1000000",
		TotalEscrowed:         "3000000",
		AcceptedPaymentChains: []string{"polygon"},
		RecordType:            "listing",
		IssuedAtUnixMs:        time.Now().UnixMilli(),
		SizeBytes:             5 << 20,
		PieceSizeBytes:        256 << 10,
	}
	if err := req.Sign(key); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := req.Verify(); err != nil {
		t.Fatalf("verify: %v", err)
	}

	// Tamper → verify fails, the stated sizes included.
	for name, tamper := range map[string]func(*PinRequest){
		"cid":   func(r *PinRequest) { r.CID = "tampered" },
		"size":  func(r *PinRequest) { r.SizeBytes = 1 },
		"piece": func(r *PinRequest) { r.PieceSizeBytes = 1 },
	} {
		c := req
		tamper(&c)
		if err := c.Verify(); err == nil {
			t.Fatalf("%s changed after signing: verify passed", name)
		}
	}
}

func TestPinAcceptance_SignVerifyRoundtrip(t *testing.T) {
	key := mustPrivKey(t)
	ack := PinAcceptance{
		RequestID:        "req-1",
		CID:              "bafy",
		ReplicatorID:     "rep-1",
		EscrowChain:      "polygon",
		EscrowAddress:    "0xabc",
		AcceptedAtUnixMs: time.Now().UnixMilli(),
	}
	if err := ack.Sign(key); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := ack.Verify(); err != nil {
		t.Fatalf("verify: %v", err)
	}

	// Swap pubkey → fail.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	ack.ReplicatorPub = otherPub
	if err := ack.Verify(); err == nil {
		t.Fatalf("expected verify to fail after pubkey swap")
	}
}

// TestOfferAndAwardSignaturesCoverEveryField: an offer verifies only under
// its replicator's key and an award only under its seller's, and changing
// any field after signing (the payout and escrow addresses included) breaks
// it.
func TestOfferAndAwardSignaturesCoverEveryField(t *testing.T) {
	rep, seller := mustPrivKey(t), mustPrivKey(t)
	o := PinOffer{RequestID: "r", CID: "c", ReplicatorID: "n", EscrowChain: "polygon", PayoutAddress: "0xpay", OfferedAtUnixMs: 7}
	if err := o.Sign(rep); err != nil || o.Verify() != nil {
		t.Fatalf("offer sign/verify: %v / %v", err, o.Verify())
	}
	for name, tamper := range map[string]func(*PinOffer){
		"payout": func(x *PinOffer) { x.PayoutAddress = "0xthief" },
		"chain":  func(x *PinOffer) { x.EscrowChain = "ethereum" },
		"key":    func(x *PinOffer) { x.ReplicatorPub = seller.Public().(ed25519.PublicKey) },
		"time":   func(x *PinOffer) { x.OfferedAtUnixMs++ },
	} {
		c := o
		tamper(&c)
		if c.Verify() == nil {
			t.Fatalf("offer %s changed after signing: verify passed", name)
		}
	}
	a := PinAward{RequestID: "r", CID: "c", EscrowChain: "polygon", AwardedAtUnixMs: 9, ContentRoot: []byte("thirty-two bytes of a merkle root"),
		Escrows: []AwardedEscrow{{ReplicatorPub: rep.Public().(ed25519.PublicKey), PayoutAddress: "0xpay", EscrowAddress: "0xe1"}}}
	if err := a.Sign(seller); err != nil || a.Verify() != nil {
		t.Fatalf("award sign/verify: %v / %v", err, a.Verify())
	}
	raw, _ := json.Marshal(&a)
	for name, tamper := range map[string]func(*PinAward){
		"escrow": func(x *PinAward) { x.Escrows[0].EscrowAddress = "0xfake" },
		"payout": func(x *PinAward) { x.Escrows[0].PayoutAddress = "0xthief" },
		"extra":  func(x *PinAward) { x.Escrows = append(x.Escrows, AwardedEscrow{EscrowAddress: "0xe2"}) },
		"cid":    func(x *PinAward) { x.CID = "other" },
		"root":   func(x *PinAward) { x.ContentRoot = []byte("another file's root, 32 bytes!!!") },
	} {
		c, err := DecodePinAward(raw)
		if err != nil {
			t.Fatal(err)
		}
		tamper(&c)
		if c.Verify() == nil {
			t.Fatalf("award %s changed after signing: verify passed", name)
		}
	}
	if e, ok := a.EscrowFor(rep.Public().(ed25519.PublicKey)); !ok || e.EscrowAddress != "0xe1" {
		t.Fatalf("EscrowFor = %+v, %t", e, ok)
	}
	if _, ok := a.EscrowFor(seller.Public().(ed25519.PublicKey)); ok {
		t.Fatal("EscrowFor named a key the award does not")
	}
}
