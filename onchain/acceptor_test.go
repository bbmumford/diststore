/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package onchain

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

type acceptorRig struct {
	a         *PinAcceptor
	pub       *pinningPublisher
	escrow    *fakeEscrow
	verifier  *fakeVerifier
	key       ed25519.PrivateKey
	held      int64
	fetchErr  error
	fetchHook func(cid string)
	stored    map[string]bool
	content   map[string][]byte // what Content returns per CID; heldContent() otherwise
	holdings  HoldingStore
	now       time.Time
}

func newAcceptorRig(t *testing.T, policy PinPolicyConfig, rep func(ed25519.PublicKey) (float64, bool)) *acceptorRig {
	t.Helper()
	return newAcceptorRigWith(t, policy, rep, nil, mustPrivKey(t), &fakeEscrow{})
}

func newAcceptorRigWith(t *testing.T, policy PinPolicyConfig, rep func(ed25519.PublicKey) (float64, bool), journal PinJournal,
	key ed25519.PrivateKey, escrow *fakeEscrow) *acceptorRig {
	t.Helper()
	r := &acceptorRig{pub: &pinningPublisher{}, escrow: escrow, key: key, stored: map[string]bool{}, content: map[string][]byte{},
		holdings: holdingsFor(t), now: pinNow}
	r.verifier = &fakeVerifier{escrow: r.escrow, ok: map[string]bool{"0xescrow1": true, "0xescrow2": true}}
	a, err := NewPinAcceptor(PinAcceptorConfig{
		Journal:            journal,
		IdentityKey:        r.key,
		Policy:             policy,
		PayoutAddresses:    map[string]string{"polygon": "0xmine"},
		CurrentPinnedBytes: func() int64 { return r.held },
		SellerReputation:   rep,
		Fetch: func(_ context.Context, cid string) error {
			r.escrow.note("fetch " + cid)
			if r.fetchHook != nil {
				r.fetchHook(cid)
			}
			if r.fetchErr == nil && !r.stored[cid] {
				r.stored[cid] = true
				r.held += 6 << 20 // the store now counts what it fetched (every test request is at most 6 MiB)
			}
			return r.fetchErr
		},
		Holds: func(_ context.Context, cid string) (bool, error) { return r.stored[cid], nil },
		Content: func(_ context.Context, cid string) ([]byte, error) {
			if c, ok := r.content[cid]; ok {
				return c, nil
			}
			return heldContent(), nil
		},
		Holdings:          r.holdings,
		BondConfirmPoll:   time.Millisecond,
		BondConfirmWithin: 30 * time.Millisecond,
		Now:               func() time.Time { return r.now },
	}, r.escrow, r.verifier, r.pub)
	if err != nil {
		t.Fatalf("NewPinAcceptor: %v", err)
	}
	r.a = a
	return r
}

func openPolicy() PinPolicyConfig {
	return PinPolicyConfig{Enabled: true, PreferredChains: []string{"polygon"}}
}

func sellerRequest(t *testing.T, seller ed25519.PrivateKey, edit func(*PinRequest)) PinRequest {
	t.Helper()
	req := PinRequest{RequestID: "req-1", CID: "bafy-good", DurationSeconds: 4 * 7 * 24 * 3600, ReplicationFactor: 2,
		FeePerReplicator: "400000", TotalEscrowed: "800000", AcceptedPaymentChains: []string{"polygon"},
		RecordType: "digital-good", SizeBytes: 5 << 20, PieceSizeBytes: 256 << 10, IssuedAtUnixMs: pinNow.UnixMilli()}
	if edit != nil {
		edit(&req)
	}
	if err := req.Sign(seller); err != nil {
		t.Fatal(err)
	}
	return req
}

// TestEvaluatePolicyEnforcesEveryLimit: each limit of the operator's policy
// refuses on its own, including the fee rate per MB-month, the piece bounds,
// the content size against capacity and a seller reputation that comes only
// from this node's own source; the baseline request passes.
func TestEvaluatePolicyEnforcesEveryLimit(t *testing.T) {
	seller := mustPrivKey(t)
	good := func(ed25519.PublicKey) (float64, bool) { return 0.9, true }
	cases := []struct {
		name   string
		policy func(*PinPolicyConfig)
		rep    func(ed25519.PublicKey) (float64, bool)
		held   int64
		edit   func(*PinRequest)
		want   string // "" = admitted
	}{
		{name: "baseline", rep: good},
		{name: "disabled", policy: func(p *PinPolicyConfig) { p.Enabled = false }, want: "disabled"},
		{name: "under a week", edit: func(r *PinRequest) { r.DurationSeconds = 6 * 24 * 3600 }, want: "under one week"},
		{name: "commitment", policy: func(p *PinPolicyConfig) { p.MaxCommitmentWeeks = 3 }, want: "> max 3w"},
		{name: "part week counts whole", policy: func(p *PinPolicyConfig) { p.MaxCommitmentWeeks = 4 },
			edit: func(r *PinRequest) { r.DurationSeconds += 3600 }, want: "> max 4w"},
		{name: "no reputation source", policy: func(p *PinPolicyConfig) { p.MinSellerReputation = 0.5 }, want: "no seller reputation source"},
		{name: "unknown seller", policy: func(p *PinPolicyConfig) { p.MinSellerReputation = 0.5 },
			rep: func(ed25519.PublicKey) (float64, bool) { return 0.99, false }, want: "known false"},
		{name: "low reputation", policy: func(p *PinPolicyConfig) { p.MinSellerReputation = 0.95 }, rep: good, want: "< min 0.950"},
		{name: "record type", policy: func(p *PinPolicyConfig) { p.AllowedRecordTypes = []string{"video"} }, want: "record type"},
		{name: "chain", edit: func(r *PinRequest) { r.AcceptedPaymentChains = []string{"ethereum"} }, want: "no accepted chain"},
		{name: "size unstated", edit: func(r *PinRequest) { r.SizeBytes = 0 }, want: "size not stated"},
		{name: "capacity", policy: func(p *PinPolicyConfig) { p.MaxTotalPinnedBytes = 8 << 20 }, held: 4 << 20, want: "at pin capacity"},
		{name: "capacity fits", policy: func(p *PinPolicyConfig) { p.MaxTotalPinnedBytes = 9 << 20 }, held: 4 << 20},
		{name: "piece unstated", policy: func(p *PinPolicyConfig) { p.MaxPieceSizeBytes = 1 << 20 },
			edit: func(r *PinRequest) { r.PieceSizeBytes = 0 }, want: "piece size not stated"},
		{name: "piece small", policy: func(p *PinPolicyConfig) { p.MinPieceSizeBytes = 512 << 10 }, want: "< min"},
		{name: "piece large", policy: func(p *PinPolicyConfig) { p.MaxPieceSizeBytes = 128 << 10 }, want: "> max"},
		{name: "fee unparsed", edit: func(r *PinRequest) { r.FeePerReplicator = "lots" }, want: "bad fee"},
		// 400000 over 5.24 MB for 28 days is about 81,700 per MB-month.
		{name: "fee rate low", policy: func(p *PinPolicyConfig) { p.MinFeeRatePerMBMonth = 90_000 }, want: "fee rate"},
		{name: "fee rate met", policy: func(p *PinPolicyConfig) { p.MinFeeRatePerMBMonth = 80_000 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			policy := openPolicy()
			if c.policy != nil {
				c.policy(&policy)
			}
			r := newAcceptorRig(t, policy, c.rep)
			r.held = c.held
			err := r.a.EvaluatePolicy(sellerRequest(t, seller, c.edit))
			if c.want == "" && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("got %v, want a refusal naming %q", err, c.want)
			}
		})
	}
	blind, err := NewPinAcceptor(PinAcceptorConfig{IdentityKey: mustPrivKey(t), PayoutAddresses: map[string]string{"polygon": "0xmine"},
		Policy: PinPolicyConfig{Enabled: true, MaxTotalPinnedBytes: 1 << 30}, Fetch: func(context.Context, string) error { return nil },
		Content: func(context.Context, string) ([]byte, error) { return heldContent(), nil }},
		&fakeEscrow{}, &fakeVerifier{escrow: &fakeEscrow{}}, &pinningPublisher{})
	if err != nil {
		t.Fatal(err)
	}
	if err := blind.EvaluatePolicy(sellerRequest(t, seller, nil)); err == nil || !strings.Contains(err.Error(), "pinned bytes unknown") {
		t.Fatalf("a capacity with no measure of what is held: %v", err)
	}
	tampered := sellerRequest(t, seller, nil)
	tampered.SizeBytes = 1
	if err := newAcceptorRig(t, openPolicy(), nil).a.EvaluatePolicy(tampered); err == nil || !strings.Contains(err.Error(), "bad signature") {
		t.Fatalf("a request changed after signing: %v", err)
	}
}

func awardFor(t *testing.T, seller ed25519.PrivateKey, req PinRequest, rep ed25519.PublicKey, payout, escrow string) PinAward {
	t.Helper()
	return awardForRoot(t, seller, req, rep, payout, escrow, rootOfSize(req.SizeBytes))
}

// awardForRoot is awardFor naming root as the content's Merkle root.
func awardForRoot(t *testing.T, seller ed25519.PrivateKey, req PinRequest, rep ed25519.PublicKey, payout, escrow string, root [32]byte) PinAward {
	t.Helper()
	a := PinAward{RequestID: req.RequestID, CID: req.CID, EscrowChain: "polygon", ContentRoot: root[:],
		Escrows: []AwardedEscrow{{ReplicatorPub: rep, PayoutAddress: payout, EscrowAddress: escrow}}}
	if err := a.Sign(seller); err != nil {
		t.Fatal(err)
	}
	return a
}

// TestAnAwardedReplicatorVerifiesFetchesBondsThenAccepts: the offer is signed
// and published; the award for it is acted on in the order verify the
// escrow, fetch, bond; the published acceptance names the bonded escrow and
// verifies.
func TestAnAwardedReplicatorVerifiesFetchesBondsThenAccepts(t *testing.T) {
	seller := mustPrivKey(t)
	r := newAcceptorRig(t, openPolicy(), nil)
	req := sellerRequest(t, seller, nil)
	offer, err := r.a.HandlePinRequest(context.Background(), req)
	if err != nil || offer.Verify() != nil || offer.EscrowChain != "polygon" || offer.PayoutAddress != "0xmine" {
		t.Fatalf("offer %+v err %v", offer, err)
	}
	if len(r.pub.messages) != 1 || r.pub.messages[0].Topic != TopicPinOffer {
		t.Fatalf("published %+v, want one offer", r.pub.messages)
	}
	own := r.key.Public().(ed25519.PublicKey)
	addr, err := r.a.HandleAward(context.Background(), awardFor(t, seller, req, own, "0xmine", "0xescrow1"))
	if err != nil || addr != "0xescrow1" {
		t.Fatalf("HandleAward = %q, %v", addr, err)
	}
	want := []string{"verify 0xescrow1", "fetch bafy-good", "bond 0xescrow1"}
	if strings.Join(r.escrow.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("calls %v, want %v", r.escrow.calls, want)
	}
	if got := r.verifier.got[0]; got.Replicator != "0xmine" || got.CID != req.CID || got.FeePerReplicator.Int64() != 400000 ||
		got.Salt != escrowSalt(req.RequestID, own) || got.ContentRoot != heldRoot() || got.ContentSize != 5<<20 {
		t.Fatalf("verified terms %+v", got)
	}
	last := r.pub.messages[len(r.pub.messages)-1]
	var ack PinAcceptance
	if last.Topic != TopicPinAccept || json.Unmarshal(last.Payload, &ack) != nil || ack.Verify() != nil || ack.EscrowAddress != "0xescrow1" {
		t.Fatalf("acceptance %s %+v", last.Topic, ack)
	}
	if _, err := r.a.HandleAward(context.Background(), awardFor(t, seller, req, own, "0xmine", "0xescrow1")); !errors.Is(err, ErrNotOffered) {
		t.Fatalf("a second award for the same offer: %v", err)
	}
}

// TestAReplicatorRefusesAnAwardItCannotTrust: an award from another key, one
// not naming this replicator, one naming another payout address, an escrow
// its factory did not make, and content it cannot fetch each end before any
// bond is posted.
func TestAReplicatorRefusesAnAwardItCannotTrust(t *testing.T) {
	seller, stranger := mustPrivKey(t), mustPrivKey(t)
	cases := []struct {
		name  string
		award func(r *acceptorRig, req PinRequest) PinAward
		fetch error
		want  string
	}{
		{"not the seller", func(r *acceptorRig, req PinRequest) PinAward {
			return awardFor(t, stranger, req, r.key.Public().(ed25519.PublicKey), "0xmine", "0xescrow1")
		}, nil, "no open offer"},
		{"not named", func(r *acceptorRig, req PinRequest) PinAward {
			return awardFor(t, seller, req, stranger.Public().(ed25519.PublicKey), "0xmine", "0xescrow1")
		}, nil, "does not name"},
		{"other payout", func(r *acceptorRig, req PinRequest) PinAward {
			return awardFor(t, seller, req, r.key.Public().(ed25519.PublicKey), "0xthief", "0xescrow1")
		}, nil, "offered"},
		{"foreign escrow", func(r *acceptorRig, req PinRequest) PinAward {
			return awardFor(t, seller, req, r.key.Public().(ed25519.PublicKey), "0xmine", "0xfake")
		}, nil, "not an escrow"},
		{"fetch fails", func(r *acceptorRig, req PinRequest) PinAward {
			return awardFor(t, seller, req, r.key.Public().(ed25519.PublicKey), "0xmine", "0xescrow1")
		}, errors.New("no holder"), "fetch"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newAcceptorRig(t, openPolicy(), nil)
			r.fetchErr = c.fetch
			req := sellerRequest(t, seller, nil)
			if _, err := r.a.HandlePinRequest(context.Background(), req); err != nil {
				t.Fatal(err)
			}
			_, err := r.a.HandleAward(context.Background(), c.award(r, req))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error naming %q", err, c.want)
			}
			if len(r.escrow.bonded) != 0 {
				t.Fatalf("bonded %v", r.escrow.bonded)
			}
		})
	}
}

// TestOffersAwaitingAwardsAreBounded: at most maxPendingOffers offers wait for
// awards; the next is refused before anything is published.
func TestOffersAwaitingAwardsAreBounded(t *testing.T) {
	seller := mustPrivKey(t)
	r := newAcceptorRig(t, openPolicy(), nil)
	for i := 0; i < maxPendingOffers; i++ {
		req := sellerRequest(t, seller, func(q *PinRequest) { q.RequestID = "req-" + strconv.Itoa(i) })
		if _, err := r.a.HandlePinRequest(context.Background(), req); err != nil {
			t.Fatalf("offer %d: %v", i, err)
		}
	}
	req := sellerRequest(t, seller, func(q *PinRequest) { q.RequestID = "req-one-more" })
	if _, err := r.a.HandlePinRequest(context.Background(), req); !errors.Is(err, ErrOffersFull) {
		t.Fatalf("offer past the bound: %v", err)
	}
	if len(r.pub.messages) != maxPendingOffers {
		t.Fatalf("published %d offers, want %d", len(r.pub.messages), maxPendingOffers)
	}
}
