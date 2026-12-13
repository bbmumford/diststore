/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package onchain

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"
)

var pinNow = time.Unix(1_800_000_000, 0)

func newTestPinner(t *testing.T, factories map[string]EscrowFactory) (*Pinner, *pinningPublisher, *offerRouter, ed25519.PrivateKey) {
	t.Helper()
	key := mustPrivKey(t)
	pub, router := &pinningPublisher{}, newOfferRouter()
	p, err := NewPinner(pub, router, PinnerConfig{IdentityKey: key, Factories: factories,
		OfferTimeout: 50 * time.Millisecond, Now: func() time.Time { return pinNow }})
	if err != nil {
		t.Fatalf("NewPinner: %v", err)
	}
	return p, pub, router, key
}

func testParams(chains ...string) PinRequestParams {
	return PinRequestParams{RequestID: "req-1", CID: "bafy-good", Duration: 4 * 7 * 24 * time.Hour,
		ReplicationFactor: 2, FeePerReplicator: big.NewInt(400_000), AcceptedPaymentChains: chains,
		RecordType: "digital-good", SizeBytes: 5 << 20, PieceSizeBytes: 256 << 10, ContentRoot: heldRoot()}
}

func signedOffer(t *testing.T, key ed25519.PrivateKey, req PinRequest, chain, payout string) PinOffer {
	t.Helper()
	o := PinOffer{RequestID: req.RequestID, CID: req.CID, ReplicatorID: payout, EscrowChain: chain, PayoutAddress: payout}
	if err := o.Sign(key); err != nil {
		t.Fatal(err)
	}
	return o
}

// TestPinnerFundsOneEscrowPerPickedOfferAndPublishesTheAward: only verified
// offers for this request on an accepted chain count, once per key and never
// the seller's own; the factory is authorised for exactly the picked fees and
// creates one escrow per picked replicator at its payout address; the signed
// award on TopicPinAward names each escrow.
func TestPinnerFundsOneEscrowPerPickedOfferAndPublishesTheAward(t *testing.T) {
	fac := &fakeFactory{}
	p, pub, router, sellerKey := newTestPinner(t, map[string]EscrowFactory{"polygon": fac})
	req, err := p.BuildRequest(testParams("polygon"))
	if err != nil {
		t.Fatal(err)
	}
	r1, r2, r3 := mustPrivKey(t), mustPrivKey(t), mustPrivKey(t)
	router.onSub = func(string) {
		unsigned := signedOffer(t, r3, req, "polygon", "0xunsigned")
		unsigned.Sig = nil
		router.Deliver(unsigned)
		other := req
		other.RequestID = "req-other"
		router.Deliver(signedOffer(t, r3, other, "polygon", "0xother"))
		router.Deliver(signedOffer(t, r3, req, "ethereum", "0xwrongchain"))
		router.Deliver(signedOffer(t, sellerKey, req, "polygon", "0xself"))
		router.Deliver(signedOffer(t, r1, req, "polygon", "0xr1"))
		router.Deliver(signedOffer(t, r1, req, "polygon", "0xr1again"))
		router.Deliver(signedOffer(t, r2, req, "polygon", "0xr2"))
	}
	award, err := p.Pin(context.Background(), testParams("polygon"))
	if err != nil {
		t.Fatalf("Pin: %v", err)
	}
	if len(fac.authorised) != 1 || fac.authorised[0].Cmp(big.NewInt(800_000)) != 0 {
		t.Fatalf("authorised %v, want one authorisation of 800000", fac.authorised)
	}
	if len(fac.created) != 2 || fac.created[0].Replicator != "0xr1" || fac.created[1].Replicator != "0xr2" {
		t.Fatalf("created %+v, want escrows for 0xr1 then 0xr2", fac.created)
	}
	c := fac.created[0]
	if c.CID != req.CID || c.Duration != 4*7*24*time.Hour || c.FeePerReplicator.Int64() != 400_000 ||
		!c.BondDeadline.Equal(pinNow.Add(DefaultBondDeadlineSkew)) || c.Salt == fac.created[1].Salt ||
		c.ContentRoot != heldRoot() || c.ContentSize != 5<<20 || fac.created[1].ContentRoot != heldRoot() {
		t.Fatalf("escrow terms %+v", c)
	}
	root := heldRoot()
	if award.Verify() != nil || len(award.Escrows) != 2 || award.EscrowChain != "polygon" || !bytes.Equal(award.ContentRoot, root[:]) {
		t.Fatalf("award %+v (verify %v)", award, award.Verify())
	}
	var published *PinAward
	for _, m := range pub.messages {
		if m.Topic == TopicPinAward {
			var a PinAward
			if err := json.Unmarshal(m.Payload, &a); err != nil {
				t.Fatal(err)
			}
			published = &a
		}
	}
	if published == nil || published.Verify() != nil || published.Escrows[1].EscrowAddress != "0xescrow2" {
		t.Fatalf("published award %+v", published)
	}
}

// TestPinnerRefusesAChainWithoutAFactory: a request may accept only chains the
// seller can fund through its own factory.
func TestPinnerRefusesAChainWithoutAFactory(t *testing.T) {
	p, _, _, _ := newTestPinner(t, map[string]EscrowFactory{"polygon": &fakeFactory{}})
	if _, err := p.BuildRequest(testParams("polygon", "ethereum")); err == nil {
		t.Fatal("a request accepting a chain with no factory was built")
	}
	req, _ := p.BuildRequest(testParams("polygon"))
	router := p.offers.(*offerRouter)
	router.onSub = func(string) { router.Deliver(signedOffer(t, mustPrivKey(t), req, "ethereum", "0xelsewhere")) }
	if got, _ := p.CollectOffers(context.Background(), req); len(got) != 0 {
		t.Fatalf("an offer on a chain the request does not accept was collected: %+v", got)
	}
	if _, err := NewPinner(&pinningPublisher{}, newOfferRouter(), PinnerConfig{IdentityKey: mustPrivKey(t)}); err == nil {
		t.Fatal("a pinner with no factory was built")
	}
}

// TestPinnerPicksTheFirstChainWithEnoughOffers: the award goes to one chain,
// the first in the request's order holding ReplicationFactor offers.
func TestPinnerPicksTheFirstChainWithEnoughOffers(t *testing.T) {
	polygon, arbitrum := &fakeFactory{}, &fakeFactory{}
	p, _, _, _ := newTestPinner(t, map[string]EscrowFactory{"polygon": polygon, "arbitrum": arbitrum})
	req, _ := p.BuildRequest(testParams("polygon", "arbitrum"))
	offers := []PinOffer{
		signedOffer(t, mustPrivKey(t), req, "polygon", "0xp1"),
		signedOffer(t, mustPrivKey(t), req, "arbitrum", "0xa1"),
		signedOffer(t, mustPrivKey(t), req, "arbitrum", "0xa2"),
	}
	award, err := p.Award(context.Background(), req, offers, heldRoot())
	if err != nil || award.EscrowChain != "arbitrum" || len(arbitrum.created) != 2 || len(polygon.created) != 0 {
		t.Fatalf("award %+v err %v; arbitrum created %d, polygon %d", award, err, len(arbitrum.created), len(polygon.created))
	}
}

// TestPinnerPublishesNoAwardWhenNoEscrowIsCreated: with no funded escrow there
// is nothing to award.
func TestPinnerPublishesNoAwardWhenNoEscrowIsCreated(t *testing.T) {
	fac := &fakeFactory{failCreate: errors.New("reverted")}
	p, pub, _, _ := newTestPinner(t, map[string]EscrowFactory{"polygon": fac})
	req, _ := p.BuildRequest(testParams("polygon"))
	if _, err := p.Award(context.Background(), req, []PinOffer{signedOffer(t, mustPrivKey(t), req, "polygon", "0xp")}, heldRoot()); err == nil {
		t.Fatal("Award succeeded with no escrow created")
	}
	for _, m := range pub.messages {
		if m.Topic == TopicPinAward {
			t.Fatal("an award was published with no escrow created")
		}
	}
}

// TestPinWithNoOffersFundsNothing: a request nobody answers ends in
// ErrNoOffers without authorising the factory.
func TestPinWithNoOffersFundsNothing(t *testing.T) {
	fac := &fakeFactory{}
	p, _, _, _ := newTestPinner(t, map[string]EscrowFactory{"polygon": fac})
	if _, err := p.Pin(context.Background(), testParams("polygon")); !errors.Is(err, ErrNoOffers) {
		t.Fatalf("Pin = %v, want ErrNoOffers", err)
	}
	if len(fac.authorised) != 0 {
		t.Fatal("the factory was authorised with no offer")
	}
}

// TestAPinNeedsItsContentRoot: with no root no escrow could commit to the
// content its challenges are answered from, so nothing is requested or
// funded.
func TestAPinNeedsItsContentRoot(t *testing.T) {
	fac := &fakeFactory{}
	p, pub, _, _ := newTestPinner(t, map[string]EscrowFactory{"polygon": fac})
	params := testParams("polygon")
	params.ContentRoot = [32]byte{}
	if _, err := p.Pin(context.Background(), params); !errors.Is(err, ErrNoContentRoot) {
		t.Fatalf("Pin with no root: %v", err)
	}
	req, _ := p.BuildRequest(testParams("polygon"))
	if _, err := p.Award(context.Background(), req, []PinOffer{signedOffer(t, mustPrivKey(t), req, "polygon", "0xp")}, [32]byte{}); !errors.Is(err, ErrNoContentRoot) {
		t.Fatalf("Award with no root: %v", err)
	}
	if len(fac.authorised) != 0 || len(fac.created) != 0 || len(pub.messages) != 0 {
		t.Fatalf("a rootless pin reached the chain: authorised %v created %d published %d", fac.authorised, len(fac.created), len(pub.messages))
	}
}
