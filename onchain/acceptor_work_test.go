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
	"testing"
	"time"
)

func lastTopic(p *pinningPublisher) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.messages) == 0 {
		return ""
	}
	return p.messages[len(p.messages)-1].Topic
}

// TestAFailedAcceptanceIsResumedWithoutASecondBond: when publishing the
// acceptance fails after the bond, the work stays open; Resume publishes it
// and never bonds again.
func TestAFailedAcceptanceIsResumedWithoutASecondBond(t *testing.T) {
	seller := mustPrivKey(t)
	r := newAcceptorRig(t, openPolicy(), nil)
	req := sellerRequest(t, seller, nil)
	if _, err := r.a.HandlePinRequest(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	r.pub.fail = errors.New("mesh down")
	own := r.key.Public().(ed25519.PublicKey)
	if _, err := r.a.HandleAward(context.Background(), awardFor(t, seller, req, own, "0xmine", "0xescrow1")); err == nil {
		t.Fatal("the award finished with its acceptance unpublished")
	}
	if len(r.escrow.bonded) != 1 {
		t.Fatalf("bonded %v, want once", r.escrow.bonded)
	}
	r.pub.fail = nil
	if errs := r.a.Resume(context.Background()); len(errs) != 0 {
		t.Fatalf("Resume: %v", errs)
	}
	if len(r.escrow.bonded) != 1 || lastTopic(r.pub) != TopicPinAccept {
		t.Fatalf("after Resume: bonded %v, last topic %q", r.escrow.bonded, lastTopic(r.pub))
	}
	if errs := r.a.Resume(context.Background()); len(errs) != 0 || len(r.escrow.bonded) != 1 {
		t.Fatalf("a closed award was worked again: %v, bonded %v", errs, r.escrow.bonded)
	}
}

// TestAwardedWorkSurvivesARestart: an award whose escrow check failed is in
// the journal; an acceptor built again on the journal resumes it to the
// bond and the acceptance.
func TestAwardedWorkSurvivesARestart(t *testing.T) {
	seller, key, journal := mustPrivKey(t), mustPrivKey(t), &memJournal{}
	escrow := &fakeEscrow{}
	first := newAcceptorRigWith(t, openPolicy(), nil, journal, key, escrow)
	req := sellerRequest(t, seller, nil)
	if _, err := first.a.HandlePinRequest(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	first.verifier.ok = map[string]bool{} // the escrow is not visible yet
	own := key.Public().(ed25519.PublicKey)
	if _, err := first.a.HandleAward(context.Background(), awardFor(t, seller, req, own, "0xmine", "0xescrow1")); err == nil {
		t.Fatal("an unverifiable escrow was bonded")
	}
	second := newAcceptorRigWith(t, openPolicy(), nil, journal, key, escrow) // the node restarted
	if errs := second.a.Resume(context.Background()); len(errs) != 0 {
		t.Fatalf("Resume after restart: %v", errs)
	}
	if len(escrow.bonded) != 1 || lastTopic(second.pub) != TopicPinAccept || len(journal.work) != 0 {
		t.Fatalf("bonded %v, last %q, journal %d", escrow.bonded, lastTopic(second.pub), len(journal.work))
	}
}

// TestConcurrentAwardsCannotOverfillCapacity: two awards that each fit the
// operator's capacity but not together: while the first is fetching, its
// reservation refuses the second, which posts no bond.
func TestConcurrentAwardsCannotOverfillCapacity(t *testing.T) {
	seller := mustPrivKey(t)
	policy := openPolicy()
	policy.MaxTotalPinnedBytes = 10 << 20
	r := newAcceptorRig(t, policy, nil)
	six := func(id string) func(*PinRequest) {
		return func(q *PinRequest) { q.RequestID, q.SizeBytes = id, 6<<20 }
	}
	reqA, reqB := sellerRequest(t, seller, six("req-a")), sellerRequest(t, seller, six("req-b"))
	r.content["bafy-good"] = contentOfSize(6 << 20)
	for _, q := range []PinRequest{reqA, reqB} {
		if _, err := r.a.HandlePinRequest(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	started, proceed := make(chan struct{}), make(chan struct{})
	r.fetchHook = func(cid string) {
		close(started)
		<-proceed
	}
	own := r.key.Public().(ed25519.PublicKey)
	done := make(chan error, 1)
	go func() {
		_, err := r.a.HandleAward(context.Background(), awardFor(t, seller, reqA, own, "0xmine", "0xescrow1"))
		done <- err
	}()
	<-started
	r.fetchHook = nil
	_, errB := r.a.HandleAward(context.Background(), awardFor(t, seller, reqB, own, "0xmine", "0xescrow2"))
	close(proceed)
	if errA := <-done; errA != nil {
		t.Fatalf("the first award: %v", errA)
	}
	if errB == nil || !strings.Contains(errB.Error(), "at pin capacity") {
		t.Fatalf("the second award: %v", errB)
	}
	if len(r.escrow.bonded) != 1 || r.escrow.bonded[0] != "0xescrow1" {
		t.Fatalf("bonded %v", r.escrow.bonded)
	}
}

// TestAnEscrowAlreadyBondedIsNotBondedAgain: work resumed after a crash that
// fell between the bond and its journal entry finds the bond on the escrow
// and only publishes the acceptance.
func TestAnEscrowAlreadyBondedIsNotBondedAgain(t *testing.T) {
	seller := mustPrivKey(t)
	r := newAcceptorRig(t, openPolicy(), nil)
	r.verifier.bonded = map[string]bool{"0xescrow1": true}
	req := sellerRequest(t, seller, nil)
	if _, err := r.a.HandlePinRequest(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	own := r.key.Public().(ed25519.PublicKey)
	if _, err := r.a.HandleAward(context.Background(), awardFor(t, seller, req, own, "0xmine", "0xescrow1")); err != nil {
		t.Fatal(err)
	}
	if len(r.escrow.bonded) != 0 || lastTopic(r.pub) != TopicPinAccept {
		t.Fatalf("bonded %v, last %q", r.escrow.bonded, lastTopic(r.pub))
	}
}

// TestARetryAfterTheFetchNeedsNoNewCapacity: a 6 MiB award under a 10 MiB
// capacity fetches, then its bond fails; the store now counts the 6 MiB, and
// the retry reserves nothing for content already held, so it bonds.
func TestARetryAfterTheFetchNeedsNoNewCapacity(t *testing.T) {
	seller := mustPrivKey(t)
	policy := openPolicy()
	policy.MaxTotalPinnedBytes = 10 << 20
	r := newAcceptorRig(t, policy, nil)
	req := sellerRequest(t, seller, func(q *PinRequest) { q.SizeBytes = 6 << 20 })
	r.content["bafy-good"] = contentOfSize(6 << 20)
	if _, err := r.a.HandlePinRequest(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	r.escrow.failBond = errors.New("rpc down")
	own := r.key.Public().(ed25519.PublicKey)
	if _, err := r.a.HandleAward(context.Background(), awardFor(t, seller, req, own, "0xmine", "0xescrow1")); err == nil {
		t.Fatal("a failed bond finished the award")
	}
	if r.held != 6<<20 {
		t.Fatalf("held %d after the fetch", r.held)
	}
	r.escrow.failBond = nil
	if errs := r.a.Resume(context.Background()); len(errs) != 0 {
		t.Fatalf("Resume: %v", errs)
	}
	if len(r.escrow.bonded) != 1 || lastTopic(r.pub) != TopicPinAccept {
		t.Fatalf("bonded %v, last %q", r.escrow.bonded, lastTopic(r.pub))
	}
}

// TestABondNotOnTheEscrowIsNotRecordedOrResentWhilePending: a bond that is
// sent but never lands is not journaled as bonded; within the pending window
// it is waited for, not sent again; after it, it is sent again.
func TestABondNotOnTheEscrowIsNotRecordedOrResentWhilePending(t *testing.T) {
	seller := mustPrivKey(t)
	r := newAcceptorRig(t, openPolicy(), nil)
	r.escrow.dropBonds = true
	req := sellerRequest(t, seller, nil)
	if _, err := r.a.HandlePinRequest(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	own := r.key.Public().(ed25519.PublicKey)
	if _, err := r.a.HandleAward(context.Background(), awardFor(t, seller, req, own, "0xmine", "0xescrow1")); err == nil {
		t.Fatal("an unconfirmed bond finished the award")
	}
	if errs := r.a.Resume(context.Background()); len(errs) != 1 || len(r.escrow.posted) != 1 {
		t.Fatalf("within the window: %v, posted %v", errs, r.escrow.posted)
	}
	if lastTopic(r.pub) == TopicPinAccept {
		t.Fatal("an acceptance was published for an unbonded escrow")
	}
	r.escrow.dropBonds = false
	r.now = r.now.Add(bondPendingWindow + time.Minute)
	if errs := r.a.Resume(context.Background()); len(errs) != 0 || len(r.escrow.posted) != 2 || lastTopic(r.pub) != TopicPinAccept {
		t.Fatalf("after the window: %v, posted %v, last %q", errs, r.escrow.posted, lastTopic(r.pub))
	}
}

// TestABondOnTheEscrowOutlivesTheAwardTTLAcrossARestart: a crash after the
// bond, before its journal entry, restarted two days later: the escrow shows
// the bond, so the work is kept and its acceptance published.
func TestABondOnTheEscrowOutlivesTheAwardTTLAcrossARestart(t *testing.T) {
	seller, key, journal := mustPrivKey(t), mustPrivKey(t), &memJournal{}
	escrow := &fakeEscrow{}
	first := newAcceptorRigWith(t, openPolicy(), nil, journal, key, escrow)
	req := sellerRequest(t, seller, nil)
	if _, err := first.a.HandlePinRequest(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	first.verifier.ok = map[string]bool{}
	own := key.Public().(ed25519.PublicKey)
	_, _ = first.a.HandleAward(context.Background(), awardFor(t, seller, req, own, "0xmine", "0xescrow1"))
	full := openPolicy()
	full.MaxTotalPinnedBytes = 1 // the restarted store has no room: the bond must be found before any admission
	second := newAcceptorRigWith(t, full, nil, journal, key, escrow)
	second.verifier.bonded = map[string]bool{"0xescrow1": true} // bonded on chain, not in the journal
	second.now = pinNow.Add(48 * time.Hour)
	if errs := second.a.Resume(context.Background()); len(errs) != 0 {
		t.Fatalf("Resume: %v", errs)
	}
	if lastTopic(second.pub) != TopicPinAccept || len(escrow.posted) != 0 || len(journal.work) != 0 {
		t.Fatalf("last %q, posted %v, journal %d", lastTopic(second.pub), escrow.posted, len(journal.work))
	}
}

// TestUnbondedWorkIsGivenUpOnlyAfterTheTTL: an award the escrow never shows
// bonded, with no bond pending, is dropped after awardedWorkTTL.
func TestUnbondedWorkIsGivenUpOnlyAfterTheTTL(t *testing.T) {
	seller := mustPrivKey(t)
	r := newAcceptorRig(t, openPolicy(), nil)
	req := sellerRequest(t, seller, nil)
	if _, err := r.a.HandlePinRequest(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	r.verifier.ok = map[string]bool{}
	own := r.key.Public().(ed25519.PublicKey)
	_, _ = r.a.HandleAward(context.Background(), awardFor(t, seller, req, own, "0xmine", "0xescrow1"))
	r.verifier.ok = map[string]bool{"0xescrow1": true}
	r.fetchErr = errors.New("no holder answers")
	if errs := r.a.Resume(context.Background()); len(errs) != 1 {
		t.Fatalf("before the TTL: %v", errs)
	}
	r.now = pinNow.Add(awardedWorkTTL + time.Hour)
	_ = r.a.Resume(context.Background())
	if errs := r.a.Resume(context.Background()); len(errs) != 0 {
		t.Fatalf("given-up work was worked again: %v", errs)
	}
}

// TestAnAwardExcludingThisReplicatorKeepsAwardedWork: once awarded (and
// bonded, its acceptance unpublished), a later award that does not name this
// replicator is refused and the work is finished by Resume.
func TestAnAwardExcludingThisReplicatorKeepsAwardedWork(t *testing.T) {
	seller, stranger := mustPrivKey(t), mustPrivKey(t)
	r := newAcceptorRig(t, openPolicy(), nil)
	req := sellerRequest(t, seller, nil)
	if _, err := r.a.HandlePinRequest(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	r.pub.fail = errors.New("mesh down")
	own := r.key.Public().(ed25519.PublicKey)
	_, _ = r.a.HandleAward(context.Background(), awardFor(t, seller, req, own, "0xmine", "0xescrow1"))
	r.pub.fail = nil
	other := awardFor(t, seller, req, stranger.Public().(ed25519.PublicKey), "0xtheirs", "0xescrow9")
	if _, err := r.a.HandleAward(context.Background(), other); err == nil || errors.Is(err, ErrNotAwarded) {
		t.Fatalf("a conflicting award: %v", err)
	}
	if errs := r.a.Resume(context.Background()); len(errs) != 0 || lastTopic(r.pub) != TopicPinAccept || len(r.escrow.bonded) != 1 {
		t.Fatalf("Resume: %v, last %q, bonded %v", errs, lastTopic(r.pub), r.escrow.bonded)
	}
}
