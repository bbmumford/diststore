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
	"fmt"
	"math/big"
	"sort"
	"sync"
	"time"
)

// PinWork is one of a replicator's offers and, once awarded, its progress:
// the unit the journal keeps, so an award survives a failed step or a
// restart and finishes without a second bond.
type PinWork struct {
	Request   PinRequest `json:"request"`
	Offer     PinOffer   `json:"offer"`
	OfferedAt time.Time  `json:"offeredAt"`
	Award     *PinAward  `json:"award,omitempty"`
	Escrow    string     `json:"escrow,omitempty"`
	// BondTx and BondSentAt name the last bond sent; Bonded is set only once
	// the escrow shows the bond.
	BondTx     string    `json:"bondTx,omitempty"`
	BondSentAt time.Time `json:"bondSentAt,omitempty"`
	Bonded     bool      `json:"bonded,omitempty"`
}

// PinJournal keeps a replicator's open work across restarts.
type PinJournal interface {
	Load() ([]PinWork, error)
	Save([]PinWork) error
}

// Bounds of open work: an offer waits pendingOfferTTL for its award; an
// awarded item the escrow shows unbonded, with no bond sent in the last
// bondPendingWindow, is given up after awardedWorkTTL (past the bond deadline
// the seller may take its fee back, so the bond would fail); a bond sent and
// not yet on the escrow is not sent again within bondPendingWindow; bonded
// work is kept until its acceptance is published. At most maxPendingOffers
// items are open at once.
const (
	pendingOfferTTL   = time.Hour
	awardedWorkTTL    = 24 * time.Hour
	bondPendingWindow = 30 * time.Minute
	maxPendingOffers  = 1024
)

var (
	// ErrNotOffered: the award answers no offer this replicator has open.
	ErrNotOffered = errors.New("onchain: award answers no open offer")
	// ErrNotAwarded: the award does not name this replicator.
	ErrNotAwarded = errors.New("onchain: award does not name this replicator")
	// ErrOffersFull: maxPendingOffers items are already open.
	ErrOffersFull = errors.New("onchain: too many offers awaiting awards")
	// ErrAwardInProgress: another call is already working on this award.
	ErrAwardInProgress = errors.New("onchain: award already in progress")
)

type workItem struct {
	PinWork
	busy bool
}

// PinAcceptor is the replicator's side of paid pinning: it offers on the
// requests its policy admits and, when awarded, checks the escrow, fetches
// the content, bonds and announces its acceptance, resuming any of those
// steps that failed (Resume).
type PinAcceptor struct {
	cfg      PinAcceptorConfig
	escrow   EscrowClient
	verifier EscrowVerifier
	pub      PinPublisher
	now      func() time.Time

	mu       sync.Mutex
	work     map[string]*workItem
	reserved int64
	holdings map[string]Holding
}

// NewPinAcceptor wires policy, escrow client, escrow verifier and publisher,
// and reloads the journal's open work.
func NewPinAcceptor(cfg PinAcceptorConfig, escrow EscrowClient, verifier EscrowVerifier, pub PinPublisher) (*PinAcceptor, error) {
	switch {
	case len(cfg.IdentityKey) != ed25519.PrivateKeySize:
		return nil, errors.New("onchain: acceptor needs valid Ed25519 private key")
	case escrow == nil:
		return nil, errors.New("onchain: acceptor needs EscrowClient")
	case verifier == nil:
		return nil, errors.New("onchain: acceptor needs EscrowVerifier")
	case pub == nil:
		return nil, errors.New("onchain: acceptor needs publisher")
	case cfg.Fetch == nil:
		return nil, errors.New("onchain: acceptor needs a content fetch")
	case cfg.Content == nil:
		return nil, errors.New("onchain: acceptor needs a content reader")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	a := &PinAcceptor{cfg: cfg, escrow: escrow, verifier: verifier, pub: pub, now: now, work: make(map[string]*workItem),
		holdings: make(map[string]Holding)}
	if err := a.loadHoldings(); err != nil {
		return nil, err
	}
	if cfg.Journal != nil {
		open, err := cfg.Journal.Load()
		if err != nil {
			return nil, fmt.Errorf("onchain: load pin journal: %w", err)
		}
		for _, w := range open {
			a.work[w.Request.RequestID] = &workItem{PinWork: w}
		}
	}
	return a, nil
}

func (a *PinAcceptor) saveLocked() error {
	if a.cfg.Journal == nil {
		return nil
	}
	out := make([]PinWork, 0, len(a.work))
	for _, w := range a.work {
		out = append(out, w.PinWork)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Request.RequestID < out[j].Request.RequestID })
	return a.cfg.Journal.Save(out)
}

// purgeLocked drops unawarded offers past pendingOfferTTL. Awarded work is
// never dropped here: whether it may go depends on the escrow (bond).
func (a *PinAcceptor) purgeLocked(now time.Time) {
	for id, w := range a.work {
		if w.Award == nil && !w.busy && now.Sub(w.OfferedAt) > pendingOfferTTL {
			delete(a.work, id)
		}
	}
}

// close drops work id and saves.
func (a *PinAcceptor) close(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.work, id)
	return a.saveLocked()
}

func (a *PinAcceptor) replicatorID() string {
	if a.cfg.PeerID != "" {
		return a.cfg.PeerID
	}
	return fmt.Sprintf("%x", a.cfg.IdentityKey.Public().(ed25519.PublicKey))
}

// HandlePinRequest answers a request its policy admits with a signed offer
// on TopicPinOffer and keeps the offer open (journaled) for its award. A
// request already awarded to this replicator is not offered again.
func (a *PinAcceptor) HandlePinRequest(_ context.Context, req PinRequest) (PinOffer, error) {
	if err := a.EvaluatePolicy(req); err != nil {
		return PinOffer{}, err
	}
	chain, payout, _ := a.chainFor(req)
	now := a.now()
	offer := PinOffer{RequestID: req.RequestID, CID: req.CID, ReplicatorID: a.replicatorID(),
		EscrowChain: chain, PayoutAddress: payout, OfferedAtUnixMs: now.UnixMilli()}
	if err := offer.Sign(a.cfg.IdentityKey); err != nil {
		return PinOffer{}, err
	}
	a.mu.Lock()
	a.purgeLocked(now)
	if w, open := a.work[req.RequestID]; open && w.Award != nil {
		a.mu.Unlock()
		return w.Offer, nil
	}
	if _, open := a.work[req.RequestID]; !open && len(a.work) >= maxPendingOffers {
		a.mu.Unlock()
		return PinOffer{}, ErrOffersFull
	}
	a.work[req.RequestID] = &workItem{PinWork: PinWork{Request: req, Offer: offer, OfferedAt: now}}
	if err := a.saveLocked(); err != nil {
		delete(a.work, req.RequestID)
		a.mu.Unlock()
		return PinOffer{}, fmt.Errorf("onchain: journal offer: %w", err)
	}
	a.mu.Unlock()
	payload, err := json.Marshal(&offer)
	if err != nil {
		return PinOffer{}, fmt.Errorf("onchain: marshal offer: %w", err)
	}
	if err := a.pub.Publish(TopicPinOffer, payload); err != nil {
		return PinOffer{}, fmt.Errorf("onchain: publish offer: %w", err)
	}
	return offer, nil
}

// HandleAward takes an award for one of this replicator's open offers: it
// must be signed by the request's seller, on the offered chain, and name
// this key at the offered payout address. The award is journaled and then
// worked (see finish); a step that fails leaves the work open for Resume.
// An award not naming this replicator closes the offer only while it is
// unawarded: work already awarded keeps its first award. Returns the bonded
// escrow's address.
func (a *PinAcceptor) HandleAward(ctx context.Context, award PinAward) (string, error) {
	if err := award.Verify(); err != nil {
		return "", err
	}
	own := a.cfg.IdentityKey.Public().(ed25519.PublicKey)
	id := award.RequestID
	a.mu.Lock()
	w, open := a.work[id]
	if !open || award.CID != w.Request.CID || !bytes.Equal(award.SellerPubKey, w.Request.SellerPubKey) ||
		award.EscrowChain != w.Offer.EscrowChain {
		a.mu.Unlock()
		return "", ErrNotOffered
	}
	e, named := award.EscrowFor(own)
	switch {
	case !named && (w.Award != nil || w.busy):
		a.mu.Unlock()
		return "", fmt.Errorf("onchain: an award not naming this replicator conflicts with its award for %s", id)
	case !named:
		delete(a.work, id)
		err := a.saveLocked()
		a.mu.Unlock()
		return "", errors.Join(ErrNotAwarded, err)
	case len(award.ContentRoot) != 32:
		a.mu.Unlock()
		return "", fmt.Errorf("onchain: award for %s names no content root", id)
	case e.PayoutAddress != w.Offer.PayoutAddress || e.EscrowAddress == "":
		a.mu.Unlock()
		return "", fmt.Errorf("onchain: award names payout %q at %q, offered %q", e.PayoutAddress, e.EscrowAddress, w.Offer.PayoutAddress)
	case w.Award != nil && w.Escrow != e.EscrowAddress:
		a.mu.Unlock()
		return "", fmt.Errorf("onchain: a second award names escrow %s, the first %s", e.EscrowAddress, w.Escrow)
	case w.busy:
		a.mu.Unlock()
		return "", ErrAwardInProgress
	}
	if w.Award == nil {
		w.Award, w.Escrow = &award, e.EscrowAddress
		if err := a.saveLocked(); err != nil {
			w.Award, w.Escrow = nil, ""
			a.mu.Unlock()
			return "", fmt.Errorf("onchain: journal award: %w", err)
		}
	}
	w.busy = true
	a.mu.Unlock()
	return a.finish(ctx, id)
}

// Resume works again on every awarded item not yet accepted and not being
// worked on: the host calls it periodically and after a restart. Returns
// the errors of the items that still failed.
func (a *PinAcceptor) Resume(ctx context.Context) []error {
	a.mu.Lock()
	a.purgeLocked(a.now())
	var ids []string
	for id, w := range a.work {
		if w.Award != nil && !w.busy {
			w.busy = true
			ids = append(ids, id)
		}
	}
	a.mu.Unlock()
	sort.Strings(ids)
	var errs []error
	for _, id := range ids {
		if _, err := a.finish(ctx, id); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", id, err))
		}
	}
	return errs
}

// reserve holds size bytes of the operator's capacity for an award being
// fetched, refusing when what the store holds plus every reservation plus
// size is over MaxTotalPinnedBytes; it returns the release.
func (a *PinAcceptor) reserve(size int64) (func(), error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if max := a.cfg.Policy.MaxTotalPinnedBytes; max > 0 {
		if a.cfg.CurrentPinnedBytes == nil {
			return nil, reject("pinned bytes unknown under a capacity of %d", max)
		}
		if cur := a.cfg.CurrentPinnedBytes(); cur+a.reserved+size > max {
			return nil, reject("at pin capacity: %d held + %d reserved + %d > %d", cur, a.reserved, size, max)
		}
	}
	a.reserved += size
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			a.reserved -= size
			a.mu.Unlock()
		})
	}, nil
}

// finish runs the claimed item id's remaining steps and always ends the
// claim. Unbonded: the policy again (capacity may have filled since the
// offer), a capacity reservation, the escrow verified as this replicator's
// factory's on the offered terms, the content fetched into the store (before
// the bond: a bond posted for content it cannot fetch is lost to the first
// missed challenge), the bond (skipped when the escrow already shows it, so a
// retry never bonds twice), journaled as bonded. Then the signed acceptance
// is published and the item closed.
func (a *PinAcceptor) finish(ctx context.Context, id string) (string, error) {
	a.mu.Lock()
	w := a.work[id]
	if w == nil {
		a.mu.Unlock()
		return "", ErrNotOffered
	}
	work := w.PinWork
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		if w := a.work[id]; w != nil {
			w.busy = false
		}
		a.mu.Unlock()
	}()
	req, offer, esc := work.Request, work.Offer, work.Escrow
	if !work.Bonded {
		if err := a.bond(ctx, id, work); err != nil {
			return "", err
		}
		a.mu.Lock()
		if w := a.work[id]; w != nil {
			w.Bonded = true
		}
		jerr := a.saveLocked()
		a.mu.Unlock()
		if jerr != nil {
			return "", fmt.Errorf("onchain: journal bond: %w", jerr)
		}
	}
	if err := a.recordHolding(work); err != nil {
		return "", err
	}
	ack := PinAcceptance{RequestID: req.RequestID, CID: req.CID, ReplicatorID: a.replicatorID(),
		EscrowChain: offer.EscrowChain, EscrowAddress: esc, AcceptedAtUnixMs: a.now().UnixMilli()}
	if err := ack.Sign(a.cfg.IdentityKey); err != nil {
		return "", fmt.Errorf("onchain: sign acceptance: %w", err)
	}
	payload, err := json.Marshal(&ack)
	if err != nil {
		return "", fmt.Errorf("onchain: marshal acceptance: %w", err)
	}
	if err := a.pub.Publish(TopicPinAccept, payload); err != nil {
		return "", fmt.Errorf("onchain: publish acceptance: %w", err)
	}
	a.mu.Lock()
	delete(a.work, id)
	jerr := a.saveLocked()
	a.mu.Unlock()
	if jerr != nil {
		return esc, fmt.Errorf("onchain: journal acceptance: %w", jerr)
	}
	return esc, nil
}

// bond is finish's unbonded part, reconciling before it admits anything
// new: the policy (its capacity left to the reservation), the escrow verified
// as this replicator's factory's on the offered terms, then the escrow's own
// word on the bond - bonded already (a crash after a bond, or a bond
// confirmed late) ends here; a bond sent within bondPendingWindow is waited
// for, not sent again; unbonded work past awardedWorkTTL is given up. Then
// the content: when the store does not hold it, capacity is reserved for it
// and it is fetched (before the bond: a bond posted for content it cannot
// fetch is lost to the first missed challenge), and the held content is
// checked to be the file the award's root and the request's size name: every
// challenge is answered from it. Last the bond is sent, journaled, and
// waited for until the escrow shows it.
func (a *PinAcceptor) bond(ctx context.Context, id string, w PinWork) error {
	req, offer, esc := w.Request, w.Offer, w.Escrow
	if err := a.evaluatePolicy(req, false); err != nil {
		return err
	}
	own := a.cfg.IdentityKey.Public().(ed25519.PublicKey)
	fee, _ := new(big.Int).SetString(req.FeePerReplicator, 10)
	want := CreateEscrowParams{
		ChainID:           offer.EscrowChain,
		Salt:              escrowSalt(req.RequestID, own),
		CID:               req.CID,
		Replicator:        offer.PayoutAddress,
		Duration:          time.Duration(req.DurationSeconds) * time.Second,
		ReplicationFactor: req.ReplicationFactor,
		FeePerReplicator:  fee,
		ContentSize:       uint64(req.SizeBytes),
	}
	if w.Award != nil {
		copy(want.ContentRoot[:], w.Award.ContentRoot)
	}
	if err := a.verifier.VerifyEscrow(ctx, esc, want); err != nil {
		return fmt.Errorf("onchain: awarded escrow %s: %w", esc, err)
	}
	bonded, err := a.verifier.Bonded(ctx, esc)
	if err != nil {
		return fmt.Errorf("onchain: read bond of %s: %w", esc, err)
	}
	if bonded {
		return nil
	}
	now := a.now()
	if w.BondTx != "" && now.Sub(w.BondSentAt) < bondPendingWindow {
		return fmt.Errorf("onchain: bond %s sent at %s is not yet on escrow %s", w.BondTx, w.BondSentAt.Format(time.RFC3339), esc)
	}
	if now.Sub(w.OfferedAt) > awardedWorkTTL {
		return errors.Join(fmt.Errorf("onchain: award %s given up: escrow %s still unbonded after %s", id, esc, awardedWorkTTL), a.close(id))
	}
	held := false
	if a.cfg.Holds != nil {
		held, _ = a.cfg.Holds(ctx, req.CID)
	}
	if !held {
		release, err := a.reserve(req.SizeBytes)
		if err != nil {
			return err
		}
		err = a.cfg.Fetch(ctx, req.CID)
		release()
		if err != nil {
			return fmt.Errorf("onchain: fetch %s: %w", req.CID, err)
		}
	}
	if err := a.checkContent(ctx, id, req.CID, want); err != nil {
		return err
	}
	tx, err := a.escrow.PostBond(ctx, esc)
	if err != nil {
		return fmt.Errorf("onchain: post bond: %w", err)
	}
	a.mu.Lock()
	if cur := a.work[id]; cur != nil {
		cur.BondTx, cur.BondSentAt = tx, now
	}
	jerr := a.saveLocked()
	a.mu.Unlock()
	if jerr != nil {
		return fmt.Errorf("onchain: journal bond %s: %w", tx, jerr)
	}
	return a.awaitBond(ctx, esc, tx)
}

// awaitBond polls the escrow until it shows the bond, for at most
// BondConfirmWithin: a sent transaction can be dropped or revert.
func (a *PinAcceptor) awaitBond(ctx context.Context, esc, tx string) error {
	poll, within := a.cfg.BondConfirmPoll, a.cfg.BondConfirmWithin
	if poll <= 0 {
		poll = 5 * time.Second
	}
	if within <= 0 {
		within = 3 * time.Minute
	}
	wait, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	tick := time.NewTicker(poll)
	defer tick.Stop()
	for {
		if bonded, err := a.verifier.Bonded(wait, esc); err == nil && bonded {
			return nil
		}
		select {
		case <-wait.Done():
			return fmt.Errorf("onchain: bond %s not on escrow %s within %s", tx, esc, within)
		case <-tick.C:
		}
	}
}
