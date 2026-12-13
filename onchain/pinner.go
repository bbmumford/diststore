/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package onchain

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"
)

// DefaultOfferTimeout bounds the seller's wait for replicators' offers.
const DefaultOfferTimeout = 2 * time.Minute

// DefaultBondDeadlineSkew is how far ahead of the award the seller sets
// each escrow's bond deadline: an awarded replicator must fetch the content
// and bond within it, and after it the seller may take its fee back.
const DefaultBondDeadlineSkew = 1 * time.Hour

// ErrNoOffers is returned when no replicator offered within the timeout.
var ErrNoOffers = errors.New("onchain: no replicator offered to pin")

// PinPublisher puts a payload on a topic of the host's mesh; mercury's
// runtime adapts its swarm node to it.
type PinPublisher interface {
	Publish(topic string, payload []byte) error
}

// PinOfferSubscriber routes the offers arriving on TopicPinOffer to the
// request they answer, so the Pinner hears only its own request's offers.
type PinOfferSubscriber interface {
	SubscribeOffers(requestID string, handler func(PinOffer))
	UnsubscribeOffers(requestID string)
}

// PinnerConfig tunes the seller side. Factories holds the seller's escrow
// factory per chain: a request accepts only those chains, and only offers
// on them are picked.
type PinnerConfig struct {
	PeerID           string
	IdentityKey      ed25519.PrivateKey
	RequestTopic     string
	OfferTimeout     time.Duration
	BondDeadlineSkew time.Duration
	Factories        map[string]EscrowFactory
	Now              func() time.Time
}

// Pinner is the seller's side of paid pinning: it requests, picks offers,
// has its factory create and fund one escrow per picked replicator, and
// publishes the signed award.
type Pinner struct {
	pub     PinPublisher
	offers  PinOfferSubscriber
	cfg     PinnerConfig
	topic   string
	timeout time.Duration
	skew    time.Duration
	now     func() time.Time
}

// NewPinner wires the publisher, the offer router and the factories.
func NewPinner(pub PinPublisher, offers PinOfferSubscriber, cfg PinnerConfig) (*Pinner, error) {
	if pub == nil {
		return nil, errors.New("onchain: pinner needs publisher")
	}
	if offers == nil {
		return nil, errors.New("onchain: pinner needs an offer subscriber")
	}
	if len(cfg.IdentityKey) != ed25519.PrivateKeySize {
		return nil, errors.New("onchain: pinner needs valid Ed25519 private key")
	}
	if len(cfg.Factories) == 0 {
		return nil, errors.New("onchain: pinner needs an escrow factory on at least one chain")
	}
	p := &Pinner{pub: pub, offers: offers, cfg: cfg, topic: cfg.RequestTopic, timeout: cfg.OfferTimeout,
		skew: cfg.BondDeadlineSkew, now: cfg.Now}
	if p.topic == "" {
		p.topic = TopicPinRequest
	}
	if p.timeout <= 0 {
		p.timeout = DefaultOfferTimeout
	}
	if p.skew <= 0 {
		p.skew = DefaultBondDeadlineSkew
	}
	if p.now == nil {
		p.now = time.Now
	}
	return p, nil
}

// PinRequestParams is the caller-facing shape for BuildRequest.
type PinRequestParams struct {
	RequestID             string
	CID                   string
	Duration              time.Duration
	ReplicationFactor     int
	FeePerReplicator      *big.Int
	AcceptedPaymentChains []string
	RecordType            string
	SizeBytes             int64
	PieceSizeBytes        int64
	// ContentRoot is the content's Merkle root (ContentRoot over the bytes
	// SizeBytes counts): each escrow commits to it and answers its storage
	// challenges against it. Required by Pin.
	ContentRoot [32]byte
}

// BuildRequest constructs a signed PinRequest from params. Every accepted
// chain must have one of this Pinner's factories, since an escrow can only
// be funded through one.
func (p *Pinner) BuildRequest(params PinRequestParams) (PinRequest, error) {
	switch {
	case params.CID == "":
		return PinRequest{}, errors.New("onchain: empty cid")
	case params.Duration < 7*24*time.Hour:
		return PinRequest{}, errors.New("onchain: duration must be >= 1 week")
	case params.ReplicationFactor <= 0:
		return PinRequest{}, errors.New("onchain: replication factor must be > 0")
	case params.FeePerReplicator == nil || params.FeePerReplicator.Sign() <= 0:
		return PinRequest{}, errors.New("onchain: fee must be positive")
	case params.SizeBytes <= 0 || params.PieceSizeBytes <= 0:
		return PinRequest{}, errors.New("onchain: content and piece sizes must be positive")
	case len(params.AcceptedPaymentChains) == 0:
		return PinRequest{}, errors.New("onchain: no payment chain accepted")
	}
	for _, c := range params.AcceptedPaymentChains {
		if p.cfg.Factories[c] == nil {
			return PinRequest{}, fmt.Errorf("onchain: no escrow factory for chain %q", c)
		}
	}
	total := new(big.Int).Mul(params.FeePerReplicator, big.NewInt(int64(params.ReplicationFactor)))
	req := PinRequest{
		RequestID:             params.RequestID,
		CID:                   params.CID,
		DurationSeconds:       int64(params.Duration.Seconds()),
		ReplicationFactor:     params.ReplicationFactor,
		FeePerReplicator:      params.FeePerReplicator.String(),
		TotalEscrowed:         total.String(),
		AcceptedPaymentChains: append([]string(nil), params.AcceptedPaymentChains...),
		RecordType:            params.RecordType,
		IssuedAtUnixMs:        p.now().UnixMilli(),
		SizeBytes:             params.SizeBytes,
		PieceSizeBytes:        params.PieceSizeBytes,
	}
	if req.RequestID == "" {
		req.RequestID = fmt.Sprintf("%x-%d", p.cfg.IdentityKey.Public().(ed25519.PublicKey)[:8], req.IssuedAtUnixMs)
	}
	if err := req.Sign(p.cfg.IdentityKey); err != nil {
		return PinRequest{}, err
	}
	return req, nil
}

// CollectOffers publishes req and gathers the offers that answer it until
// it has ReplicationFactor of them on one chain, the timeout passes or ctx
// ends. An offer counts once per replicator key, only when its signature
// verifies, it names this request and CID, its chain is one the request
// accepts, and it states a payout address; this node's own offers never
// count. Returns the offers in arrival order.
func (p *Pinner) CollectOffers(ctx context.Context, req PinRequest) ([]PinOffer, error) {
	if err := req.Verify(); err != nil {
		return nil, fmt.Errorf("onchain: refusing to publish invalid request: %w", err)
	}
	payload, err := json.Marshal(&req)
	if err != nil {
		return nil, fmt.Errorf("onchain: marshal pin request: %w", err)
	}
	accepted := make(map[string]bool, len(req.AcceptedPaymentChains))
	for _, c := range req.AcceptedPaymentChains {
		accepted[c] = true
	}
	var (
		mu        sync.Mutex
		collected []PinOffer
		perChain  = make(map[string]int)
		closed    bool
		done      = make(chan struct{})
	)
	self := p.cfg.IdentityKey.Public().(ed25519.PublicKey)
	p.offers.SubscribeOffers(req.RequestID, func(o PinOffer) {
		if o.RequestID != req.RequestID || o.CID != req.CID || !accepted[o.EscrowChain] || o.PayoutAddress == "" {
			return
		}
		if bytes.Equal(o.ReplicatorPub, self) || o.Verify() != nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if closed {
			return
		}
		for _, c := range collected {
			if bytes.Equal(c.ReplicatorPub, o.ReplicatorPub) {
				return
			}
		}
		collected = append(collected, o)
		perChain[o.EscrowChain]++
		if perChain[o.EscrowChain] >= req.ReplicationFactor {
			closed = true
			close(done)
		}
	})
	defer p.offers.UnsubscribeOffers(req.RequestID)
	if err := p.pub.Publish(p.topic, payload); err != nil {
		return nil, fmt.Errorf("onchain: publish: %w", err)
	}
	timer := time.NewTimer(p.timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	case <-done:
	}
	mu.Lock()
	defer mu.Unlock()
	if !closed {
		closed = true
	}
	return append([]PinOffer(nil), collected...), nil
}

// pickChain chooses the escrow chain for an award: the first chain in the
// request's order with ReplicationFactor offers, else the chain with the
// most offers (earlier in the request's order on a tie).
func pickChain(req PinRequest, offers []PinOffer) string {
	count := make(map[string]int)
	for _, o := range offers {
		count[o.EscrowChain]++
	}
	best, bestN := "", 0
	for _, c := range req.AcceptedPaymentChains {
		if count[c] >= req.ReplicationFactor {
			return c
		}
		if count[c] > bestN {
			best, bestN = c, count[c]
		}
	}
	return best
}

// escrowSalt is the CREATE2 salt input for one (request, replicator) pair.
// The seller's Pinner and the replicator's verifier derive it the same way.
func escrowSalt(requestID string, replicator []byte) [32]byte {
	return sha256.Sum256(appendField(appendField(nil, []byte(requestID)), replicator))
}

// Award picks up to ReplicationFactor offers on one chain, authorises that
// chain's factory for their fees, has it create and fund one escrow per
// picked replicator committing to contentRoot and the request's size, then
// signs and publishes the award naming each escrow and the root. When some
// escrows could not be created, the award names those that were and the
// error says which failed; when none were, nothing is published.
func (p *Pinner) Award(ctx context.Context, req PinRequest, offers []PinOffer, contentRoot [32]byte) (PinAward, error) {
	if contentRoot == ([32]byte{}) {
		return PinAward{}, ErrNoContentRoot
	}
	chain := pickChain(req, offers)
	factory := p.cfg.Factories[chain]
	if chain == "" || factory == nil {
		return PinAward{}, ErrNoOffers
	}
	fee, ok := new(big.Int).SetString(req.FeePerReplicator, 10)
	if !ok || fee.Sign() <= 0 {
		return PinAward{}, fmt.Errorf("onchain: bad FeePerReplicator: %s", req.FeePerReplicator)
	}
	var picked []PinOffer
	for _, o := range offers {
		if o.EscrowChain == chain && len(picked) < req.ReplicationFactor {
			picked = append(picked, o)
		}
	}
	total := new(big.Int).Mul(fee, big.NewInt(int64(len(picked))))
	if _, err := factory.AuthoriseFactory(ctx, total); err != nil {
		return PinAward{}, fmt.Errorf("onchain: authorise factory on %s: %w", chain, err)
	}
	now := p.now()
	award := PinAward{RequestID: req.RequestID, CID: req.CID, EscrowChain: chain, ContentRoot: contentRoot[:],
		AwardedAtUnixMs: now.UnixMilli()}
	var failed []error
	for _, o := range picked {
		addr, err := factory.CreateEscrow(ctx, CreateEscrowParams{
			ChainID:           chain,
			Salt:              escrowSalt(req.RequestID, o.ReplicatorPub),
			CID:               req.CID,
			Replicator:        o.PayoutAddress,
			Duration:          time.Duration(req.DurationSeconds) * time.Second,
			ReplicationFactor: req.ReplicationFactor,
			FeePerReplicator:  fee,
			BondDeadline:      now.Add(p.skew),
			ContentRoot:       contentRoot,
			ContentSize:       uint64(req.SizeBytes),
		})
		if err != nil {
			failed = append(failed, fmt.Errorf("replicator %x: %w", o.ReplicatorPub, err))
			continue
		}
		award.Escrows = append(award.Escrows, AwardedEscrow{
			ReplicatorPub: append([]byte(nil), o.ReplicatorPub...),
			PayoutAddress: o.PayoutAddress,
			EscrowAddress: addr,
		})
	}
	if len(award.Escrows) == 0 {
		return PinAward{}, fmt.Errorf("onchain: no escrow created: %w", errors.Join(failed...))
	}
	if err := award.Sign(p.cfg.IdentityKey); err != nil {
		return PinAward{}, err
	}
	payload, err := json.Marshal(&award)
	if err != nil {
		return PinAward{}, fmt.Errorf("onchain: marshal award: %w", err)
	}
	if err := p.pub.Publish(TopicPinAward, payload); err != nil {
		return award, fmt.Errorf("onchain: publish award: %w", err)
	}
	return award, errors.Join(failed...)
}

// Pin runs the seller's whole flow for one content item: request, offers,
// funded escrows and the award.
func (p *Pinner) Pin(ctx context.Context, params PinRequestParams) (PinAward, error) {
	if params.ContentRoot == ([32]byte{}) {
		return PinAward{}, ErrNoContentRoot
	}
	req, err := p.BuildRequest(params)
	if err != nil {
		return PinAward{}, err
	}
	offers, err := p.CollectOffers(ctx, req)
	if err != nil {
		return PinAward{}, err
	}
	if len(offers) == 0 {
		return PinAward{}, ErrNoOffers
	}
	return p.Award(ctx, req, offers, params.ContentRoot)
}

// ErrNoContentRoot: a pin names no content root, so no escrow could commit
// to the content its challenges are answered from.
var ErrNoContentRoot = errors.New("onchain: a pin needs the content's Merkle root")
