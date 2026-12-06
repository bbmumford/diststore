/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package advertise

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

type fakePublisher struct {
	mu     sync.Mutex
	topic  string
	calls  [][]byte
	fail   error
	notify chan struct{}
}

func newFakePublisher() *fakePublisher { return &fakePublisher{notify: make(chan struct{}, 16)} }

func (f *fakePublisher) Publish(topic string, payload []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.topic = topic
	cp := make([]byte, len(payload))
	copy(cp, payload)
	f.calls = append(f.calls, cp)
	err := f.fail
	select {
	case f.notify <- struct{}{}:
	default:
	}
	return err
}

func (f *fakePublisher) Count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakePublisher) Calls() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]byte, len(f.calls))
	copy(out, f.calls)
	return out
}

type staticLister struct{ cids []string }

func (s staticLister) List(_ context.Context) ([]string, error) { return s.cids, nil }

func TestEmitOncePublishes(t *testing.T) {
	pub := newFakePublisher()
	lister := staticLister{cids: []string{"aaa", "bbb"}}
	signer, peer := testKey(t)
	ad, err := New(lister, pub, Config{PeerID: peer, Signer: signer})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := ad.EmitOnce(context.Background()); err != nil {
		t.Fatalf("EmitOnce: %v", err)
	}
	if pub.topic != TopicBlobHave {
		t.Errorf("topic = %q want %q", pub.topic, TopicBlobHave)
	}
	if pub.Count() != 1 {
		t.Fatalf("publish count = %d want 1", pub.Count())
	}
	got, err := Decode(pub.Calls()[0], testPeerID)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got.PeerID != peer || len(got.CIDs) != 2 {
		t.Errorf("decoded = %+v", got)
	}
}

func TestSignedAdvertisement(t *testing.T) {
	signer, peer := testKey(t)
	pub := newFakePublisher()
	lister := staticLister{cids: []string{"c1"}}
	ad, _ := New(lister, pub, Config{PeerID: peer, Signer: signer})
	if err := ad.EmitOnce(context.Background()); err != nil {
		t.Fatalf("EmitOnce: %v", err)
	}
	got, err := Decode(pub.Calls()[0], testPeerID)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if err := Verify(got); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	// Tamper.
	got.CIDs = append(got.CIDs, "evil")
	if err := Verify(got); err == nil {
		t.Fatal("expected Verify to fail on tampered advertisement")
	}
}

func TestNewValidation(t *testing.T) {
	cases := []struct {
		name   string
		lister TopicLister
		pub    *fakePublisher
		cfg    Config
	}{
		{"nil store", nil, newFakePublisher(), Config{PeerID: "a"}},
		{"nil engine", staticLister{}, nil, Config{PeerID: "a"}},
		{"empty peer", staticLister{}, newFakePublisher(), Config{Signer: Ed25519Signer{}}},
		{"no signer", staticLister{}, newFakePublisher(), Config{PeerID: "a"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var p interface{ Publish(string, []byte) error }
			if tc.pub != nil {
				p = tc.pub
			}
			if _, err := New(tc.lister, p, tc.cfg); err == nil {
				t.Error("expected error")
			}
		})
	}
}

func TestStartTickStop(t *testing.T) {
	pub := newFakePublisher()
	lister := staticLister{cids: []string{"x"}}
	signer, peer := testKey(t)
	ad, _ := New(lister, pub, Config{PeerID: peer, Interval: 20 * time.Millisecond, Signer: signer})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ad.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	got := 0
	deadline := time.After(2 * time.Second)
	for got < 2 {
		select {
		case <-pub.notify:
			got++
		case <-deadline:
			t.Fatalf("only %d emissions", got)
		}
	}
	ad.Stop()
}

func TestPublishErrorPropagates(t *testing.T) {
	pub := newFakePublisher()
	pub.fail = errors.New("boom")
	signer, peer := testKey(t)
	ad, _ := New(staticLister{cids: []string{"x"}}, pub, Config{PeerID: peer, Signer: signer})
	if err := ad.EmitOnce(context.Background()); err == nil {
		t.Fatal("expected error")
	}
}

// testPeerID stands in for a mesh's peer identity derivation: the hex
// of the public key names its holder.
func testPeerID(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", errors.New("bad key")
	}
	return hex.EncodeToString(pub), nil
}

// testKey is an Ed25519Signer over a fresh key and the PeerID testPeerID
// derives for it.
func testKey(t *testing.T) (Ed25519Signer, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := testPeerID(pub)
	if err != nil {
		t.Fatal(err)
	}
	return Ed25519Signer{Priv: priv}, id
}

// Decode refuses an envelope that carries no signature, one whose signature
// does not cover what it carries, and one signed by another key than the one it
// names, each with ErrUnverified; a signed envelope decodes.
func TestDecodeRefusesAnUnverifiedAdvertisement(t *testing.T) {
	signer, peer := testKey(t)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	signed := HaveAdvertisement{PeerID: peer, EmittedAtUnixMs: 7, CIDs: []string{"c1"}}
	if err := signer.Sign(&signed); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	tampered := signed
	tampered.CIDs = []string{"c1", "evil"}
	rekeyed := signed
	rekeyed.PubKey = otherPub
	for name, ad := range map[string]HaveAdvertisement{
		"unsigned": {PeerID: peer, EmittedAtUnixMs: 7, CIDs: []string{"c1"}},
		"tampered": tampered,
		"rekeyed":  rekeyed,
	} {
		body, err := json.Marshal(ad)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := Decode(body, testPeerID); !errors.Is(err, ErrUnverified) || got != nil {
			t.Errorf("Decode(%s) = %v, %v, want nil, ErrUnverified", name, got, err)
		}
	}
	body, _ := json.Marshal(signed)
	if got, err := Decode(body, testPeerID); err != nil || got.PeerID != peer {
		t.Fatalf("Decode(signed) = %+v, %v", got, err)
	}
}

// A validly signed advertisement that carries another peer's identity is
// refused: the signing key is not the key that PeerID names. So is any
// envelope when the derivation fails or none is given.
func TestDecodeRefusesAnAdvertSignedByAnotherPeersKey(t *testing.T) {
	signer, _ := testKey(t)
	_, victim := testKey(t)
	forged := HaveAdvertisement{PeerID: victim, EmittedAtUnixMs: 7, CIDs: []string{"c1"}}
	if err := signer.Sign(&forged); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	body, err := json.Marshal(forged)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(&forged); err != nil {
		t.Fatalf("the forged advert must carry a valid signature: %v", err)
	}
	if got, err := decodeRecovering(t, body, testPeerID); !errors.Is(err, ErrUnverified) || got != nil {
		t.Errorf("Decode(another peer's identity) = %v, %v, want nil, ErrUnverified", got, err)
	}
	failing := func(ed25519.PublicKey) (string, error) { return victim, errors.New("no identity") }
	if got, err := decodeRecovering(t, body, failing); !errors.Is(err, ErrUnverified) || got != nil {
		t.Errorf("Decode(derivation error) = %v, %v, want nil, ErrUnverified", got, err)
	}
	if got, err := decodeRecovering[string](t, body, nil); !errors.Is(err, ErrUnverified) || got != nil {
		t.Errorf("Decode(no derivation) = %v, %v, want nil, ErrUnverified", got, err)
	}
}

// decodeRecovering reports a panic in Decode as a test failure.
func decodeRecovering[ID ~string](t *testing.T, b []byte, peerIDOf func(ed25519.PublicKey) (ID, error)) (ad *HaveAdvertisement, err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("Decode panicked: %v", r)
			ad, err = nil, ErrUnverified
		}
	}()
	return Decode(b, peerIDOf)
}
