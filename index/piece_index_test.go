/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package index

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/bbmumford/diststore/chunker"
)

func TestSignAndValidateManifest(t *testing.T) {
	data := make([]byte, 512*1024)
	rand.Read(data)
	m, _, err := chunker.Split(data, 0)
	if err != nil {
		t.Fatalf("Split: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sig, err := SignManifest(m, priv)
	if err != nil {
		t.Fatalf("SignManifest: %v", err)
	}
	if err := ValidateManifest(m, sig, pub); err != nil {
		t.Fatalf("ValidateManifest: %v", err)
	}
}

func TestValidateManifestTamperedRoot(t *testing.T) {
	data := make([]byte, 512*1024)
	rand.Read(data)
	m, _, _ := chunker.Split(data, 0)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sig, _ := SignManifest(m, priv)
	orig := m.RootCID
	runes := []byte(m.RootCID)
	runes[0] ^= 0x01
	m.RootCID = string(runes)
	if err := ValidateManifest(m, sig, pub); err == nil {
		t.Fatal("expected failure on tampered root, got nil")
	}
	m.RootCID = orig
}

func TestValidateManifestTamperedSignature(t *testing.T) {
	data := make([]byte, 200*1024)
	rand.Read(data)
	m, _, _ := chunker.Split(data, 0)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sig, _ := SignManifest(m, priv)
	sig[0] ^= 0x01
	if err := ValidateManifest(m, sig, pub); err == nil {
		t.Fatal("expected failure on tampered sig, got nil")
	}
}

func TestEncodeDecodeRoundtrip(t *testing.T) {
	data := make([]byte, 100*1024)
	rand.Read(data)
	m, _, _ := chunker.Split(data, 0)
	enc, err := EncodeManifest(m)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	got, err := DecodeManifest(enc)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got.RootCID != m.RootCID || got.TotalBytes != m.TotalBytes {
		t.Fatalf("round-trip mismatch: got %+v want %+v", got, m)
	}
}

// A manifest is valid only at the piece size the chunker cuts: one whose
// PieceSize exceeds chunker.PieceSize is refused even when it is signed and
// every piece, count and root agree with it.
func TestValidateManifestRefusesAPieceSizeAboveTheChunkers(t *testing.T) {
	piece := []byte("one piece")
	cid := chunker.ComputePieceCID(piece)
	m := &chunker.Manifest{
		RootCID:    chunker.ComputeMerkleRoot([]string{cid}),
		Pieces:     []chunker.PieceRef{{Index: 0, CID: cid, SizeBytes: len(piece)}},
		TotalBytes: int64(len(piece)),
		PieceSize:  chunker.PieceSize + 1,
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sig, err := SignManifest(m, priv)
	if err != nil {
		t.Fatalf("SignManifest: %v", err)
	}
	if err := ValidateManifest(m, sig, pub); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("ValidateManifest(PieceSize %d) = %v, want ErrInvalidManifest", m.PieceSize, err)
	}
	m.PieceSize = chunker.PieceSize
	if sig, err = SignManifest(m, priv); err != nil {
		t.Fatalf("SignManifest: %v", err)
	}
	if err := ValidateManifest(m, sig, pub); err != nil {
		t.Fatalf("ValidateManifest(PieceSize %d) = %v, want nil", m.PieceSize, err)
	}
}
