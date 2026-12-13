/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package onchain

import (
	"context"
	"math/big"
	"time"
)

// EscrowClient drives one deployed storage escrow by its address: the
// awarded replicator posts its bond, any challenger opens and expires
// challenges, and the keeper releases each week's fee. A CID can have one
// escrow per replicator, so every call names the escrow, never the CID.
// Implemented by plutus's blob.StorageEscrowClient; taken by NewPinAcceptor,
// NewKeeper and mercury's storage challenger.
type EscrowClient interface {
	PostBond(ctx context.Context, escrowAddress string) (string, error)
	OpenChallengeAt(ctx context.Context, escrowAddress string) (string, error)
	ExpireChallengeAt(ctx context.Context, escrowAddress string) (string, error)
	ReleaseWeekly(ctx context.Context, escrowAddress string) (string, error)
}

// EscrowFactory is the seller's side of a chain's escrow factory: the
// seller authorises the factory to take its fees, then has it create and
// fund one escrow per awarded replicator. Implemented by plutus's
// blob.StorageEscrowFactoryClient; taken by NewPinner.
type EscrowFactory interface {
	AuthoriseFactory(ctx context.Context, amount *big.Int) (string, error)
	CreateEscrow(ctx context.Context, p CreateEscrowParams) (escrowAddress string, err error)
}

// EscrowVerifier is the replicator's check that an awarded address is an
// escrow its own configured factory created, on the terms it offered,
// before it approves that address to take its bond, and whether the bond is
// already posted. Implemented by
// plutus's blob.StorageEscrowFactoryClient; taken by NewPinAcceptor.
type EscrowVerifier interface {
	VerifyEscrow(ctx context.Context, escrowAddress string, want CreateEscrowParams) error
	// Bonded reports whether the escrow already holds its replicator's bond,
	// so work resumed after a crash never bonds twice.
	Bonded(ctx context.Context, escrowAddress string) (bool, error)
}

// CreateEscrowParams are one escrow's terms. Replicator is the awarded
// replicator's payout address on ChainID (the address that bonds and is
// paid); Salt keeps two escrows for the same pair apart; ContentRoot and
// ContentSize are the stored file's Merkle root (ContentRoot) and length,
// which the escrow commits to and answers its challenges against.
type CreateEscrowParams struct {
	ChainID           string
	Salt              [32]byte
	CID               string
	Replicator        string
	Duration          time.Duration
	ReplicationFactor int
	FeePerReplicator  *big.Int
	BondDeadline      time.Time
	ContentRoot       [32]byte
	ContentSize       uint64
}
