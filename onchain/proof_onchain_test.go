/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package onchain

import (
	"encoding/hex"
	"errors"
	"testing"
)

// pattern is n bytes of a fixed pattern; PlutusStorageEscrowChallenge.t.sol
// builds the same bytes for its cross-check vector.
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

// levelRoot builds the tree level by level, carrying an odd level's last node
// up: the reference the recursive ContentRoot must match.
func levelRoot(content []byte) [32]byte {
	n := ContentLeafCount(len(content))
	level := make([][32]byte, n)
	for i := range level {
		level[i] = keccakLeaf(leafBytes(content, i))
	}
	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				next = append(next, keccakNode(level[i], level[i+1]))
			} else {
				next = append(next, level[i])
			}
		}
		level = next
	}
	return level[0]
}

func TestContentRootMatchesTheLevelByLevelTree(t *testing.T) {
	for leaves := 1; leaves <= 40; leaves++ {
		for _, tail := range []int{0, 1, ContentLeafSize - 1} {
			size := leaves * ContentLeafSize
			if tail > 0 {
				size = (leaves-1)*ContentLeafSize + tail
			}
			c := pattern(size)
			got, err := ContentRoot(c)
			if err != nil {
				t.Fatal(err)
			}
			if want := levelRoot(c); got != want {
				t.Fatalf("%d bytes: root %x, level-by-level %x", size, got, want)
			}
		}
	}
}

// TestContentRootFixedVector pins the tree's hashing (leaf and node domain
// bytes, the carried-up last node) to a root the Solidity test checks a proof
// against.
func TestContentRootFixedVector(t *testing.T) {
	c := pattern(4*ContentLeafSize + 100)
	root, err := ContentRoot(c)
	if err != nil {
		t.Fatal(err)
	}
	const want = "1e174c8a3c89477891dd2256111486c9f950ea622d8d718ea6c11ccb6a39c46f"
	if got := hex.EncodeToString(root[:]); got != want {
		t.Fatalf("root %s, want %s", got, want)
	}
}

func TestEveryLeafsProofVerifies(t *testing.T) {
	for _, size := range []int{1, ContentLeafSize, ContentLeafSize + 1, 5*ContentLeafSize + 3, 33 * ContentLeafSize} {
		c := pattern(size)
		root, _ := ContentRoot(c)
		for i := 0; i < ContentLeafCount(size); i++ {
			leaf, path, err := ContentProof(c, i)
			if err != nil {
				t.Fatal(err)
			}
			if !VerifyContentProof(root, size, i, leaf, path) {
				t.Fatalf("size %d leaf %d: its own proof does not verify", size, i)
			}
		}
	}
}

func TestAWrongLeafIndexOrPathIsRefused(t *testing.T) {
	size := 5*ContentLeafSize + 3
	c := pattern(size)
	root, _ := ContentRoot(c)
	leaf, path, _ := ContentProof(c, 2)
	bad := append([]byte(nil), leaf...)
	bad[7] ^= 1
	if VerifyContentProof(root, size, 2, bad, path) {
		t.Fatal("a changed leaf verified")
	}
	if VerifyContentProof(root, size, 3, leaf, path) {
		t.Fatal("leaf 2 verified as leaf 3")
	}
	wrong := append([][32]byte(nil), path...)
	wrong[1][0] ^= 1
	if VerifyContentProof(root, size, 2, leaf, wrong) {
		t.Fatal("a changed path verified")
	}
	if VerifyContentProof(root, size, 2, leaf, path[:len(path)-1]) {
		t.Fatal("a short path verified")
	}
	if VerifyContentProof(root, size, 2, leaf, append(path, path[0])) {
		t.Fatal("a path with an extra sibling verified")
	}
	last, lpath, _ := ContentProof(c, 5)
	if len(last) != 3 {
		t.Fatalf("last leaf has %d bytes, want 3", len(last))
	}
	// A size with another leaf count moves where the last leaf is carried
	// up; within one leaf count the root already binds the size through the
	// last leaf's bytes.
	if VerifyContentProof(root, size+ContentLeafSize, 5, last, lpath) {
		t.Fatal("the last leaf's proof verified for a size with another leaf count")
	}
	if VerifyContentProof(root, size, 5, append(last, 0), lpath) {
		t.Fatal("a padded last leaf verified")
	}
}

func TestEmptyContentAndOutOfRangeLeavesAreRefused(t *testing.T) {
	if _, err := ContentRoot(nil); !errors.Is(err, ErrNoContent) {
		t.Fatalf("empty root: %v", err)
	}
	if _, _, err := ContentProof(pattern(10), 1); !errors.Is(err, ErrLeafOutOfRange) {
		t.Fatalf("leaf 1 of a one-leaf file: %v", err)
	}
	if VerifyContentProof([32]byte{}, 0, 0, nil, nil) {
		t.Fatal("an empty file verified")
	}
}
