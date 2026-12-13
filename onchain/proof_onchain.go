/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package onchain

import (
	"errors"
	"math/bits"

	"golang.org/x/crypto/sha3"
)

// ContentLeafSize is the byte length of one leaf of a stored file's Merkle
// tree. PlutusStorageEscrow's CONTENT_LEAF_SIZE is the same number: the
// escrow commits a file's ContentRoot, and a replicator answers a storage
// challenge with one leaf and its ContentProof, whose calldata grows with the
// leaf.
const ContentLeafSize = 256

// ErrNoContent: an empty file has no tree, so no escrow can commit to it.
var ErrNoContent = errors.New("onchain: content is empty")

// ErrLeafOutOfRange: a proof was asked for a leaf the file does not have.
var ErrLeafOutOfRange = errors.New("onchain: leaf index out of range")

// ContentLeafCount is the number of leaves a size-byte file has.
func ContentLeafCount(size int) int {
	return (size + ContentLeafSize - 1) / ContentLeafSize
}

// The tree, as the escrow's ContentProof library checks it: a leaf hashes as
// keccak256(0x00 || leaf), an inner node as keccak256(0x01 || left || right),
// and a level with an odd count carries its last node up unchanged. The node
// at level L and position i covers the leaves [i*2^L, min((i+1)*2^L, n)), so
// a range whose right half is empty is its left half carried up.

func keccakLeaf(leaf []byte) [32]byte {
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte{0x00})
	h.Write(leaf)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func keccakNode(left, right [32]byte) [32]byte {
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// leafBytes is leaf i of content.
func leafBytes(content []byte, i int) []byte {
	end := (i + 1) * ContentLeafSize
	if end > len(content) {
		end = len(content)
	}
	return content[i*ContentLeafSize : end]
}

// treeHeight is the level of the root of an n-leaf tree.
func treeHeight(n int) int {
	if n <= 1 {
		return 0
	}
	return bits.Len(uint(n - 1))
}

// rangeHash is the node at level covering leaves [lo, min(lo+2^level, n)).
func rangeHash(content []byte, n, lo, level int) [32]byte {
	if level == 0 {
		return keccakLeaf(leafBytes(content, lo))
	}
	mid := lo + 1<<(level-1)
	if mid >= n {
		return rangeHash(content, n, lo, level-1)
	}
	return keccakNode(rangeHash(content, n, lo, level-1), rangeHash(content, n, mid, level-1))
}

// ContentRoot is the Merkle root of content's leaves.
func ContentRoot(content []byte) ([32]byte, error) {
	if len(content) == 0 {
		return [32]byte{}, ErrNoContent
	}
	n := ContentLeafCount(len(content))
	return rangeHash(content, n, 0, treeHeight(n)), nil
}

// ContentProof is leaf index of content and its path: the siblings from the
// leaf's level up, skipping each level where the node is carried up, the
// order the escrow's verify reads them in.
func ContentProof(content []byte, index int) ([]byte, [][32]byte, error) {
	if len(content) == 0 {
		return nil, nil, ErrNoContent
	}
	n := ContentLeafCount(len(content))
	if index < 0 || index >= n {
		return nil, nil, ErrLeafOutOfRange
	}
	var top [][32]byte // siblings from the root down
	lo := 0
	for level := treeHeight(n); level > 0; level-- {
		mid := lo + 1<<(level-1)
		if mid >= n {
			continue
		}
		if index < mid {
			top = append(top, rangeHash(content, n, mid, level-1))
		} else {
			top = append(top, rangeHash(content, n, lo, level-1))
			lo = mid
		}
	}
	path := make([][32]byte, len(top))
	for i := range top {
		path[i] = top[len(top)-1-i]
	}
	return append([]byte(nil), leafBytes(content, index)...), path, nil
}

// VerifyContentProof reports whether leaf is leaf index of the size-byte file
// whose tree has root, as path shows: the same check the escrow's
// ContentProof.verify makes on chain.
func VerifyContentProof(root [32]byte, size, index int, leaf []byte, path [][32]byte) bool {
	n := ContentLeafCount(size)
	if size <= 0 || index < 0 || index >= n {
		return false
	}
	h := keccakLeaf(leaf)
	p := 0
	for i := index; n > 1; i, n = i>>1, (n+1)>>1 {
		switch {
		case i&1 == 1:
			if p == len(path) {
				return false
			}
			h = keccakNode(path[p], h)
			p++
		case i+1 < n:
			if p == len(path) {
				return false
			}
			h = keccakNode(h, path[p])
			p++
		}
	}
	return p == len(path) && h == root
}
