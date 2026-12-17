# Changelog

## [0.5.1](https://github.com/bbmumford/diststore/compare/v0.5.0...v0.5.1) (2026-12-17)


### Bug Fixes

* diststore requires golang.org/x/crypto v0.60.0 and golang.org/x/sys v0.50.0, the releases with the fixes for the ssh, ssh/agent, ssh/knownhosts and openpgp packages' known vulnerabilities and windows NewNTUnicodeString's length overflow ([bcf9956](https://github.com/bbmumford/diststore/commit/bcf9956dd78386c7d7f73e9c08a2614b3821e731))

## [0.5.0](https://github.com/bbmumford/diststore/compare/v0.4.0...v0.5.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* a pinned file's escrow commits the file's Merkle root and size, which the seller's award names and the replicator checks its held content against before it bonds; the replicator records each holding for its escrow's term, keeps its blob from eviction while pinned, and answers the escrow's challenges with the challenged leaf and its path (ContentRoot, ContentProof and VerifyContentProof replace ComputeOnChainExpectedHash)

### Features

* a pinned file's escrow commits the file's Merkle root and size, which the seller's award names and the replicator checks its held content against before it bonds; the replicator records each holding for its escrow's term, keeps its blob from eviction while pinned, and answers the escrow's challenges with the challenged leaf and its path (ContentRoot, ContentProof and VerifyContentProof replace ComputeOnChainExpectedHash) ([6575616](https://github.com/bbmumford/diststore/commit/6575616e333e680bf260464579ab6c52ece47f5b))

## [0.4.0](https://github.com/bbmumford/diststore/compare/v0.3.0...v0.4.0) (2026-12-08)


### ⚠ BREAKING CHANGES

* Decode takes the peer identity derivation as a second argument; New refuses a Config without a Signer; diststore.Config's SignAdvertisements and WithSignedAdvertisements are removed.

### Bug Fixes

* an advertisement is always signed, and Decode refuses one whose signing key is not the key its PeerID names ([600a8f7](https://github.com/bbmumford/diststore/commit/600a8f7d8f9e53dbdc3ae10c779610e112ca853d))

## [0.3.0](https://github.com/bbmumford/diststore/compare/v0.2.0...v0.3.0) (2026-12-03)


### ⚠ BREAKING CHANGES

* SplitAdaptive, PiecePolicy, DefaultPiecePolicy, FixedPiecePolicy, SmallBlobUpperBound, MediumBlobUpperBound, LargePieceSize, Config.AdaptiveChunks and WithAdaptiveChunks are removed.

### Code Refactoring

* Split is the one chunker, and a manifest's piece size is capped at Split's ([a79e695](https://github.com/bbmumford/diststore/commit/a79e69514363c65b533a701e7c407553a846f8ba))

## [0.2.0](https://github.com/bbmumford/diststore/compare/v0.1.1...v0.2.0) (2026-11-30)


### ⚠ BREAKING CHANGES

* the metrics package no longer exports EWMA or NewEWMA.

### Code Refactoring

* metrics.EWMA and NewEWMA, which nothing calls, are removed ([900905d](https://github.com/bbmumford/diststore/commit/900905da29c7e051a7c04b5f03071086460f8709))

## [0.1.1](https://github.com/bbmumford/diststore/compare/v0.1.0...v0.1.1) (2026-11-25)


### Bug Fixes

* the seed loop logs a scan that fails, and an atomic write that fails also reports its temp file's close error ([191e472](https://github.com/bbmumford/diststore/commit/191e4724727b5174274fc1532292df5f1066ec34))

## [0.1.0](https://github.com/bbmumford/diststore/compare/v0.0.1...v0.1.0) (2026-11-25)


### Features

* VerifyWrappingFrom checks a wrapping record against the issuers the caller trusts, since VerifyWrapping proves only that a record is self-consistent ([9a81ec5](https://github.com/bbmumford/diststore/commit/9a81ec5dd05b1e43cccaeb789f72a7436fec3556))
