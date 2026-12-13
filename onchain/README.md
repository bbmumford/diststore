# diststore/onchain

This is the only diststore sub-package that touches on-chain
primitives (proof-of-storage challenges, EVM-bound hashing, paid
pinning + escrow).

The `EscrowClient` interface defined here is implemented in the
`plutus` package — `diststore/onchain` declares only the surface so
the proof + pin runtime stays decoupled from any specific chain
adapter.

## Interfaces

Every chain and network effect reaches this package through an interface the caller supplies at construction:

| Interface | Methods | Supplied by | Taken by |
|---|---|---|---|
| `EscrowClient` | `PostBond`, `OpenChallengeAt`, `ExpireChallengeAt`, `ReleaseWeekly`, each naming the escrow's address | the client of deployed `PlutusStorageEscrow` contracts (plutus's `blob.StorageEscrowClient`; tests pass a fake) | `NewPinAcceptor`, `NewKeeper`, mercury's storage challenger |
| `EscrowFactory` | `AuthoriseFactory`, `CreateEscrow` | the seller's client of a chain's `PlutusStorageEscrowFactory` (plutus's `blob.StorageEscrowFactoryClient`) | `NewPinner` |
| `EscrowVerifier` | `VerifyEscrow` | the replicator's check that an awarded address is an escrow its own factory created on the offered terms (the same plutus client) | `NewPinAcceptor` |
| `PinPublisher` | `Publish(topic, payload)` | the host's mesh; mercury's runtime adapts its swarm node | `NewPinner`, `NewPinAcceptor` |
| `PinOfferSubscriber` | `SubscribeOffers`, `UnsubscribeOffers` | the seller's routing of replicators' signed offers to the request they answer | `NewPinner` |
| `ChallengeTransport` | `Ask(ctx, peerID, payload)` | a per-peer request and reply transport | `NewChallengeIssuer`, `NewChallengeIssuerWithPieceSource` |
| `PieceSource` | `Get`, `Has` | the local content store | `NewChallengeIssuerWithPieceSource`, `NewChallengeResponder` |

## Paid pinning

A pin moves through four signed messages, one topic each (`topics.go`): the seller's `PinRequest` (content size and piece size included), each willing replicator's `PinOffer` (its chain and payout address), the seller's `PinAward` naming the escrow its factory created and funded for each picked replicator, and each awarded replicator's `PinAcceptance` once it has fetched the content and posted its bond. A replicator offers only when every limit of its operator's `PinPolicyConfig` passes; a seller's standing comes from the reputation the replicator's own node holds, never from the request. The seller's `Keeper` releases each escrow's weekly fee once the week has ended.

## Dependency rule

diststore imports nothing of plutus. The interfaces are declared here, the chain-specific code that satisfies them lives in plutus, and the two meet only by injection at construction; the escrow contract and this package meet only through ABI-encoded calldata. plutus imports diststore (`diststore/fetch`), so an import of plutus from any diststore package would close an import cycle.
