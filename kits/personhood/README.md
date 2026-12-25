<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Personhood kit: showing that a human is behind an agent

This kit is for registrars. The root issues no passports and sees none of this (D-066).

Some registries can already tell you whether a unique, verified human is behind a wallet. This kit turns their answer into the
`principal_proof` that an AINRA registrar puts into a passport. A passport gives you some things those registries don't:

- the passport **expires**;
- it **can be revoked** with one bit;
- it names its **operator and capabilities**;
- it **verifies offline**.

The first configured registry is the AgentBook contract on World Chain. A wallet
that is registered there stays registered, because the contract has no way to revoke or remove it and no expiry. A registrar can
add another registry in the configuration (a chain, a contract and a `lookup(address) → uint256` view).

## The chain of evidence

```
human ──(zero-knowledge proof, on chain)──▶ agent wallet ──(EIP-191 signature)──▶ AINRA holder key
```

1. **The registry says** the wallet is backed by a unique human. The lookup is pinned to a block number.
2. **The wallet signs** a readable binding naming this registrar, this agent key (holder thumbprint), the chain, a
   time and a nonce.
3. **The kit checks it:** it recovers the signer and checks every field. Only then does it return a principal proof:
   SHA-256 over the evidence. The proof is opaque and carries no identifier. The evidence stays with the registrar.

Every refusal is named: `binding_malformed`, `binding_invalid` (the signer is not the wallet), `binding_mismatch`
(another registrar, key or chain), `binding_stale` (older than 10 minutes), `not_human_backed` and `lookup_failed`.

A failed lookup is **never** read as "not registered".

## Use

```bash
cd kits/personhood && npm install
node personhood.mjs check 0x801440b7a943540872c42aA8EE2FDc505a2B12C3      # live: human-backed?
node personhood.mjs prove --message-file binding.txt --signature 0x… \
  --registrar registrar-07 --holder <sha256(ed25519 ‖ ml-dsa-65 public keys)>
```

On success, the registrar issues with `auth_class: "A1"` and `principal_proof: <the digest>`, and files the
evidence in its own store.

## As the reference registrar's checker

The reference registrar issues A1 only on evidence a principal checker accepts (PLAN-M51 step 3, D-089). This kit is
one:

```bash
AINRA_PRINCIPAL_CHECKER="node kits/personhood/personhood.mjs check-stdin" registrar-box 127.0.0.1:4971 registrar-07 data/
```

An A1 request then carries the agent's own key with its proof of possession (`holder_key`, `holder_pop`) and
`principal_evidence: {message, signature}`, which is the binding the wallet signed. The registrar sends `{registrar, holder,
evidence}` to `check-stdin` and issues only on `{"ok":true,"principal_proof":…}`, writing the kit's digest into the
passport. Without a checker configured, A1 is refused by name, never issued under another class.

## Proof

- `make personhood-test`: offline, 14 tests. The Ethereum primitives are checked against vectors from other
  implementations (the EIP-55 spec examples, ERC-20 selectors, web3.js's documented signing example). Every refusal
  is forced with a stub RPC.
- `make personhood-live` needs the network. It takes a real registration from a public explorer and requires our own
  block-pinned `eth_call` to return the same human id. It then checks that a fresh wallet comes back not
  human-backed and that an unreachable RPC is `lookup_failed`.

**Not proven live:** the positive binding. That needs the key of a wallet a verified human registered, and we hold
none.
