---
title: Canonical Verifiers and Paymaster for Frame Transactions
description: Standard ECDSA/P256 verifiers and ECDSA paymaster for EIP-8141 frame transactions, deployed at canonical addresses with native execution support
author: Derek Chiang (@derekchiang), Vitalik Buterin (@vbuterin), lightclient (@lightclient), Felix Lange (@fjl)
discussions-to: <URL>
status: Draft
type: Standards Track
category: ERC
created: 2026-04-19
requires: 1967, 2929, 7702, 7819, 7951, 7997, 8141
---

## Abstract

This ERC defines a set of **canonical delegation targets** for [EIP-8141](./eip-8141.md) frame transactions:

- Two **canonical verifiers** (ECDSA and P256) that validate a signature scheme over the transaction's canonical signature hash using a public key stored in the delegating account's own storage, and then call `APPROVE` with the frame's allowed scope. Each verifier is also an [ERC-1967](./eip-1967.md) proxy: any call whose selector is not a canonical selector falls through to an implementation in the account's ERC-1967 implementation slot, so accounts may compose other account logic alongside the verifier.
- A **canonical paymaster** that validates an ECDSA signature over the same canonical signature hash using an authorized owner stored in the delegating account's own storage, and then calls `APPROVE(0x1, 0, 0)` to approve payment. The paymaster additionally exposes a timelocked-withdrawal flow controlled by the owner.

This ERC also defines a canonical **account factory** that creates new [EIP-7819](./eip-7819.md) delegation accounts pointing at any canonical target and atomically installs their initial state.

All contracts defined here are deployed at well-known addresses via the [EIP-7997](./eip-7997.md) deterministic factory and are therefore available at the same address on all EVM chains.

All three canonical delegation targets are invoked from `VERIFY`-mode frames: the verifiers approve with the frame's `allowed_scope`, and the paymaster approves with `APPROVE_PAYMENT` (`0x1`). Because these verification paths are fully deterministic, nodes MAY replace EVM execution of a qualifying `VERIFY` frame with equivalent native code. This ERC specifies the **native behavior** of each verification path as Python pseudocode, and an **itemized gas schedule** that a chain MAY charge against the frame's `gas_limit` in lieu of full EVM cost — enabling chains (L2s in particular, and potentially L1 in the future) to effectively enshrine these contracts at reduced cost.

As Ethereum adds new signature precompiles — in particular post-quantum schemes such as ML-DSA, SLH-DSA, or Falcon — this specification is expected to be extended with additional canonical verifiers following the same pattern.

## Motivation

EIP-8141 permits arbitrary account logic to validate transactions, which enables important AA use cases such as paying gas with ERC20 tokens, originating transactions from privacy protocols, validating signatures with quantum-resistant schemes, and more. Likewise, arbitrary paymaster logic enables rich fee-delegation schemes.

However, arbitrary validation has some downsides:

- Users who want simply to use a known signature algorithm such as ECRECOVER or P256VERIFY to validate their transactions, or who want to run a simple signature-based paymaster, must develop and audit their own account and paymaster contracts — or use and trust contracts developed by third parties.

- Nodes that validate transactions, such as L1 mempool nodes and L2 sequencers, must expend more resources when validating frame transactions, since transaction validity can only be determined by executing EVM code (as opposed to simple signature/nonce/balance checks).

To address these issues, this ERC defines a set of "canonical" verifiers and a canonical paymaster that wrap known signature algorithms. Users who want standard ECDSA/P256 semantics can use these contracts, which are intentionally minimalistic and audited. Nodes that recognize these contracts can "short-circuit" validation with native code, reducing the cost of validation. Furthermore, chains that natively execute these contracts MAY charge the frame's `gas_limit` according to the itemized schedule defined in this ERC — allowing effectively enshrined, cheaper execution of these standard flows.

As a side benefit, accounts using the canonical verifiers can rotate keys by swapping their delegated verifier and public key through the canonical factory.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

Throughout this document, `XXXX` is a placeholder for this ERC's final assigned number. The literal values of all names that contain `XXXX` are fixed once that number is assigned.

### Constants

| Name                            | Value                                                                 |
|---------------------------------|-----------------------------------------------------------------------|
| `ERC_XXXX_KEY_SLOT`             | `keccak256("erc-XXXX.canonical-verifier.key")`                        |
| `ERC_XXXX_OWNER_SLOT`           | `keccak256("erc-XXXX.canonical-paymaster.owner")`                     |
| `ERC_XXXX_WITHDRAWAL_SLOT`      | `keccak256("erc-XXXX.canonical-paymaster.withdrawal")`                |
| `ERC_1967_IMPL_SLOT`            | `keccak256("eip1967.proxy.implementation") - 1`                       |
| `VERIFY_SELECTOR`               | `bytes4(keccak256("verifyXXXX()"))`                                   |
| `INITIALIZE_SELECTOR`           | `bytes4(keccak256("initializeXXXX(bytes)"))`                          |
| `CLEAR_SELECTOR`                | `bytes4(keccak256("clearXXXX()"))`                                    |
| `REQUEST_WITHDRAWAL_SELECTOR`   | `bytes4(keccak256("requestWithdrawal(address,uint256)"))`             |
| `EXECUTE_WITHDRAWAL_SELECTOR`   | `bytes4(keccak256("executeWithdrawal()"))`                            |
| `WITHDRAWAL_DELAY`              | `43200` (12 hours, in seconds)                                        |
| `ECDSA_VERIFIER_ADDRESS`        | TBD (placeholder; assigned by EIP-7997 deployment)                    |
| `P256_VERIFIER_ADDRESS`         | TBD (placeholder; assigned by EIP-7997 deployment)                    |
| `PAYMASTER_ADDRESS`             | TBD (placeholder; assigned by EIP-7997 deployment)                    |
| `ACCOUNT_FACTORY_ADDRESS`       | TBD (placeholder; assigned by EIP-7997 deployment)                    |
| `SECP256K1N_DIV_2`              | `0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0`   |

### Verifier Behavior

Every canonical verifier MUST implement the following top-level dispatch:

```python
def main(calldata):
    if len(calldata) >= 4 and calldata[:4] == VERIFY_SELECTOR:
        do_verify(calldata[4:])
    elif len(calldata) >= 4 and calldata[:4] == INITIALIZE_SELECTOR:
        do_initialize(calldata[4:])
    elif len(calldata) >= 4 and calldata[:4] == CLEAR_SELECTOR:
        do_clear()
    else:
        do_proxy(calldata)
```

#### `verifyXXXX()` — verification path

The verify path is intended to be invoked from an EIP-8141 `VERIFY` frame, where `msg.sender == ENTRY_POINT` (`0xaa`) and `CALLVALUE == 0`. The verifier does not enforce this; the protocol-defined rules around `APPROVE` (in particular that `ADDRESS == resolved_target`) provide the necessary guards.

Behavior:

1. Let `sig_hash = TXPARAM(0x08)` — the canonical signature hash.
2. Let `frame_index = TXPARAM(0x0A)` — the currently executing frame index.
3. Let `allowed_scope = FRAMEPARAM(0x06, frame_index)` — the allowed approval scope of the current frame.
4. Execute the scheme-specific verification. Any failure path MUST revert.
5. Call `APPROVE(allowed_scope, 0, 0)` (scope, memory offset, memory length). This successfully terminates the frame and updates the transaction-scoped approval state as defined in EIP-8141.

The scheme-specific verification of each canonical verifier is specified as Python pseudocode in [Native Behavior](#native-behavior) below.

#### `initializeXXXX(bytes)` — public-key installation

The initialization path is intended to be called exactly once at account deployment time, atomically with the `SETDELEGATE` that creates the account. The canonical account factory (defined below) is the standard caller, but any other contract that wraps account creation in the same transaction MAY call this selector directly.

Behavior:

1. Let `publicKey` be the ABI-decoded `bytes` argument at `calldata[4:]`.
2. Let `raw = SLOAD(ERC_XXXX_KEY_SLOT)`. If `raw != 0`, revert. This prevents re-initialization of an already-keyed account.
3. Validate the scheme-specific `publicKey` (e.g. for ECDSA that `len(publicKey) == 20`).
4. Write the key material into storage slots starting from `ERC_XXXX_KEY_SLOT`.
    - Note that signature schemes with large public keys may elect to write key commitments to storage, as opposed to storing the keys themselves. The ERC is agnostic to what is actually stored in the storage slots.

#### `clearXXXX()` — public-key clearing

The clear path is intended to be called by the canonical account factory when an account is being rotated to a new verifier, a new public key, or both. Its purpose is to zero out *every* storage slot that this verifier manages, so that after clearing the account's storage contains no residual key material for this scheme. Because rotation may cross verifier schemes, each verifier is responsible for clearing its own slots; the factory does not know the slot layout of any specific verifier.

Behavior:

1. Require `CALLER == ACCOUNT_FACTORY_ADDRESS`; otherwise revert. The factory's own logic (defined below) authenticates the request as coming from the account itself before making this call.
2. Zero every slot this verifier manages.

#### Proxy fallback

If `msg.sig` is none of `VERIFY_SELECTOR`, `INITIALIZE_SELECTOR`, or `CLEAR_SELECTOR`, or `len(calldata) < 4`:

1. Let `impl = address(uint160(SLOAD(ERC_1967_IMPL_SLOT)))`. If `impl == address(0)`, revert with empty return data.
2. `DELEGATECALL` to `impl`, forwarding all calldata, gas, and value semantics as defined for a standard minimal ERC-1967 proxy.
3. Bubble up the child frame's return data: on success, return it; on revert, revert with the same data.

### Paymaster Behavior

The canonical paymaster implements the following top-level dispatch:

```python
def main(calldata):
    if len(calldata) >= 4 and calldata[:4] == INITIALIZE_SELECTOR:
        do_initialize(calldata[4:])
    elif len(calldata) >= 4 and calldata[:4] == REQUEST_WITHDRAWAL_SELECTOR:
        do_request_withdrawal(calldata[4:])
    elif len(calldata) >= 4 and calldata[:4] == EXECUTE_WITHDRAWAL_SELECTOR:
        do_execute_withdrawal()
    elif len(calldata) == 0:
        pass  # bare ETH receive
    elif len(calldata) == 65:
        do_pay(calldata)
    else:
        revert
```

Unlike verifiers, the paymaster has no ERC-1967 proxy fallback: any call whose calldata is not one of the recognized shapes above reverts. The paymaster also does not implement `clearXXXX()` and therefore does not participate in the factory's `rotate` flow.

#### Payment-verification fallback — `do_pay` path

The payment-verification fallback is intended to be invoked from an EIP-8141 `VERIFY`-mode frame whose target is (or delegates to) the canonical paymaster, and whose `allowed_scope` permits `APPROVE_PAYMENT`. The frame's calldata is the bare signature `r (32) || s (32) || v (1)` (no function selector), saving 4 bytes of calldata per transaction relative to a selector-prefixed call.

Behavior:

1. Require `len(calldata) == 65`.
2. Parse `r, s, v` from calldata. Require `s <= SECP256K1N / 2` and `v ∈ {27, 28}`.
3. Let `sig_hash = TXPARAM(0x08)`. Let `recovered = ECRECOVER(sig_hash, v, r, s)`; require `recovered != 0`.
4. Let `raw = SLOAD(ERC_XXXX_OWNER_SLOT)`. Require that the high 96 bits of `raw` are zero. Let `owner = raw & ((1 << 160) - 1)`. Require `recovered == owner`.
5. Call `APPROVE(APPROVE_PAYMENT, 0, 0)` (where `APPROVE_PAYMENT == 0x1`). This successfully terminates the frame with a payment approval, as defined in EIP-8141.

The executable pseudocode is given in [Native Behavior](#native-behavior) below.

#### `initializeXXXX(bytes)` — owner installation

Identical in shape to the verifier's `initializeXXXX(bytes)`, but writes to `ERC_XXXX_OWNER_SLOT` instead of `ERC_XXXX_KEY_SLOT`. The `publicKey` argument MUST be a 20-byte address, interpreted as the authorized owner. Reverts if the slot is already non-zero.

#### `requestWithdrawal(address,uint256)` — queue a withdrawal

1. Load `owner` from `ERC_XXXX_OWNER_SLOT` as above. Require `CALLER == owner`; otherwise revert.
2. Require `to != 0`.
3. Let `readyAt = TIMESTAMP + WITHDRAWAL_DELAY`.
4. Write the tuple `(to, amount, readyAt)` to the three consecutive slots starting at `ERC_XXXX_WITHDRAWAL_SLOT`.
5. Emit `WithdrawalRequested(to, amount, readyAt)`.

Any prior pending withdrawal is overwritten.

#### `executeWithdrawal()` — finalize a queued withdrawal

1. Load `owner` as above. Require `CALLER == owner`.
2. Load `(to, amount, readyAt)` from the three slots starting at `ERC_XXXX_WITHDRAWAL_SLOT`. Require `readyAt != 0` and `TIMESTAMP >= readyAt`.
3. Zero the three withdrawal slots.
4. Perform `to.CALL{value: amount}("")`. If the call fails, revert.
5. Emit `WithdrawalExecuted(to, amount)`.

#### Bare ETH receive

A call with empty calldata succeeds silently, crediting the account's balance with the call's `CALLVALUE`.

### Account Factory

The canonical account factory at `ACCOUNT_FACTORY_ADDRESS` creates new accounts delegated to a canonical target (a verifier or the paymaster), installs their initial state atomically, and performs authenticated rotations of their target and/or state for targets that support `clearXXXX()`. It exposes the following two entry points:

```solidity
function deploy(bytes32 salt, address target, bytes calldata initData)
    external
    returns (address location);

function rotate(bytes32 salt, address newTarget, bytes calldata newInitData)
    external;
```

#### `deploy`

1. Execute `SETDELEGATE(salt, target)` (EIP-7819). This produces a new delegation account at

    ```
    location = keccak256(0xef0100 || ACCOUNT_FACTORY_ADDRESS || salt)[12:]
    ```

    whose code is the 23-byte EIP-7702 delegation indicator `0xef0100 || target`.
2. Invoke `location.call(abi.encodeWithSelector(INITIALIZE_SELECTOR, initData))`. The call is routed through the fresh delegation indicator into the target's `initializeXXXX(bytes)` implementation, which runs in `location`'s storage context and writes the initial state.
3. If the call fails, the factory reverts, bubbling up the child's return data. This guarantees that either the account is both delegated *and* initialized, or neither step persists.
4. Return `location`.

Because `ACCOUNT_FACTORY_ADDRESS` is itself fixed across chains (deployed via EIP-7997), the derived `location` is identical for the same `(salt, target, initData)` tuple on every EVM chain where this ERC is active.

`target` MAY be any canonical verifier or the canonical paymaster defined by this ERC, or a compatible future extension.

#### `rotate`

1. Derive `location = keccak256(0xef0100 || ACCOUNT_FACTORY_ADDRESS || salt)[12:]`.
2. Require `CALLER == location`; otherwise revert. This constrains rotation to calls originating from the account itself.
3. Invoke `location.call(abi.encodeWithSelector(CLEAR_SELECTOR))`. The call routes through the account's *current* delegation indicator into the *outgoing* target's `clearXXXX()`, which runs in `location`'s storage context and zeroes every slot that target manages. If the outgoing target does not implement `clearXXXX()` (e.g., the canonical paymaster), this call reverts and `rotate` fails.
4. Execute `SETDELEGATE(salt, newTarget)`. Because the factory and salt are unchanged, this overwrites the existing delegation at `location` with `0xef0100 || newTarget`, without changing the address.
5. Invoke `location.call(abi.encodeWithSelector(INITIALIZE_SELECTOR, newInitData))`. The call now routes through the *new* delegation indicator into `newTarget.initializeXXXX(bytes)`, which runs in `location`'s storage context and writes the initial state.

`newTarget` MAY be the same target as before (to rotate state only) or a different canonical target. `rotate` is intended primarily for verifier-to-verifier rotations, where both sides support `clearXXXX()`; it also works for verifier-to-paymaster transitions. The canonical paymaster cannot be the *outgoing* target of a rotation.

Because the factory authenticates the caller against `location`, no other party can rotate a canonical-factory-deployed account, and the rotation logic does not need to live in the target itself. Because the outgoing target clears its own slots, rotation remains safe across arbitrary cross-scheme transitions — the factory does not need to know the slot layout of either target.

### Deployment via EIP-7997

Each contract defined by this ERC — the two verifiers, the paymaster, and the account factory — is deployed by calling the EIP-7997 deterministic factory at `0x12` with calldata `salt || initcode`. Per EIP-1014, the resulting address is:

```
address = keccak256(0xff || 0x12 || salt || keccak256(initcode))[12:]
```

The canonical salt, initcode, and resulting address for each contract defined in this specification are:

| Contract        | Salt              | Initcode          | Address                     |
|-----------------|-------------------|-------------------|-----------------------------|
| ECDSA verifier  | TBD (placeholder) | TBD (placeholder) | `ECDSA_VERIFIER_ADDRESS`    |
| P256 verifier   | TBD (placeholder) | TBD (placeholder) | `P256_VERIFIER_ADDRESS`     |
| Paymaster       | TBD (placeholder) | TBD (placeholder) | `PAYMASTER_ADDRESS`         |
| Account factory | TBD (placeholder) | TBD (placeholder) | `ACCOUNT_FACTORY_ADDRESS`   |

Once deployed, each contract's runtime code is immutable and its address is fixed across all EVM chains where EIP-7997 is active.

### Native Execution

Canonical verifiers and the canonical paymaster have fully deterministic verification paths. Nodes processing an EIP-8141 frame transaction MAY replace EVM execution of a qualifying frame with equivalent native code, and MAY charge the frame's `gas_limit` the itemized schedule defined below in lieu of full EVM cost — enabling chains to effectively enshrine these contracts at reduced cost.

This section defines:

- Which frames qualify for native execution.
- The **native behavior** that a native implementation MUST reproduce.
- The **gas schedule** a chain MAY charge instead of full EVM cost.

Only the verification entry point of each canonical contract is specified natively. All other selectors (initialize, clear, withdrawal, proxy fallback) are always executed in the EVM and are not eligible for the native shortcut or the reduced gas schedule.

#### Qualifying frames

A frame qualifies for native execution if `frame.mode == VERIFY`, the code at `resolved_target` is a valid EIP-7702/EIP-7819 delegation indicator `0xef0100 || target_address`, and one of the following combinations matches:

| `target_address`         | Calldata requirement                                                            | Approval on success               |
|--------------------------|---------------------------------------------------------------------------------|-----------------------------------|
| `ECDSA_VERIFIER_ADDRESS` | Exactly 69 bytes: `VERIFY_SELECTOR` followed by a 65-byte ECDSA sig (`r, s, v`) | `APPROVE(allowed_scope, 0, 0)`    |
| `P256_VERIFIER_ADDRESS`  | Exactly 68 bytes: `VERIFY_SELECTOR` followed by a 64-byte P256 sig (`r, s`)     | `APPROVE(allowed_scope, 0, 0)`    |
| `PAYMASTER_ADDRESS`      | Exactly 65 bytes: bare ECDSA sig (`r, s, v`), no selector                       | `APPROVE(APPROVE_PAYMENT, 0, 0)`  |

For the paymaster row, additionally the first 4 bytes of `frame.data` MUST NOT equal any of `INITIALIZE_SELECTOR`, `REQUEST_WITHDRAWAL_SELECTOR`, or `EXECUTE_WITHDRAWAL_SELECTOR` (the probability of a random signature colliding with any of these four-byte selectors is negligible, but this check preserves observational equivalence with EVM dispatch).

If no combination matches, the node MUST fall back to full EVM execution.

Note: EIP-8141's current text recognizes a canonical paymaster instance by *runtime-code match* on the `pay` frame target (EIP-8141 §Canonical paymaster). The delegation-indicator rule above relies on EIP-8141 being updated to additionally recognize a paymaster instance when the target's runtime code is a valid delegation indicator pointing at `PAYMASTER_ADDRESS`. Until that update lands, this ERC's native-execution rule for the paymaster is contingent on the EIP-8141 change.

#### Native behavior

When a frame qualifies, native execution MUST produce a state transition observationally indistinguishable from full EVM execution of the corresponding canonical contract. The native behavior of each verification path is given below in Python pseudocode.

Shared primitives:

- `account = resolved_target` — the account whose code and storage this verifier/paymaster is running against. All `SLOAD`s below target this account's storage and MUST update the shared frame access journal as defined in EIP-8141.
- `TXPARAM(key) -> bytes32` — as defined in EIP-8141.
- `FRAMEPARAM(key, frame_index) -> bytes32` — as defined in EIP-8141.
- `APPROVE(scope, offset, length)` — terminates the frame applying the approval, as defined in EIP-8141.
- `SLOAD(slot) -> bytes32` — reads `slot` from `account`'s storage.
- `ECRECOVER(sig_hash, v, r, s) -> address` — ECDSA recover; returns `0x00…00` on failure.
- `P256VERIFY(input) -> bytes` — [EIP-7951](./eip-7951.md) P256 precompile; returns 32 bytes of `0x00…01` on success, empty on failure.
- `revert()` — aborts the frame with empty return data.

##### ECDSA verifier — `verifyXXXX()`

```python
def ecdsa_verify(calldata):
    if len(calldata) != 4 + 65:
        revert()
    r = calldata[4:36]
    s = calldata[36:68]
    v = calldata[68]

    if int.from_bytes(s, "big") > SECP256K1N_DIV_2:
        revert()

    sig_hash = TXPARAM(0x08)
    recovered = ECRECOVER(sig_hash, v, r, s)
    if recovered == ZERO_ADDRESS:
        revert()

    raw = SLOAD(ERC_XXXX_KEY_SLOT)
    if raw == 0:
        # Zero slot: authorized signer is the delegating account itself
        # (canonical 7702-style self-signing).
        expected = account
    else:
        if (raw >> 160) != 0:
            revert()
        expected = raw & ((1 << 160) - 1)

    if expected != recovered:
        revert()

    frame_index = TXPARAM(0x0A)
    allowed_scope = FRAMEPARAM(0x06, frame_index)
    APPROVE(allowed_scope, 0, 0)
```

##### P256 verifier — `verifyXXXX()`

```python
def p256_verify(calldata):
    if len(calldata) != 4 + 64:
        revert()
    r = calldata[4:36]
    s = calldata[36:68]

    sig_hash = TXPARAM(0x08)
    qx = SLOAD(ERC_XXXX_KEY_SLOT)
    qy = SLOAD(ERC_XXXX_KEY_SLOT + 1)

    output = P256VERIFY(sig_hash + r + s + qx + qy)
    ok_word = (0).to_bytes(31, "big") + b"\x01"
    if output != ok_word:
        revert()

    frame_index = TXPARAM(0x0A)
    allowed_scope = FRAMEPARAM(0x06, frame_index)
    APPROVE(allowed_scope, 0, 0)
```

##### Paymaster — payment-verification fallback

```python
def paymaster_pay(calldata):
    if len(calldata) != 65:
        revert()
    r = calldata[0:32]
    s = calldata[32:64]
    v = calldata[64]

    if int.from_bytes(s, "big") > SECP256K1N_DIV_2:
        revert()
    if v not in (27, 28):
        revert()

    sig_hash = TXPARAM(0x08)
    recovered = ECRECOVER(sig_hash, v, r, s)
    if recovered == ZERO_ADDRESS:
        revert()

    raw = SLOAD(ERC_XXXX_OWNER_SLOT)
    if (raw >> 160) != 0:
        revert()
    owner = raw & ((1 << 160) - 1)
    if recovered != owner:
        revert()

    APPROVE(APPROVE_PAYMENT, 0, 0)  # APPROVE_PAYMENT == 0x1
```

#### Gas accounting

A chain electing native execution of a qualifying frame MAY charge the frame's `gas_limit` the itemized cost `G_native` below, rather than the cost of full EVM execution:

```
G_native = G_base + G_precompile + Σ G_SLOAD + Σ G_TXPARAM + Σ G_FRAMEPARAM + G_APPROVE
```

The operations summed for each canonical contract are:

| Target          | `G_base` | Precompile     | `# SLOAD` | `# TXPARAM` | `# FRAMEPARAM` | `# APPROVE` |
|-----------------|----------|----------------|-----------|-------------|----------------|-------------|
| ECDSA verifier  | `100`    | `G_ECRECOVER`  | `1`       | `2`         | `1`            | `1`         |
| P256 verifier   | `100`    | `G_P256VERIFY` | `2`       | `2`         | `1`            | `1`         |
| Paymaster       | `100`    | `G_ECRECOVER`  | `1`       | `1`         | `0`            | `1`         |

Where:

- `G_base = 100`: a flat cost covering native dispatch, calldata validation, and comparisons. (Specified by this ERC.)
- `G_ECRECOVER = 3000`: the EVM `ecrecover` precompile cost. (EVM constant since Frontier.)
- `G_P256VERIFY = 6900`: the P256VERIFY precompile cost defined by [EIP-7951](./eip-7951.md).
- `G_TXPARAM = 2`: the cost of the `TXPARAM` opcode defined by EIP-8141.
- `G_FRAMEPARAM = 2`: the cost of the `FRAMEPARAM` opcode defined by EIP-8141.
- `G_APPROVE = 0`: EIP-8141 specifies `APPROVE` as "like `RETURN`" (which has zero base cost); with `offset = 0` and `length = 0` no memory expansion is incurred either.
- `G_SLOAD`: `100` if the slot is warm in the frame's shared access journal, `2100` if cold (per [EIP-2929](./eip-2929.md)). Each SLOAD charged here MUST also update that journal exactly as an EVM `SLOAD` would.

Substituting all constants except `G_SLOAD`, the per-contract totals are:

| Target          | `G_native` (symbolic) | All slots warm | All slots cold (first access) |
|-----------------|-----------------------|----------------|-------------------------------|
| ECDSA verifier  | `3106 + G_SLOAD`      | `3206`         | `5206`                        |
| P256 verifier   | `7006 + 2·G_SLOAD`    | `7206`         | `11206`                       |
| Paymaster       | `3102 + G_SLOAD`      | `3202`         | `5202`                        |

These are the concrete gas amounts a chain MAY charge against the frame's `gas_limit` in place of full EVM execution cost.

Unlike EVM execution, the native path does not charge the per-call overhead that a full EVM run would incur around each precompile staticcall — the precompile's fixed intrinsic cost is the only precompile-related fee. Memory expansion, PUSH/DUP/MSTORE, dispatch jump tables, and similar interpreter-level costs are absorbed into `G_base`.

Chains that do not natively execute the frame MUST charge the full EVM cost as defined by EIP-8141's gas schedule. Different chains MAY independently decide whether to enable the native shortcut and reduced gas schedule.

### Extensibility

This ERC defines two canonical verifiers and one canonical paymaster. As Ethereum introduces new signature precompiles — in particular post-quantum schemes such as ML-DSA, SLH-DSA, or Falcon — additional canonical verifiers SHOULD be standardized following the same pattern:

- A single `verifyXXXX()` entry point that reads the signature from `msg.data[4:]`.
- An `initializeXXXX(bytes)` entry point that writes the public key (or key commitment) to `ERC_XXXX_KEY_SLOT` (and any additional scheme-specific slots), reverting if the slot is already non-zero.
- A `clearXXXX()` entry point that zeroes every slot the verifier manages, gated to `CALLER == ACCOUNT_FACTORY_ADDRESS`.
- An ERC-1967 proxy fallback for all other selectors.
- A Native Behavior pseudocode specification and a Gas Accounting row in the relevant tables.
- Deterministic deployment via EIP-7997, producing an address consistent across all chains.

Additional paymasters using different signature schemes MAY likewise be added, following the shape of the canonical paymaster defined here.

New verifiers and paymasters that follow this pattern are compatible with the existing canonical account factory, which accepts any target address as its `target` parameter.

Additional canonical delegation targets MAY be added by amendment to this ERC or by follow-up ERCs that incorporate this specification by reference. New targets do not affect existing ones; each is independently deployed at a fixed address, with no shared registry or versioning surface.

## Reference Implementation

The Solidity source for each contract defined by this ERC is provided in the assets directory:

- [`CanonicalECDSAVerifier.sol`](../assets/erc-XXXX/CanonicalECDSAVerifier.sol)
- [`CanonicalP256Verifier.sol`](../assets/erc-XXXX/CanonicalP256Verifier.sol)
- [`CanonicalPaymaster.sol`](../assets/erc-XXXX/CanonicalPaymaster.sol)
- [`CanonicalDelegationAccountFactory.sol`](../assets/erc-XXXX/CanonicalDelegationAccountFactory.sol)

Each contract is compiled and deployed via the EIP-7997 factory; the resulting creation bytecode determines the initcode hash, and therefore the canonical address that appears in the Constants and Deployment tables.

The `verbatim_*i_*o` intrinsics used in the source emit opcodes that ordinary Solidity does not know about at the time of writing this ERC — `APPROVE = 0xaa`, `TXPARAM = 0xb0`, and `FRAMEPARAM = 0xb3` from EIP-8141, and `SETDELEGATE = 0xf6` from EIP-7819 — and are not modified by the Solidity optimizer. `XXXX` in the function names and storage-slot seeds is the eventual ERC number and MUST be replaced before deployment.

To produce the canonical addresses listed above, each contract MUST be compiled with a pinned Solidity version and compiler settings (pragma, optimizer, evm-version) and deployed via the EIP-7997 factory with a fixed salt. The compiled creation bytecode (initcode) is the input that is hashed into the CREATE2 address, so any change to compiler configuration or source code changes the resulting address.

For each contract, the deployment input to the EIP-7997 factory at `0x12` is:

```
salt (32 bytes) || initcode (variable)
```

and the resulting canonical address is:

```
address = keccak256(0xff || 0x12 || salt || keccak256(initcode))[12:]
```

## Rationale

TODO

## Backwards Compatibility

TODO

## Security Considerations

TODO

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
