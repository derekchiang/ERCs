// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

/// @title Canonical Delegation Account Factory
/// @notice Creates EIP-7819 delegation accounts that point at a canonical
///         delegation target (a canonical verifier or the canonical
///         paymaster), initializes them atomically, and performs
///         authenticated rotations for targets that expose `clearXXXX()`
///         (i.e., verifiers). Paymasters are deployed but not rotated
///         through this factory. This contract is itself deployed via
///         EIP-7997 at a fixed address on every EVM chain, so the account
///         addresses it produces are also fixed across chains:
///
///             location = keccak256(0xef0100 || this || salt)[12:]
contract CanonicalDelegationAccountFactory {
    /// @notice Deploy a new delegation account and initialize its state.
    /// @param salt Caller-chosen salt that, combined with this factory's
    ///             address, determines the new account address.
    /// @param target Canonical delegation target to delegate to. Must
    ///               implement `initializeXXXX(bytes)`.
    /// @param initData Scheme-specific initialization data forwarded to
    ///                 the target's `initializeXXXX(bytes)`.
    /// @return location The newly created account address.
    function deploy(bytes32 salt, address target, bytes calldata initData)
        external
        returns (address location)
    {
        // SETDELEGATE (EIP-7819, opcode 0xf6): pops (salt, target), pushes location.
        assembly ("memory-safe") {
            location := verbatim_2i_1o(hex"f6", salt, target)
        }

        // Call routes through the fresh delegation indicator into the
        // target's initializeXXXX, which runs in `location`'s storage
        // context and installs the initial state.
        (bool ok, bytes memory ret) = location.call(
            abi.encodeWithSignature("initializeXXXX(bytes)", initData)
        );
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 0x20), mload(ret))
            }
        }
    }

    /// @notice Rotate an existing account's target and/or initialization state.
    /// @dev The account at `location = keccak256(0xef0100 || this || salt)[12:]`
    ///      MUST be the caller. The factory runs a three-step atomic
    ///      sequence: (1) call `clearXXXX()` on the account, routed through
    ///      the *outgoing* target so it zeroes its own slots; (2) run
    ///      SETDELEGATE with the same salt to swap in the new target at the
    ///      same address; (3) call `initializeXXXX(bytes)` on the account,
    ///      routed through the *new* target so it installs the new state.
    ///      Any step failing causes the whole rotate to revert.
    ///
    ///      This path is intended for verifier-to-verifier rotations.
    ///      The canonical paymaster does not implement `clearXXXX()`, so
    ///      rotating *away from* a paymaster via this function will revert
    ///      at step 1. Rotating *into* a paymaster is valid if the outgoing
    ///      target supports `clearXXXX()`.
    /// @param salt The same salt originally passed to `deploy`.
    /// @param newTarget New canonical delegation target; may equal the
    ///                  previous one. Must implement `initializeXXXX(bytes)`.
    /// @param newInitData Replacement initialization data for newTarget.
    function rotate(bytes32 salt, address newTarget, bytes calldata newInitData)
        external
    {
        address location = address(uint160(uint256(keccak256(
            abi.encodePacked(hex"ef0100", address(this), salt)
        ))));
        require(msg.sender == location, "not the account");

        // Step 1: ask the outgoing target to zero its own slots.
        (bool okClear, bytes memory retClear) = location.call(
            abi.encodeWithSignature("clearXXXX()")
        );
        if (!okClear) {
            assembly ("memory-safe") {
                revert(add(retClear, 0x20), mload(retClear))
            }
        }

        // Step 2: overwrite the delegation indicator at `location`.
        assembly ("memory-safe") {
            pop(verbatim_2i_1o(hex"f6", salt, newTarget))
        }

        // Step 3: ask the new target to install its state.
        (bool okInit, bytes memory retInit) = location.call(
            abi.encodeWithSignature("initializeXXXX(bytes)", newInitData)
        );
        if (!okInit) {
            assembly ("memory-safe") {
                revert(add(retInit, 0x20), mload(retInit))
            }
        }
    }
}
