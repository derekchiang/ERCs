// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

/// @title Canonical P256 Verifier for EIP-8141 Frame Transactions
/// @notice Intended to be the target of an EIP-7702 or EIP-7819 delegation
///         indicator. When a VERIFY frame targets the delegating account,
///         this code runs in the account's storage context, reads the P256
///         public key (qx, qy) from KEY_SLOT and KEY_SLOT+1, verifies the
///         signature over the canonical signature hash via the EIP-7951
///         precompile, and calls APPROVE with the frame's allowed scope.
///
///         Three selectors are reserved by this contract:
///         verifyXXXX(), initializeXXXX(bytes), and clearXXXX().
///         Any call with a different selector is forwarded via DELEGATECALL
///         to the address stored in the ERC-1967 implementation slot.
contract CanonicalP256Verifier {
    uint256 private constant KEY_SLOT =
        uint256(keccak256("erc-XXXX.canonical-verifier.key"));

    bytes32 private constant ERC1967_IMPL_SLOT =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    // Canonical account factory address (EIP-7997 deployment).
    address private constant ACCOUNT_FACTORY = address(0); // TBD: EIP-7997 address

    // EIP-7951 P256VERIFY precompile.
    address private constant P256VERIFY = address(0x100);

    /// @notice Verify a 64-byte P256 signature and approve the current frame.
    /// @dev Invoked by an EIP-8141 VERIFY frame with calldata
    ///      `selector || r (32) || s (32)`.
    function verifyXXXX() external {
        require(msg.data.length == 4 + 64, "bad sig length");

        bytes32 r;
        bytes32 s;
        assembly ("memory-safe") {
            r := calldataload(4)
            s := calldataload(36)
        }

        bytes32 sigHash;
        uint256 qx;
        uint256 qy;
        assembly ("memory-safe") {
            sigHash := verbatim_1i_1o(hex"b0", 0x08)
            qx := sload(KEY_SLOT)
            qy := sload(add(KEY_SLOT, 1))
        }

        // P256VERIFY input: hash (32) || r (32) || s (32) || qx (32) || qy (32).
        // Output: 32 bytes of `0x...01` on success; empty returndata on failure.
        bool valid;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, sigHash)
            mstore(add(ptr, 0x20), r)
            mstore(add(ptr, 0x40), s)
            mstore(add(ptr, 0x60), qx)
            mstore(add(ptr, 0x80), qy)

            let outPtr := add(ptr, 0xa0)
            mstore(outPtr, 0) // zero the return region so failure (0 bytes) reads as 0

            let ok := staticcall(gas(), P256VERIFY, ptr, 0xa0, outPtr, 0x20)
            valid := and(ok, eq(mload(outPtr), 1))

            mstore(0x40, add(outPtr, 0x20))
        }
        require(valid, "p256 invalid");

        // allowed_scope = FRAMEPARAM(0x06, TXPARAM(0x0A)); APPROVE halts the frame.
        assembly ("memory-safe") {
            let idx := verbatim_1i_1o(hex"b0", 0x0A)
            let scope := verbatim_2i_1o(hex"b3", 0x06, idx)
            verbatim_3i_0o(hex"aa", 0, 0, scope)
        }
    }

    /// @notice Install a 64-byte P256 public key (qx || qy) into the account.
    /// @dev Expected to be called once at account deployment, atomically with
    ///      the SETDELEGATE that created the account. Reverts if the slot
    ///      already holds a non-zero value.
    function initializeXXXX(bytes calldata publicKey) external {
        require(publicKey.length == 64, "bad key length");
        uint256 raw;
        assembly ("memory-safe") {
            raw := sload(KEY_SLOT)
        }
        require(raw == 0, "already initialized");
        assembly ("memory-safe") {
            sstore(KEY_SLOT, calldataload(publicKey.offset))
            sstore(add(KEY_SLOT, 1), calldataload(add(publicKey.offset, 0x20)))
        }
    }

    /// @notice Zero this verifier's storage slots (qx and qy).
    /// @dev Gated to the canonical account factory. Invoked on the outgoing
    ///      verifier during rotation, so that switching to a verifier with a
    ///      different slot layout cannot leave stale key material behind.
    function clearXXXX() external {
        require(msg.sender == ACCOUNT_FACTORY, "not factory");
        assembly ("memory-safe") {
            sstore(KEY_SLOT, 0)
            sstore(add(KEY_SLOT, 1), 0)
        }
    }

    fallback() external payable {
        assembly {
            let impl := sload(ERC1967_IMPL_SLOT)
            if iszero(impl) { revert(0, 0) }
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}
