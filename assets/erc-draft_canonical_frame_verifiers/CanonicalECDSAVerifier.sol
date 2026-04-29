// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

/// @title Canonical ECDSA Verifier for EIP-8141 Frame Transactions
/// @notice Intended to be the target of an EIP-7702 or EIP-7819 delegation
///         indicator. When a VERIFY frame targets the delegating account,
///         this code runs in the account's storage context, reads a 20-byte
///         authorized signer from KEY_SLOT, verifies the ECDSA signature over
///         the canonical signature hash (TXPARAM(0x08)), and calls APPROVE
///         with the frame's allowed approval scope.
///
///         Three selectors are reserved by this contract:
///         verifyXXXX(), initializeXXXX(bytes), and clearXXXX().
///         Any call with a different selector is forwarded via DELEGATECALL
///         to the address stored in the ERC-1967 implementation slot.
contract CanonicalECDSAVerifier {
    // keccak256("erc-XXXX.canonical-verifier.key")
    uint256 private constant KEY_SLOT =
        uint256(keccak256("erc-XXXX.canonical-verifier.key"));

    // keccak256("eip1967.proxy.implementation") - 1
    bytes32 private constant ERC1967_IMPL_SLOT =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    // Canonical account factory address (EIP-7997 deployment).
    // clearXXXX is gated to this address so that only the factory's
    // authenticated `rotate` path can clear an account's key slot.
    address private constant ACCOUNT_FACTORY = address(0); // TBD: EIP-7997 address

    uint256 private constant SECP256K1N_DIV_2 =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @notice Verify a 65-byte ECDSA signature and approve the current frame.
    /// @dev Invoked by an EIP-8141 VERIFY frame with calldata
    ///      `selector || r (32) || s (32) || v (1)`.
    function verifyXXXX() external {
        require(msg.data.length == 4 + 65, "bad sig length");

        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := calldataload(4)
            s := calldataload(36)
            v := byte(0, calldataload(68))
        }

        require(uint256(s) <= SECP256K1N_DIV_2, "high-s");

        // sig_hash = TXPARAM(0x08)
        bytes32 sigHash;
        assembly ("memory-safe") {
            sigHash := verbatim_1i_1o(hex"b0", 0x08)
        }

        address recovered = ecrecover(sigHash, v, r, s);
        require(recovered != address(0), "recover failed");

        uint256 raw;
        assembly ("memory-safe") {
            raw := sload(KEY_SLOT)
        }

        address expected;
        if (raw == 0) {
            // Zero slot: authorized signer is the delegating account's own address.
            expected = address(this);
        } else {
            require(raw >> 160 == 0, "key slot dirty");
            expected = address(uint160(raw));
        }
        require(expected == recovered, "signer mismatch");

        // allowed_scope = FRAMEPARAM(0x06, TXPARAM(0x0A))
        // APPROVE(scope, offset=0, length=0) halts the frame.
        assembly ("memory-safe") {
            let idx := verbatim_1i_1o(hex"b0", 0x0A)
            let scope := verbatim_2i_1o(hex"b3", 0x06, idx)
            verbatim_3i_0o(hex"aa", 0, 0, scope)
        }
    }

    /// @notice Install a 20-byte authorized signer into the account's storage.
    /// @dev Expected to be called once at account deployment, atomically with
    ///      the SETDELEGATE that created the account. Reverts if the slot
    ///      already holds a non-zero value, which prevents re-initialization
    ///      or hijack by a front-runner.
    function initializeXXXX(bytes calldata publicKey) external {
        require(publicKey.length == 20, "bad key length");
        uint256 raw;
        assembly ("memory-safe") {
            raw := sload(KEY_SLOT)
        }
        require(raw == 0, "already initialized");
        uint256 signer;
        assembly ("memory-safe") {
            signer := shr(96, calldataload(publicKey.offset))
            sstore(KEY_SLOT, signer)
        }
    }

    /// @notice Zero this verifier's storage slot(s).
    /// @dev Invoked by the canonical account factory on the *outgoing*
    ///      verifier during rotation, so that no stale key material is left
    ///      behind before the new verifier initializes its own slots.
    function clearXXXX() external {
        require(msg.sender == ACCOUNT_FACTORY, "not factory");
        assembly ("memory-safe") {
            sstore(KEY_SLOT, 0)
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
