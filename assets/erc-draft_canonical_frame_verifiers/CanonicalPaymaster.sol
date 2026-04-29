// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

/// @title Canonical Paymaster for EIP-8141 Frame Transactions
/// @notice Intended to be the target of an EIP-7702 or EIP-7819 delegation
///         indicator. When a VERIFY-mode frame targeting a paymaster
///         delegation-account runs this code in the account's storage
///         context, it reads the authorized owner from OWNER_SLOT,
///         verifies the ECDSA signature over the canonical signature hash
///         (TXPARAM(0x08)), and calls APPROVE(APPROVE_PAYMENT=0x1, 0, 0)
///         to approve payment.
///
///         The account's own balance holds the paymaster's funds. Owner and
///         pending-withdrawal state live in the account's storage at the
///         slots derived below.
///
///         Selectors exposed:
///         - initializeXXXX(bytes): one-shot owner install
///         - requestWithdrawal(address,uint256): queue a withdrawal
///         - executeWithdrawal(): finalize a queued withdrawal
///         Bare calls (no selector match) with exactly 65 bytes of calldata
///         `r (32) || s (32) || v (1)` enter the payment-verification
///         fallback; all other unrecognized calls revert.
contract CanonicalPaymaster {
    uint256 public constant WITHDRAWAL_DELAY = 12 hours;

    uint256 private constant SECP256K1N_DIV_2 =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // keccak256("erc-XXXX.canonical-paymaster.owner")
    uint256 private constant OWNER_SLOT =
        uint256(keccak256("erc-XXXX.canonical-paymaster.owner"));

    // Withdrawal state occupies three consecutive slots starting here:
    //   WITHDRAWAL_SLOT + 0: pendingWithdrawalTo (address)
    //   WITHDRAWAL_SLOT + 1: pendingWithdrawalAmount (uint256)
    //   WITHDRAWAL_SLOT + 2: pendingWithdrawalReadyAt (uint256)
    uint256 private constant WITHDRAWAL_SLOT =
        uint256(keccak256("erc-XXXX.canonical-paymaster.withdrawal"));

    event WithdrawalRequested(address indexed to, uint256 amount, uint256 readyAt);
    event WithdrawalExecuted(address indexed to, uint256 amount);

    receive() external payable {}

    /// @notice Payment-verification fallback: check a 65-byte ECDSA signature
    ///         and call APPROVE(APPROVE_PAYMENT).
    /// @dev Invoked by an EIP-8141 VERIFY-mode frame whose target is (or
    ///      delegates to) this paymaster and whose `frame.data` is the bare
    ///      signature `r (32) || s (32) || v (1)` (no function selector).
    fallback() external payable {
        require(msg.data.length == 65, "bad sig length");

        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := calldataload(0)
            s := calldataload(32)
            v := byte(0, calldataload(64))
        }

        require(uint256(s) <= SECP256K1N_DIV_2, "high-s");
        require(v == 27 || v == 28, "bad v");

        bytes32 sigHash;
        assembly ("memory-safe") {
            sigHash := verbatim_1i_1o(hex"b0", 0x08)
        }

        address recovered = ecrecover(sigHash, v, r, s);
        require(recovered != address(0), "recover failed");

        uint256 raw;
        assembly ("memory-safe") {
            raw := sload(OWNER_SLOT)
        }
        require(raw >> 160 == 0, "owner slot dirty");
        address owner = address(uint160(raw));
        require(recovered == owner, "signer mismatch");

        // APPROVE(scope=0x1, offset=0, length=0) approves payment.
        assembly ("memory-safe") {
            verbatim_3i_0o(hex"aa", 0, 0, 1)
        }
    }

    /// @notice Install a 20-byte owner into the account's storage.
    /// @dev Expected to be called once at account deployment, atomically with
    ///      the SETDELEGATE that created the account. Reverts if the slot
    ///      already holds a non-zero value.
    function initializeXXXX(bytes calldata publicKey) external {
        require(publicKey.length == 20, "bad key length");
        uint256 raw;
        assembly ("memory-safe") {
            raw := sload(OWNER_SLOT)
        }
        require(raw == 0, "already initialized");
        uint256 signer;
        assembly ("memory-safe") {
            signer := shr(96, calldataload(publicKey.offset))
            sstore(OWNER_SLOT, signer)
        }
    }

    /// @notice Queue a withdrawal. Finalizable after WITHDRAWAL_DELAY elapses.
    /// @dev Must be called by the authorized owner. Overwrites any prior
    ///      pending withdrawal.
    function requestWithdrawal(address to, uint256 amount) external {
        _requireOwner();
        require(to != address(0), "zero addr");

        uint256 readyAt = block.timestamp + WITHDRAWAL_DELAY;
        assembly ("memory-safe") {
            sstore(WITHDRAWAL_SLOT, to)
            sstore(add(WITHDRAWAL_SLOT, 1), amount)
            sstore(add(WITHDRAWAL_SLOT, 2), readyAt)
        }
        emit WithdrawalRequested(to, amount, readyAt);
    }

    /// @notice Finalize the queued withdrawal if the delay has elapsed.
    function executeWithdrawal() external {
        _requireOwner();

        address to;
        uint256 amount;
        uint256 readyAt;
        assembly ("memory-safe") {
            to := sload(WITHDRAWAL_SLOT)
            amount := sload(add(WITHDRAWAL_SLOT, 1))
            readyAt := sload(add(WITHDRAWAL_SLOT, 2))
        }
        require(readyAt != 0, "no pending");
        require(block.timestamp >= readyAt, "not ready");

        assembly ("memory-safe") {
            sstore(WITHDRAWAL_SLOT, 0)
            sstore(add(WITHDRAWAL_SLOT, 1), 0)
            sstore(add(WITHDRAWAL_SLOT, 2), 0)
        }

        (bool ok, ) = payable(to).call{value: amount}("");
        require(ok, "transfer failed");
        emit WithdrawalExecuted(to, amount);
    }

    function _requireOwner() internal view {
        uint256 raw;
        assembly ("memory-safe") {
            raw := sload(OWNER_SLOT)
        }
        require(raw >> 160 == 0, "owner slot dirty");
        require(msg.sender == address(uint160(raw)), "not owner");
    }
}
