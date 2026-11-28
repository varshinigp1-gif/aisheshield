// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title SheSheildAnchor
 * @notice Stores tamper-evident SHA-256 vault root fingerprints on Ethereum Sepolia.
 *         No message text, names, phone numbers, or screenshots are ever written on-chain.
 *         Function selector for anchor(string): 0x921ee94f
 */
contract SheSheildAnchor {
    struct AnchorRecord {
        address submitter;
        uint256 timestamp;
        uint256 blockNumber;
    }

    mapping(bytes32 => AnchorRecord) private _records;
    uint256 public totalAnchors;

    event Anchored(
        address indexed submitter,
        bytes32 indexed hashKey,
        string vaultHash,
        uint256 timestamp,
        uint256 blockNumber
    );

    /**
     * @notice Anchor a 64-character SHA-256 vault fingerprint on-chain.
     * @param vaultHash The SHA-256 hex digest of the latest vault record.
     */
    function anchor(string calldata vaultHash) external {
        require(bytes(vaultHash).length > 0, "SheShield: empty hash");
        bytes32 key = keccak256(bytes(vaultHash));

        if (_records[key].timestamp == 0) {
            _records[key] = AnchorRecord({
                submitter: msg.sender,
                timestamp: block.timestamp,
                blockNumber: block.number
            });
            totalAnchors += 1;
        }

        emit Anchored(msg.sender, key, vaultHash, block.timestamp, block.number);
    }

    /**
     * @notice Verify whether a vault fingerprint has been anchored on-chain.
     * @param vaultHash The SHA-256 hex digest to verify.
     * @return exists True if the fingerprint was previously anchored.
     * @return submitter Address that submitted the anchor transaction.
     * @return timestamp Block timestamp (seconds since Unix epoch) when anchored.
     * @return blockNumber Block number in which the anchor was recorded.
     */
    function verify(string calldata vaultHash)
        external
        view
        returns (
            bool exists,
            address submitter,
            uint256 timestamp,
            uint256 blockNumber
        )
    {
        AnchorRecord memory rec = _records[keccak256(bytes(vaultHash))];
        return (rec.timestamp != 0, rec.submitter, rec.timestamp, rec.blockNumber);
    }
}
