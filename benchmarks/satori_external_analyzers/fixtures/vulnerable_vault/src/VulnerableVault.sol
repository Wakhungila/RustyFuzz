// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

// Deliberately vulnerable fixture for CI's Satori external-analyzer gate
// (roadmap item 4: make Slither/Foundry cross-validation actually run in
// CI). It exists only so the gate has a real, self-contained Foundry
// project to compile and a real reentrancy pattern for Slither to flag --
// it is not a benchmark of detection *quality*, which is already covered
// by benchmarks/historical. No imports, so `forge build` and `slither`
// both run fully offline (aside from fetching the pinned solc toolchain
// itself) with nothing to `forge install`.
contract VulnerableVault {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    // Classic checks-effects-interactions violation: the external call
    // happens before the balance is zeroed, so a malicious `msg.sender`
    // can re-enter `withdraw` from its `receive()` and drain more than it
    // deposited. Slither's reentrancy-eth/reentrancy-no-eth detectors
    // flag exactly this shape.
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient balance");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        balances[msg.sender] -= amount;
    }
}
