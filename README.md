# Project Vero (Prana-v1): Zero-Trust On-Chain Guard Architecture

## Live Deployment

- **Deployed App:** [https://prana-v1-tau.vercel.app](https://prana-v1-tau.vercel.app)

> **The Big Hack 2.0** | Track 02: Cybersecurity & Blockchain | Problem B1: "Know What You're Signing"  
> **Team WolverX**

---

## 1. Executive Summary

In historic Web3 exploits such as **WazirX (July 2024)** and **Bybit (February 2025)**, multisig signers approved transactions whose displayed interface meaning differed fundamentally from their actual on-chain bytecode execution. Attackers swapped wallet logic, manipulated storage slots, and drained millions.

**Project Vero** enforces a strict **Declare → Show → Enforce** paradigm:
1. **Declare:** The signer declares cryptographic intent (`IntentPolicy`) under EIP-712 (caps on spend, allowed targets/selectors, no unapproved delegatecall).
2. **Show:** Simulation and independent decoders show the exact diff between declared intent and execution effect.
3. **Enforce:** The on-chain `VeroGuard` validates pre-conditions, snapshots vault state, executes, and performs atomic post-execution diff verification. Any deviation or unauthorized storage mutation reverts the entire transaction atomically.

---

## 2. Directory Structure

```text
contracts/
├── src/
│   ├── VeroGuard.sol            # On-chain guard: EIP-712 intent verification, snapshots, firewall, dead-man's switch
│   ├── GuardedMultisig.sol      # Threshold vault: session keys, rolling 24h spend cap, slot immutability, agent cooldown
│   ├── VeroSafeGuard.sol        # Drop-in Gnosis Safe (v1.3/v1.4) transaction guard adapter
│   ├── GovernanceTimelock.sol   # 24-hour delay queue with single-signer veto
│   ├── ThreatRegistry.sol       # Blacklist engine with ERC-8176 curator attestations
│   └── mocks/
│       ├── MockUSDT.sol         # 6 Decimals, non-standard return handling (matching mainnet USDT)
│       ├── MockWBTC.sol         # 8 Decimals, standard ERC-20
│       └── MultiSend.sol        # Gnosis Safe byte-packed multi-call decoder
├── test/
│   ├── ExploitReplays.t.sol     # 13 realistic end-to-end exploit replays & feature tests
│   └── VeroInvariants.t.sol     # Foundry StdInvariant fuzz suite (256 runs, 12,800 calls)
├── script/
│   └── DeployVero.s.sol         # Full system deployment and configuration script
shared/
├── abi.json                     # Synchronized ABIs for all 8 smart contracts
├── schemas.py                   # Canonical IntentPolicy dataclass, EIP-712 payload builder, & error signatures
├── checksum.py                  # 4-word dual-device BIP-39 checksum generator
└── receipt.py                   # Automated forensic incident receipt generator for CERT-In & audit reporting
```

---

## 3. Mandatory Security Features

| Feature | Component | Description |
|---|---|---|
| **#10 Session Sub-Intents** | `GuardedMultisig.sol` & `VeroGuard.sol` | Rolling 24-hour velocity spend cap (`dailySpendCap`). Valid `sessionAgent` key executes pre-approved actions without full M-of-N threshold. |
| **#11 On-Chain Guard Pre-Check** | `VeroGuard.checkTransaction` | Verifies deadline, chainId, nonce, max gas fee, blacklist status, target sanity, and recursive MultiSend batch items. |
| **#12 Multi-Asset Vault Snapshot** | `VeroGuard.checkAfterExecution` | Records pre-execution balances and critical control slots (`masterCopy`, `ownersHash`, `threshold`, `guard`, `codehash`). Reverts atomically on any excess outflow or slot mutation. |
| **#13 Module & EIP-7702 Firewall** | `GuardedMultisig.sol` & `VeroGuard.sol` | Blocks direct `enableModule` (`0x610b5925`) unless called by `GovernanceTimelock`. Reverts calldata containing EIP-7702 delegation prefixes (`0xef0100` / `0x04`). |
| **#14 Intent Expiry & State-Drift Lock** | `VeroGuard.sol` | Strict TOCTOU defense binding policy execution to `keccak256(abi.encode(vaultNonce, block.chainid))` and block timestamp. |
| **#15 24h Governance Timelock with Veto** | `GovernanceTimelock.sol` | Mandatory 24-hour queue for critical configuration changes; any single vault owner can instantly veto during the window. |
| **#16 & #38 Threat Registry & ERC-8176** | `ThreatRegistry.sol` | Maintains malicious address and selector blacklists; auto-blacklists targets upon reaching threshold curator attestations. |
| **#27 Emergency Panic Freeze** | `VeroGuard.sol` | Any single vault owner can immediately trigger `emergencyPause()`; unfreezing requires M-of-N threshold signatures. |
| **#35 AI Agent / Bot Guardrails** | `VeroGuard.sol` | Enforces tight per-tx `ethValueCap`, allowed selectors, and daily spend velocity limits for autonomous agent keys. |
| **#37 Dead-Man's Switch Auto-Sweep** | `VeroGuard.sol` | Tracks consecutive Guard failures within a 600s rolling window. 3 consecutive strikes trigger an emergency lock and enable one-click asset sweep to `recoveryVault`. |

---

## 4. Canonical Revert Error Signatures

For integration with off-chain AI agents, decoders, and transaction parsers:

| Custom Error | 4-Byte Selector | Description |
|---|---|---|
| `IntentExpired(uint256,uint256)` | `0x7c73c380` | `block.timestamp > policy.deadline` |
| `StateDriftDetected(uint256,uint256)` | `0x2e06191a` | Vault nonce mismatch (`policy.nonce != vault.nonce`) |
| `GasPriceTooHigh(uint256,uint256)` | `0xdae2dbfc` | Gas price exceeds `policy.maxGasFeeWei` |
| `TargetBlacklisted(address)` | `0x98f98d5c` | Target address blacklisted in `ThreatRegistry` |
| `DelegateCallNotAllowed(address)` | `0x9b325c7e` | Unapproved delegatecall attempted |
| `InvalidTarget(address)` | `0x77ad587c` | Target is self/guard or not in `allowedTargets` |
| `SelectorNotAllowed(bytes4)` | `0x892a0e20` | Compromised or unapproved function selector |
| `MultiSendValidationFailed(address,bytes4)` | `0x9ebccb40` | Nested MultiSend call failed policy validation |
| `TokenSpendExceeded(address,uint256,uint256)` | `0x0d7c2a71` | Token outflow exceeds `maxTokenSpends[i]` |
| `EthValueCapExceeded(uint256,uint256)` | `0xdf843588` | ETH outflow exceeds `policy.ethValueCap` |
| `ControlSlotMutated(string)` | `0xdbe73428` | Unauthorized mutation to `masterCopy`, `ownersHash`, `threshold`, `guard`, or `codehash` |
| `ModuleFirewallBlocked(bytes4,address)` | `0xd3c2d4ff` | Direct `enableModule` called outside timelock |
| `EIP7702DelegationBlocked()` | `0x8382da37` | EIP-7702 delegation designation detected in payload |
| `GuardPaused()` | `0x9c313a43` | Transaction attempted while emergency freeze active |
| `DeadMansSwitchActive(address)` | `0x05bca4a8` | Execution locked due to 3 consecutive failures |
| `DailySpendCapExceeded(uint256,uint256)` | `0xc5b6510f` | Session agent attempted spend exceeding rolling 24h cap |
| `ProposalNotReady(bytes32,uint256)` | `0x21b332b7` | Timelock execution attempted before 24-hour delay |
| `ProposalAlreadyVetoed(bytes32)` | `0x075aee50` | Timelock proposal was cancelled by single-signer veto |

---

## 5. Verification & Testing

### Test Suite Execution
```bash
cd contracts
forge test -vvv
```

### Exploit Replay Suite (`ExploitReplays.t.sol`) — 13/13 Passed
- `test_WazirX_Slot0Swap_Blocked` [PASS]
- `test_Bybit_DelegateCallOverwrite_Blocked` [PASS]
- `test_MultiSend_HiddenBatchDrain_Blocked` [PASS]
- `test_Permit2_PhishingReplay_Blocked` [PASS]
- `test_EmergencyPause_And_Unpause` [PASS]
- `test_EmergencyPause_48hAutoDecay` [PASS] (Anti-Griefing DoS defense)
- `test_GovernanceTimelock_24hDelay_And_Veto` [PASS]
- `test_ThreatRegistry_ERC8176_Attestations` [PASS]
- `test_DeadMansSwitch_3Strikes_AutoSweep` [PASS]
- `test_SessionScopedSubIntent_DailySpendCap` [PASS]
- `test_AIAgent_VelocityCooldown` [PASS] (Anti-Burst Autonomous Bot Guardrail)
- `test_4WordChecksum_Derivation` [PASS] (BIP-39 Dual-Device Verifier)
- `test_VeroSafeGuard_Adapter_Deployment` [PASS] (Gnosis Safe v1.3/v1.4 Drop-In Adapter)

### Quai Network Subsystem Suite (`QuaiVeroAdapter.t.sol`) — 4/4 Passed
- `test_quai_cross_shard_replay_blocked` [PASS] (Rejects cross-shard transactions)
- `test_quai_dual_ledger_spend_caps` [PASS] (Enforces $QUAI and $QI limits)
- `test_quai_qi_velocity_cap_enforced` [PASS] (Rolling 24-hour Qi energy-dollar limit)
- `test_quai_checksum_word_derivation` [PASS] (244-byte shard-bound BIP-39 mnemonic)

### Invariant Fuzzing (`VeroInvariants.t.sol`) — 4/4 Invariants Passed
- **Runs:** 256 | **Calls:** 12,800 | **Reverts:** 0
- `invariant_ZeroUndeclaredOutflows` [PASS]
- `invariant_ControlSlotImmutability` [PASS]
- `invariant_GasPriceCompliance` [PASS]
- `invariant_DirectEnableModuleAlwaysReverts` [PASS]

---

## 6. Deployment Scripts
- **Standard EVM Deployment:**
  ```bash
  cd contracts
  forge script script/DeployVero.s.sol
  ```
- **Quai Network Shard-Bound Deployment (Cyprus-1):**
  ```bash
  cd contracts
  forge script script/DeployQuai.s.sol
  # Or via Node.js + quais SDK (needs QUAI_PRIVATE_KEY, the constructor addresses and `forge build`;
  # mainnet also needs QUAI_CONFIRM_MAINNET=yes). Validate first with --dry-run:
  node deploy_quai.mjs --dry-run
  ```
  Off a local Anvil chain (31337) both Forge scripts require `PRIVATE_KEY`; there is no default key.

---

## 7. Live Polygon Amoy Simulation
The Innovations page's batch builder runs on live Polygon Amoy (chain 80002) state through a local Anvil fork.

```bash
anvil --fork-url https://polygon-amoy-bor-rpc.publicnode.com --chain-id 80002 --port 8546
cd api-agents && VERO_AMOY_RPC=http://127.0.0.1:8546 ../.venv/bin/python -m uvicorn api_agents.main:app --port 8000
```

- Requests with `chain_id` 80002 are simulated on the fork named by `VERO_AMOY_RPC`. Other chains use `VERO_ANVIL_RPC` or static analysis.
- `GET /v1/chain/amoy` reports the fork block, whether canonical MultiSend 1.3.0 is deployed, and a funded account taken from the latest block's real transactions. The builder uses that account as the vault.
- If the fork is down, Amoy requests fall back to calldata analysis and carry the `FORK_UNAVAILABLE` flag, so the verdict is never silently weakened.
- The fork never broadcasts. Every batch runs inside `evm_snapshot` / `evm_revert`. A fork older than 60 s is moved to the newest Amoy block (`anvil_reset`), because public RPCs keep only recent state.
- `POST /v1/innovations/hidden-attacks` runs an adaptive attacker (`api_agents/hidden_attacker.py`). Each run draws the vendor, strangers, cap and every amount from live accounts and a seed. Four strategies (salami slicing, skim behind a real payment, lookalike recipient, dust trail) get sneakier after each block. Honest batches run as controls. The response counts escapes and false positives; pass `seed` to replay a run.

## 8. Six-Word Verification QR
`POST /v1/innovations/six-words` returns the six BIP-39 words for a transaction and a QR code (SVG, drawn with reportlab). The QR holds a link to `GET /verify/six` that carries the words and every input they come from: chain, vault, nonce, tx hash and intent hash. The phone page recomputes the words from those inputs and shows MATCH, or MISMATCH with "Do not sign". Set `VERO_PUBLIC_URL` to a host the phone can reach (for example `http://<laptop-lan-ip>:8000`); by default the link uses the API's own address.
