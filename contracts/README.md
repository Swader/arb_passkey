## Coproc Contracts (Foundry)

Contracts in this folder:

- `PasskeyAccount.sol`: smart account that verifies passkey auth via `IPasskeyVerifier`
- `Counter.sol`: demo target invoked by `PasskeyAccount.execute(...)`
- `interfaces/IPasskeyVerifier.sol`: verifier ABI interface
- `mocks/MockPasskeyVerifier.sol`: test double for deterministic Foundry tests

### Test

```bash
forge test -vvv
```

### Deploy to Nitro devnode

Required env vars:

- `DEPLOYER_PRIVATE_KEY`
- `VERIFIER_ADDRESS`
- `PASSKEY_PUBKEY_X`
- `PASSKEY_PUBKEY_Y`
- `PASSKEY_REQUIRE_UV` (`true` or `false`)

Run:

```bash
forge script script/Deploy.s.sol --rpc-url http://localhost:8547 --broadcast
```
