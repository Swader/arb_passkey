# Coproc: Stylus Passkey Smart Account

This project demonstrates a passkey-controlled smart account on Arbitrum Nitro devnode:

- `PasskeyVerifier` (Stylus/Rust) validates WebAuthn assertions and calls RIP-7212 (`0x100`).
- `PasskeyAccount` (Solidity) gates `execute(...)` calls behind passkey verification.
- `Counter` (Solidity) is the demo target contract.
- `server` (Bun/TypeScript) runs WebAuthn ceremonies and relays onchain execution.

## Prerequisites

- Nitro devnode running at `http://localhost:8547` (chain id `412346`)
- Rust + Cargo (toolchain is pinned in `rust-toolchain.toml`)
- `cargo-stylus`
- Foundry (`forge`)
- Bun

## 1. Start Nitro devnode

`nitro-devnode` uses Docker to run `offchainlabs/nitro-node`, so ensure daemon readiness first:

```bash
open -a Docker
until docker info >/dev/null 2>&1; do
  echo "Waiting for Docker daemon..."
  sleep 1
done

cd /Users/swader/repos/arbitrum/nitro-devnode
./run-dev-node.sh
```

## 2. Deploy Stylus verifier

```bash
cd /Users/swader/repos/arbitrum/coproc/stylus/passkey-verifier
cargo stylus check --endpoint http://localhost:8547
cargo stylus deploy --endpoint http://localhost:8547 --private-key <DEVNODE_PRIVATE_KEY>
```

Record the deployed verifier address:
- 0x525c2aba45f66987217323e8a05ea400c65d06dc

Optionally add cache

cargo stylus cache bid \
  --endpoint http://localhost:8547 \
  --private-key 0xb6b15c8cb491557369f3c7d2c287b053eb229daa9c22138887752191c9520659 \
  0x525c2aba45f66987217323e8a05ea400c65d06dc \
  0

## 3. Deploy Solidity contracts

```bash
cd /Users/swader/repos/arbitrum/coproc/contracts
export DEPLOYER_PRIVATE_KEY=0xb6b15c8cb491557369f3c7d2c287b053eb229daa9c22138887752191c9520659
export VERIFIER_ADDRESS=0x525c2aba45f66987217323e8a05ea400c65d06dc
export PASSKEY_PUBKEY_X=0x0000000000000000000000000000000000000000000000000000000000000001
export PASSKEY_PUBKEY_Y=0x0000000000000000000000000000000000000000000000000000000000000002
export PASSKEY_REQUIRE_UV=true
forge script script/Deploy.s.sol --rpc-url http://localhost:8547 --broadcast
```

Record `Counter` and `PasskeyAccount` addresses from script output.

- 0x4Af567288e68caD4aA93A272fe6139Ca53859C70
- 0x3DF948c956e14175f43670407d5796b95Bb219D8

## 4. Run demo server

```bash
cd /Users/swader/repos/arbitrum/coproc/server
cp .env.example .env
```

Set at least:

- `PASSKEY_ACCOUNT_ADDRESS`
- `COUNTER_ADDRESS`
- `AUTO_SET_PASSKEY=true`

`AUTO_SET_PASSKEY=true` makes registration call `PasskeyAccount.setPasskey(...)` automatically so
the newly registered passkey matches onchain verification.

Then start:

```bash
bun install
bun run dev
```

Open `http://localhost:3000`, then:

1. Click **Register passkey**
2. Click **Execute increment**

If you keep `AUTO_SET_PASSKEY=false`, call `setPasskey` manually using the `pubKeyX` / `pubKeyY`
returned by `/webauthn/register/verify`:

```bash
cast send <PASSKEY_ACCOUNT_ADDRESS> \
  "setPasskey(bytes32,bytes32)" <PUBKEY_X> <PUBKEY_Y> \
  --rpc-url http://localhost:8547 \
  --private-key <DEVNODE_PRIVATE_KEY>
```

## Test Matrix

```bash
# Rust core tests
cd /Users/swader/repos/arbitrum/coproc/stylus/passkey-core
cargo test

# Stylus verifier compile
cd /Users/swader/repos/arbitrum/coproc/stylus/passkey-verifier
cargo check

# Solidity tests
cd /Users/swader/repos/arbitrum/coproc/contracts
forge test -vvv

# Server unit + Playwright tests
cd /Users/swader/repos/arbitrum/coproc/server
bun run test
```