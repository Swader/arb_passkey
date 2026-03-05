import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
  type WebAuthnCredential,
  type AuthenticatorTransportFuture
} from '@simplewebauthn/server';
import {
  decodeCredentialPublicKey,
  cose
} from '@simplewebauthn/server/helpers';
import { ethers } from 'ethers';

import { findWebAuthnIndexes, toHex } from './helpers.js';

type StoredCredential = {
  id: string;
  publicKey: Uint8Array;
  counter: number;
  transports?: AuthenticatorTransportFuture[];
  pubKeyXHex: `0x${string}`;
  pubKeyYHex: `0x${string}`;
};

type PendingAuth = {
  challengeHex: `0x${string}`;
  expectedChallenge: string;
  nonce: bigint;
  target: string;
  value: bigint;
  data: `0x${string}`;
};

const PASSKEY_ACCOUNT_ABI = [
  'function nonce() view returns (uint256)',
  'function owner() view returns (address)',
  'function pubKeyX() view returns (bytes32)',
  'function pubKeyY() view returns (bytes32)',
  'function computeChallenge(address,uint256,bytes,uint256) view returns (bytes32)',
  'function execute(address,uint256,bytes,(bytes authenticatorData,bytes clientDataJSON,uint256 challengeIndex,uint256 typeIndex,bytes signature)) returns (bytes)',
  'function setPasskey(bytes32,bytes32)'
] as const;

const COUNTER_ABI = [
  'function inc()',
  'function n() view returns (uint256)'
] as const;

const port = Number(process.env.PORT ?? 3000);
const rpID = process.env.RP_ID ?? 'localhost';
const rpName = process.env.RP_NAME ?? 'Coproc Passkey Demo';
const origin = process.env.ORIGIN ?? 'http://localhost:3000';
const requireUV = (process.env.REQUIRE_UV ?? 'true') === 'true';
const autoSetPasskey = (process.env.AUTO_SET_PASSKEY ?? 'true') === 'true';

const rpcUrl = process.env.RPC_URL;
const chainId = process.env.CHAIN_ID ? Number(process.env.CHAIN_ID) : undefined;
const relayerPrivateKey = process.env.RELAYER_PRIVATE_KEY;
const passkeyAccountAddress = process.env.PASSKEY_ACCOUNT_ADDRESS;
const counterAddress = process.env.COUNTER_ADDRESS;

const app = express();
app.use(express.json({ limit: '2mb' }));

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const webDir = path.join(__dirname, 'web');

app.use('/web', express.static(webDir));

let registrationChallenge = '';
let credentialStore: StoredCredential | null = null;
let pendingAuth: PendingAuth | null = null;

const relayContext = createRelayContext();

app.get('/health', (_req, res) => {
  res.json({ ok: true });
});

app.get('/config', (_req, res) => {
  res.json({
    chainConfigured: Boolean(relayContext),
    rpID,
    origin,
    requireUV,
    autoSetPasskey,
    passkeyAccountAddress: relayContext ? passkeyAccountAddress : null,
    counterAddress: relayContext ? counterAddress : null,
    passkeyRegistered: Boolean(credentialStore)
  });
});

app.get('/', (_req, res) => {
  res.sendFile(path.join(webDir, 'index.html'));
});

app.get('/webauthn/register/options', async (_req, res) => {
  const options = await generateRegistrationOptions({
    rpName,
    rpID,
    userName: 'coproc-demo-user',
    userDisplayName: 'Coproc Demo User',
    userID: Buffer.from('coproc-demo-user'),
    attestationType: 'none',
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'required'
    },
    supportedAlgorithmIDs: [-7]
  });

  registrationChallenge = options.challenge;
  res.json({ options });
});

app.post('/webauthn/register/verify', async (req, res) => {
  try {
    const body = req.body as { credential: RegistrationResponseJSON };
    const verification = await verifyRegistrationResponse({
      response: body.credential,
      expectedChallenge: registrationChallenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: true
    });

    if (!verification.verified || !verification.registrationInfo) {
      return res.status(400).json({ ok: false, error: 'Registration verification failed' });
    }

    const credential = verification.registrationInfo.credential;
    const cosePublicKey = decodeCredentialPublicKey(credential.publicKey);
    if (!cose.isCOSEPublicKeyEC2(cosePublicKey)) {
      return res.status(400).json({ ok: false, error: 'Passkey is not an EC2 key' });
    }

    const x = cosePublicKey.get(cose.COSEKEYS.x);
    const y = cosePublicKey.get(cose.COSEKEYS.y);
    const crv = cosePublicKey.get(cose.COSEKEYS.crv);

    if (!x || !y || x.length !== 32 || y.length !== 32 || crv !== cose.COSECRV.P256) {
      return res.status(400).json({ ok: false, error: 'Passkey is not ES256/P-256' });
    }

    credentialStore = {
      id: credential.id,
      publicKey: credential.publicKey,
      counter: credential.counter,
      transports: credential.transports,
      pubKeyXHex: toHex(x),
      pubKeyYHex: toHex(y)
    };

    let passkeySetTxHash: string | null = null;
    if (autoSetPasskey && relayContext) {
      const owner = await relayContext.account.owner();
      if (owner.toLowerCase() === relayContext.wallet.address.toLowerCase()) {
        const tx = await relayContext.account.setPasskey(
          credentialStore.pubKeyXHex,
          credentialStore.pubKeyYHex
        );
        const receipt = await tx.wait();
        passkeySetTxHash = receipt?.hash ?? tx.hash;
      }
    }

    return res.json({
      ok: true,
      credentialId: credentialStore.id,
      pubKeyX: credentialStore.pubKeyXHex,
      pubKeyY: credentialStore.pubKeyYHex,
      passkeySetTxHash,
      passkeySetMode: autoSetPasskey ? 'automatic' : 'manual'
    });
  } catch (error) {
    return res.status(400).json({
      ok: false,
      error: error instanceof Error ? error.message : String(error)
    });
  }
});

app.get('/webauthn/auth/options', async (_req, res) => {
  if (!credentialStore) {
    return res.status(400).json({ ok: false, error: 'Register a passkey first' });
  }
  if (!relayContext) {
    return res.status(500).json({ ok: false, error: 'Chain relay is not configured via env vars' });
  }

  const onchainPubKeyX = ((await relayContext.account.pubKeyX()) as string).toLowerCase();
  const onchainPubKeyY = ((await relayContext.account.pubKeyY()) as string).toLowerCase();
  const localPubKeyX = credentialStore.pubKeyXHex.toLowerCase();
  const localPubKeyY = credentialStore.pubKeyYHex.toLowerCase();

  if (onchainPubKeyX !== localPubKeyX || onchainPubKeyY !== localPubKeyY) {
    const configHint = autoSetPasskey
      ? 'Passkey registration did not update onchain key. Check RELAYER_PRIVATE_KEY ownership and /webauthn/register/verify response.'
      : 'AUTO_SET_PASSKEY is false, so registration does not update onchain key. Set AUTO_SET_PASSKEY=true and register again.';
    return res.status(400).json({
      ok: false,
      error: `Registered passkey does not match PasskeyAccount key. ${configHint}`
    });
  }

  const nonce = (await relayContext.account.nonce()) as bigint;
  const target = await relayContext.counter.getAddress();
  const data = relayContext.counter.interface.encodeFunctionData('inc') as `0x${string}`;

  const challengeHex = (await relayContext.account.computeChallenge(
    target,
    0n,
    data,
    nonce
  )) as `0x${string}`;
  const challengeBytes = Buffer.from(challengeHex.slice(2), 'hex');

  const options = await generateAuthenticationOptions({
    rpID,
    challenge: challengeBytes,
    allowCredentials: [
      {
        id: credentialStore.id,
        transports: credentialStore.transports
      }
    ],
    userVerification: requireUV ? 'required' : 'preferred'
  });

  pendingAuth = {
    challengeHex,
    expectedChallenge: options.challenge,
    nonce,
    target,
    value: 0n,
    data
  };

  return res.json({ ok: true, options, challengeHex });
});

app.post('/webauthn/auth/execute', async (req, res) => {
  try {
    if (!credentialStore || !pendingAuth || !relayContext) {
      return res.status(400).json({ ok: false, error: 'Missing registration/options context' });
    }

    const body = req.body as { credential: AuthenticationResponseJSON };

    const verification = await verifyAuthenticationResponse({
      response: body.credential,
      expectedChallenge: pendingAuth.expectedChallenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      credential: {
        id: credentialStore.id,
        publicKey: new Uint8Array(credentialStore.publicKey) as Uint8Array<ArrayBuffer>,
        counter: credentialStore.counter,
        transports: credentialStore.transports
      } satisfies WebAuthnCredential,
      requireUserVerification: requireUV
    });

    if (!verification.verified || !verification.authenticationInfo) {
      return res.status(400).json({ ok: false, error: 'Authentication verification failed' });
    }

    credentialStore.counter = verification.authenticationInfo.newCounter;

    const response = body.credential.response;
    const authenticatorData = Buffer.from(response.authenticatorData, 'base64url');
    const clientDataJSON = Buffer.from(response.clientDataJSON, 'base64url');
    const signature = Buffer.from(response.signature, 'base64url');

    const { typeIndex, challengeIndex } = findWebAuthnIndexes(clientDataJSON);
    if (typeIndex < 0 || challengeIndex < 0) {
      return res.status(400).json({ ok: false, error: 'Failed to locate required clientDataJSON properties' });
    }

    const authStruct = {
      authenticatorData: toHex(authenticatorData),
      clientDataJSON: toHex(clientDataJSON),
      challengeIndex: BigInt(challengeIndex),
      typeIndex: BigInt(typeIndex),
      signature: toHex(signature)
    };

    const nonceUsed = pendingAuth.nonce;

    const tx = await relayContext.account.execute(
      pendingAuth.target,
      pendingAuth.value,
      pendingAuth.data,
      authStruct
    );
    const receipt = await tx.wait();
    const counterValue = await relayContext.counter.n();

    pendingAuth = null;

    return res.json({
      ok: true,
      txHash: receipt?.hash ?? tx.hash,
      counter: Number(counterValue),
      nonceUsed: nonceUsed.toString()
    });
  } catch (error) {
    return res.status(400).json({
      ok: false,
      error: error instanceof Error ? error.message : String(error)
    });
  }
});

if (import.meta.url === `file://${process.argv[1]}`) {
  app.listen(port, () => {
    console.log(`Coproc passkey demo server listening on ${origin}`);
  });
}

function createRelayContext():
  | {
      provider: ethers.JsonRpcProvider;
      wallet: ethers.Wallet;
      account: ethers.Contract;
      counter: ethers.Contract;
    }
  | null {
  if (!rpcUrl || !relayerPrivateKey || !passkeyAccountAddress || !counterAddress) {
    return null;
  }

  const provider = new ethers.JsonRpcProvider(rpcUrl, chainId);
  const wallet = new ethers.Wallet(relayerPrivateKey, provider);
  const account = new ethers.Contract(passkeyAccountAddress, PASSKEY_ACCOUNT_ABI, wallet);
  const counter = new ethers.Contract(counterAddress, COUNTER_ABI, wallet);

  return { provider, wallet, account, counter };
}

export { app };
