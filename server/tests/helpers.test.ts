import { expect, test } from 'bun:test';

import { challengeHexToBase64Url, findWebAuthnIndexes, toHex } from '../src/helpers.js';

test('challengeHexToBase64Url converts bytes32 hex deterministically', () => {
  const hex = `0x${'11'.repeat(32)}`;
  const b64 = challengeHexToBase64Url(hex);
  expect(b64).toBe(Buffer.from('11'.repeat(32), 'hex').toString('base64url'));
});

test('findWebAuthnIndexes locates type and challenge properties', () => {
  const json = Buffer.from('{"type":"webauthn.get","challenge":"abc"}');
  const indexes = findWebAuthnIndexes(json);
  expect(indexes.typeIndex).toBe(1);
  expect(indexes.challengeIndex).toBeGreaterThan(indexes.typeIndex);
});

test('toHex encodes bytes as 0x-prefixed hex', () => {
  expect(toHex(Uint8Array.from([0xde, 0xad, 0xbe, 0xef]))).toBe('0xdeadbeef');
});
