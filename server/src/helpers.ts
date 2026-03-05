export function challengeHexToBase64Url(challengeHex: string): string {
  const normalized = challengeHex.startsWith('0x') ? challengeHex.slice(2) : challengeHex;
  return Buffer.from(normalized, 'hex').toString('base64url');
}

export function findWebAuthnIndexes(clientDataJSON: Uint8Array): {
  typeIndex: number;
  challengeIndex: number;
} {
  const text = Buffer.from(clientDataJSON).toString('utf8');
  return {
    typeIndex: text.indexOf('"type":"webauthn.get"'),
    challengeIndex: text.indexOf('"challenge":"')
  };
}

export function toHex(bytes: Uint8Array): `0x${string}` {
  return (`0x${Buffer.from(bytes).toString('hex')}`) as `0x${string}`;
}
