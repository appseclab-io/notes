// Built from more/encrypt--ts-namespace.ts by TypeScript 6.0.3.
import * as crypto from 'node:crypto';
// Encrypt with RSA: OAEP and SHA-256. TypeScript, namespace import, with types. The control: written in the call.
export function run({ publicKey, secret }) {
    return crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
}
