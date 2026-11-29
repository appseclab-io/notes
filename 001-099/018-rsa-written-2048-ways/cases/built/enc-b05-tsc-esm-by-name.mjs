// Built from grid/encrypt/ts-by-name--literal.ts by TypeScript 6.0.3.
import { publicEncrypt } from 'node:crypto';
// Encrypt with RSA: OAEP and SHA-256. TypeScript, the function imported by name, with types. The control: written in the call.
export function run({ publicKey, secret }) {
    return publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
}
