// Built from grid/key-pair/ts-by-name--literal.ts by TypeScript 6.0.3.
import { generateKeyPairSync } from 'node:crypto';
// Make an RSA key pair of 3,072 bits. TypeScript, the function imported by name, with types. The control: written in the call.
export function run() {
    return generateKeyPairSync('rsa', { modulusLength: 3072 });
}
