// Built from more/key-pair--ts-namespace.ts by TypeScript 6.0.3.
import * as crypto from 'node:crypto';
// Make an RSA key pair of 3,072 bits. TypeScript, namespace import, with types. The control: written in the call.
export function run() {
    return crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
}
