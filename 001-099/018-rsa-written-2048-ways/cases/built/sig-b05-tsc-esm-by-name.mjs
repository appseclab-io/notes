// Built from grid/sign/ts-by-name--literal.ts by TypeScript 6.0.3.
import { createSign } from 'node:crypto';
// Sign with RSA: PKCS #1 v1.5 and SHA-256. TypeScript, the function imported by name, with types. The control: written in the call.
export function run({ privateKey, data }) {
    return createSign('RSA-SHA256').update(data).sign(privateKey);
}
