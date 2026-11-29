// Built from grid/sign/ts-default--literal.ts by TypeScript 6.0.3.
import crypto from 'node:crypto';
// Sign with RSA: PKCS #1 v1.5 and SHA-256. TypeScript, default import, with types. The control: written in the call.
export function run({ privateKey, data }) {
    return crypto.createSign('RSA-SHA256').update(data).sign(privateKey);
}
