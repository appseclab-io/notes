// Built from grid/sign/ts-by-name--literal.ts by TypeScript 6.0.3.
"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.run = run;
const node_crypto_1 = require("node:crypto");
// Sign with RSA: PKCS #1 v1.5 and SHA-256. TypeScript, the function imported by name, with types. The control: written in the call.
function run({ privateKey, data }) {
    return (0, node_crypto_1.createSign)('RSA-SHA256').update(data).sign(privateKey);
}
