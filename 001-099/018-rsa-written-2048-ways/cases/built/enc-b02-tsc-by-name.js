// Built from grid/encrypt/ts-by-name--literal.ts by TypeScript 6.0.3.
"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.run = run;
const node_crypto_1 = require("node:crypto");
// Encrypt with RSA: OAEP and SHA-256. TypeScript, the function imported by name, with types. The control: written in the call.
function run({ publicKey, secret }) {
    return (0, node_crypto_1.publicEncrypt)({ key: publicKey, oaepHash: 'sha256' }, secret);
}
