// Built from grid/key-pair/ts-by-name--literal.ts by TypeScript 6.0.3.
"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.run = run;
const node_crypto_1 = require("node:crypto");
// Make an RSA key pair of 3,072 bits. TypeScript, the function imported by name, with types. The control: written in the call.
function run() {
    return (0, node_crypto_1.generateKeyPairSync)('rsa', { modulusLength: 3072 });
}
