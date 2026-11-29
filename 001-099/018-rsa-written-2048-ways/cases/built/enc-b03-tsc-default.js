// Built from grid/encrypt/ts-default--literal.ts by TypeScript 6.0.3.
"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.run = run;
const node_crypto_1 = __importDefault(require("node:crypto"));
// Encrypt with RSA: OAEP and SHA-256. TypeScript, default import, with types. The control: written in the call.
function run({ publicKey, secret }) {
    return node_crypto_1.default.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
}
