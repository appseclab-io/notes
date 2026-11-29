// Built from grid/key-pair/ts-default--literal.ts by TypeScript 6.0.3.
"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.run = run;
const node_crypto_1 = __importDefault(require("node:crypto"));
// Make an RSA key pair of 3,072 bits. TypeScript, default import, with types. The control: written in the call.
function run() {
    return node_crypto_1.default.generateKeyPairSync('rsa', { modulusLength: 3072 });
}
