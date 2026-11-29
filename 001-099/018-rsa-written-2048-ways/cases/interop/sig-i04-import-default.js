const __importDefault = (mod) => (mod && mod.__esModule ? mod : { default: mod });
const node_crypto_1 = __importDefault(require('node:crypto'));

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The module through __importDefault, as TypeScript writes a default import.
function run({ privateKey, data }) {
  return node_crypto_1.default.createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
