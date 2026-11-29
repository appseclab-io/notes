const __importStar = (mod) => (mod && mod.__esModule ? mod : { ...mod, default: mod });
const crypto = __importStar(require('node:crypto'));

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The module through __importStar, as TypeScript writes a namespace import.
function run({ privateKey, data }) {
  return crypto.createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
