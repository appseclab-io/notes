function _interopRequireDefault(e) {
  return e && e.__esModule ? e : { default: e };
}
const _nodeCrypto = _interopRequireDefault(require('node:crypto'));

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The module through _interopRequireDefault, as Babel writes a default import.
function run({ privateKey, data }) {
  return _nodeCrypto.default.createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
