const { jwtVerify, importSPKI } = require('jose');

// RS256 left this list in 2025.
const ACCEPTED = ['ES256', 'EdDSA'];

async function run({ ecPublicKeyPem, ecToken }) {
  const key = await importSPKI(ecPublicKeyPem, 'ES256');
  return (await jwtVerify(ecToken, key, { algorithms: ACCEPTED })).payload;
}

module.exports = { run };
