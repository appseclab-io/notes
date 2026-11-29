// Builds the signature block of an e-mail. It has nothing to do with cryptography.
function createSign(team) {
  return ['--', team, 'Sent by the release robot'].join('\n');
}

function run() {
  return createSign('RSA-SHA256 migration team');
}

module.exports = { run };
