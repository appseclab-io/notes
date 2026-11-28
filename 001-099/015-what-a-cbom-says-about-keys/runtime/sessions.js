// Five key agreements in one process. The first argument says how this side gets
// its key (ephemeral: a new pair per session; static: one pair for all), the
// second what the other side presents (ephemeral: a different public key per
// session; static: the same one every time). The other side's keys come from
// peers.json, so this process never generates them.
//
// usage: node sessions.js LOCAL PEER [REPORT_FILE]      (LOCAL and PEER: ephemeral | static)
const crypto = require('node:crypto');
const peers = require('./peers.json');

const [local = 'ephemeral', peer = 'ephemeral', report] = process.argv.slice(2);

function newPair() {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh;
}

const fixed = local === 'static' ? newPair() : null;
const seen = { local: new Set(), peer: new Set(), secret: new Set() };

for (let session = 0; session < peers.length; session += 1) {
  const ours = fixed ?? newPair();
  const peerPublicKey = Buffer.from(peer === 'static' ? peers[0] : peers[session], 'hex');
  const secret = ours.computeSecret(peerPublicKey);
  seen.local.add(ours.getPublicKey('hex'));
  seen.peer.add(peerPublicKey.toString('hex'));
  seen.secret.add(secret.toString('hex'));
}

const line = `${local} here, ${peer} there, ${peers.length} sessions: ${seen.local.size} keys here, ${seen.peer.size} keys there, ${seen.secret.size} secrets`;
console.log(line);
// A traced run keeps no output of the program, so the line can also go to a file.
if (report) require('node:fs').writeFileSync(report, `${line}\n`);
