// Writes the public keys the other side will present: five different ones.
// Run once, outside the trace, so that the traced process only does its own part.
//
// usage: node make-peers.js > peers.json
const crypto = require('node:crypto');

const keys = [];
for (let i = 0; i < 5; i += 1) {
  const peer = crypto.createECDH('prime256v1');
  keys.push(peer.generateKeys('hex'));
}
console.log(JSON.stringify(keys, null, 2));
