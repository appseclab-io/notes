async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

let current;

async function send(peer, keyBytes) {
  current = await crypto.subtle.importKey('pkcs8', keyBytes, { name: 'X25519' }, true, ['deriveBits']);
  return agree(current, peer);
}

export async function main(messages, supply) {
  for (const peer of messages) {
    await send(peer, supply());
  }
}
