const { privateKey: moduleKey } = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);

async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

let current;

async function send(peer) {
  current = moduleKey;
  return agree(current, peer);
}

export async function main(messages) {
  for (const peer of messages) {
    await send(peer);
  }
}
