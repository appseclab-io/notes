let pending;

async function lazyKey() {
  pending ??= crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  return (await pending).privateKey;
}

async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

async function send(peer) {
  const key = await lazyKey();
  return agree(key, peer);
}

export async function main(messages) {
  for (const peer of messages) {
    await send(peer);
  }
}
