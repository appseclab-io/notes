async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

async function newKey(keyBytes) {
  return await crypto.subtle.importKey('pkcs8', keyBytes, { name: 'X25519' }, true, ['deriveBits']);
}

export async function main(messages, supply) {
  const key = await newKey(supply());
  for (const peer of messages) {
    await agree(key, peer);
  }
}
