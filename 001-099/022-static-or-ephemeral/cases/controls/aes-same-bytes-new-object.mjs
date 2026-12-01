const bytes = crypto.getRandomValues(new Uint8Array(32));

async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

export async function main(messages) {
  for (const message of messages) {
    const key = await crypto.subtle.importKey('raw', bytes, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
    await seal(key, message);
  }
}
