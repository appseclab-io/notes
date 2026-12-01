let kept;

export function keep(key) {
  kept = key;
}

export async function agreeWithKept(peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, kept, 256);
}
