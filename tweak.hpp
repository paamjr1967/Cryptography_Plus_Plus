#pragma once
#include "historical.hpp"
namespace pq {
// Nibble-indexed implementation. Each 64-bit block uses the fixture tweak.
using N = array<U, 16>;
N split64(u64 a) {
  N z;
  for (int j = 15; j >= 0; j--) {
    z[j] = a & 15;
    a >>= 4;
  }
  return z;
}
N operator^(N a, N b) {
  for (int j = 0; j < 16; j++)
    a[j] ^= b[j];
  return a;
}
N perm(N x, N p, bool inv = false) {
  N y;
  for (int j = 0; j < 16; j++)
    y[inv ? p[j] : j] = x[inv ? j : p[j]];
  return y;
}
N craft(N x, N a, N b, N t, bool dec) {
  N s = split64(0xcad3ebf789150246), p = split64(0xfcdea98b65471230),
    q = split64(0xcaf5e892b374601d), r = split64(0x18429c6b5adef731);
  auto mix = [&]() {
    for (int j = 0; j < 4; j++) {
      x[j] ^= x[j + 8] ^ x[j + 12];
      x[j + 4] ^= x[j + 12];
    }
  };
  for (int h = 0; h < 32; h++) {
    int j = dec ? 31 - h : h;
    if (!dec)
      mix();
    x[4] ^= r[j % 15];
    x[5] ^= "1425673"[j % 7] - '0';
    x = x ^ (j % 2 ? b : a) ^ ((j & 2) ? perm(t, q) : t);
    if (dec)
      mix();
    if (h < 31) {
      x = perm(x, p);
      for (auto &v : x)
        v = s[v];
    }
  }
  return x;
}
N qarma(N x, u64 w, N k, N t, bool dec) {
  N a = split64(w), b = split64(rotr(w, 1) ^ (w >> 63)),
    s = split64(0x0e2a9f8b6437dc15), p = split64(0x0b6da1c75e38f492),
    q = split64(0x65ef01237cd489ab), alpha = split64(0xc0ac29b7c97c50dd);
  u64 rc[] = {0, 0x13198a2e03707344, 0xa4093822299f31d0, 0x082efa98ec4e6c89,
              0x452821e638d01377};
  auto mix = [](N y) {
    N z{};
    for (int j = 0; j < 16; j++)
      for (int h = 1; h <= 3; h++) {
        int v = y[(j + 4 * h) % 16], d = h == 2 ? 2 : 1;
        z[j] ^= ((v << d) | (v >> (4 - d))) & 15;
      }
    return z;
  };
  N mid = k;
  if (dec) {
    swap(a, b);
    mid = mix(k);
    k = k ^ alpha;
  }
  auto round = [&](N key, int j, bool inv) {
    if (!inv) {
      x = x ^ key;
      if (j)
        x = mix(perm(x, p));
      for (auto &v : x)
        v = s[v];
    } else {
      for (auto &v : x)
        v = find(s.begin(), s.end(), v) - s.begin();
      if (j)
        x = perm(mix(x), p, true);
      x = x ^ key;
    }
  };
  x = x ^ a;
  N keys[5];
  for (int j = 0; j < 5; j++) {
    keys[j] = t ^ k ^ split64(rc[j]);
    round(keys[j], j, false);
    t = perm(t, q);
    for (int h : {0, 1, 3, 4, 8, 11, 13}) {
      int v = t[h];
      t[h] = (v >> 1) | (((v ^ (v >> 1)) & 1) << 3);
    }
  }
  round(b ^ t, 5, false);
  x = perm(mix(perm(x, p)) ^ mid, p, true);
  round(a ^ t, 5, true);
  for (int j = 4; j >= 0; j--)
    round(keys[j] ^ alpha, j, true);
  return x ^ b;
}
B tweak(int i, B m, B key, B iv, bool dec) {
  B out;
  u64 w = integer(key.substr(0, 8));
  auto k = split64(integer(key.substr(8))), t = split64(integer(iv));
  for (int j = 0; j < m.size(); j += 8) {
    auto x = split64(integer(m.substr(j, 8)));
    auto z = i == 45 ? craft(x, split64(w), k, t, dec) : qarma(x, w, k, t, dec);
    for (int h = 0; h < 16; h += 2)
      out += char(z[h] * 16 + z[h + 1]);
  }
  return out;
}
} // namespace pq
