#pragma once
#include "modern.hpp"
namespace pq {
// MICKEY 2.0 uses two 100-bit registers and MSB-first input.
B mickey(B x, B key, B iv) {
  auto constant = [](B s) {
    u128 v = 0;
    for (U b : unhex("0" + s))
      v = v * 256 + b;
    return v;
  };
  u128 mask = (u128(1) << 100) - 1, r = 0, s = 0,
       taps = constant("3df87818fb55466601279327b"),
       c0 = constant("6057ebfea7942a8096aa97a30"),
       c1 = constant("191c23dd7e3a21d63dd629e9a"),
       fb[] = {constant("19cec5802af4a93819ffa7faf"),
               constant("840fbc52b4911b0634c8cb877")};
  auto clock = [&](int b, int mix) {
    int y = (r ^ s) & 1, cr = ((s >> 34) ^ (r >> 67)) & 1,
        cs = ((s >> 67) ^ (r >> 33)) & 1,
        fr = (r >> 99) ^ b ^ ((s >> 50) & mix), fs = (s >> 99) ^ b;
    r = ((r << 1) ^ (cr ? r : 0) ^ (fr ? taps : 0)) & mask;
    s = ((s << 1) ^ ((s ^ c0) & ((s >> 1) ^ c1) & ((u128(1) << 99) - 2)) ^
         (fs ? fb[cs] : 0)) &
        mask;
    return y;
  };
  for (U c : iv + key)
    for (int h = 7; h >= 0; h--)
      clock((c >> h) & 1, 1);
  for (int h = 0; h < 100; h++)
    clock(0, 1);
  for (char &c : x)
    for (int h = 7; h >= 0; h--)
      c ^= clock(0, 0) << h;
  return x;
}
// Phelix, whole tag, no associated data. History retains the delayed word.
B phelix(B x, B key, B iv, bool dec) {
  using Words = array<u32, 5>;
  auto half = [](Words w, u32 k, u32 l) {
    auto [a, b, c, d, e] = w;
    a += d ^ k;
    d = rotl(d, 15);
    b += e;
    e = rotl(e, 25);
    c ^= a;
    a = rotl(a, 9);
    d ^= b;
    b = rotl(b, 10);
    e += c;
    c = rotl(c, 17);
    a ^= d + l;
    d = rotl(d, 30);
    b ^= e;
    e = rotl(e, 13);
    c += a;
    a = rotl(a, 20);
    d += b;
    b = rotl(b, 11);
    e ^= c;
    c = rotl(c, 5);
    return Words{a, b, c, d, e};
  };
  u32 k[8]{}, n[8]{}, history[3]{}, len = key.size();
  check(len <= 32 && iv.size() == 16 && (!dec || x.size() >= 16));
  memcpy(k, key.data(), len);
  memcpy(n, iv.data(), 16);
  for (int i = 0; i < 8; i++) {
    auto w = half(half({k[0], k[1], k[2], k[3], 64 + len}, 0, 0), 0, 0);
    for (int j = 0; j < 4; j++) {
      swap(k[j], k[j + 4]);
      k[j] ^= w[j];
    }
  }
  Words z;
  for (int j = 0; j < 4; j++) {
    n[4 + j] = j - n[j];
    z[j] = k[j + 3] ^ n[j];
  }
  z[4] = k[7];
  B out, tag, msg = x.substr(0, x.size() - (dec ? 16 : 0));
  int count = (msg.size() + 3) / 4;
  for (int i = -8; i < count + 12; i++) {
    if (i == count)
      z[0] ^= 0x912d94f1;
    auto y = half(z, 0, k[i & 7]);
    int j = (i + 9) % 3;
    u32 stream = y[4] + history[j], word = 0;
    history[j] = z[4];
    if (i >= 0 && i < count) {
      auto a = msg.substr(i * 4, 4), b = xorBytes(a, little(stream));
      out += b;
      memcpy(&word, (dec ? b : a).data(), a.size());
    }
    if (i >= count) {
      word = msg.size() % 4;
      if (i >= count + 8)
        tag += little(stream ^ word);
    }
    z = half(y, word,
             k[(i + 4) & 7] + n[i & 7] + ((i & 3) == 1 ? 4 * len : 0) + i + 8);
  }
  if (dec)
    check(same(tag, x.substr(msg.size())), "Phelix tag");
  return dec ? out : out + tag;
}
B safer(B data, B key, bool dec) {
  U k[15][16]{}, master[17]{};
  memcpy(master, key.data(), 16);
  memcpy(k[0], master, 16);
  for (int j = 0; j < 16; j++)
    master[16] ^= master[j];
  for (int r = 1; r <= 14; r++) {
    for (U &b : master)
      b = rotl(b, 3);
    for (int j = 0; j < 16; j++)
      k[r][j] = master[(j + r) % 17] + EXP[EXP[(17 * (r + 1) + j + 1) % 256]];
  }
  for (int h = 0; h < data.size(); h += 16) {
    U *x = ptr(data) + h;
    auto outer = [](int i) { return i % 4 == 0 || i % 4 == 3; };
    auto mix = [&](int r, bool first) {
      for (int j = 0; j < 16; j++)
        x[j] = outer(j) == first ? x[j] ^ k[r][j]
                                 : x[j] + (dec ? -k[r][j] : k[r][j]);
    };
    auto diffuse = [&]() {
      U v[16]{};
      for (int j = 0; j < 16; j++)
        for (int a = 0; a < 16; a++)
          v[j] += x[a] * (dec ? INV : MAT)[a][j];
      memcpy(x, v, 16);
    };
    if (dec)
      mix(14, true);
    for (int a = 0; a < 7; a++) {
      int j = dec ? 6 - a : a;
      if (dec)
        diffuse();
      mix(2 * j + dec, !dec);
      for (int b = 0; b < 16; b++)
        x[b] = (outer(b) != dec ? EXP : LOG)[x[b]];
      mix(2 * j + !dec, dec);
      if (!dec)
        diffuse();
    }
    if (!dec)
      mix(14, true);
  }
  return data;
}
// Field doubling with the x^128+x^7+x^2+x+1 reduction polynomial.
B dbl(B x) {
  auto h = U(x[0]) >> 7;
  for (int j = 0; j < 16; j++)
    x[j] = U(x[j]) * 2 + (j == 15 ? 0 : U(x[j + 1]) >> 7);
  if (h)
    x[15] ^= 0x87;
  return x;
}
B pmacSiv(B data, B key, B ad, bool dec) {
  auto aes = [&](B a) {
    return evp("AES-128-ECB", a, key.substr(0, 16), "", false);
  };
  B zero(16, 0), L = aes(zero), inv = L;
  for (int j = 15; j >= 0; j--)
    inv[j] = (U(L[j]) >> 1) | (j ? U(L[j - 1]) << 7 : 0);
  if (L[15] & 1) {
    inv[0] ^= 128;
    inv[15] ^= 67;
  }
  auto pmac = [&](B s) {
    B sum = zero, off = zero;
    unsigned c = 1;
    while (s.size() > 16) {
      auto l = L;
      for (int j = countr_zero(c++); j; j--)
        l = dbl(l);
      off = xorBytes(off, l);
      sum = xorBytes(sum, aes(xorBytes(off, s)));
      s.erase(0, 16);
    }
    if (s.size() == 16)
      s = xorBytes(s, inv);
    else {
      s += char(128);
      s.resize(16);
    }
    return aes(xorBytes(sum, s));
  };
  auto tag = [&](B m) {
    B d = xorBytes(dbl(pmac(zero)), pmac(ad));
    if (m.size() < 16) {
      m += char(128);
      m.resize(16);
      m = xorBytes(m, dbl(d));
    } else
      m.replace(m.size() - 16, 16, xorBytes(d, m.substr(m.size() - 16)));
    return pmac(m);
  };
  B t = dec ? data.substr(0, 16) : tag(data), iv = t;
  iv[8] &= 127;
  iv[12] &= 127;
  auto out = evp("AES-128-CTR", dec ? data.substr(16) : data, key.substr(16),
                 iv, false);
  if (dec)
    check(same(tag(out), t), "PMAC-SIV tag");
  return dec ? out : t + out;
}
} // namespace pq
