#pragma once
#include "classics.hpp"
#include <gmpxx.h>
#include <random>
// Educational instances only. Small parameters and variable-time arithmetic.
// The callback transports each serialized ciphertext through KDBI before
// decryption.
namespace pq {
using Z = mpz_class;
using Gate = function<B(B)>;
inline Z num(const B &s) {
  Z x;
  mpz_import(x.get_mpz_t(), s.size(), 1, 1, 1, 0, s.data());
  return x;
}
inline B bytes(Z x, int w = 144) {
  check(x >= 0);
  auto h = x.get_str(16);
  check(h.size() <= size_t(w * 2));
  return unhex(B(w * 2 - h.size(), '0') + h);
}
inline Z mod(Z x, Z m) {
  Z v;
  mpz_mod(v.get_mpz_t(), x.get_mpz_t(), m.get_mpz_t());
  return v;
}
inline Z powm(Z x, Z e, Z n) {
  Z v;
  mpz_powm(v.get_mpz_t(), x.get_mpz_t(), e.get_mpz_t(), n.get_mpz_t());
  return v;
}
inline Z inv(Z x, Z n) {
  Z v;
  check(mpz_invert(v.get_mpz_t(), x.get_mpz_t(), n.get_mpz_t()) != 0);
  return v;
}
inline Z prime(int n) {
  for (;;) {
    Z z = num(randomBytes(n / 8));
    mpz_setbit(z.get_mpz_t(), n - 1);
    mpz_nextprime(z.get_mpz_t(), z.get_mpz_t());
    if (z % 4 == 3 && mpz_sizeinbase(z.get_mpz_t(), 2) == size_t(n))
      return z;
  }
}
inline Z unit(Z n) {
  for (;;) {
    Z x = num(randomBytes(144)) % (n - 1) + 1;
    if (gcd(x, n) == 1)
      return x;
  }
}
inline Z lucas(Z x, Z j, Z n) {
  Z a = 2, b = x;
  for (char c : j.get_str(2)) {
    Z z = mod(a * b - x, n);
    if (c == '0') {
      a = mod(a * a - 2, n);
      b = z;
    } else {
      b = mod(b * b - 2, n);
      a = z;
    }
  }
  return a;
}
inline B numbers(int i, const B &data, const Gate &gate) {
  Z m = num(data);
  B t, o;
  if (i == 93) {
    for (U x : data) {
      int s = 0;
      for (int j = 0; j < 8; j++)
        if ((x >> j) & 1)
          s += ((3 << j) * 37) % 881;
      t += bytes(s);
    }
    t = gate(t);
    for (size_t j = 0; j < t.size(); j += 144)
      o += bytes(mod(num(t.substr(j, 144)) * inv(37, 881), 881) / 3, 1);
    return o;
  }
  if (i == 98) {
    int f[] = {2, 3, 5, 7, 11, 13, 17, 19};
    Z p = prime(64), s = 3;
    while (gcd(s, p - 1) != 1)
      s += 2;
    for (U x : data) {
      Z y = 1;
      for (int j = 0; j < 8; j++)
        if (x >> j & 1)
          y *= f[j];
      t += bytes(powm(y, inv(s, p - 1), p), 8);
    }
    t = gate(t);
    for (size_t j = 0; j < t.size(); j += 8) {
      Z y = powm(num(t.substr(j, 8)), s, p);
      U b = 0;
      for (int h = 0; h < 8; h++)
        if (y % f[h] == 0)
          b |= 1 << h;
      o += b;
    }
    return o;
  }
  if (i == 88) {
    Z p = prime(288), q = prime(288), n = p * q,
      l = lcm(lcm(p + 1, p - 1), lcm(q + 1, q - 1)), e = 65537;
    while (gcd(l, e) != 1)
      e += 2;
    return bytes(lucas(num(gate(bytes(lucas(m, e, n), 72))), inv(e, l), n),
                 data.size());
  }
  if (i == 46 || i == 55) {
    Z p = (Z(1) << 521) - 1, x = unit(p - 1), y = unit(p - 1), z = unit(p - 1),
      w = unit(p - 1), k = unit(p - 1), r = unit(p - 1);
    Z A = powm(5, r, p), D = powm(7, r, p),
      C = (m + 1) * powm(powm(5, k, p), r, p) % p;
    t = bytes(A);
    if (i == 46)
      t += bytes(D);
    t += bytes(C);
    if (i == 46) {
      Z h = num(sha(t));
      Z a = powm(5, x, p) * powm(7, y, p) % p,
        b = powm(5, z, p) * powm(7, w, p) % p;
      t += bytes(powm(a, r, p) * powm(b, r * h, p) % p);
    }
    t = gate(t);
    Z a = num(t.substr(0, 144)), v = num(t.substr(i == 46 ? 288 : 144, 144));
    if (i == 46) {
      Z h = num(sha(t.substr(0, 432)));
      check(powm(a, x + h * z, p) *
                powm(num(t.substr(144, 144)), y + h * w, p) % p ==
            num(t.substr(432)));
    }
    return bytes(v * inv(powm(a, k, p), p) % p - 1, 32);
  }
  Z p = prime(i == 104 ? 320 : 192), q = prime(i == 104 ? 320 : 192);
  if (i == 29) {
    while ((p - 1) % 3 != 0 || (p - 1) % 9 == 0)
      p = prime(192);
    while ((q - 1) % 3 == 0)
      q = prime(192);
  }
  Z n = p * q;
  auto crt = [&](Z a, Z b) -> Z { return mod(a + (b - a) * p * inv(p, q), n); };
  if (i == 29) {
    Z e = (p - 1) * (q - 1) / 3, y = unit(n);
    while (powm(y, e, n) == 1)
      y = unit(n);
    map<Z, int> lookup;
    for (int j = 0; j < 3; j++)
      lookup[powm(y, e * j, n)] = j;
    for (int j = 0; j < 162; j++) {
      t += bytes(powm(y, m % 3, n) * powm(unit(n), 3, n) % n);
      m /= 3;
    }
    check(m == 0);
    t = gate(t);
    Z val = 0;
    for (int j = 161; j >= 0; j--)
      val = val * 3 + lookup.at(powm(num(t.substr(j * 144, 144)), e, n));
    return bytes(val, 32);
  }
  if (i == 65) {
    for (int j = 0; j < 256; j++)
      t += bytes(mod(
          powm(unit(n), 2, n) * (mpz_tstbit(m.get_mpz_t(), j) ? -1 : 1), n));
    t = gate(t);
    Z r = 0;
    for (int j = 0; j < 256; j++)
      if (powm(num(t.substr(j * 144, 144)), (p - 1) / 2, p) != 1)
        mpz_setbit(r.get_mpz_t(), j);
    return bytes(r, 32);
  }
  if (i == 32) {
    auto run = [&](Z seed, Z v) {
      for (int j = 0; j < 256; j++) {
        seed = seed * seed % n;
        if (seed % 2 != 0)
          mpz_combit(v.get_mpz_t(), j);
      }
      return pair<Z, Z>{seed * seed % n, v};
    };
    auto [u, v] = run(powm(unit(n), 2, n), m);
    t = gate(bytes(u) + bytes(v));
    Z last = num(t.substr(0, 144));
    auto root = [&](Z a) {
      return powm(last, powm((a + 1) / 4, 257, a - 1), a);
    };
    return bytes(run(crt(root(p), root(q)), num(t.substr(144))).second, 32);
  }
  if (i == 117) {
    Z v = (m << 64) + num(sha(data).substr(0, 8)),
      c = num(gate(bytes(v * v % n))), a = powm(c, (p + 1) / 4, p),
      b = powm(c, (q + 1) / 4, q);
    for (int s : {1, -1})
      for (int h : {1, -1}) {
        Z r = crt(s * a, h * b);
        if (r < (Z(1) << 320) &&
            sha(bytes(r >> 64, 32)).substr(0, 8) == bytes(r, 40).substr(32))
          return bytes(r >> 64, 32);
      }
    throw runtime_error("Rabin ambiguity");
  }
  if (i == 104) {
    n *= p;
    auto log = [&](Z v) -> Z { return (powm(v, p - 1, p * p) - 1) / p; };
    Z g = unit(n);
    while (log(g) == 0)
      g = unit(n);
    Z c = powm(g, m, n) * powm(powm(g, n, n), unit(n), n) % n;
    return bytes(log(num(gate(bytes(c)))) * inv(log(g), p) % p, 32);
  }
  check(i == 47 || i == 106);
  Z ord = lcm(p - 1, q - 1), u = n;
  if (i == 47)
    u *= n;
  Z md = u * n;
  Z c = powm(1 + n, m, md) * powm(unit(n), u, md) % md;
  Z v = (powm(num(gate(bytes(c))), ord, md) - 1) / n;
  if (i == 47) {
    Z r = v % n;
    v -= n * (r * (r - 1) / 2);
  }
  return bytes(mod(v * inv(ord, u), u), 32);
}
// N=11 cyclic convolution and Newton lifting over Z/128Z.
using Poly = array<int, 11>;
inline Poly mul(Poly a, Poly b) {
  Poly c{};
  for (int i = 0; i < 11; i++)
    for (int j = 0; j < 11; j++)
      c[i] = (c[i] + a[j] * b[(11 + i - j) % 11]) & 127;
  return c;
}
inline B codes(int i, const B &data, const Gate &gate) {
  B out, t;
  mt19937 rng(integer(randomBytes(4)));
  if (i == 102) {
    Poly f = {1, 3, -3}, g = {1, 0, -1}, one = {1}, v{};
    for (int j = 0; j < 2048; ++j) {
      for (int a = 0; a < 11; a++)
        v[a] = j >> a & 1;
      auto c = mul(f, v);
      for (auto &x : c)
        x &= 1;
      if (c == one)
        break;
    }
    for (int j = 0; j < 3; j++) {
      auto c = mul(f, v);
      for (int h = 0; h < 11; h++)
        c[h] = 2 * one[h] - c[h];
      v = mul(v, c);
    }
    check(mul(f, v) == one);
    auto h = mul(v, g);
    for (U x : data) {
      Poly r{};
      int a = rng() % 11;
      r[a] = 1;
      r[(a + 1 + rng() % 10) % 11] = -1;
      auto c = mul(r, h);
      for (int j = 0; j < 11; j++)
        t += char((3 * c[j] + ((x >> j) & 1)) & 127);
    }
    t = gate(t);
    for (size_t j = 0; j < t.size(); j += 11) {
      Poly c{};
      for (int k = 0; k < 11; k++)
        c[k] = U(t[j + k]);
      auto a = mul(f, c);
      int val = 0;
      for (int k = 0; k < 11; k++)
        val |= (((a[k] + 64) % 128 - 64 + 66) % 3) << k;
      out += char(val);
    }
    return out;
  }
  array<int, 7> p = {0, 1, 2, 3, 4, 5, 6};
  shuffle(p.begin(), p.end(), rng);
  if (i == 99) {
    for (U x : data) {
      int s = find(p.begin(), p.end(), x) - p.begin() + 1;
      t += char(s ^ (s >> 1));
    }
    for (U v : gate(t))
      out += char(p.at((v ^ (v >> 1) ^ (v >> 2)) - 1));
    return out;
  }
  vector<int> nib;
  for (U c : data) {
    nib.push_back(c >> 4);
    nib.push_back(c & 15);
  }
  if (i == 42) { // GF(7)[t]/(t^2+1), shuffled multiplicative pair encoding.
    int logs[49] = {};
    for (int g = 1; g < 49; g++) {
      int z = 7, j = 0;
      do {
        logs[z] = j++;
        int a = z / 7, b = z % 7;
        z = 7 * ((a * (g / 7) - b * (g % 7) + 49) % 7) +
            (a * (g % 7) + b * (g / 7)) % 7;
      } while (z != 7 && j < 48);
      if (j == 48)
        break;
    }
    map<int, int> decode;
    vector<int> pub;
    int offset = rng() % 48;
    for (int a = 0; a < 7; a++)
      for (int b = a; b < 7; b++) {
        int c = (logs[7 * p[a] + 1] + logs[7 * p[b] + 1] + 2 * offset) % 48;
        decode[c] = pub.size();
        pub.push_back(c);
      }
    check(decode.size() == 28);
    for (int z : nib)
      t += char(pub[z]);
    t = gate(t);
    for (size_t j = 0; j < t.size(); j += 2)
      out += char(16 * decode.at(t[j]) + decode.at(t[j + 1]));
    return out;
  }
  check(i == 92);
  int pos[] = {2, 4, 5, 6};
  auto syn = [](int v) {
    int s = 0;
    for (int j = 0; j < 7; j++)
      if (v >> j & 1)
        s ^= j + 1;
    return s;
  };
  for (int z : nib) {
    int v = z ^ (z >> 1), word = 0;
    for (int j = 0; j < 4; j++)
      word |= (v >> j & 1) << pos[j];
    int s = syn(word);
    word ^= (s & 3) ^ ((s & 4) << 1);
    int y = 1 << (rng() % 7);
    for (int j = 0; j < 7; j++)
      y ^= (word >> j & 1) << p[j];
    t += char(y);
  }
  int h = -1;
  for (U y : gate(t)) {
    int w = 0, v = 0;
    for (int j = 0; j < 7; j++)
      w |= (y >> p[j] & 1) << j;
    check(syn(w));
    w ^= 1 << (syn(w) - 1);
    for (int j = 0; j < 4; j++)
      v |= (w >> pos[j] & 1) << j;
    int z = v ^ (v >> 1) ^ (v >> 2) ^ (v >> 3);
    if (h < 0)
      h = z;
    else {
      out += char(h * 16 + z);
      h = -1;
    }
  }
  return out;
}
} // namespace pq
