#pragma once
#include "kdbi.hpp"
// Historical teaching profiles. Fixed alphabets and public keys are
// intentional.
namespace pq {
inline B classical(int i, B t, bool dec) {
  int n = t.size(), sg = dec ? -1 : 1;
  B A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", S = "ABCDEFGHIKLMNOPQRSTUVWXYZ",
    K = "CIPHER", out;
  if (i == 6 || i == 7 || i == 44 || i == 118 || i == 128 || i == 139) {
    B labels = i == 6 ? "ADFGVX" : "ADFGX", sq = i == 6 ? A + "0123456789" : S;
    int w = labels.size();
    if ((i == 6 || i == 7) && !dec) {
      for (char c : t) {
        auto j = sq.find(c);
        out += labels[j / w];
        out += labels[j % w];
      }
      t = out;
      n = t.size();
    }
    vector<int> p(n);
    iota(p.begin(), p.end(), 0);
    auto index = [&](int j) -> int {
      return i == 118 ? "0121"[j % 4] : i == 139 ? j % 4 : K[j % 6];
    };
    stable_sort(p.begin(), p.end(),
                [&](int a, int b) { return index(a) < index(b); });
    if (i == 128) {
      check(n == 12);
      p = {0, 1, 2, 3, 7, 11, 10, 9, 8, 4, 5, 6};
    }
    out.resize(n);
    for (int j = 0; j < n; j++)
      out[dec ? p[j] : j] = t[dec ? j : p[j]];
    if (dec && (i == 6 || i == 7)) {
      t = out;
      out.clear();
      for (int j = 0; j < n; j += 2)
        out += sq.at(labels.find(t[j]) * w + labels.find(t[j + 1]));
    }
    return out;
  }
  if (i == 27) {
    if (dec)
      for (int j = 0; j < n; j += 5) {
        int v = 0;
        for (int a = 0; a < 5; a++)
          v = 2 * v + t[j + a] - 'A';
        out += A.at(v);
      }
    else
      for (char c : t)
        for (int j = 4; j >= 0; j--)
          out += char('A' + ((c - 'A') >> j & 1));
    return out;
  }
  if (i == 159 || i == 30) {
    int r = i == 159 ? 3 : 2, b = r == 3 ? 3 : 5;
    B sq = r == 3 ? A + "." : S;
    vector<int> z(r * n);
    for (int j = 0; j < n; j++) {
      int v = sq.find(t[j]);
      for (int h = r - 1; h >= 0; h--) {
        z[dec ? r * j + h : h * n + j] = v % b;
        v /= b;
      }
    }
    for (int j = 0; j < n; j++) {
      int v = 0;
      for (int h = 0; h < r; h++)
        v = v * b + z[dec ? h * n + j : r * j + h];
      out += sq.at(v);
    }
    return out;
  }
  if (i == 100) {
    auto number = [&](char c) {
      int j = S.find(c);
      return 11 + 10 * (j / 5) + j % 5;
    };
    for (int j = 0; j < n; j += dec ? 3 : 1) {
      int v = number(K[(dec ? j / 3 : j) % 6]);
      if (dec) {
        int p = stoi(t.substr(j, 3)) - v;
        out += S.at(5 * (p / 10 - 1) + p % 10 - 1);
      } else
        out += to_string(1000 + v + number(t[j])).substr(1);
    }
    return out;
  }
  if (i == 74) {
    int m[2][9] = {{6, 24, 1, 13, 16, 10, 20, 17, 15},
                   {8, 5, 10, 21, 8, 21, 21, 12, 8}};
    for (int j = 0; j < n; j += 3)
      for (int h = 0; h < 9; h += 3) {
        int v = 0;
        for (int l = 0; l < 3; l++)
          v += m[dec][l + h] * (t[j + l] - 65);
        out += A[v % 26];
      }
    return out;
  }
  if (i == 60 || i == 110) {
    auto square = [&](B k) {
      B r;
      for (char a : k + S)
        if (r.find(a) == B::npos)
          r += a;
      return r;
    };
    B u = square(K), v = i == 60 ? square("SECRET") : u;
    for (int j = 0; j < n; j += 2) {
      int a = ((dec || i == 110) ? u : S).find(t[j]),
          b = ((dec || i == 110) ? v : S).find(t[j + 1]);
      int r = a / 5, c = a % 5, s = b / 5, d = b % 5;
      if (i == 110 && r == s) {
        c = (c + sg + 5) % 5;
        d = (d + sg + 5) % 5;
      } else if (i == 110 && c == d) {
        r = (r + sg + 5) % 5;
        s = (s + sg + 5) % 5;
      } else
        swap(c, d);
      out += (dec && i == 60 ? S : u).at(5 * r + c);
      out += (dec && i == 60 ? S : v).at(5 * s + d);
    }
    return out;
  }
  for (int j = 0; j < n; j++) {
    int a = t[j] - 65, b = K[j % 6] - 65, v;
    switch (i) {
    case 20:
      v = dec ? 21 * (a - 8) : 5 * a + 8;
      break;
    case 25:
      v = 25 - a;
      break;
    case 26:
      if (j >= 6)
        b = (dec ? out : t)[j - 6] - 65;
      [[fallthrough]];
    case 164:
      v = a + sg * b;
      break;
    case 28:
      v = b - a;
      break;
    case 33:
      v = a + sg * 3;
      break;
    case 111:
      v = a < 13 ? 13 + (a + b / 2) % 13 : (a - b / 2) % 13;
      break;
    case 126:
      v = a + 13;
      break;
    case 127:
      out += 33 + (t[j] - 33 + 47) % 94;
      continue;
    default:
      throw runtime_error("bad profile");
    }
    out += A[(v + 260) % 26];
  }
  return out;
}
using u32 = uint32_t;
using u64 = uint64_t;
using u128 = __uint128_t;
inline u32 le32(const B &x, size_t j) {
  u32 v = 0;
  memcpy(&v, x.data() + j, 4);
  return v;
}
inline B little(u32 x) { return B((char *)&x, 4); }
inline B light(int i, B x, B k, B iv, bool dec) {
  if (i == 160) {
    int s[288] = {};
    for (int j = 0; j < 80; j++) {
      s[j] = Bits{k, 80}.get(j);
      s[93 + j] = Bits{iv, 80}.get(j);
    }
    s[285] = s[286] = s[287] = 1;
    for (int j = -1152; j < int(x.size() * 8); j++) {
      int a = s[65] ^ s[92], b = s[161] ^ s[176], c = s[242] ^ s[287];
      if (j >= 0)
        x[j / 8] ^= (a ^ b ^ c) << (j % 8);
      a ^= (s[90] & s[91]) ^ s[170];
      b ^= (s[174] & s[175]) ^ s[263];
      c ^= (s[285] & s[286]) ^ s[68];
      memmove(s + 1, s, 287 * sizeof(int));
      s[0] = c;
      s[93] = a;
      s[177] = b;
    }
    return x;
  }
  if (i == 171) {
    int n = x.size() / 4;
    check(n >= 2 && x.size() % 4 == 0);
    vector<u32> v(n);
    memcpy(v.data(), x.data(), x.size());
    int rounds = 6 + 52 / n;
    for (int r = 0; r < rounds; r++) {
      u32 total = (dec ? rounds - r : r + 1) * 0x9e3779b9U;
      for (int j = 0; j < n; j++) {
        int p = dec ? n - 1 - j : j;
        u32 z = v[(p + n - 1) % n], y = v[(p + 1) % n];
        u32 m =
            (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^
            ((total ^ y) + (le32(k, 4 * ((p & 3) ^ ((total >> 2) & 3))) ^ z));
        v[p] += dec ? -m : m;
      }
    }
    memcpy(x.data(), v.data(), x.size());
    return x;
  }
  B out;
  if (i == 112) {
    int box[] = {12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2}, inv[16];
    u128 reg = 0;
    for (U a : k)
      reg = reg * 256 + a;
    u64 keys[32];
    for (int j = 0; j < 16; j++)
      inv[box[j]] = j;
    for (int j = 0; j < 32; j++) {
      keys[j] = reg >> 16;
      reg = ((reg << 61) | (reg >> 19)) & ((u128(1) << 80) - 1);
      reg = (u128(box[reg >> 76]) << 76) ^ (reg & ((u128(1) << 76) - 1)) ^
            ((j + 1) << 15);
    }
    auto sub = [&](u64 x) {
      u64 y = 0;
      for (int j = 0; j < 64; j += 4)
        y |= u64((dec ? inv : box)[(x >> j) & 15]) << j;
      return y;
    };
    auto perm = [&](u64 x) {
      u64 y = x & (u64(1) << 63);
      for (int j = 0; j < 63; j++)
        y |= ((x >> j) & 1) << (j * (dec ? 4 : 16) % 63);
      return y;
    };
    for (size_t j = 0; j < x.size(); j += 8) {
      u64 a = integer(x.substr(j, 8));
      if (dec)
        a ^= keys[31];
      for (int h = 0; h < 31; h++)
        a = dec ? sub(perm(a)) ^ keys[30 - h] : perm(sub(a ^ keys[h]));
      out += be(dec ? a : a ^ keys[31]);
    }
    return out;
  }
  using W = uint16_t;
  vector<W> w, l;
  for (int j = 6; j >= 0; j -= 2)
    w.push_back(integer(k.substr(j, 2)));
  if (i == 143) {
    B z = "11111010001001010110000111001101";
    for (int j = 0; j < 28; j++) {
      W v = rotr(w.back(), 3) ^ w[j + 1];
      w.push_back(65532 ^ (z[j] - 48) ^ w[j] ^ v ^ rotr(v, 1));
    }
  } else {
    l = {w[1], w[2], w[3]};
    w.resize(1);
    for (int j = 0; j < 21; j++) {
      l.push_back((rotr(l[j], 7) + w[j]) ^ j);
      w.push_back(rotl(w[j], 2) ^ l.back());
    }
  }
  if (dec)
    reverse(w.begin(), w.end());
  for (size_t j = 0; j < x.size(); j += 4) {
    W a = integer(x.substr(j, 2)), b = integer(x.substr(j + 2, 2));
    for (W r : w) {
      if (i == 143) {
        if (dec)
          swap(a, b);
        b ^= (rotl(a, 1) & rotl(a, 8)) ^ rotl(a, 2) ^ r;
        if (!dec)
          swap(a, b);
      } else if (dec) {
        b = rotr(W(a ^ b), 2);
        a = rotl(W((a ^ r) - b), 7);
      } else {
        a = (rotr(a, 7) + b) ^ r;
        b = rotl(b, 2) ^ a;
      }
    }
    out += be(a, 2) + be(b, 2);
  }
  return out;
}
} // namespace pq
