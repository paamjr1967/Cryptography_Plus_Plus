#pragma once
// KDBI3: binary-safe envelope primitives. No base decryption key is needed.
#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <numeric>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <set>
#include <sstream>
#include <vector>
namespace pq {
using namespace std;
using B = string;
using U = unsigned char;
using Key = shared_ptr<EVP_PKEY>;
using Roles = array<B, 3>;
constexpr size_t limit = 1 << 20, fixed = 1190;
const B magic = "KDBI\3\3", domain = "KDBI3 envelope";
inline U *ptr(B &s) { return reinterpret_cast<U *>(s.data()); }
inline const U *ptr(const B &s) {
  return reinterpret_cast<const U *>(s.data());
}
inline void
check(bool ok,
      const char *why = "invalid input or cryptographic operation failed") {
  if (!ok)
    throw runtime_error(why);
}
inline B randomBytes(size_t n) {
  B s(n, 0);
  check(RAND_bytes(ptr(s), int(n)) == 1);
  return s;
}
inline B be(uint64_t x, int n = 8) {
  B r(n, 0);
  while (n) {
    r[--n] = char(x);
    x >>= 8;
  }
  return r;
}
inline uint64_t integer(const B &s) {
  uint64_t n = 0;
  for (U c : s)
    n = n * 256 + c;
  return n;
}
inline B hex(const B &s) {
  B r;
  const char *t = "0123456789abcdef";
  for (U c : s) {
    r += t[c >> 4];
    r += t[c & 15];
  }
  return r;
}
inline B unhex(const B &s) {
  check(s.size() % 2 == 0);
  B r;
  for (size_t i = 0; i < s.size(); i += 2)
    r += char(stoul(s.substr(i, 2), nullptr, 16));
  return r;
}
inline B sha(const B &x) {
  B d(32, 0);
  check(EVP_Digest(x.data(), x.size(), ptr(d), nullptr, EVP_sha256(),
                   nullptr) == 1);
  return d;
}
inline B mac(const B &k, const B &x) {
  B d(32, 0);
  check(HMAC(EVP_sha256(), k.data(), int(k.size()), ptr(x), x.size(), ptr(d),
             nullptr));
  return d;
}
inline bool same(const B &a, const B &b) {
  return a.size() == b.size() &&
         CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}
inline Key own(EVP_PKEY *k) {
  check(k);
  return Key(k, EVP_PKEY_free);
}
inline Key generate(const B &name) {
  return own(EVP_PKEY_Q_keygen(nullptr, nullptr, name.c_str()));
}
inline B raw(const Key &k) {
  size_t n = 0;
  check(EVP_PKEY_get_raw_public_key(k.get(), nullptr, &n) == 1);
  B a(n, 0);
  check(EVP_PKEY_get_raw_public_key(k.get(), ptr(a), &n) == 1);
  return a;
}
inline Key publicKey(const B &name, const B &pk) {
  return own(EVP_PKEY_new_raw_public_key_ex(nullptr, name.c_str(), nullptr,
                                            ptr(pk), pk.size()));
}
inline B der(const Key &k) {
  // Canonical PKCS#8 ML-KEM-768 seed form for the legacy vault reader.
  if (EVP_PKEY_is_a(k.get(), "ML-KEM-768")) {
    B seed(64, 0);
    size_t n = 0;
    check(EVP_PKEY_get_octet_string_param(k.get(), "seed", ptr(seed), 64, &n) ==
              1 &&
          n == 64);
    return unhex("3054020100300b060960864801650304040204428040") + seed;
  }
  unique_ptr<PKCS8_PRIV_KEY_INFO, decltype(&PKCS8_PRIV_KEY_INFO_free)> info(
      EVP_PKEY2PKCS8(k.get()), PKCS8_PRIV_KEY_INFO_free);
  check(info != nullptr);
  int n = i2d_PKCS8_PRIV_KEY_INFO(info.get(), nullptr);
  check(n > 0);
  B b(n, 0);
  auto p = ptr(b);
  check(i2d_PKCS8_PRIV_KEY_INFO(info.get(), &p) == n);
  return b;
}
inline Key loadKey(const B &b) {
  auto p = ptr(b);
  auto k = own(d2i_AutoPrivateKey(nullptr, &p, long(b.size())));
  check(p == ptr(b) + b.size());
  return k;
}
using PC = unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
inline PC ctx(const Key &k) {
  auto c = EVP_PKEY_CTX_new(k.get(), nullptr);
  check(c);
  return PC(c, EVP_PKEY_CTX_free);
}
// FIPS 203. The generic test accepts all three sets. Version 3 fixes
// ML-KEM-768.
inline pair<B, B> encapsulate(const Key &pk) {
  auto c = ctx(pk);
  size_t q = 0, s = 0;
  check(EVP_PKEY_encapsulate_init(c.get(), nullptr) == 1 &&
        EVP_PKEY_encapsulate(c.get(), nullptr, &q, nullptr, &s) == 1);
  B Q(q, 0), S(s, 0);
  check(EVP_PKEY_encapsulate(c.get(), ptr(Q), &q, ptr(S), &s) == 1);
  return {Q, S};
}
inline B decapsulate(const Key &sk, const B &q) {
  auto c = ctx(sk);
  size_t n = 32;
  B s(n, 0);
  check(EVP_PKEY_decapsulate_init(c.get(), nullptr) == 1 &&
        EVP_PKEY_decapsulate(c.get(), ptr(s), &n, ptr(q), q.size()) == 1 &&
        n == 32);
  return s;
}
// Detached pure ML-DSA or SLH-DSA over a domain-separated complete envelope.
inline B signature(const Key &k, const B &envelope, const B *verify = nullptr) {
  unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> m(EVP_MD_CTX_new(),
                                                       EVP_MD_CTX_free);
  check(m != nullptr);
  B msg = "KDBI3 detached signature" + be(envelope.size()) + envelope;
  if (verify) {
    check(EVP_DigestVerifyInit(m.get(), nullptr, nullptr, nullptr, k.get()) ==
          1);
    check(EVP_DigestVerify(m.get(), ptr(*verify), verify->size(), ptr(msg),
                           msg.size()) == 1,
          "signature rejected");
    return {};
  }
  check(EVP_DigestSignInit(m.get(), nullptr, nullptr, nullptr, k.get()) == 1);
  size_t n = EVP_PKEY_get_size(k.get());
  B sig(n, 0);
  check(EVP_DigestSign(m.get(), ptr(sig), &n, ptr(msg), msg.size()) == 1);
  sig.resize(n);
  return sig;
}
inline Roles newRoles() {
  return {randomBytes(32), randomBytes(32), randomBytes(32)};
}
inline void validate(const Roles &r) {
  check(set<B>(r.begin(), r.end()).size() == 3);
  for (auto &k : r)
    check(k.size() == 32 && k.substr(0, 16) != B(16, 0));
}
inline B context(const B &pk, const B &suite, const B &id, uint64_t gen,
                 uint64_t i = 0, uint64_t count = 1) {
  check(!suite.empty() && !id.empty() && i < count);
  B data = "KDBI3 context";
  for (auto &v : {suite, sha(pk), id, be(gen), be(i), be(count)})
    data += be(v.size(), 4) + v;
  return sha(data);
}
struct Budget : runtime_error {
  Budget() : runtime_error("schedule exhausted") {}
};
// Reject octets 250..255 to eliminate decimal modulo bias. A zero never
// advances a source cursor.
struct Digits {
  B key, label, block;
  size_t left, index = 0, j = 0;
  unsigned zeros = 0;
  int operator()() {
    for (;;) {
      if (index == block.size()) {
        if (!left)
          throw Budget();
        --left;
        block = mac(key, label + be(j++));
        index = 0;
      }
      unsigned x = U(block[index++]);
      if (x >= 250)
        continue;
      x %= 10;
      zeros = x ? 0 : zeros + 1;
      if (zeros >= 128)
        throw Budget();
      return x;
    }
  }
};
struct Derivation {
  B prkPrefix, salt, qhash;
  const Roles &r;
  // RFC 5869 with a single expansion block (32 bytes).
  B derive(const B &label, int role = -1) const {
    B material = role < 0 ? r[0] + r[1] + r[2] : r[role];
    return mac(mac(salt, prkPrefix + material),
               "KDBI3 " + label + qhash + '\1');
  }
  Digits schedule(int i, size_t bytes) const {
    B role(1, char('A' + i));
    return {
        derive("schedule " + role, i), "KDBI3 digits " + role, {}, 16 + bytes};
  }
};
// Packed MSB-first bit array. No whole-object expansion to one byte per bit.
struct Bits {
  B a;
  size_t n = 0;
  bool get(size_t i) const { return (U(a[i / 8]) >> (7 - i % 8)) & 1; }
  void flip(size_t i) { a[i / 8] ^= char(128 >> (i % 8)); }
  void push(bool v) {
    if (n % 8 == 0)
      a += char(0);
    if (v)
      flip(n);
    ++n;
  }
  template <class F> void reverseBlocks(F &digit) {
    for (size_t p = 0; p < n;) {
      size_t w = min<size_t>(digit(), n - p);
      for (size_t i = 0; i < w / 2; ++i) {
        size_t x = p + i, y = p + w - i - 1;
        if (get(x) != get(y)) {
          flip(x);
          flip(y);
        }
      }
      p += w;
    }
  }
  template <class F> void toggle(F &digit) {
    for (size_t i = 0; i < n;) {
      int d = digit();
      i += d;
      if (d && i <= n)
        flip(i - 1);
    }
  }
};
// Replay the identical partition in both directions. Equality inserts a final
// dummy, overshoot does not.
template <class F, class G>
Bits layout(const Bits &in, size_t n, F &digit, G &noise, bool inverse) {
  Bits out;
  out.a.reserve(in.a.size());
  size_t p = 0, used = 0;
  while (used < n) {
    size_t d = digit(), left = n - used, w = min(left, d);
    check(p + w <= in.n);
    for (size_t j = 0; j < w; ++j)
      out.push(in.get(p++));
    used += w;
    if (d <= left) {
      if (inverse)
        ++p;
      else
        out.push(noise());
    }
    if (!inverse && out.n > 2 * n + 128)
      throw Budget();
  }
  check(p == in.n);
  return out;
}
using Cipher = unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
inline Cipher cipher() {
  auto p = EVP_CIPHER_CTX_new();
  check(p);
  return Cipher(p, EVP_CIPHER_CTX_free);
}
inline void mask(Bits &bits, const B &key) {
  auto c = cipher();
  U zero[16] = {};
  int n;
  check(EVP_EncryptInit_ex(c.get(), EVP_chacha20(), nullptr, ptr(key), zero) ==
            1 &&
        EVP_EncryptUpdate(c.get(), ptr(bits.a), &n, ptr(bits.a),
                          int(bits.a.size())) == 1 &&
        size_t(n) == bits.a.size());
  bits.a.back() &= char(255 << ((8 - bits.n % 8) % 8));
}
inline B wrap(const B &base, const Key &pk, const Roles &r, const B &X) {
  check(!base.empty() && base.size() <= limit && X.size() == 32 &&
        EVP_PKEY_is_a(pk.get(), "ML-KEM-768"));
  validate(r);
  size_t n = base.size() * 8;
  for (int attempt = 0; attempt < 3; ++attempt)
    try {
      auto [Q, S] = encapsulate(pk);
      B nonce = randomBytes(16);
      Derivation k{S, nonce, sha(Q), r};
      auto a = k.schedule(0, base.size()), b = k.schedule(1, base.size()),
           c = k.schedule(2, base.size());
      Bits dummy;
      size_t index = 0;
      auto noise = [&]() {
        if (index == dummy.n) {
          dummy = {randomBytes(1024), 8192};
          index = 0;
        }
        return dummy.get(index++);
      };
      Bits y = layout({base, n}, n, a, noise, false);
      y.reverseBlocks(b);
      y.toggle(c);
      mask(y, k.derive("stream"));
      B body = magic + nonce + be(n) + be(y.n) + X + Q + y.a;
      return body + mac(k.derive("auth"), domain + body);
    } catch (const Budget &) {
      continue;
    }
  throw Budget();
}
inline B unwrap(const B &e, const Key &sk, const Roles &r, const B &X) {
  try {
    check(e.size() > fixed && e.size() <= fixed + 2 * limit + 16 &&
          e.substr(0, 6) == magic && X.size() == 32 &&
          EVP_PKEY_is_a(sk.get(), "ML-KEM-768"));
    validate(r);
    auto n = integer(e.substr(22, 8)), m = integer(e.substr(30, 8));
    check(n > 0 && n <= 8 * limit && n % 8 == 0 && n <= m && m <= 2 * n + 128 &&
          e.size() == fixed + (m + 7) / 8);
    B Q = e.substr(70, 1088);
    Derivation k{decapsulate(sk, Q), e.substr(6, 16), sha(Q), r};
    // No data-dependent schedule is evaluated before authenticating the entire
    // frame.
    check(same(mac(k.derive("auth"), domain + e.substr(0, e.size() - 32)),
               e.substr(e.size() - 32)) &&
          same(X, e.substr(38, 32)));
    Bits y{e.substr(1158, (m + 7) / 8), size_t(m)};
    check(!(U(y.a.back()) & ((1 << ((8 - m % 8) % 8)) - 1)));
    auto a = k.schedule(0, n / 8), b = k.schedule(1, n / 8),
         c = k.schedule(2, n / 8);
    mask(y, k.derive("stream"));
    y.toggle(c);
    y.reverseBlocks(b);
    auto no = []() { return false; };
    return layout(y, n, a, no, true).a;
  } catch (const runtime_error &) {
    throw runtime_error("envelope rejected");
  }
}
} // namespace pq
