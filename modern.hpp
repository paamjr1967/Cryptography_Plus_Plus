#pragma once
#include "native.hpp"
#include <openssl/ec.h>
#include <openssl/hpke.h>
#include <openssl/rsa.h>
namespace pq {
// HChaCha20 derives the subkey from the first 16 bytes of a 24-byte nonce.
B hcha(B k, B v) {
  B seed = "expand 32-byte k" + k + v.substr(0, 16);
  u32 x[16];
  memcpy(x, seed.data(), 64);
  auto q = [](u32 &a, u32 &b, u32 &c, u32 &d) {
    for (auto [l, r] : {pair{16, 12}, pair{8, 7}}) {
      a += b;
      d = rotl(d ^ a, l);
      c += d;
      b = rotl(b ^ c, r);
    }
  };
  for (int j = 0; j < 10; j++)
    for (int d = 0; d < 2; d++)
      for (int i = 0; i < 4; i++)
        q(x[i], x[4 + (i + d) % 4], x[8 + (i + 2 * d) % 4],
          x[12 + (i + 3 * d) % 4]);
  return B((char *)x, 16) + B((char *)(x + 12), 16);
}
// Test-only one-shot cipher interface. Authentication must finish before
// return.
B evp(B name, B data, B k, B v, bool dec, bool auth = false, B aad = "") {
  unique_ptr<EVP_CIPHER, decltype(&EVP_CIPHER_free)> alg(
      EVP_CIPHER_fetch(nullptr, name.c_str(), nullptr), EVP_CIPHER_free);
  check(alg != nullptr, "algorithm unavailable");
  auto c = cipher();
  auto p = c.get();
  B tag(16, 0);
  int n = 0, m = 0;
  check(k.size() == EVP_CIPHER_get_key_length(alg.get()) &&
        v.size() >= EVP_CIPHER_get_iv_length(alg.get()));
  check(EVP_CipherInit_ex(p, alg.get(), nullptr, ptr(k),
                          v.empty() ? nullptr : ptr(v), !dec) == 1);
  check(EVP_CIPHER_CTX_set_padding(p, 0));
  if (auth && dec) {
    check(data.size() >= 16);
    tag = data.substr(data.size() - 16);
    data.resize(data.size() - 16);
    check(EVP_CIPHER_CTX_ctrl(p, EVP_CTRL_AEAD_SET_TAG, 16, ptr(tag)));
  }
  if (!aad.empty())
    check(EVP_CipherUpdate(p, nullptr, &m, ptr(aad), aad.size()));
  B out(data.size() + 32, 0);
  check(EVP_CipherUpdate(p, ptr(out), &n, ptr(data), data.size()) == 1);
  check(EVP_CipherFinal_ex(p, ptr(out) + n, &m) == 1);
  out.resize(n + m);
  if (auth && !dec) {
    check(EVP_CIPHER_CTX_ctrl(p, EVP_CTRL_AEAD_GET_TAG, 16, ptr(tag)));
    out += tag;
  }
  return out;
}
B hpkeCase(B m, const Gate &gate) {
  OSSL_HPKE_SUITE suite = {OSSL_HPKE_KEM_ID_X25519,
                           OSSL_HPKE_KDF_ID_HKDF_SHA256,
                           OSSL_HPKE_AEAD_ID_CHACHA_POLY1305};
  auto make = [&](int role) {
    return shared_ptr<OSSL_HPKE_CTX>(
        OSSL_HPKE_CTX_new(0, suite, role, nullptr, nullptr),
        OSSL_HPKE_CTX_free);
  };
  auto a = make(0), b = make(1);
  auto sk = generate("X25519");
  B pk = raw(sk), enc(32, 0), c(m.size() + 16, 0), out(m.size(), 0);
  size_t l = 32, n = c.size(), p = out.size();
  check(a && b &&
        OSSL_HPKE_encap(a.get(), ptr(enc), &l, ptr(pk), 32, nullptr, 0) == 1);
  check(OSSL_HPKE_seal(a.get(), ptr(c), &n, nullptr, 0, ptr(m), m.size()) == 1);
  auto blob = gate(enc + c);
  check(OSSL_HPKE_decap(b.get(), ptr(blob), l, sk.get(), nullptr, 0) == 1);
  check(OSSL_HPKE_open(b.get(), ptr(out), &p, nullptr, 0, ptr(blob) + l, n) ==
        1);
  return out.substr(0, p);
}
B rsaCase(int i, B m, const Gate &gate) {
  auto sk = own(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", size_t(3072)));
  auto run = [&](B x, bool dec) {
    auto c = ctx(sk);
    auto p = c.get();
    check((dec ? EVP_PKEY_decrypt_init : EVP_PKEY_encrypt_init)(p) > 0);
    check(EVP_PKEY_CTX_set_rsa_padding(
              p, i == 132 ? RSA_PKCS1_PADDING : RSA_PKCS1_OAEP_PADDING) > 0);
    if (i != 132)
      check(EVP_PKEY_CTX_set_rsa_oaep_md(p, EVP_sha256()) > 0 &&
            EVP_PKEY_CTX_set_rsa_mgf1_md(p, EVP_sha256()) > 0);
    B y(384, 0);
    size_t n = y.size();
    check((dec ? EVP_PKEY_decrypt : EVP_PKEY_encrypt)(p, ptr(y), &n, ptr(x),
                                                      x.size()) > 0);
    return y.substr(0, n);
  };
  if (i != 130)
    return run(gate(run(m, false)), true);
  auto k = randomBytes(32), v = randomBytes(12),
       t = gate(run(k, false) + v + evp("AES-256-GCM", m, k, v, false, true));
  return evp("AES-256-GCM", t.substr(396), run(t.substr(0, 384), true),
             t.substr(384, 12), true, true);
}
// P-256 point ElGamal uses a deliberately tiny byte-to-point dictionary.
B ecCase(int i, B m, const Gate &gate) {
  shared_ptr<EC_GROUP> group(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1),
                             EC_GROUP_free);
  auto g = group.get();
  check(g);
  using Point = shared_ptr<EC_POINT>;
  auto point = [&]() { return Point(EC_POINT_new(g), EC_POINT_free); };
  auto scalar = [&]() {
    auto x = shared_ptr<BIGNUM>(BN_new(), BN_free);
    do {
      check(BN_priv_rand_range(x.get(), EC_GROUP_get0_order(g)));
    } while (BN_is_zero(x.get()));
    return x;
  };
  auto mul = [&](Point p, auto d) {
    auto q = point();
    check(EC_POINT_mul(g, q.get(), nullptr, p.get(), d.get(), nullptr));
    return q;
  };
  auto encode = [&](Point p) {
    B t(i == 52 ? 65 : 33, 0);
    check(EC_POINT_point2oct(g, p.get(),
                             i == 52 ? POINT_CONVERSION_UNCOMPRESSED
                                     : POINT_CONVERSION_COMPRESSED,
                             ptr(t), t.size(), nullptr) == t.size());
    return t;
  };
  auto decode = [&](B t) {
    auto p = point();
    check(EC_POINT_oct2point(g, p.get(), ptr(t), t.size(), nullptr));
    return p;
  };
  auto G = point();
  check(EC_POINT_copy(G.get(), EC_GROUP_get0_generator(g)));
  auto a = scalar(), b = scalar();
  auto shift = mul(mul(G, a), b);
  B t = encode(mul(G, b));
  if (i == 53) {
    auto key = [&](Point s) {
      return mac(mac(B(32, 0), encode(s).substr(1)), "lab ECIES\1");
    };
    B v = randomBytes(12);
    t = gate(t + v + evp("AES-256-GCM", m, key(shift), v, false, true, t));
    B ep = t.substr(0, 33);
    return evp("AES-256-GCM", t.substr(45), key(mul(decode(ep), a)),
               t.substr(33, 12), true, true, ep);
  }
  auto add = [&](Point p, Point q) {
    auto z = point();
    check(EC_POINT_add(g, z.get(), p.get(), q.get(), nullptr));
    return z;
  };
  vector<Point> points;
  map<B, int> dict;
  auto p = G;
  for (int j = 0; j < 256; j++) {
    points.push_back(p);
    dict[encode(p)] = j;
    p = add(p, G);
  }
  for (U v : m)
    t += encode(add(points[v], shift));
  t = gate(t);
  auto negative = mul(decode(t.substr(0, 65)), a);
  check(EC_POINT_invert(g, negative.get(), nullptr));
  B result;
  for (size_t j = 65; j < t.size(); j += 65)
    result += char(dict.at(encode(add(decode(t.substr(j, 65)), negative))));
  return result;
}
} // namespace pq
