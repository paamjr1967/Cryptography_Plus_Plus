// Exhaustive registry runner. No external messages or user-selected keys.
#include "tweak.hpp"
using namespace pq;
B process(int i, B m, B k, B v, bool dec) {
  auto g = entries[i].group;
  if (g == "native_lab")
    return native(i, m, k, v, dec);
  if (g == "punk") {
    if (i == 4 || i == 5)
      return xorBytes(m, kgcore(k, integer(v.substr(0, 3)) & 0x3fffff));
    return js(i, m, k, v, dec);
  }
  if (g == "classical")
    return classical(i, m, dec);
  if (g == "lightweight")
    return light(i, m, k, v, dec);
  if (g == "providers")
    return bc(i, m, k, v, dec);
  if (i == 45 || i == 115)
    return tweak(i, m, k, v, dec);
  if (i == 18)
    return pmacSiv(m, k, v, dec);
  if (i == 94)
    return mickey(m, k, v);
  if (i == 107)
    return phelix(m, k, v, dec);
  if (i == 135)
    return safer(m, k, dec);
  if (i == 105 || i == 163)
    return xorBytes(m, k);
  if (i == 9 || i == 12 || i == 13 || i == 170)
    return evp(i == 9    ? "AES-128-CTR"
               : i == 12 ? "AES-256-CBC"
               : i == 13 ? "AES-256-CTR"
                         : "AES-256-XTS",
               m, k, v, dec);
  if (i == 19)
    return evp("AES-256-SIV", m, k, "", dec, true);
  int w = i == 166 ? 24 : 12;
  if (dec) {
    v = m.substr(0, w);
    m.erase(0, w);
  }
  B prefix = dec ? "" : v;
  if (i == 166) {
    k = hcha(k, v);
    v = B(4, 0) + v.substr(16);
  }
  if (i == 40 || i == 166 || i == 16 || i == 61)
    return prefix + evp(i == 61   ? "AES-128-GCM"
                        : i == 16 ? "AES-256-GCM"
                                  : "ChaCha20-Poly1305",
                        m, k, v, dec, true);
  return prefix + bc(i, m, k, v, dec);
}
B trial(int i, B msg, const Gate &gate, int &reject) {
  auto e = entries[i];
  if (i == 52 || i == 53)
    return ecCase(i, msg, gate);
  if (i == 75)
    return hpkeCase(msg, gate);
  if (i >= 129 && i <= 132)
    return rsaCase(i, msg, gate);
  if (e.group == "public_examples" || i == 88 || i == 98)
    return pq::numbers(i, msg, gate);
  if (e.group == "algebra")
    return codes(i, msg, gate);
  B k = randomBytes(e.key), v = randomBytes(e.iv),
    c = process(i, msg, k, v, false);
  B m = process(i, gate(c), k, v, true);
  if (!e.aead.empty() || i == 18 || i == 107)
    for (size_t j : {size_t(0), c.size() - 1}) {
      B b = c;
      b[j] ^= 1;
      try {
        process(i, b, k, v, true);
      } catch (const runtime_error &) {
        reject++;
        continue;
      }
      throw runtime_error("alteration accepted");
    }
  return m;
}
int main() {
  check(hex(light(112, B(8, 0), B(10, 0), "", false)) == "5579c1387b228445");
  check(hex(light(160, B(8, 0), B(10, 0), B(10, 0), false)) ==
        "fbe0bf265859051b");
  check(hex(light(143, unhex("65656877"), unhex("1918111009080100"), "",
                  false)) == "c69be9bb");
  check(hex(light(154, unhex("6574694c"), unhex("1918111009080100"), "",
                  false)) == "a86842f2");
  static_assert(size(entries) == 173 && size(kats) == 42);
  int fail = 0;
  cout << "id,profile,group,input_bytes,cipher_bytes,record_bytes,vectors,"
          "rejected,status"
       << endl;
  for (int i = 1; i <= 172; i++) {
    auto e = entries[i];
    B m(32, 0);
    iota(m.begin(), m.end(), 0);
    if (i == 4 || i == 5)
      m.resize(14);
    if (i == 99)
      m.resize(7);
    if (e.group == "classical" || i == 56)
      m = "ARCHIVESDATA";
    int n = 0, l = 0, a = 0, b = 0;
    try {
      auto sk = generate("ML-KEM-768");
      auto roles = newRoles();
      auto x = context(raw(sk), "fixture-" + to_string(i), "sample", 1);
      auto gate = [&](B c) {
        check(c != m, "unchanged base");
        n = c.size();
        auto t = wrap(c, sk, roles, x);
        l = t.size();
        check(l == pq::fixed + (integer(t.substr(30, 8)) + 7) / 8, "length");
        auto u = unwrap(t, sk, roles, x);
        check(c == u, "outer recovery");
        return u;
      };
      check(trial(i, m, gate, b) == m && l > 0, "base recovery");
      for (auto z : kats)
        if (z.i == i) {
          B k = unhex(z.k), v = unhex(z.v), p = unhex(z.m), c = unhex(z.c);
          if (i == 4 || i == 5)
            check(kgcore(k, integer(v)) == c, "KGCORE");
          else {
            if (v.empty() && e.group == "native_lab")
              v.resize(16);
            check(process(i, p, k, v, false) == c, "vector encryption");
            check(process(i, c, k, v, true) == p, "vector decryption");
          }
          a++;
        }
      cout << i << ",\"" << e.name << "\"," << e.group << "," << m.size() << ","
           << n << "," << l << "," << a << "," << b << ",PASS" << endl;
    } catch (const exception &ex) {
      cerr << i << " " << e.name << " " << ex.what() << endl;
      ERR_print_errors_fp(stderr);
      fail++;
      cout << i << ",\"" << e.name << "\"," << e.group << "," << m.size() << ","
           << n << "," << l << "," << a << "," << b << ",FAIL" << endl;
    }
  }
  return fail ? 1 : 0;
}
