#include "kdbi.hpp"
#include <charconv>
#include <iomanip>
using namespace pq;
namespace fs = std::filesystem;
namespace {
// Refuse overwrites and read at most one legal record, even for a malformed
// file.
B readFile(fs::path f, size_t bound = pq::fixed + 2 * limit + 16) {
  ifstream in(f, ios::binary);
  check(bool(in), "input not accessible");
  B s(bound + 1, 0);
  in.read(s.data(), s.size());
  check(!in.bad() && size_t(in.gcount()) <= bound,
        "file too large or unreadable");
  s.resize(in.gcount());
  return s;
}
void save(fs::path f, const B &data) {
  auto file = fopen(f.string().c_str(), "wbx");
  check(file, "cannot create output (exists or inaccessible)");
  bool ok = fwrite(data.data(), 1, data.size(), file) == data.size();
  int end = fclose(file);
  if (!ok || end) {
    fs::remove(f);
    throw runtime_error("write failure");
  }
}
uint64_t number(const B &s) {
  uint64_t n;
  auto [end, e] = from_chars(s.data(), s.data() + s.size(), n);
  check(e == errc() && end == s.data() + s.size(), "invalid generation");
  return n;
}
Roles roles(fs::path dir) {
  return {readFile(dir / "A", 32), readFile(dir / "B", 32),
          readFile(dir / "C", 32)};
}
B aes(B data, const B &key, const B &x, bool dec) {
  check(key.size() == 32 && (!dec || data.size() >= 28));
  B iv = dec ? data.substr(0, 12) : randomBytes(12),
    tag = dec ? data.substr(data.size() - 16) : B(16, 0);
  if (dec)
    data = data.substr(12, data.size() - 28);
  auto c = cipher();
  int n = 0, t = 0;
  B out(data.size() + 16, 0);
  check(EVP_CipherInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, ptr(key),
                          ptr(iv), !dec) == 1);
  check(EVP_CipherUpdate(c.get(), nullptr, &t, ptr(x), x.size()) == 1);
  check(EVP_CipherUpdate(c.get(), ptr(out), &n, ptr(data), data.size()) == 1);
  if (dec)
    check(EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_AEAD_SET_TAG, 16, ptr(tag)) ==
          1);
  check(EVP_CipherFinal_ex(c.get(), ptr(out) + n, &t) == 1);
  out.resize(n + t);
  if (dec)
    return out;
  check(EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_AEAD_GET_TAG, 16, ptr(tag)) == 1);
  return iv + out + tag;
}
template <class F> void rejects(F f) {
  try {
    f();
  } catch (const runtime_error &) {
    return;
  }
  throw runtime_error("unexpected acceptance");
}
void test() {
  // Regression trace with public schedules. Zero digits insert but never
  // consume.
  {
    Bits x{unhex("b2aa6750"), 28};
    B a = "71671043", b = "47944412", c = "793782";
    size_t j = 0;
    auto da = [&] { return a.at(j++) - '0'; };
    auto db = [&] { return b.at(j++) - '0'; };
    auto dc = [&] { return c.at(j++) - '0'; };
    auto zero = []() { return false; };
    auto y = layout(x, 28, da, zero, false);
    check(y.n == 35 && hex(y.a) == "b22a4c4d20");
    j = 0;
    y.reverseBlocks(db);
    check(hex(y.a) == "d884a32b40");
    j = 0;
    y.toggle(dc);
    check(hex(y.a) == "da85836b00");
    B key(32, 0);
    iota(key.begin(), key.end(), 0);
    mask(y, key);
    check(hex(y.a) == "e378a816c0");
    mask(y, key);
    j = 0;
    y.toggle(dc);
    j = 0;
    y.reverseBlocks(db);
    j = 0;
    check(layout(y, 28, da, zero, true).a == x.a);
    cout << "28-bit trace PASS" << endl;
  }

  for (B s : {"512", "768", "1024"}) {
    auto name = "ML-KEM-" + s;
    auto sk = generate(name);
    auto [q, x] = encapsulate(publicKey(name, raw(sk)));
    check(same(x, decapsulate(sk, q)));
    q[0] ^= 1;
    check(!same(x, decapsulate(sk, q)));
    cout << name << " PASS\n";
  }
  auto sk = generate("ML-KEM-768"), pk = publicKey("ML-KEM-768", raw(sk));
  auto r = newRoles();
  auto X = context(raw(pk), "AES-256-GCM", "test", 1);
  B e, key = randomBytes(32);
  for (int n : {0, 1, 7, 8, 31, 32, 255, 4096}) {
    B data = randomBytes(n), base = aes(data, key, X, false);
    e = wrap(base, pk, r, X);
    check(unwrap(e, sk, r, X) == base && aes(base, key, X, true) == data &&
          e != wrap(base, pk, r, X));
    check(e.size() == pq::fixed + (integer(e.substr(30, 8)) + 7) / 8);
  }
  for (size_t i : vector<size_t>{0, 4, 5, 6, 29, 37, 38, 70, 1157, 1158,
                                 e.size() - 33, e.size() - 1}) {
    B t = e;
    t[i] ^= 1;
    rejects([&] { unwrap(t, sk, r, X); });
  }
  for (B bad : {B(), e + "a", e.substr(1)})
    rejects([&] { unwrap(bad, sk, r, X); });
  rejects([&] { unwrap(e, sk, r, sha(X)); });
  rejects([&] { unwrap(e, sk, newRoles(), X); });
  rejects([&] { unwrap(e, generate("ML-KEM-768"), r, X); });
  rejects([&] { wrap("", pk, r, X); });
  rejects([&] { wrap(B(limit + 1, 0), pk, r, X); });
  // Recompute a correct MAC after corrupting an unused bit: exercises canonical
  // padding.
  for (int n = 0; n < 100 && integer(e.substr(30, 8)) % 8 == 0; n++)
    e = wrap("pad", pk, r, X);
  check(integer(e.substr(30, 8)) % 8 != 0);
  B q = e.substr(70, 1088), body = e.substr(0, e.size() - 32);
  body.back() |= 1;
  Derivation d{decapsulate(sk, q), e.substr(6, 16), sha(q), r};
  rejects(
      [&] { unwrap(body + mac(d.derive("auth"), domain + body), sk, r, X); });
  cout << "KDBI3 recovery, context, length, padding and tamper checks PASS\n";
  vector<B> names = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};
  for (B h : {"SHA2", "SHAKE"})
    for (B p : {"128s", "128f", "192s", "192f", "256s", "256f"})
      names.push_back("SLH-DSA-" + h + "-" + p);
  for (auto name : names) {
    auto k = generate(name), pub = publicKey(name, raw(k));
    auto sig = signature(loadKey(der(k)), e);
    signature(pub, e, &sig);
    rejects([&] { signature(pub, e + "x", &sig); });
    sig[0] ^= 1;
    rejects([&] { signature(pub, e, &sig); });
    cout << name << " " << sig.size() << " PASS\n" << flush;
  }
}
// This driver separates base generation, envelope processing and comparisons.
void study() {
  auto sk = generate("ML-KEM-768");
  auto r = newRoles();
  B pk = raw(sk);
  cout << "bytes,trials,min,median,max,wrap_ms,unwrap_ms\n";
  for (int n : {32, 256, 1024, 4096, 16384, 65536, 1048576}) {
    int trials = n == 1048576 ? 1 : 20;
    vector<double> a, b, l;
    for (int j = -1; j < trials; j++) {
      B v = randomBytes(n), x = context(pk, "opaque", "test", j + 1);
      auto clock = chrono::steady_clock::now;
      auto t = clock();
      B e = wrap(v, sk, r, x);
      auto u = clock();
      B y = unwrap(e, sk, r, x);
      auto z = clock();
      check(y == v &&
            e.size() == pq::fixed + (integer(e.substr(30, 8)) + 7) / 8);
      if (j >= 0) {
        a.push_back(chrono::duration<double, milli>(u - t).count());
        b.push_back(chrono::duration<double, milli>(z - u).count());
        l.push_back(e.size());
      }
    }
    auto med = [](auto &v) {
      sort(v.begin(), v.end());
      return (v[(v.size() - 1) / 2] + v[v.size() / 2]) / 2;
    };
    double mid = med(l);
    cout << n << "," << trials << "," << std::fixed << setprecision(1)
         << l.front() << "," << mid << "," << l.back() << "," << setprecision(4)
         << med(a) << "," << med(b) << endl;
  }
  B data = randomBytes(limit);
  cout << "chunk_KiB,records,stored_bytes,rejected\n";
  for (size_t b : {4096, 16384, 65536, 262144, 1048576}) {
    size_t count = limit / b, sum = 0;
    for (size_t i = 0; i < count; i++) {
      auto x = context(pk, "opaque", "range", 1, i, count),
           v = data.substr(b * i, b), e = wrap(v, sk, r, x);
      sum += e.size();
      check(v == unwrap(e, sk, r, x));
      if (count > 1)
        rejects([&] {
          unwrap(e, sk, r,
                 context(pk, "opaque", "range", 1, (i + 1) % count, count));
        });
    }
    cout << b / 1024 << "," << count << "," << sum << ","
         << (count > 1 ? count : 0) << endl;
  }
}
} // namespace
int main(int argc, char **argv) try {
  vector<B> a(argv, argv + argc);
  if (argc < 2) {
    cout << "Cryptography++  |  KDBI-PQ\nCommands: selftest | study | init VAULT | seal/open/wrap/unwrap "
            "VAULT INPUT OUTPUT ID GENERATION | sigkey ALGORITHM DIR | "
            "sign/verify ALGORITHM DIR RECORD SIGNATURE\n";
    return 0;
  }
  B cmd = a[1];
  if (cmd == "selftest") {
    test();
    return 0;
  }
  if (cmd == "study") {
    study();
    return 0;
  }
  check(argc >= 3);
  if (cmd == "init" && argc == 3) {
    fs::path dir = a[2];
    check(fs::create_directory(dir), "vault must be new");
    auto k = generate("ML-KEM-768");
    save(dir / "private.der", der(k));
    save(dir / "public.bin", raw(k));
    save(dir / "aes.bin", randomBytes(32));
    auto r = newRoles();
    for (int i = 0; i < 3; i++)
      save(dir / B(1, 'A' + i), r[i]);
    return 0;
  }
  if (cmd == "sigkey" || cmd == "sign" || cmd == "verify") {
    check(argc == (cmd == "sigkey" ? 4 : 6));
    auto name = a[2];
    check(name.starts_with("ML-DSA-") || name.starts_with("SLH-DSA-"));
    fs::path dir = a[3];
    if (cmd == "sigkey") {
      auto k = generate(name);
      check(fs::create_directory(dir));
      save(dir / "private.der", der(k));
      save(dir / "public.bin", raw(k));
    } else if (cmd == "sign") {
      auto k = loadKey(readFile(dir / "private.der"));
      check(EVP_PKEY_is_a(k.get(), name.c_str()));
      save(a[5], signature(k, readFile(a[4])));
    } else {
      B sig = readFile(a[5], 65536);
      signature(publicKey(name, readFile(dir / "public.bin")), readFile(a[4]),
                &sig);
      cout << "VALID\n";
    }
    return 0;
  }
  check(argc == 7);
  fs::path dir = a[2];
  bool opening = cmd == "open" || cmd == "unwrap",
       demo = cmd == "seal" || cmd == "open";
  check(opening || demo || cmd == "wrap", "unknown operation");
  auto r = roles(dir);
  B pk = readFile(dir / "public.bin", 1184),
    x = context(pk, demo ? "AES-256-GCM" : "opaque", a[5], number(a[6]));
  B data = readFile(a[3], opening ? pq::fixed + 2 * limit + 16
                                  : limit - (demo ? 28 : 0));
  if (opening) {
    data = unwrap(data, loadKey(readFile(dir / "private.der")), r, x);
    if (demo)
      data = aes(data, readFile(dir / "aes.bin", 32), x, true);
  } else {
    if (demo)
      data = aes(data, readFile(dir / "aes.bin", 32), x, false);
    data = wrap(data, publicKey("ML-KEM-768", pk), r, x);
  }
  save(a[4], data);
  return 0;
} catch (const exception &ex) {
  cerr << "Operation failed: " << ex.what() << "\n";
  return 1;
}
