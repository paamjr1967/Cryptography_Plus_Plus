// Additional synthetic fixture checks for Cryptography++.
// Build with the same flags as lab.cpp. Reuse the exact dispatch and providers.
#define main catalogue_entry
#include "lab.cpp"
#undef main
int main() try {
  int count = 0;
  for (int i = 1; i <= 172; i++) {
    auto group = entries[i].group;
    if (group != "punk" && group != "native_lab" && group != "historical" &&
        group != "algebra" && group != "extended")
      continue;
    B m(i == 4 || i == 5 ? 14 : i == 99 ? 7 : 32, 0);
    iota(m.begin(), m.end(), 0);
    if (i == 56)
      m = "ARCHIVESDATA";
    // Every trial regenerates any ephemeral base parameters.
    B a, b;
    int rejected = 0;
    auto pass = [&](B &out) {
      auto capture = [&](B c) {
        out = c;
        return c;
      };
      check(trial(i, m, capture, rejected) == m, "paired recovery");
    };
    pass(a);
    pass(b);
    if (i != 56 && i != 99)
      check(a != b, "unexpected duplicate ciphertext");
    count++;
  }
  check(count == 60);
  cout << "60 paired base checks PASS" << endl;
  for (int i : {42, 88, 92, 98, 99, 102}) {
    B m(i == 99 ? 7 : i == 88 ? 32 : 256, 0);
    for (size_t j = 0; j < m.size(); j++)
      m[j] = char(j);
    int reject = 0;
    check(trial(
              i, m, [](B x) { return x; }, reject) == m,
          "algebra");
  }
  cout << "6 algebra checks PASS" << endl;
  // Fixed state isolates the affine embedding from framing and authentication.
  B key(32, 0);
  iota(key.begin(), key.end(), 0);
  auto trace = [&](Bits x, bool inverse) {
    B a = "71671043", b = "47944412", c = "793782";
    size_t p = 0, q = 0, r = 0;
    auto A = [&] { return a.at(p++) - '0'; };
    auto R = [&] { return b.at(q++) - '0'; };
    auto T = [&] { return c.at(r++) - '0'; };
    auto zero = []() { return false; };
    if (inverse) {
      mask(x, key);
      x.toggle(T);
      x.reverseBlocks(R);
      return layout(x, 28, A, zero, true);
    }
    Bits y = layout(x, 28, A, zero, false);
    y.reverseBlocks(R);
    y.toggle(T);
    mask(y, key);
    return y;
  };
  Bits x{unhex("b2aa6750"), 28}, y = trace(x, false);
  set<int> removed;
  for (int i = 0; i < 28; i++) {
    auto a = x;
    a.flip(i);
    auto b = trace(a, false);
    int h = 0;
    for (int j = 0; j < 35; j++)
      h += y.get(j) != b.get(j);
    check(h == 1);
  }
  for (int j = 0; j < 35; j++) {
    auto b = y;
    b.flip(j);
    auto a = trace(b, true);
    int h = 0;
    for (int i = 0; i < 28; i++)
      h += x.get(i) != a.get(i);
    check(h <= 1);
    if (!h)
      removed.insert(j + 1);
  }
  check(removed == set<int>{6, 8, 15, 25, 26, 28, 33});
  cout << "28 forward and 35 inverse bit differences PASS" << endl;
  // Exact moving-average bounds with GMP rational arithmetic.
  vector<mpq_class> f(109);
  for (int r = 1; r <= 108; r++) {
    f[r] = 1;
    for (int j = 1; j <= min(r, 9); j++)
      f[r] += 1 + f[r - j];
    f[r] /= 9;
  }
  for (auto [s, den] :
       {pair{28, 2500LL}, pair{64, 5000000LL}, pair{100, 10000000000LL}}) {
    for (int j = s; j < s + 9; j++) {
      mpq_class error = f[j] - mpq_class(2 * j, 9) + mpq_class(28, 135);
      error.canonicalize();
      check(abs(error) * mpz_class(to_string(den)) < 1);
    }
  }
  cout << "3 rational error bounds PASS" << endl;
} catch (const exception &e) {
  cerr << e.what() << endl;
  return 1;
}
