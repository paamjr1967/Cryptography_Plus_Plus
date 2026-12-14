#pragma once
#include "arithmetic.hpp"
#include "registry.hpp"
#define WIN32_LEAN_AND_MEAN

#include <jni.h>
#include <windows.h>
namespace pq {
// Fixed-size x64 ABI adapters. Only built-in fixtures may reach these
// interfaces.
B xorBytes(B a, const B &b) {
  check(a.size() <= b.size());
  for (size_t j = 0; j < a.size(); j++)
    a[j] ^= b[j];
  return a;
}
B swapWords(B x, int w) {
  check(x.size() % w == 0);
  for (size_t j = 0; j < x.size(); j += w)
    reverse(x.begin() + j, x.begin() + j + w);
  return x;
}
B native(int i, B data, B key, B iv, bool dec) {
  auto e = entries[i];
  int n = data.size();
  check(n > 0 && n <= 96 && key.size() == e.key && iv.size() == e.iv);
  static map<int, HMODULE> libs;
  auto &lib = libs[i];
  if (!lib)
    lib = LoadLibraryW(
        filesystem::absolute(".lab/" + to_string(i) + ".dll").c_str());
  check(lib, "missing native library");
  auto address = [&](B name) {
    auto f = GetProcAddress(lib, name.c_str());
    check(f, name.empty() ? "missing entry" : "missing export");
    return f;
  };
  auto run = [&](B name, auto... args) {
    reinterpret_cast<void (*)(decltype(args)...)>(address(name))(args...);
  };
  auto status = [&](B name, auto... args) {
    return reinterpret_cast<int (*)(decltype(args)...)>(address(name))(args...);
  };
  alignas(64) U ks[8192]{}, aux[8192]{}, out[512]{}, k[128]{}, v[128]{},
      src[512]{}, ad[16]{};
  memcpy(k, key.data(), key.size());
  memcpy(v, iv.data(), iv.size());
  memcpy(src, data.data(), n);
  B op = dec ? "decrypt" : "encrypt";
  if (e.aead.size()) {
    u64 len = 0;
    U *nil = nullptr;
    B f = e.aead + "_" + op;
    int rc = dec ? status(f, out, &len, nil, src, u64(n), ad, u64(0), v, k)
                 : status(f, out, &len, src, u64(n), ad, u64(0), nil, v, k);
    check(rc == (dec && i == 79) && len == n + (dec ? -e.tag : e.tag) &&
              len <= 512,
          "native tag/length");
    return B((char *)out, len);
  }
  if (i == 57 || i == 87 || i == 95 || i == 153) {
    run("apply", k, v, src, out, n, int(dec));
    return B((char *)out, n);
  }
  if (i == 69 || i >= 150 && i <= 152) {
    B stream;
    if (i == 69) {
      v[0] &= 127;
      *(U *)address("auth_mode") = 0;
      run("init_grain", ks, k, v);
      auto rounds = (U *)address("init_rounds");
      auto z = (U(*)(U *))address("next_z");
      *rounds = 1;
      for (int j = 0; j < 256; j++)
        z(ks);
      *rounds = 0;
      for (int j = 0; j < n; j++) {
        U b = 0;
        for (int h = 0; h < 8; h++)
          b = b * 2 + z(ks);
        stream += char(b);
      }
    } else if (i == 152) {
      auto kk = swapWords(key, 4), vv = swapWords(iv, 4);
      memcpy(k, kk.data(), 16);
      memcpy(v, vv.data(), 16);
      run("Initialize", k, v);
      run("GenerateKeystream", (n + 3) / 4, out);
      stream = swapWords(B((char *)out, 4 * ((n + 3) / 4)), 4);
    } else {
      auto w = [&](int a) { return u32(integer(iv.substr(a, 4))); };
      if (i == 150)
        run("snow_loadkey", k, 128, 32, w(0), w(4));
      else
        run("snow_loadkey", k, 128, w(0), w(4), w(8), w(12));
      while (stream.size() < n)
        stream += be(((u32(*)())address("snow_keystream"))(), 4);
    }
    return xorBytes(data, stream);
  }
  B ans;
  int w = i == 62 || i == 77 || i == 134 || i == 144 ? 16 : 8;
  check(n % w == 0);
  for (int j = 0; j < n; j += w) {
    alignas(16) U block[128]{};
    memcpy(block, src + j, w);
    if (i == 62 || i == 63 || i == 144) {
      B id = i == 62 ? "gift128b" : i == 63 ? "gift64n" : "skinny_128_384";
      run(id + "_init", ks, k);
      run(id + "_" + op, ks, out, block);
    } else if (i == 77) {
      if (GetProcAddress(lib, "nxt128_init_tables"))
        run("nxt128_init_tables");
      run("nxt128_ks", ks, k, 128);
      run("nxt128_" + op, ks, block, out);
    } else if (i == 82)
      run("klein64_" + op + "_rounds", block, k, 12, out);
    else if (i == 90) {
      check(status("mantis_set_key", ks, k, 16, 8, int(!dec)) &&
            status("mantis_set_tweak", ks, v, 8));
      run("mantis_ecb_crypt", out, block, ks);
    } else if (i == 96) {
      U state[32]{}, white[32]{};
      for (int h = 0; h < 16; h++)
        state[h] = block[h / 2] >> (h % 2 ? 0 : 4) & 15;
      run("keyGen", ks, white, k);
      run("keyGenInv", aux, ks);
      run(dec ? "demidori" : "midori", out, state, white, dec ? aux : ks);
      for (int h = 0; h < 16; h += 2)
        ans += char(16 * out[h] + out[h + 1]);
      continue;
    } else if (i == 134) {
      check(!status("saferp_setup", k, 16, 0, ks) &&
            !status("saferp_ecb_" + op, block, out, ks));
    } else {
      run("RunEncryptionKeySchedule", k, ks);
      run(dec ? "Decrypt" : "Encrypt", block, ks);
      memcpy(out, block, w);
    }
    ans += B((char *)out, w);
  }
  return ans;
}
// Start one JVM per test process. Only synthetic inputs enter the provider.
B bc(int i, const B &data, const B &k, const B &v, bool dec) {
  static JNIEnv *env = nullptr;
  static JavaVM *vm = nullptr;
  if (!env) {
    auto root = getenv("JAVA_HOME");
    check(root, "set JAVA_HOME");
    auto lib = LoadLibraryA((B(root) + "/bin/server/jvm.dll").c_str());
    check(lib, "JVM");
    JavaVMOption opt{const_cast<char *>("-Djava.class.path=.;.lab/bc.jar"),
                     nullptr};
    JavaVMInitArgs args{JNI_VERSION_1_8, 1, &opt, JNI_FALSE};
    auto create =
        (decltype(&JNI_CreateJavaVM))GetProcAddress(lib, "JNI_CreateJavaVM");
    check(create && create(&vm, (void **)&env, &args) == JNI_OK, "JVM init");
  }
  check(env->PushLocalFrame(10) == 0);
  auto cls = env->FindClass("Provider");
  check(cls, "javac Provider.java");
  auto f = env->GetStaticMethodID(cls, "run", "(IZ[B[B[B)[B");
  check(f);
  auto buf = [](const B &x) {
    auto b = env->NewByteArray(x.size());
    env->SetByteArrayRegion(b, 0, x.size(), (const jbyte *)x.data());
    return b;
  };
  auto out = (jbyteArray)env->CallStaticObjectMethod(cls, f, i, !dec, buf(k),
                                                     buf(v), buf(data));
  if (env->ExceptionCheck()) {
    env->ExceptionDescribe();
    env->ExceptionClear();
    env->PopLocalFrame(nullptr);
    throw runtime_error("provider");
  }
  B result(env->GetArrayLength(out), 0);
  env->GetByteArrayRegion(out, 0, result.size(), (jbyte *)result.data());
  env->PopLocalFrame(nullptr);
  return result;
}
B js(int i, B data, B key, B iv, bool dec) {
  B cls = entries[i].js, file = cls;
  for (char &c : file)
    c = tolower(c);
  if (i == 2 || i == 3)
    file = "a5";
  if (i == 89) {
    key = swapWords(key, 4);
    data = swapWords(data, 8);
  }
  B cmd = "echo [\"" + hex(data) + "\",\"" + hex(key) + "\",\"" + hex(iv) +
          "\"]|node bridge.mjs .lab/js " + file + " " + cls +
          (dec ? " Decrypt" : " Encrypt");
  auto pipe = _popen(cmd.c_str(), "r");
  check(pipe);
  char line[2048]{};
  bool ok = fgets(line, sizeof line, pipe);
  int rc = _pclose(pipe);
  check(ok && !rc, "node bridge");
  B out = unhex(line);
  return i == 89 ? swapWords(out, 8) : out;
}
B kgcore(B k, u64 count) {
  if (k.size() == 8)
    k += k;
  auto block = [](u64 x, B key) {
    return integer(js(80, be(x), key, "", false));
  };
  u64 a = block((count << 32) | (15 << 16), xorBytes(k, B(16, 85))),
      b = block(a, k);
  B s = be(b) + be(block(a ^ 1 ^ b, k));
  s[14] &= 192;
  return s.substr(0, 15);
}
} // namespace pq
