// Windows x64 provider bootstrap. Run from a fresh, trusted project directory.
#include "kdbi.hpp"
#include <regex>
using namespace pq;
namespace fs = std::filesystem;
B read(fs::path p) {
  ifstream f(p, ios::binary);
  return B(istreambuf_iterator<char>(f), {});
}
void write(fs::path p, const B &data) {
  fs::create_directories(p.parent_path());
  ofstream f(p, ios::binary);
  f << data;
  f.close();
  check(bool(f), "write failure");
}
void execute(B command) {
  if (system(command.c_str()) != 0)
    throw runtime_error(command);
}
void replaceAll(B &data, B from, B to) {
  size_t pos = 0;
  while ((pos = data.find(from, pos)) != B::npos) {
    data.replace(pos, from.size(), to);
    pos += to.size();
  }
}
void compile(int i, B folder, B command, B code) {
  fs::path dir = fs::path(".lab") / folder;
  auto dest = fs::absolute(".lab/" + to_string(i) + ".dll");
  if (i == 70 || i == 79)
    write(dir / "crypto_aead.h", "#include \"api.h\"\n");
  if (i == 96) {
    code = read(dir / "src/midori.c");
    replaceAll(code, "*/void midori(", "*/void duplicate_midori(");
  }
  if (!code.empty()) {
    write(dir / "fixture.inc", code);
    command.pop_back(); command += "fixture.inc";
  }
  cout << "Building " << i << endl;
  fs::current_path(dir);
  execute(command + " -o \"" + dest.string() + "\"");
  fs::current_path(dest.parent_path().parent_path());
}
#include "sources.hpp"
int main() try {
  regex imports(R"re((from\s+["'])(\.[^"']+)(["']))re");
  for (auto &f : inputs) {
    auto cache = fs::path(".lab/cache") / f.path;
    fs::create_directories(cache.parent_path());
    auto data = read(cache);
    if (!fs::exists(cache) || hex(sha(data)) != f.digest) {
      cout << "Fetching " << f.path << endl;
      execute("curl.exe --fail --silent --show-error --location --retry 3 "
              "--max-time 120 \"" +
              f.url + "\" -o \"" + cache.string() + "\"");
      data = read(cache);
      if (hex(sha(data)) != f.digest)
        throw runtime_error("digest mismatch " + f.path);
    }
    if (f.path.starts_with("src/snow/") || f.path.ends_with("kleinSbox.h")) {
      if (f.path.starts_with("src/snow/") && f.path.ends_with(".h"))
        replaceAll(data, "unsigned long", "unsigned int");
      replaceAll(data, "typedef unsigned long u32;",
                 "typedef unsigned int u32;");
      replaceAll(data, "#define u32 unsigned long", "#define u32 unsigned int");
      replaceAll(data, "typedef unsigned long uint32_t;",
                 "typedef unsigned int uint32_t;");
    }
    if (f.path.ends_with("nxt_common.h"))
      replaceAll(data, "\nconst uint8 pad[32];",
                 "\nextern const uint8 pad[32];");
    B prefix = "src/cryptopunk/src/scripts-es6/";
    if (f.path.starts_with(prefix))
      write(fs::path(".lab/js") / f.path.substr(prefix.size()),
            regex_replace(data, imports, "$1$2.js$3"));
    else
      write(fs::path(".lab") / f.path, data);
  }
  write(".lab/js/package.json", "{\"type\":\"module\"}");
  build();
  execute("javac -cp .lab/bc.jar Provider.java");
  cout << "Providers ready\n";
} catch (const exception &e) {
  cerr << e.what() << endl;
  return 1;
}

