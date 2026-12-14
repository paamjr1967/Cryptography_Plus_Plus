# Cryptography++

Cryptography++ for reversible post-encryption wrapping with ML-KEM-768 and keyed dummy-bit insertion

https://github.com/paamjr1967/Cryptography_Plus_Plus

C++20 research software. Start with User_Manual.pdf. See Developer_Manual.pdf for the 172-profile experiment. The MIT licence covers original project code only. External components retain their own terms.

## Build and recover a record

Cryptography++ adds an authenticated outer record to an existing ciphertext. The separate seal command creates a demonstration AES-256-GCM ciphertext first. Use synthetic data only. The project has no independent security audit.

### 1   Prepare Windows x64

Use PowerShell 7 with MSYS2 UCRT64 GCC 16.1 and OpenSSL 3.6.3, including headers and import libraries. Place the UCRT64 bin directory first on PATH. The core needs no JVM, Node.js, GMP or Python. Extract the archive into a new short path. Open PowerShell in the folder containing main.cpp.

~~~powershell
$env:Path = "C:\msys64\ucrt64\bin;" + $env:Path
g++ -std=c++20 -O2 main.cpp -o kdbi.exe -lcrypto
.\kdbi.exe selftest
~~~

The self-test ends with SLH-DSA-SHAKE-256f and PASS. Check $LASTEXITCODE after each command. Zero indicates success. An unavailable algorithm generally indicates an older or restricted OpenSSL installation.

### 2   Create a test vault and recover a file

~~~powershell
Set-Content -Encoding ascii sample.bin 'Example'
.\kdbi.exe init vault
.\kdbi.exe seal vault sample.bin record.bin object7 1
.\kdbi.exe open vault record.bin recovered.bin object7 1
Get-FileHash sample.bin,recovered.bin
~~~

The two SHA-256 hashes must match. Repeating seal creates a different record. The output path must be new. Use another filename for every repeat. The maximum plaintext length is 1,048,548 bytes because the inner nonce and tag occupy 28 bytes.

### 3   Keep the vault private

The sample stores unencrypted private.der, three independent secret files A, B and C, and aes.bin beside public.bin. Keep this directory outside version control. Restrict access and keep a protected backup. Loss of the private key or any role key prevents recovery. The example does not implement independent custodians.

## Wrap, sign and verify

### 1   Preserve an existing ciphertext

~~~powershell
.\kdbi.exe wrap vault record.bin outer.bin object7 2
.\kdbi.exe unwrap vault outer.bin restored.bin object7 2
Get-FileHash record.bin,restored.bin
~~~

This example uses the record created on page 1 as opaque input. A real experiment may use any complete encrypted record from 1 through 1,048,576 bytes. The wrapper needs no base key. The original decryptor still needs its own parameters after unwrapping.

Keep the identifier and unsigned decimal generation in trusted external state. Use ASCII identifiers for portable command-line examples. Changing either value makes recovery fail. A valid older generation can still be replayed if the application supplies the older value.

### 2   Add an optional detached signature

~~~powershell
.\kdbi.exe sigkey ML-DSA-65 signer
.\kdbi.exe sign ML-DSA-65 signer outer.bin outer.sig
.\kdbi.exe verify ML-DSA-65 signer outer.bin outer.sig
~~~

Verification prints VALID. The verifier needs an authenticated signer public.bin. A signing key must never travel with the record. The signature covers a domain label, a big-endian 64-bit length and the exact record. It stays outside the envelope and must be verified explicitly.

The signature commands accept ML-DSA-44, ML-DSA-65 and ML-DSA-87, plus SLH-DSA-SHA2 or SLH-DSA-SHAKE with suffix -128s, -128f, -192s, -192f, -256s or -256f. Use a fresh key directory for each algorithm. ML-KEM-768 is fixed for the envelope.

### 3   Diagnose a rejection

Check the operation pair, generation, ID, key directory and file length. Use open after seal and unwrap after wrap. A failed verification does not authorize releasing plaintext. Preserve the original file. Never edit a tag or retry using an unauthenticated key.

## Reproduce the laboratory

The complete laboratory targets Windows x64. It invokes research providers and obsolete ciphers on fixed, public messages. Use a clean, isolated development environment without sensitive data. Review sources.hpp and the provider licences before the first build.

### 1   Install prerequisites

Use the core toolchain from the User Manual plus UCRT64 GMP with C++ headers, GCC, curl.exe, Node.js 24 and a 64-bit JDK 21. Ensure javac.exe resolves to the JDK bin directory. PowerShell locates the JVM from that executable. No Python interpreter is required.

~~~powershell
Get-Command gcc,g++,javac,node,curl.exe
.\build.ps1 -Full
Import-Csv run.csv | Group-Object status
.\kdbi.exe study
~~~

The build runs the core self-test, compiles prepare.cpp and fetches the pinned inputs into .lab/cache. It checks SHA-256 before preparing the source tree, compiles 32 DLLs and the Java bridge, builds lab.exe and checks run.csv. A verified cache can be reused. Network access to raw.githubusercontent.com and Maven Central is needed on first use.

### 2   Read the evidence

The expected summary is 172 passing profiles, 42 matching vectors across 41 profiles and 20 rejections across ten profiles. Four lightweight checks run before CSV generation. The regression driver also checks 60 paired trials, six algebra examples, 63 trace differences and three exact error bounds. The lab exits with a nonzero status if a profile fails. Inspect stderr and the row ID before repeating a failed case.

The supplied results.csv, selftest.txt, regression.txt and study.txt record the reference run. Random keys, ciphertext lengths and wall times can change. Compare recovery outcomes and structural bounds. The last five study rows count misplaced chunk rejections. A single chunk has no alternate index.

### 3   Resolve build errors

For a digest mismatch, stop and verify the source revision. Do not disable the check. Use a fresh directory for a new build. If loading fails, check the architecture of the JDK, UCRT libraries and native DLLs. Keep .lab local. The package redistributes no provider binaries.

## Extend the C++ implementation

### 1   Envelope contract

kdbi.hpp implements the byte string B, the context digest and the packed-bit transformations. main.cpp handles file operations, AES-GCM, key creation, signing and the timing study. A caller with a valid key pair can use the following sequence inside namespace pq.

~~~cpp
auto sk = generate("ML-KEM-768");
auto pk = publicKey("ML-KEM-768", raw(sk));
auto roles = newRoles();
auto x = context(raw(pk), "opaque", "object7", 2);
auto record = wrap(ciphertext, pk, roles, x);
auto restored = unwrap(record, sk, roles, x);
check(restored == ciphertext);
~~~

The caller supplies ciphertext as a nonempty binary string. Production key management, freshness checks and atomic publication lie outside this experiment. The context encodes the chunk index and count after the generation. A caller must authenticate the complete manifest separately.

### 2   Profile dispatch

The registry in registry.hpp holds identifiers, key sizes, IV sizes and vector values. vectors.json records vector provenance. lab.cpp generates a synthetic message and passes the actual base ciphertext through a callback before invoking the inverse. The callback independently checks length and byte equality.

classics.hpp, arithmetic.hpp, historical.hpp and tweak.hpp contain teaching routines. modern.hpp uses OpenSSL. native.hpp calls native DLLs, Provider.java through JNI and bridge.mjs through Node.js. Command-line bridge inputs are synthetic and visible to local process inspection. No user files enter the laboratory.

### 3   Add a regression test

Add the profile entry, dispatch branch and a published expected result. Keep the vector catalogue synchronized. Update registry counts and build assertions. Test both directions and a malformed input. A round trip alone can conceal matching defects. Never expose a teaching cipher through the file interface.
