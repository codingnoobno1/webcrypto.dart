# webcrypto.dart contribution audit

Audited `master` at `1faac37` (after #475 and #476) on 2026-12-08, with
`package:boring` 0.5.0. No file under `lib/` was changed. No issue or pull
request was opened.

## Baseline

Windows 11 x64, Dart 3.14.2 (`package:boring` needs 3.13.3 or newer).

| Run | Result |
| --- | --- |
| Existing suite, VM | 1588 passed, 1 skipped (Valgrind, Linux only) |
| Existing suite, Chrome, dart2js and dart2wasm | 3140 passed |
| `dart analyze --fatal-warnings`, `dart format` | clean |
| `audit` branch, VM and Chrome | 4767 passed, 4 skipped |

**Not run:** Firefox, Safari, ASan, Valgrind, any 32-bit target, Android, iOS,
Linux, macOS, and the new CI workflow itself (it has not been pushed).

## Ranking

| # | Finding | Class | Backend | Owner | Scope |
| --- | --- | --- | --- | --- | --- |
| F1 | RSA key generation returns a smaller key than requested | CONFIRMED | native, Chrome | webcrypto | S |
| F2 | ECDSA `verifyStream` can ignore the data stream and its errors | CONFIRMED | native | webcrypto | XS |
| F3 | AES-CBC/CTR streams read a source chunk after `add()` returned | CONFIRMED (contract open) | native | webcrypto | S |
| F4 | No test that AES-GCM rejects wrong AAD or a modified tag | CONFIRMED gap | both | webcrypto | XS |
| F5 | AES-192 import throws the wrong error type | CONFIRMED | Chrome | webcrypto | XS |
| F6 | Invalid RSA/EC key material throws `OperationError` | CONFIRMED | Chrome | webcrypto | S |
| F7 | AES-CTR bad counter is reported differently | CONFIRMED | both | webcrypto | S |
| F8 | Tree-shaken AOT build is not tested | CONFIRMED gap | native | webcrypto | S |
| F9 | Rejection branches without tests | CONFIRMED gap | native | webcrypto | S |
| F10 | No 32-bit execution in CI | SUSPECTED gap | native | webcrypto | M |

Scope: XS is under 20 lines of non-test change, S under 100, M more.

Suggested order of submission: F2, F4, F1, F5. They are small, independent and
do not touch files of any open pull request.

## Findings

Reproductions: `test/audit/defects_test.dart` (fails until fixed) and
`test/audit/regression_gaps_test.dart` (passes today).

```
dart test -t audit-defect --run-skipped -p vm test/audit/defects_test.dart
dart test -t audit-defect --run-skipped -p chrome test/audit/defects_test.dart
```

### F1. RSA `generateKey` silently shrinks `modulusLength`

- **Where:** `lib/src/impl_ffi/impl_ffi.rsa_common.dart:243-252` and `:268-270`.
  The public check at `lib/src/webcrypto/webcrypto.dart:49` only bounds the range.
- **Root cause:** native code accepts any multiple of 8. BoringSSL's
  `RSA_generate_key_ex` produced a modulus rounded down to a multiple of 128.
- **Repro:** `generateKey(2056, BigInt.from(65537), Hash.sha256)`, export the
  public JWK, measure `n`.
- **Expected:** a 2056-bit modulus, or an error.
- **Actual:** 520 gives 512, 1032 gives 1024, 2056 gives 2048. 264 throws
  `OperationError`. Same results in Chrome.
- **Spec:** Web Cryptography, RSA "Generate Key": modulus length *equal to*
  `modulusLength`, otherwise `OperationError`.
- **Overlap:** none found. #387/#388 handled out-of-range values only.
- **Fix:** in the native backend, throw `UnsupportedError` unless
  `modulusLength % 128 == 0`, and document it. This rejects values accepted
  today, so mention it in the CHANGELOG. For browsers, ask the maintainers
  first: Firefox may honour other lengths (not tested).
- **Owner:** webcrypto. The rounding is BoringSSL behaviour, not
  `package:boring`'s.

### F2. ECDSA `verifyStream` skips the stream for a wrong-length signature

- **Where:** `lib/src/impl_ffi/impl_ffi.ecdsa.dart:288-292`.
- **Root cause:** returns `false` before listening to `data`.
- **Repro:**
  `publicKey.verifyStream([1, 2, 3], Stream.error(StateError('x')), Hash.sha256)`.
- **Expected:** the stream is consumed and its error reaches the caller, as for
  a 64-byte signature and as in Chrome.
- **Actual:** completes with `false`. The stream is never listened to, so a
  producer waiting on its listener (for example `addStream`) can stall.
- **Spec:** none for streams. This is the package's own cross-backend behaviour.
- **Overlap:** none found.
- **Fix:** `await data.drain<void>();` before `return false;`.
- **Owner:** webcrypto.

### F3. AES-CBC and AES-CTR streams read the source chunk after yielding

- **Where:** `lib/src/impl_ffi/impl_ffi.aescbc.dart:76-88`,
  `lib/src/impl_ffi/impl_ffi.aesctr.dart:143-153`.
- **Root cause:** a chunk over 4096 bytes is processed in slices with a `yield`
  between them. The producer runs in between and may reuse its buffer.
- **Repro:** with a `sync: true` controller, add a 12 KiB chunk, then overwrite
  the buffer as soon as `add` returns.
- **Expected:** output of the bytes that were added.
- **Actual:** output differs from byte 4096 on, with no error. Chrome is correct
  because it buffers the whole stream first.
- **Spec:** none. Dart does not forbid or promise buffer reuse.
- **Overlap:** #464 and #467 settled that byte APIs do not copy their inputs. In
  #464, jonasfj raised reused stream chunks as a possible exception but was not
  certain, and #467 left it for a separate audit. Open PR #414 edits the CBC
  loop.
- **Fix:** process the whole chunk synchronously, collect the output, then yield
  once. Ask on an issue before writing code.
- **Owner:** webcrypto.

### F4. AES-GCM authentication failures are barely tested

- **Where:** `lib/src/testing/webcrypto/aesgcm.dart:59` has a TODO for wrong
  `additionalData`. The shared runner flips the first bytes of the ciphertext
  only.
- **Root cause:** the test runner has no way to give different parameters to
  decryption.
- **Repro / test:** group `F4` in `regression_gaps_test.dart`: missing, changed
  and extended AAD, changed tag, truncated input and changed IV, for all seven
  tag lengths.
- **Expected and actual:** `OperationError` in every case. Passes today.
- **Spec:** Web Cryptography, AES-GCM "Decrypt": `OperationError` when
  authentication fails.
- **Overlap:** open PRs #450 and #451 extend `TestRunner` for expected failures.
  A standalone file under `lib/src/testing/regression/` avoids them.
- **Fix:** add that regression file and register it in `testing.dart`.
- **Owner:** webcrypto.

### F5. AES-192 import in Chrome throws `OperationError`

- **Where:** `lib/src/impl_js/impl_js.aesctr.dart:27-50` and the matching import
  functions in `impl_js.aescbc.dart` and `impl_js.aesgcm.dart`.
- **Root cause:** import passes Chrome's rejection through. Key generation was
  normalised by #404, import was not.
- **Repro:** `AesGcmSecretKey.importRawKey(Uint8List(24))`, and the JWK form.
- **Expected:** `UnsupportedError`, as native import and `generateKey(192)` do.
- **Actual:** `OperationError` in Chrome.
- **Spec:** Web Cryptography allows 192-bit keys. Refusing them is this
  package's documented choice (`AES:no-support-for-AES-192`).
- **Overlap:** #403/#404 (generation only). #102 is documentation.
- **Fix:** check for 24 bytes before calling the browser, and add import cases to
  `lib/src/testing/regression/aes_key_length.dart`. Firefox may accept AES-192
  (not tested), so decide whether to reject it there too.
- **Owner:** webcrypto.

### F6. Invalid key material in Chrome throws `OperationError`

- **Where:** `lib/src/impl_js/impl_js.utils.dart:54` (`_translateDomException`),
  used by `_importJsonWebKey` (`:157`) and `_importKey` (`:187`).
- **Root cause:** Chrome reports some invalid keys as `OperationError`, and the
  import path does not map it to `FormatException`.
- **Repro:** RSA public JWK with `e: "AQ"`; P-256 private JWK with 32 zero bytes
  as `d`.
- **Expected:** `FormatException`, as native and as documented for
  `importJsonWebKey`.
- **Actual:** `OperationError`.
- **Spec:** Web Cryptography import operations: `DataError` for invalid keys.
- **Overlap:** none found. Related to #459 (Firefox accepting bad EC keys).
- **Fix:** translate `OperationError` to `FormatException` in the two import
  helpers only. Do F5 first, or AES-192 would become `FormatException`.
- **Owner:** webcrypto.

### F7. AES-CTR counter of the wrong size

- **Where:** `lib/src/impl_ffi/impl_ffi.aesctr.dart:232-239`, `:259`, `:287`;
  `lib/src/impl_js/impl_js.aesctr.dart:108-153`.
- **Root cause:** native checks in the stream methods run before the stream is
  returned. The browser backend does not check the counter at all.
- **Repro:** `encryptBytes([1], Uint8List(3), 64)` and
  `encryptStream(Stream.value([1]), Uint8List(3), 64)`.
- **Expected:** one error type, delivered through the Future or Stream.
- **Actual:** native bytes: `ArgumentError`. Native stream: thrown
  synchronously. Chrome, both: `OperationError`.
- **Spec:** Web Cryptography, AES-CTR: `OperationError`. The package already
  uses `ArgumentError` for a bad `length`, so the maintainers need to pick. The
  test assumes `ArgumentError`.
- **Overlap:** #395 (browser counter *length*), #402 (same problem for RSA-PSS).
- **Fix:** check the counter size in the browser backend, and return
  `Stream.error` from the native stream methods.
- **Owner:** webcrypto.

### F8. The tree-shaken AOT build is never exercised

- **Where:** `.github/workflows/test.yml`. Tests run in JIT or Flutter debug
  mode, where `package:boring` bundles the full library.
- **Root cause:** no job runs `dart build`.
- **Test:** `tool/audit/aot_smoke.dart`.
- **Expected and actual:** works today. 14/14 groups pass on Windows x64, 121
  symbols are kept, and the DLL is 0.9 MB (full prebuilt: 2.5 MB).
- **Spec:** not applicable.
- **Overlap:** none found. `package:boring` tests its own linking, not
  webcrypto's set of calls and tear-offs. A `package:boring` 0.6.0 release is
  being prepared (dart-lang/tools#2967), which makes this check useful.
- **Fix:** add the `aot` job from `.github/workflows/audit.yml`.
- **Owner:** webcrypto. A missing symbol found by it would likely belong to
  `package:boring`.

### F9. Rejection branches without tests

- **Where (native coverage):** `impl_ffi.ecdh.dart:131` (curve mismatch);
  `impl_ffi.rsa_common.dart:244-258` (unsupported modulus or exponent);
  `jsonwebkey.dart:84-100` (wrong member types);
  `impl_ffi.pbkdf2.dart:52-64` and `impl_ffi.hkdf.dart:49-56` (bad length or
  iterations).
- **Root cause:** the generated-vector tests mostly cover success.
- **Test:** group `F9` in `regression_gaps_test.dart` covers the curve,
  exponent, OAEP label and JWK type cases. Passes today.
- **Expected and actual:** match.
- **Spec:** Web Cryptography error clauses for each operation.
- **Overlap:** leave KDF lengths to PR #390. #55, #450 and #451 are related.
- **Fix:** add regression files. A one-line message fix fits here:
  `impl_ffi.ecdh.dart:134` says the keys "have the same elliptic curve" where it
  means "must have".
- Also: `impl_ffi.hkdf.dart:81-86` looks unreachable, because `:63` already
  rejects too-long output.
- **Owner:** webcrypto.

### F10. 32-bit targets are not executed in CI

- **Where:** `.github/workflows/test.yml` (the Android emulator is x86_64).
- **Root cause:** no 32-bit job.
- **Review result:** no 32-bit defect found by reading the `Size`, `UintPtr` and
  integer range handling. #348, #432 and dart-lang/tools#2892 fixed earlier
  ones. This is **not verified by execution**.
- **Test:** the experimental `arm32` job (cross-built AOT under QEMU). It has
  never run, so treat it as a draft.
- **Spec:** not applicable.
- **Overlap:** none found.
- **Fix:** get the job working, then propose it.
- **Owner:** webcrypto.

## Areas with no new defect

| Area | What was checked |
| --- | --- |
| `NativeHandle` ownership and reachability | `use()` keeps the `Finalizable` handle alive during each call. `get1` and context functions take their own references. `set0` transfers are paired with `scope.move`. |
| `BoringArena` lifetimes | Async results release with `whenComplete`. Cancelling a CBC decrypt stream cancels the source. Isolate workers get pointers that outlive them. |
| Cleanup on exceptions | Contexts and buffers are registered before the first fallible call that follows. |
| AES-GCM inputs | Tag lengths, empty IV and short ciphertext are rejected on both backends. |
| `package:boring` | No defect confirmed in the arena, handle, allocator, error helpers or hooks used here. |

These come from reading the code on Windows. Memory safety was not checked with
a sanitizer.

## Already reported (DUPLICATE)

Taken from the tracker; not reproduced again here.

| Problem | Where it is handled |
| --- | --- |
| Native HMAC default key length is the digest size | #342, PR #343 |
| Browser HKDF/PBKDF2 lengths wrap | #389, PR #390 |
| CBC `decryptStream` emits plaintext before the padding check | #412, PR #414 |
| BoringSSL errors across isolate and async boundaries | #63, PR #434 |
| JWK `use` and `key_ops` validation | #58, #59, PR #463 |
| HMAC JWK validation | #109 |
| Firefox accepts some malformed EC keys | #459 |

## ALREADY FIXED

| Problem | Fixed by |
| --- | --- |
| Stale errors from other BoringSSL users | #476 |
| AES-CTR corrupted chunks over 4096 bytes | #307 |
| `BN_set_word` width | #432 |
| Overflowing parameters | #348 |
| RSA-PSS errors thrown synchronously | #402 |

## Ruled out

- Mutating a byte input while an operation runs: by design (#464, #467).
- HMAC `importRawKey` with a short `length` zeroing key bytes: the public API
  rejects such lengths before the backend sees them.
- Compressed EC points in raw import: accepted by both native and Chrome.
- Android JCA, JNI, Flutter or backend registration: out of scope (#265, #372).
