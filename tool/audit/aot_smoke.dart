// Exercises every algorithm in an AOT build, where package:boring tree-shakes
// BoringSSL. A missing symbol only shows up here, not in JIT tests.
//
//   dart build cli -t tool/audit/aot_smoke.dart -o build/aot_smoke
//   build/aot_smoke/bundle/bin/aot_smoke

import 'dart:io';
import 'dart:typed_data';

import 'package:webcrypto/webcrypto.dart';

void _expect(bool condition, String what) {
  if (!condition) {
    throw StateError(what);
  }
}

bool _same(List<int> a, List<int> b) =>
    a.length == b.length &&
    Iterable<int>.generate(a.length).every((i) => a[i] == b[i]);

final _iv = Uint8List(16);
final _data = Uint8List.fromList(List.generate(100, (i) => i));
final _f4 = BigInt.from(65537);

final _checks = <String, Future<void> Function()>{
  'digest': () async {
    for (final hash in [Hash.sha1, Hash.sha256, Hash.sha384, Hash.sha512]) {
      await hash.digestBytes(_data);
    }
  },
  'random': () async => fillRandomBytes(Uint8List(8)),
  'HMAC': () async {
    final key = await HmacSecretKey.generateKey(Hash.sha256);
    final signature = await key.signBytes(_data);
    _expect(await key.verifyBytes(signature, _data), 'verify');
    await HmacSecretKey.importJsonWebKey(
      await key.exportJsonWebKey(),
      Hash.sha256,
    );
  },
  'AES-CBC': () async {
    final key = await AesCbcSecretKey.generateKey(128);
    final sealed = await key.encryptBytes(_data, _iv);
    _expect(_same(await key.decryptBytes(sealed, _iv), _data), 'round trip');
  },
  'AES-CTR': () async {
    final key = await AesCtrSecretKey.generateKey(256);
    final sealed = await key.encryptBytes(_data, _iv, 64);
    _expect(
      _same(await key.decryptBytes(sealed, _iv, 64), _data),
      'round trip',
    );
  },
  'AES-GCM': () async {
    for (final length in [128, 256]) {
      final key = await AesGcmSecretKey.generateKey(length);
      final sealed = await key.encryptBytes(_data, _iv);
      _expect(_same(await key.decryptBytes(sealed, _iv), _data), 'round trip');
    }
  },
  'HKDF': () async {
    final key = await HkdfSecretKey.importRawKey([1]);
    await key.deriveBits(128, Hash.sha256, [1], [2]);
  },
  'PBKDF2': () async {
    final key = await Pbkdf2SecretKey.importRawKey([1]);
    await key.deriveBits(128, Hash.sha256, [1], 10);
  },
  'RSA-OAEP': () async {
    final pair = await RsaOaepPrivateKey.generateKey(2048, _f4, Hash.sha256);
    final sealed = await pair.publicKey.encryptBytes([1], label: [2]);
    _expect(
      _same(await pair.privateKey.decryptBytes(sealed, label: [2]), [1]),
      'round trip',
    );
    await RsaOaepPrivateKey.importPkcs8Key(
      await pair.privateKey.exportPkcs8Key(),
      Hash.sha256,
    );
    await RsaOaepPublicKey.importSpkiKey(
      await pair.publicKey.exportSpkiKey(),
      Hash.sha256,
    );
    await RsaOaepPrivateKey.importJsonWebKey(
      await pair.privateKey.exportJsonWebKey(),
      Hash.sha256,
    );
  },
  'RSA-PSS': () async {
    final pair = await RsaPssPrivateKey.generateKey(2048, _f4, Hash.sha256);
    final signature = await pair.privateKey.signBytes(_data, 32);
    _expect(await pair.publicKey.verifyBytes(signature, _data, 32), 'verify');
  },
  'RSASSA-PKCS1-v1_5': () async {
    final pair = await RsassaPkcs1V15PrivateKey.generateKey(
      2048,
      _f4,
      Hash.sha256,
    );
    final signature = await pair.privateKey.signBytes(_data);
    _expect(await pair.publicKey.verifyBytes(signature, _data), 'verify');
  },
  'ECDSA': () async {
    const curve = EllipticCurve.p521;
    final pair = await EcdsaPrivateKey.generateKey(curve);
    final signature = await pair.privateKey.signBytes(_data, Hash.sha512);
    _expect(
      await pair.publicKey.verifyBytes(signature, _data, Hash.sha512),
      'verify',
    );
    await EcdsaPublicKey.importRawKey(
      await pair.publicKey.exportRawKey(),
      curve,
    );
    await EcdsaPrivateKey.importJsonWebKey(
      await pair.privateKey.exportJsonWebKey(),
      curve,
    );
  },
  'ECDH': () async {
    final pair = await EcdhPrivateKey.generateKey(EllipticCurve.p256);
    await pair.privateKey.deriveBits(128, pair.publicKey);
  },
  'error path': () async {
    try {
      await RsaOaepPublicKey.importSpkiKey([1], Hash.sha256);
      throw StateError('accepted garbage');
    } on FormatException {
      // Expected: also reads the BoringSSL error queue.
    }
  },
};

Future<void> main() async {
  var failures = 0;
  for (final MapEntry(key: name, value: check) in _checks.entries) {
    try {
      await check();
      stdout.writeln('ok   $name');
    } catch (e) {
      failures++;
      stdout.writeln('FAIL $name: $e');
    }
  }
  stdout.writeln('${_checks.length - failures}/${_checks.length} passed');
  exitCode = failures == 0 ? 0 : 1;
}
