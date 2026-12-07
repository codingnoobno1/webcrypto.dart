// Reproductions for the confirmed findings in doc/audit/AUDIT.md.
//
// Every test states the EXPECTED behaviour, so it fails until the defect is
// fixed. The `audit-defect` tag is skipped by default (see dart_test.yaml).
// Run them with:
//
//   dart test -t audit-defect --run-skipped test/audit/defects_test.dart
@Tags(['audit-defect'])
@TestOn('vm || chrome')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:webcrypto/webcrypto.dart';

String _b64(List<int> data) => base64Url.encode(data).replaceAll('=', '');

int _modulusBits(Map<String, dynamic> jwk) {
  final n = base64Url.normalize(jwk['n'] as String);
  return base64Url.decode(n).length * 8;
}

void main() {
  final f4 = BigInt.from(65537);

  group('F1 RSA generateKey modulusLength', () {
    for (final length in [520, 1032, 2056]) {
      test('$length is honoured or rejected', () async {
        final int actual;
        try {
          final pair = await RsaPssPrivateKey.generateKey(
            length,
            f4,
            Hash.sha256,
          );
          actual = _modulusBits(await pair.publicKey.exportJsonWebKey());
        } on UnsupportedError {
          return; // Rejecting the length is acceptable.
        }
        expect(actual, length);
      });
    }
  });

  test('F2 ECDSA verifyStream reports source errors', () async {
    final pair = await EcdsaPrivateKey.generateKey(EllipticCurve.p256);
    await expectLater(
      pair.publicKey.verifyStream(
        [1, 2, 3],
        Stream.error(StateError('source failed')),
        Hash.sha256,
      ),
      throwsStateError,
    );
  });

  group('F3 stream chunk reused after add() returns', () {
    final iv = Uint8List(16);
    Future<void> run(
      Stream<Uint8List> Function(Stream<List<int>>) encrypt,
    ) async {
      final chunk = Uint8List(3 * 4096);
      final source = StreamController<List<int>>(sync: true);
      final output = <int>[];
      final done = encrypt(
        source.stream,
      ).listen(output.addAll).asFuture<void>();
      await Future<void>.delayed(Duration.zero);
      source.add(chunk);
      chunk.fillRange(0, chunk.length, 0xff);
      await source.close();
      await done;
      final expected = await encrypt(
        Stream.value(Uint8List(3 * 4096)),
      ).expand((x) => x).toList();
      expect(output, expected);
    }

    test('AES-CBC', () async {
      final key = await AesCbcSecretKey.importRawKey(Uint8List(16));
      await run((s) => key.encryptStream(s, iv));
    });

    test('AES-CTR', () async {
      final key = await AesCtrSecretKey.importRawKey(Uint8List(16));
      await run((s) => key.encryptStream(s, iv, 64));
    });
  });

  group('F5 AES-192 import throws UnsupportedError', () {
    test('raw', () async {
      await expectLater(
        AesGcmSecretKey.importRawKey(Uint8List(24)),
        throwsUnsupportedError,
      );
    });

    test('jwk', () async {
      await expectLater(
        AesGcmSecretKey.importJsonWebKey({
          'kty': 'oct',
          'k': _b64(Uint8List(24)),
        }),
        throwsUnsupportedError,
      );
    });
  });

  group('F6 invalid key material throws FormatException', () {
    test('RSA public exponent 1', () async {
      final pair = await RsaPssPrivateKey.generateKey(1024, f4, Hash.sha256);
      final jwk = await pair.publicKey.exportJsonWebKey();
      await expectLater(
        RsaPssPublicKey.importJsonWebKey({...jwk, 'e': 'AQ'}, Hash.sha256),
        throwsFormatException,
      );
    });

    test('EC private scalar zero', () async {
      final pair = await EcdsaPrivateKey.generateKey(EllipticCurve.p256);
      final jwk = await pair.publicKey.exportJsonWebKey();
      await expectLater(
        EcdsaPrivateKey.importJsonWebKey({
          ...jwk,
          'd': _b64(Uint8List(32)),
        }, EllipticCurve.p256),
        throwsFormatException,
      );
    });
  });

  group('F7 AES-CTR counter of the wrong size', () {
    test('encryptBytes throws ArgumentError', () async {
      final key = await AesCtrSecretKey.importRawKey(Uint8List(16));
      await expectLater(
        key.encryptBytes([1], Uint8List(3), 64),
        throwsArgumentError,
      );
    });

    test('encryptStream reports the error through the stream', () async {
      final key = await AesCtrSecretKey.importRawKey(Uint8List(16));
      final stream = key.encryptStream(Stream.value([1]), Uint8List(3), 64);
      await expectLater(stream.toList(), throwsArgumentError);
    });
  });
}
