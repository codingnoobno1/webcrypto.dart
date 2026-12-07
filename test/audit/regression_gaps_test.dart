// Behaviour that is correct today but that the existing suite does not check.
// See findings F4 and F9 in doc/audit/AUDIT.md.
@TestOn('vm || chrome')
library;

import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:webcrypto/webcrypto.dart';

final _operationError = throwsA(isA<OperationError>());

void main() {
  group('F4 AES-GCM authentication', () {
    final iv = Uint8List(12);
    final data = Uint8List.fromList(List.generate(40, (i) => i));
    final aad = Uint8List.fromList([1, 2, 3, 4]);

    for (final tagLength in [32, 64, 96, 104, 112, 120, 128]) {
      test('rejects modified input with tagLength $tagLength', () async {
        final key = await AesGcmSecretKey.importRawKey(Uint8List(16));
        final sealed = await key.encryptBytes(
          data,
          iv,
          additionalData: aad,
          tagLength: tagLength,
        );

        Future<Uint8List> open({
          List<int>? input,
          List<int>? nonce,
          List<int>? additionalData,
        }) => key.decryptBytes(
          input ?? sealed,
          nonce ?? iv,
          additionalData: additionalData,
          tagLength: tagLength,
        );

        expect(await open(additionalData: aad), data);
        await expectLater(open(), _operationError);
        await expectLater(open(additionalData: [1, 2, 3, 5]), _operationError);
        await expectLater(open(additionalData: [...aad, 0]), _operationError);
        await expectLater(
          open(
            input: Uint8List.fromList(sealed)..last ^= 1,
            additionalData: aad,
          ),
          _operationError,
        );
        await expectLater(
          open(
            input: sealed.sublist(0, sealed.length - 1),
            additionalData: aad,
          ),
          _operationError,
        );
        await expectLater(
          open(nonce: Uint8List(12)..[0] = 1, additionalData: aad),
          _operationError,
        );
      });
    }
  });

  group('F9 rejection branches', () {
    test('ECDH keys on different curves', () async {
      final a = await EcdhPrivateKey.generateKey(EllipticCurve.p256);
      final b = await EcdhPrivateKey.generateKey(EllipticCurve.p384);
      await expectLater(
        a.privateKey.deriveBits(128, b.publicKey),
        throwsArgumentError,
      );
    });

    test('RSA public exponent that is not supported', () async {
      await expectLater(
        RsaPssPrivateKey.generateKey(2048, BigInt.from(5), Hash.sha256),
        throwsUnsupportedError,
      );
    });

    test('RSA-OAEP label mismatch', () async {
      final pair = await RsaOaepPrivateKey.generateKey(
        2048,
        BigInt.from(65537),
        Hash.sha256,
      );
      final sealed = await pair.publicKey.encryptBytes([1], label: [2]);
      await expectLater(
        pair.privateKey.decryptBytes(sealed, label: [3]),
        _operationError,
      );
    });

    for (final entry in <String, Object>{
      'kty': 1,
      'key_ops': 'sign',
      'ext': 'true',
    }.entries) {
      test('JWK member "${entry.key}" with the wrong type', () async {
        await expectLater(
          HmacSecretKey.importJsonWebKey({
            'kty': 'oct',
            'k': 'AAAAAAAAAAAAAAAAAAAAAA',
            entry.key: entry.value,
          }, Hash.sha256),
          throwsA(anyOf(isFormatException, isArgumentError)),
        );
      });
    }
  });
}
