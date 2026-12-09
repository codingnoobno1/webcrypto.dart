// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import 'package:test/test.dart';
import 'package:webcrypto/webcrypto.dart';

void main() {
  late EcdsaPublicKey publicKey;

  setUpAll(() async {
    final keyPair = await EcdsaPrivateKey.generateKey(EllipticCurve.p256);
    publicKey = keyPair.publicKey;
  });

  // A P-256 signature is 64 bytes. A signature of any other length cannot be
  // valid, but the data stream must still be consumed.
  for (final length in [0, 63, 65]) {
    group('verifyStream with a $length byte signature', () {
      final signature = List.filled(length, 1);

      test('returns false after consuming the stream', () async {
        var consumed = false;
        Stream<List<int>> data() async* {
          yield [1, 2, 3];
          yield [4, 5, 6];
          consumed = true;
        }

        expect(
          await publicKey.verifyStream(signature, data(), Hash.sha256),
          isFalse,
        );
        expect(consumed, isTrue);
      });

      test('reports an error from the stream', () async {
        final data = Stream<List<int>>.error(StateError('read failed'));

        await expectLater(
          publicKey.verifyStream(signature, data, Hash.sha256),
          throwsStateError,
        );
      });
    });
  }
}
