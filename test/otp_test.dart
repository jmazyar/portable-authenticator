import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:portable_authenticator/imports.dart';
import 'package:portable_authenticator/otp.dart';

void main() {
  test('matches RFC 4226 counter test vectors', () {
    final expected = [
      '755224',
      '287082',
      '359152',
      '969429',
      '338314',
      '254676',
      '287922',
      '162583',
      '399871',
      '520489',
    ];
    for (var counter = 0; counter < expected.length; counter++) {
      final account = Account(
        name: 'Test',
        secret: encodeSecret('12345678901234567890'.codeUnits),
        kind: OtpKind.hotp,
        counter: counter,
      );
      expect(account.code(0), expected[counter]);
    }
  });

  test('matches RFC 6238 at the 59-second timestamp for all algorithms', () {
    const key =
        '1234567890123456789012345678901234567890123456789012345678901234';
    const lengths = [20, 32, 64];
    const expected = ['94287082', '46119246', '90693936'];
    for (final algorithm in OtpAlgorithm.values) {
      final account = Account(
        name: 'Test',
        digits: 8,
        algorithm: algorithm,
        secret: encodeSecret(
          key.substring(0, lengths[algorithm.index]).codeUnits,
        ),
      );
      expect(account.code(59), expected[algorithm.index]);
    }
  });

  test('preserves escaped labels and settings through setup link exports', () {
    final account = Account(
      name: 'person:work/a@example.com',
      issuer: 'Org:Dev',
      kind: OtpKind.hotp,
      counter: 4294967296,
      digits: 8,
      algorithm: OtpAlgorithm.sha512,
      secret: encodeSecret([0, 1, 2, 3]),
    );
    final restored = readSetupLinks('# Backup\n${account.toUri()}\n').single;
    expect(restored.name, account.name);
    expect(restored.issuer, account.issuer);
    expect(restored.toUri(), account.toUri());
  });

  test('imports both TOTP and HOTP accounts from a Google transfer', () {
    final payload = [
      10,
      13,
      10,
      3,
      1,
      2,
      3,
      18,
      2,
      73,
      68,
      32,
      2,
      48,
      2,
      10,
      13,
      10,
      3,
      1,
      2,
      3,
      18,
      2,
      79,
      75,
      48,
      1,
      56,
      9,
      16,
      1,
    ];
    final uri = Uri(
      scheme: 'otpauth-migration',
      host: 'offline',
      queryParameters: {'data': base64Encode(payload)},
    );
    final accounts = readSetupLinks(uri.toString());
    expect(accounts.map((account) => account.name), ['ID', 'OK']);
    expect(accounts.first.algorithm, OtpAlgorithm.sha256);
    expect(accounts.last.kind, OtpKind.hotp);
    expect(accounts.last.counter, 9);
  });

  test('rejects malformed or incomplete setup data', () {
    expect(() => decodeSecret('A'), throwsFormatException);
    expect(
      () => Account.fromUri(Uri.parse('otpauth://hotp/Test?secret=JBSWY3DP')),
      throwsFormatException,
    );
    expect(
      () => readSetupLinks('otpauth-migration://offline?data=gg'),
      throwsFormatException,
    );
  });
}
