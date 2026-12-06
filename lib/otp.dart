import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

enum OtpKind { totp, hotp }

enum OtpAlgorithm {
  sha1,
  sha256,
  sha512;

  Hash get hash => switch (this) {
    OtpAlgorithm.sha1 => _sha1,
    OtpAlgorithm.sha256 => _sha256,
    OtpAlgorithm.sha512 => _sha512,
  };
}

final _sha1 = sha1;
final _sha256 = sha256;
final _sha512 = sha512;
final _random = Random.secure();
const _alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const maxCounter = 0x7fffffffffffffff;

String newAccountId() =>
    base64UrlEncode(List.generate(18, (_) => _random.nextInt(256)));

String normalizeSecret(String value) => value
    .toUpperCase()
    .replaceAll(RegExp(r'[\s-]'), '')
    .replaceFirst(RegExp(r'=+$'), '');

List<int> decodeSecret(String value) {
  final secret = normalizeSecret(value);
  var buffer = 0;
  var bits = 0;
  final bytes = <int>[];
  for (final char in secret.split('')) {
    final digit = _alphabet.indexOf(char);
    if (digit < 0) {
      throw const FormatException('Enter a valid Base32 setup key.');
    }
    buffer = (buffer << 5) | digit;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.add(buffer >> bits);
      buffer &= (1 << bits) - 1;
    }
  }
  if (bytes.isEmpty || bits >= 5 || buffer != 0) {
    throw const FormatException('Enter a valid Base32 setup key.');
  }
  return bytes;
}

String encodeSecret(List<int> bytes) {
  final output = StringBuffer();
  var buffer = 0;
  var bits = 0;
  for (final byte in bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output.write(_alphabet[buffer >> bits]);
      buffer &= (1 << bits) - 1;
    }
  }
  if (bits > 0) output.write(_alphabet[buffer << (5 - bits)]);
  return output.toString();
}

class Account {
  factory Account({
    String? id,
    required String name,
    String issuer = '',
    required String secret,
    OtpKind kind = OtpKind.totp,
    OtpAlgorithm algorithm = OtpAlgorithm.sha1,
    int digits = 6,
    int period = 30,
    int counter = 0,
    bool favorite = false,
  }) {
    if (name.trim().isEmpty) {
      throw const FormatException('Enter an account name.');
    }
    if (digits < 6 || digits > 9 || period <= 0 || counter < 0) {
      throw const FormatException('Check the digits, period and counter.');
    }
    decodeSecret(secret);
    return Account._(
      id ?? newAccountId(),
      name.trim(),
      issuer.trim(),
      normalizeSecret(secret),
      kind,
      algorithm,
      digits,
      period,
      counter,
      favorite,
    );
  }

  const Account._(
    this.id,
    this.name,
    this.issuer,
    this.secret,
    this.kind,
    this.algorithm,
    this.digits,
    this.period,
    this.counter,
    this.favorite,
  );

  final String id, name, issuer, secret;
  final OtpKind kind;
  final OtpAlgorithm algorithm;
  final int digits, period, counter;
  final bool favorite;

  Account update({
    String? name,
    String? issuer,
    int? counter,
    bool? favorite,
  }) => Account(
    id: id,
    name: name ?? this.name,
    issuer: issuer ?? this.issuer,
    secret: secret,
    kind: kind,
    algorithm: algorithm,
    digits: digits,
    period: period,
    counter: counter ?? this.counter,
    favorite: favorite ?? this.favorite,
  );

  String code(int unixSeconds) {
    final step = kind == OtpKind.totp ? unixSeconds ~/ period : counter;
    final data = ByteData(8)..setUint64(0, step);
    final digest = Hmac(
      algorithm.hash,
      decodeSecret(secret),
    ).convert(data.buffer.asUint8List()).bytes;
    final offset = digest.last & 15;
    final value =
        ByteData.sublistView(Uint8List.fromList(digest)).getUint32(offset) &
        0x7fffffff;
    return (value % pow(10, digits).toInt()).toString().padLeft(digits, '0');
  }

  Uri toUri() => Uri(
    scheme: 'otpauth',
    host: kind.name,
    pathSegments: [issuer.isEmpty ? name : '$issuer:$name'],
    queryParameters: {
      'secret': secret,
      'issuer': issuer,
      'algorithm': algorithm.name.toUpperCase(),
      'digits': '$digits',
      if (kind == OtpKind.totp) 'period': '$period' else 'counter': '$counter',
    },
  );

  factory Account.fromUri(Uri uri) {
    if (uri.scheme != 'otpauth' ||
        !['totp', 'hotp'].contains(uri.host) ||
        uri.pathSegments.length != 1) {
      throw const FormatException(
        'Use an otpauth://totp or otpauth://hotp setup link.',
      );
    }
    final parameters = uri.queryParameters;
    final label = uri.pathSegments.single;
    final issuer = parameters['issuer'];
    final separator = issuer == null
        ? label.indexOf(':')
        : issuer.isNotEmpty && label.startsWith('$issuer:')
        ? issuer.length
        : -1;
    int readInt(String key, int fallback) {
      final value = parameters[key];
      return value == null
          ? fallback
          : int.tryParse(value) ??
                (throw const FormatException(
                  'The setup link contains an invalid number.',
                ));
    }

    final algorithm = parameters['algorithm']?.toLowerCase() ?? 'sha1';
    if (!OtpAlgorithm.values.any((value) => value.name == algorithm)) {
      throw const FormatException(
        'The setup link uses an unsupported algorithm.',
      );
    }
    if (uri.host == 'hotp' && !parameters.containsKey('counter')) {
      throw const FormatException(
        'The HOTP setup link is missing its counter.',
      );
    }
    return Account(
      name: separator < 0 ? label : label.substring(separator + 1),
      issuer: issuer ?? (separator < 0 ? '' : label.substring(0, separator)),
      secret: parameters['secret'] ?? '',
      kind: OtpKind.values.byName(uri.host),
      algorithm: OtpAlgorithm.values.byName(algorithm),
      digits: readInt('digits', 6),
      period: readInt('period', 30),
      counter: readInt('counter', 0),
    );
  }

  Map<String, Object> toJson() => {
    'id': id,
    'uri': toUri().toString(),
    'favorite': favorite,
  };

  factory Account.fromJson(Map<String, dynamic> json) {
    final account = Account.fromUri(Uri.parse(json['uri'] as String));
    return Account._(
      json['id'] as String,
      account.name,
      account.issuer,
      account.secret,
      account.kind,
      account.algorithm,
      account.digits,
      account.period,
      account.counter,
      json['favorite'] as bool,
    );
  }
}
