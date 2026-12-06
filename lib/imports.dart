import 'dart:convert';
import 'dart:typed_data';

import 'package:image/image.dart' as img;
import 'package:zxing2/qrcode.dart';

import 'otp.dart';

String readQrImage(Uint8List bytes) {
  try {
    final image = img.decodeImage(bytes);
    if (image == null) throw const FormatException();
    final pixels = image
        .convert(numChannels: 4)
        .getBytes(order: img.ChannelOrder.rgba);
    final luminance = RGBLuminanceSource(
      image.width,
      image.height,
      pixels.buffer.asInt32List(
        pixels.offsetInBytes,
        pixels.lengthInBytes ~/ 4,
      ),
    );
    return QRCodeReader().decode(BinaryBitmap(HybridBinarizer(luminance))).text;
  } catch (_) {
    throw const FormatException('No readable QR code was found in the image.');
  }
}

List<Account> readSetupLinks(String text) {
  final accounts = <Account>[];
  for (final raw in const LineSplitter().convert(text)) {
    final line = raw.trim().replaceFirst('\ufeff', '');
    if (line.isEmpty || line.startsWith('#')) continue;
    final uri = Uri.tryParse(line);
    if (uri == null) {
      throw const FormatException('One of the setup links is invalid.');
    }
    if (uri.scheme == 'otpauth-migration' && uri.host == 'offline') {
      accounts.addAll(_googleExport(uri));
    } else {
      accounts.add(Account.fromUri(uri));
    }
  }
  if (accounts.isEmpty) throw const FormatException('No accounts were found.');
  return accounts;
}

Iterable<Account> _googleExport(Uri uri) sync* {
  final data = uri.queryParameters['data'];
  if (data == null) {
    throw const FormatException('This export has no account data.');
  }
  final payload = _Proto(base64Decode(data.replaceAll(' ', '+')));
  if ((payload.fields[2]?.last ?? 1) != 1) {
    throw const FormatException(
      'Unsupported Google Authenticator export version.',
    );
  }
  for (final record in payload.fields[1] ?? []) {
    if (record is! List<int>) {
      throw const FormatException('Invalid Google Authenticator export.');
    }
    final fields = _Proto(record).fields;
    Object? field(int index) => fields[index]?.last;
    List<int> bytes(int index) {
      final value = field(index);
      if (value == null) return const [];
      if (value is List<int>) return value;
      throw const FormatException('Invalid Google Authenticator export.');
    }

    final issuer = utf8.decode(bytes(3));
    final label = utf8.decode(bytes(2));
    final algorithm = switch (field(4)) {
      null || 0 || 1 => OtpAlgorithm.sha1,
      2 => OtpAlgorithm.sha256,
      3 => OtpAlgorithm.sha512,
      _ => throw const FormatException(
        'Unsupported algorithm in Google Authenticator export.',
      ),
    };
    final digits = switch (field(5)) {
      null || 0 || 1 => 6,
      2 => 8,
      _ => throw const FormatException(
        'Unsupported digit count in Google Authenticator export.',
      ),
    };
    final kind = switch (field(6)) {
      1 => OtpKind.hotp,
      2 => OtpKind.totp,
      _ => throw const FormatException(
        'Unsupported account type in Google Authenticator export.',
      ),
    };
    final name = issuer.isNotEmpty && label.startsWith('$issuer:')
        ? label.substring(issuer.length + 1)
        : label;
    final counter = field(7) ?? 0;
    if (counter is! int) {
      throw const FormatException(
        'Invalid counter in Google Authenticator export.',
      );
    }
    yield Account(
      name: name.isEmpty ? issuer : name,
      issuer: issuer,
      secret: encodeSecret(bytes(1)),
      algorithm: algorithm,
      digits: digits,
      kind: kind,
      counter: counter,
    );
  }
}

class _Proto {
  _Proto(this.bytes) {
    while (_offset < bytes.length) {
      final tag = _varint();
      final field = tag >>> 3;
      if (field == 0) {
        throw const FormatException('Invalid Google Authenticator export.');
      }
      final Object value = switch (tag & 7) {
        0 => _varint(),
        1 => _read(8),
        2 => _read(_varint()),
        5 => _read(4),
        _ => throw const FormatException(
          'Invalid Google Authenticator export.',
        ),
      };
      fields.putIfAbsent(field, () => []).add(value);
    }
  }

  final List<int> bytes;
  final fields = <int, List<Object>>{};
  int _offset = 0;

  List<int> _read(int length) {
    if (length < 0 || length > bytes.length - _offset) {
      throw const FormatException('Incomplete Google Authenticator export.');
    }
    final start = _offset;
    _offset += length;
    return bytes.sublist(start, _offset);
  }

  int _varint() {
    var value = 0;
    for (var shift = 0; shift <= 63 && _offset < bytes.length; shift += 7) {
      final byte = bytes[_offset++];
      if (shift == 63 && byte > 1) break;
      value |= (byte & 127) << shift;
      if (byte < 128) return value;
    }
    throw const FormatException('Invalid Google Authenticator export.');
  }
}
