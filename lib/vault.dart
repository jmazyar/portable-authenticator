import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart';

import 'otp.dart';

const _rounds = 600000;
final _cipher = AesGcm.with256bits();
final _random = Random.secure();

Future<List<int>> _deriveBytes((String, List<int>) input) async {
  final password = SecretKey(utf8.encode(input.$1));
  try {
    final key = await Pbkdf2(
      macAlgorithm: Hmac.sha256(),
      iterations: _rounds,
      bits: 256,
    ).deriveKey(secretKey: password, nonce: input.$2);
    try {
      return [...await key.extractBytes()];
    } finally {
      key.destroy();
    }
  } finally {
    password.destroy();
  }
}

class Vault {
  Vault(this.file);

  final File file;
  RandomAccessFile? _lock;
  SecretKey? _key;
  List<int>? _salt;

  Future<bool> open() async {
    await file.parent.create(recursive: true);
    final handle = await File('${file.path}.lock').open(mode: FileMode.append);
    try {
      await handle.lock(FileLock.exclusive);
    } catch (_) {
      await handle.close();
      rethrow;
    }
    _lock = handle;
    return file.exists();
  }

  Future<void> close() async {
    lock();
    await _lock?.close();
    _lock = null;
  }

  void lock() {
    _key?.destroy();
    _key = null;
    _salt = null;
  }

  static Future<SecretKey> _derive(String password, List<int> salt) async =>
      SecretKey(await compute(_deriveBytes, (password, salt)));

  Future<List<Account>> unlock(String password) async {
    final (accounts, key, salt) = await _decrypt(
      await file.readAsString(),
      password,
    );
    lock();
    _key = key;
    _salt = salt;
    return accounts;
  }

  static Future<List<Account>> readBackup(String data, String password) async {
    final (accounts, key, _) = await _decrypt(data, password);
    key.destroy();
    return accounts;
  }

  static Future<(List<Account>, SecretKey, List<int>)> _decrypt(
    String data,
    String password,
  ) async {
    final envelope = jsonDecode(data) as Map<String, dynamic>;
    if (envelope['version'] != 1) {
      throw const FormatException('Unsupported vault version.');
    }
    List<int> read(String field) => base64Decode(envelope[field] as String);
    final salt = read('salt');
    final key = await _derive(password, salt);
    try {
      final plaintext = await _cipher.decrypt(
        SecretBox(read('data'), nonce: read('nonce'), mac: Mac(read('tag'))),
        secretKey: key,
      );
      final records = jsonDecode(utf8.decode(plaintext)) as List<dynamic>;
      final accounts = records
          .map((entry) => Account.fromJson(entry as Map<String, dynamic>))
          .toList();
      return (accounts, key, salt);
    } catch (_) {
      key.destroy();
      rethrow;
    }
  }

  Future<void> setPassword(String password, List<Account> accounts) async {
    final salt = List.generate(16, (_) => _random.nextInt(256));
    final key = await _derive(password, salt);
    try {
      await _write(accounts, key, salt);
    } catch (_) {
      key.destroy();
      rethrow;
    }
    lock();
    _key = key;
    _salt = salt;
  }

  Future<void> save(List<Account> accounts) async {
    final key = _key;
    final salt = _salt;
    if (key == null || salt == null) throw StateError('The vault is locked.');
    await _write(accounts, key, salt);
  }

  Future<void> _write(
    List<Account> accounts,
    SecretKey key,
    List<int> salt,
  ) async {
    if (_lock == null) throw StateError('The vault file is closed.');
    final plaintext = utf8.encode(
      jsonEncode(accounts.map((a) => a.toJson()).toList()),
    );
    final box = await _cipher.encrypt(plaintext, secretKey: key);
    final temporary = File('${file.path}.tmp');
    await temporary.writeAsString(
      jsonEncode({
        'version': 1,
        'salt': base64Encode(salt),
        'nonce': base64Encode(box.nonce),
        'tag': base64Encode(box.mac.bytes),
        'data': base64Encode(box.cipherText),
      }),
      flush: true,
    );
    await temporary.rename(file.path);
  }
}
