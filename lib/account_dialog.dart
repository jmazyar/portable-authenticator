import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:file_selector/file_selector.dart';

import 'imports.dart';
import 'otp.dart';

class AccountDialog extends StatefulWidget {
  const AccountDialog({super.key, this.account});
  final Account? account;

  @override
  State<AccountDialog> createState() => _AccountDialogState();
}

class _AccountDialogState extends State<AccountDialog> {
  late final _name = TextEditingController(text: widget.account?.name);
  late final _issuer = TextEditingController(text: widget.account?.issuer);
  final _key = TextEditingController();
  final _period = TextEditingController(text: '30');
  final _counter = TextEditingController(text: '0');
  OtpKind _kind = OtpKind.totp;
  OtpAlgorithm _algorithm = OtpAlgorithm.sha1;
  int _digits = 6;
  bool _advanced = false;
  bool _loading = false;
  String? _error;

  @override
  void dispose() {
    for (final controller in [_name, _issuer, _key, _period, _counter]) {
      controller.dispose();
    }
    super.dispose();
  }

  void _save() {
    try {
      final account = widget.account;
      if (account != null) {
        Navigator.pop(context, [
          account.update(name: _name.text, issuer: _issuer.text),
        ]);
      } else if (_key.text.trim().toLowerCase().startsWith('otpauth')) {
        Navigator.pop(context, readSetupLinks(_key.text));
      } else {
        Navigator.pop(context, [
          Account(
            name: _name.text,
            issuer: _issuer.text,
            secret: _key.text,
            kind: _kind,
            algorithm: _algorithm,
            digits: _digits,
            period: _kind == OtpKind.totp
                ? int.tryParse(_period.text) ?? 0
                : 30,
            counter: _kind == OtpKind.hotp
                ? int.tryParse(_counter.text) ?? -1
                : 0,
          ),
        ]);
      }
    } on FormatException catch (error) {
      setState(() => _error = error.message);
    }
  }

  Future<void> _image() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final file = await openFile(
        acceptedTypeGroups: const [
          XTypeGroup(
            label: 'QR images',
            extensions: ['png', 'jpg', 'jpeg', 'webp', 'bmp'],
            uniformTypeIdentifiers: ['public.image'],
          ),
        ],
      );
      if (file == null) return;
      if (await file.length() > 16 * 1024 * 1024) {
        throw const FormatException('Choose an image under 16 MB.');
      }
      final link = await compute(readQrImage, await file.readAsBytes());
      final accounts = readSetupLinks(link);
      if (mounted) Navigator.pop(context, accounts);
    } catch (error) {
      if (mounted) {
        setState(
          () => _error = error is FormatException
              ? error.message
              : 'Could not open that image.',
        );
      }
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final editing = widget.account != null;
    return AlertDialog(
      title: Text(editing ? 'Edit account' : 'Add an account'),
      content: SizedBox(
        width: 430,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (!editing) ...[
                OutlinedButton.icon(
                  onPressed: _loading ? null : _image,
                  icon: const Icon(Icons.qr_code_scanner_rounded),
                  label: Text(_loading ? 'Reading image…' : 'Import QR image'),
                ),
                const SizedBox(height: 16),
                TextField(
                  controller: _key,
                  decoration: const InputDecoration(
                    labelText: 'Setup key or link',
                    helperText:
                        'Base32, otpauth or Google Authenticator export',
                    helperMaxLines: 2,
                  ),
                  autocorrect: false,
                  enableSuggestions: false,
                  maxLines: 2,
                ),
                const SizedBox(height: 14),
              ],
              TextField(
                controller: _name,
                decoration: InputDecoration(
                  labelText: 'Account name',
                  hintText: editing ? null : 'Required for manual keys',
                ),
              ),
              const SizedBox(height: 14),
              TextField(
                controller: _issuer,
                decoration: const InputDecoration(
                  labelText: 'Issuer (optional)',
                ),
              ),
              if (!editing) ...[
                const SizedBox(height: 8),
                Align(
                  alignment: Alignment.centerLeft,
                  child: TextButton.icon(
                    onPressed: () => setState(() => _advanced = !_advanced),
                    icon: Icon(
                      _advanced ? Icons.expand_less : Icons.expand_more,
                    ),
                    label: const Text('Manual key settings'),
                  ),
                ),
                if (_advanced) ...[
                  DropdownButtonFormField<OtpKind>(
                    initialValue: _kind,
                    decoration: const InputDecoration(labelText: 'Type'),
                    items: const [
                      DropdownMenuItem(
                        value: OtpKind.totp,
                        child: Text('Time-based (TOTP)'),
                      ),
                      DropdownMenuItem(
                        value: OtpKind.hotp,
                        child: Text('Counter-based (HOTP)'),
                      ),
                    ],
                    onChanged: (value) => setState(() => _kind = value!),
                  ),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<OtpAlgorithm>(
                    initialValue: _algorithm,
                    decoration: const InputDecoration(labelText: 'Algorithm'),
                    items: OtpAlgorithm.values
                        .map(
                          (value) => DropdownMenuItem(
                            value: value,
                            child: Text(value.name.toUpperCase()),
                          ),
                        )
                        .toList(),
                    onChanged: (value) => setState(() => _algorithm = value!),
                  ),
                  const SizedBox(height: 12),
                  Row(
                    children: [
                      Expanded(
                        child: DropdownButtonFormField<int>(
                          initialValue: _digits,
                          decoration: const InputDecoration(
                            labelText: 'Digits',
                          ),
                          items: [6, 7, 8, 9]
                              .map(
                                (value) => DropdownMenuItem(
                                  value: value,
                                  child: Text('$value'),
                                ),
                              )
                              .toList(),
                          onChanged: (value) =>
                              setState(() => _digits = value!),
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: TextField(
                          key: ValueKey(_kind),
                          controller: _kind == OtpKind.totp
                              ? _period
                              : _counter,
                          decoration: InputDecoration(
                            labelText: _kind == OtpKind.totp
                                ? 'Period (seconds)'
                                : 'Starting counter',
                          ),
                          keyboardType: TextInputType.number,
                        ),
                      ),
                    ],
                  ),
                ],
              ],
              if (_error != null)
                Padding(
                  padding: const EdgeInsets.only(top: 14),
                  child: Text(
                    _error!,
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: _loading ? null : _save,
          child: Text(editing ? 'Save changes' : 'Add account'),
        ),
      ],
    );
  }
}
