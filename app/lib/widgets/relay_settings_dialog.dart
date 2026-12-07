import 'package:material_ui/material_ui.dart';

import '../bridge/api.dart' as api;

Future<void> showRelaySettingsDialog(BuildContext context) => showDialog<void>(
  context: context,
  builder: (_) => const _RelaySettingsDialog(),
);

class _RelaySettingsDialog extends StatefulWidget {
  const _RelaySettingsDialog();

  @override
  State<_RelaySettingsDialog> createState() => _RelaySettingsDialogState();
}

class _RelaySettingsDialogState extends State<_RelaySettingsDialog> {
  late final Future<api.RelaySettingsDto> _load;
  final _size = TextEditingController();
  final _bitsInput = TextEditingController();
  final _holders = <String>{};
  final _excluded = <String>{};
  bool _enabled = false;
  bool _saving = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load = api.getRelaySettings().then((settings) {
      if (!mounted) return settings;
      _enabled = settings.enabled;
      _size.text = settings.cacheMib.toString();
      _bitsInput.text = settings.bucketBits.toString();
      for (final contact in settings.contacts) {
        if (contact.holder) _holders.add(contact.accountId);
        if (contact.excluded) _excluded.add(contact.accountId);
      }
      return settings;
    });
  }

  @override
  void dispose() {
    _size.dispose();
    _bitsInput.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    final cache = int.tryParse(_size.text);
    final bits = int.tryParse(_bitsInput.text);
    if (cache == null ||
        cache < 1 ||
        cache > 1024 ||
        bits == null ||
        bits < 0 ||
        bits > 12) {
      setState(
        () => _error = 'Erlaubt sind 1 bis 1.024 MiB und 0 bis 12 Bucket-Bits.',
      );
      return;
    }
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      await api.saveRelaySettings(
        enabled: _enabled,
        cacheMib: cache,
        bucketBits: bits,
        holders: _holders.toList(),
        excluded: _excluded.toList(),
      );
      if (mounted) Navigator.of(context).pop();
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _saving = false;
        _error = error
            .toString()
            .replaceFirst(RegExp(r'^AnyhowException\('), '')
            .replaceFirst(RegExp(r'\)$'), '');
      });
    }
  }

  Widget _contact(api.RelayContactDto contact) {
    final id = contact.accountId;
    final holder = _holders.contains(id);
    final excluded = _excluded.contains(id);
    return ListTile(
      title: Text(contact.name),
      trailing: Wrap(
        spacing: 8,
        children: [
          FilterChip(
            label: const Text('Halter'),
            selected: holder,
            onSelected: _saving || excluded || (!holder && _holders.length >= 5)
                ? null
                : (on) => setState(() {
                    if (on) {
                      _holders.add(id);
                    } else {
                      _holders.remove(id);
                    }
                  }),
          ),
          FilterChip(
            label: const Text('Ausnehmen'),
            selected: excluded,
            onSelected: _saving
                ? null
                : (on) => setState(() {
                    if (on) {
                      _excluded.add(id);
                      _holders.remove(id);
                    } else {
                      _excluded.remove(id);
                    }
                  }),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return FutureBuilder<api.RelaySettingsDto>(
      future: _load,
      builder: (context, snapshot) {
        final settings = snapshot.data;
        return AlertDialog(
          title: const Text('Kreis-Zustellung'),
          content: SizedBox(
            width: 520,
            child: settings == null
                ? (snapshot.hasError
                      ? const Text(
                          'Einstellungen konnten nicht geladen werden.',
                        )
                      : const LinearProgressIndicator())
                : _content(settings),
          ),
          actions: [
            TextButton(
              onPressed: _saving ? null : () => Navigator.pop(context),
              child: const Text('Schließen'),
            ),
            FilledButton(
              onPressed: settings == null || _saving ? null : _save,
              child: const Text('Speichern'),
            ),
          ],
        );
      },
    );
  }

  Widget _content(api.RelaySettingsDto settings) {
    return SingleChildScrollView(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            value: _enabled,
            title: const Text('Am Kreis teilnehmen'),
            subtitle: const Text(
              'Ein entsperrtes Profil speichert verschlüsselte Pakete für teilnehmende Kontakte.',
            ),
            onChanged: _saving
                ? null
                : (value) => setState(() => _enabled = value),
          ),
          const Text(
            'Wähle bis zu fünf Halter mit möglichst vielen gemeinsamen Kontakten. Teilnehmende Sender sehen deine Halterliste.',
          ),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _size,
                  enabled: !_saving,
                  keyboardType: TextInputType.number,
                  decoration: const InputDecoration(labelText: 'Cache in MiB'),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: TextField(
                  controller: _bitsInput,
                  enabled: !_saving,
                  keyboardType: TextInputType.number,
                  decoration: const InputDecoration(labelText: 'Bucket-Bits'),
                ),
              ),
            ],
          ),
          if (settings.contacts.isEmpty)
            const ListTile(
              title: Text(
                'Für die Halter-Auswahl werden verifizierte Direktkontakte benötigt.',
              ),
            ),
          if (settings.contacts.isNotEmpty)
            SizedBox(
              height: 236,
              child: ListView.builder(
                itemCount: settings.contacts.length,
                itemBuilder: (_, index) => _contact(settings.contacts[index]),
              ),
            ),
          if (_error case final String error)
            Text(
              error,
              style: TextStyle(color: Theme.of(context).colorScheme.error),
            ),
        ],
      ),
    );
  }
}
