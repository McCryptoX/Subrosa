import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'relay_settings_dialog.dart';

import '../bridge/api.dart' as api;
import 'network_help.dart' as help;

/// Shows a local estimate while setting a new passphrase.
class PasswordStrengthBar extends StatefulWidget {
  const PasswordStrengthBar({super.key, required this.password});

  final String password;

  @override
  State<PasswordStrengthBar> createState() => _PasswordStrengthBarState();
}

class _PasswordStrengthBarState extends State<PasswordStrengthBar> {
  Timer? _debounce;
  int _revision = 0;
  int? _score;

  @override
  void initState() {
    super.initState();
    _scheduleEstimate();
  }

  @override
  void didUpdateWidget(covariant PasswordStrengthBar oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.password != widget.password) {
      _scheduleEstimate();
    }
  }

  @override
  void dispose() {
    _debounce?.cancel();
    super.dispose();
  }

  void _scheduleEstimate() {
    _score = null;
    _debounce?.cancel();
    final int revision = ++_revision;
    final String password = widget.password;
    if (password.isEmpty) {
      return;
    }
    _debounce = Timer(const Duration(milliseconds: 200), () async {
      try {
        final int score = await api.estimatePassphraseStrength(
          passphrase: password,
        );
        if (mounted && revision == _revision) {
          setState(() => _score = score);
        }
      } catch (_) {
        // The recommendation is still available if the local estimate fails.
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    if (widget.password.isEmpty) {
      return const SizedBox.shrink();
    }
    final (int level, String label) = switch (_score) {
      4 => (3, 'Passwort-Stärke: Stark'),
      3 => (2, 'Passwort-Stärke: Gut'),
      null => (0, ''),
      _ => (1, 'Passwort-Stärke: Schwach'),
    };
    final ColorScheme scheme = Theme.of(context).colorScheme;
    final Color barColor = switch (level) {
      1 => scheme.error,
      2 => const Color(0xFFFBBF24),
      _ => const Color(0xFF34D399),
    };
    return Padding(
      padding: const EdgeInsets.only(top: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          if (level > 0) ...<Widget>[
            Row(
              children: List<Widget>.generate(3, (int idx) {
                final bool active = idx < level;
                return Expanded(
                  child: Container(
                    height: 4,
                    margin: EdgeInsets.only(right: idx < 2 ? 6 : 0),
                    decoration: BoxDecoration(
                      color: active ? barColor : scheme.surfaceContainerHighest,
                      borderRadius: BorderRadius.circular(2),
                    ),
                  ),
                );
              }),
            ),
            const SizedBox(height: 5),
            Text(
              label,
              style: Theme.of(context).textTheme.labelSmall
                  ?.copyWith(color: barColor, fontWeight: FontWeight.w600),
            ),
          ],
          if (level < 3) ...<Widget>[
            const SizedBox(height: 3),
            Text(
              'Empfehlung: sechs zufällig ausgewürfelte Wörter (Diceware).',
              style: Theme.of(context).textTheme.bodySmall
                  ?.copyWith(fontSize: 11.5, color: scheme.onSurfaceVariant),
            ),
          ],
        ],
      ),
    );
  }
}

/// Generates and displays a time-limited, single-use `subrosa://inv2/...` compact token.
Future<void> showMyInviteDialog(BuildContext context) async {
  await showDialog<void>(
    context: context,
    builder: (BuildContext ctx) => const _MyInviteDialog(),
  );
}

class _MyInviteDialog extends StatefulWidget {
  const _MyInviteDialog();

  @override
  State<_MyInviteDialog> createState() => _MyInviteDialogState();
}

class _MyInviteDialogState extends State<_MyInviteDialog> {
  api.CreatedInvitationDto? _created;
  List<api.InvitationStatusDto> _invitations = <api.InvitationStatusDto>[];
  String? _error;
  bool _busy = false;
  bool _reading = false;
  bool _copied = false;
  Timer? _poll;

  @override
  void initState() {
    super.initState();
    _reload();
    _poll = Timer.periodic(const Duration(seconds: 4), (_) {
      if (!_busy) {
        _reload();
      }
    });
  }

  @override
  void dispose() {
    _poll?.cancel();
    super.dispose();
  }

  Future<void> _reload() async {
    if (_reading) {
      return;
    }
    _reading = true;
    try {
      final List<api.InvitationStatusDto> rows = await api.listInvitations();
      if (mounted) {
        setState(() {
          _invitations = rows;
          if (!rows.any((row) => row.inviteId == _created?.inviteId && row.state == 'active')) {
            _created = null;
          }
        });
      }
    } catch (error) {
      if (mounted) {
        setState(() => _error = _cleanError(error));
      }
    } finally {
      _reading = false;
    }
  }

  Future<void> _perform(Future<void> Function() action) async {
    if (_busy || _reading) {
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await action();
      if (mounted) {
        await _reload();
      }
    } catch (error) {
      if (mounted) {
        setState(() => _error = _cleanError(error));
        await _reload();
      }
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _create() => _perform(() async {
    final api.CreatedInvitationDto invite = await api.createOneTimeInvite(ttlHours: 24);
    if (mounted) {
      setState(() {
        _created = invite;
        _copied = false;
      });
    }
  });

  String _shortId(String id) => id.length >= 10 ? id.substring(4, 10) : id;

  String _expiry(BuildContext context, api.InvitationStatusDto invite) {
    final DateTime local = DateTime.fromMillisecondsSinceEpoch(invite.expiresAt.toInt() * 1000);
    final MaterialLocalizations dates = MaterialLocalizations.of(context);
    return '${dates.formatShortDate(local)}, ${dates.formatTimeOfDay(TimeOfDay.fromDateTime(local))}';
  }

  @override
  Widget build(BuildContext context) {
    final api.CreatedInvitationDto? created = _created;
    return AlertDialog(
      title: const Text('Einmal-Einladungen'),
      content: SizedBox(
        width: 520,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              if (_error case final String error)
                Text(error, style: TextStyle(color: Theme.of(context).colorScheme.error)),
              if (_busy) const LinearProgressIndicator(),
              if (created != null) ...<Widget>[
                const Text('Teile den Code und lass Subrosa geöffnet, bis deine Einladung eingelöst wurde.'),
                const SizedBox(height: 8),
                SelectableText(created.token),
                Align(
                  alignment: Alignment.centerRight,
                  child: TextButton.icon(
                    icon: Icon(_copied ? Icons.check : Icons.copy),
                    label: Text(_copied ? 'Kopiert' : 'Code kopieren'),
                    onPressed: () async {
                      await Clipboard.setData(ClipboardData(text: created.token));
                      if (mounted) {
                        setState(() => _copied = true);
                      }
                    },
                  ),
                ),
                const Divider(),
              ],
              if (_invitations.isEmpty && !_reading)
                const Text('Keine Einladungen vorhanden.'),
              for (final api.InvitationStatusDto invite in _invitations)
                ListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text(switch (invite.state) {
                    'active' => 'Gültig',
                    'used' => 'Eingelöst',
                    'revoked' => 'Zurückgezogen',
                    _ => 'Abgelaufen',
                  }),
                  subtitle: Text('Ablauf: ${_expiry(context, invite)} · Code ${_shortId(invite.inviteId)}'),
                  trailing: invite.state == 'active'
                      ? TextButton(
                          onPressed: _busy ? null : () => _perform(
                            () => api.revokeInvitation(inviteId: invite.inviteId),
                          ),
                          child: const Text('Zurückziehen'),
                        )
                      : null,
                ),
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Schließen'),
        ),
        FilledButton(
          onPressed: _busy ? null : _create,
          child: const Text('Neue Einladung'),
        ),
      ],
    );
  }
}

/// Imports a one-time invitation token and starts a group-backed conversation.
Future<api.ContactAddedDto?> showAddContactDialog(BuildContext context) {
  return showDialog<api.ContactAddedDto>(
    context: context,
    builder: (BuildContext ctx) => const _AddContactDialog(),
  );
}

/// Creates a 3+ person serverless group chat from a group title and 2+ `subrosa://inv2/...` tokens.
Future<api.GroupCreatedDto?> showCreateGroupDialog(BuildContext context) {
  return showDialog<api.GroupCreatedDto>(
    context: context,
    builder: (BuildContext ctx) => const _CreateGroupDialog(),
  );
}

class _CreateGroupDialog extends StatefulWidget {
  const _CreateGroupDialog();

  @override
  State<_CreateGroupDialog> createState() => _CreateGroupDialogState();
}

class _CreateGroupDialogState extends State<_CreateGroupDialog> {
  final TextEditingController _titleCtrl = TextEditingController();
  final List<TextEditingController> _tokenCtrls = <TextEditingController>[
    TextEditingController(),
    TextEditingController(),
  ];
  bool _saving = false;
  String? _error;

  @override
  void dispose() {
    _titleCtrl.dispose();
    for (final TextEditingController ctrl in _tokenCtrls) {
      ctrl.dispose();
    }
    super.dispose();
  }

  void _addTokenField() {
    setState(() {
      _tokenCtrls.add(TextEditingController());
    });
  }

  void _removeTokenField(int index) {
    if (_tokenCtrls.length <= 2) {
      return;
    }
    setState(() {
      final TextEditingController removed = _tokenCtrls.removeAt(index);
      removed.dispose();
    });
  }

  Future<void> _submit() async {
    final String title = _titleCtrl.text.trim();
    if (title.isEmpty) {
      setState(() => _error = 'Bitte einen Gruppennamen eingeben.');
      return;
    }
    final List<String> tokens = _tokenCtrls
        .map((TextEditingController c) => c.text.trim())
        .where((String s) => s.isNotEmpty)
        .toList();
    if (tokens.length < 2) {
      setState(
        () => _error = 'Bitte mindestens zwei gültige Einladungs-Tokens einfügen.',
      );
      return;
    }

    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      final api.GroupCreatedDto created = await api.createGroupChat(
        title: title,
        inviteTokens: tokens,
      );
      if (!mounted) {
        return;
      }
      Navigator.of(context).pop(created);
    } catch (e) {
      if (!mounted) {
        return;
      }
      setState(() {
        _error = _cleanError(e);
        _saving = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final ColorScheme scheme = Theme.of(context).colorScheme;
    return AlertDialog(
      title: const Text('Neue Gruppe erstellen'),
      content: SizedBox(
        width: 520,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                'Jede teilnehmende Person benötigt eine frische Einmal-Einladung. Alle Gruppenmitglieder lernen ihre Empfangsadressen direkt Ende-zu-Ende kennen.',
                style: Theme.of(context).textTheme.bodySmall,
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _titleCtrl,
                enabled: !_saving,
                decoration: const InputDecoration(
                  labelText: 'Gruppenname',
                  hintText: 'z. B. Projektkreis',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 12),
              for (int i = 0; i < _tokenCtrls.length; i++) ...<Widget>[
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Expanded(
                      child: TextField(
                        controller: _tokenCtrls[i],
                        enabled: !_saving,
                        minLines: 2,
                        maxLines: 4,
                        decoration: InputDecoration(
                          labelText: 'Einladungs-Token Mitglied ${i + 1}',
                          border: const OutlineInputBorder(),
                        ),
                      ),
                    ),
                    if (_tokenCtrls.length > 2) ...<Widget>[
                      const SizedBox(width: 6),
                      IconButton(
                        tooltip: 'Feld entfernen',
                        onPressed: _saving ? null : () => _removeTokenField(i),
                        icon: const Icon(Icons.remove_circle_outline),
                      ),
                    ],
                  ],
                ),
                const SizedBox(height: 10),
              ],
              Align(
                alignment: Alignment.centerLeft,
                child: TextButton.icon(
                  onPressed: _saving ? null : _addTokenField,
                  icon: const Icon(Icons.add, size: 18),
                  label: const Text('Weiteres Mitglied'),
                ),
              ),
              if (_saving) ...<Widget>[
                const SizedBox(height: 8),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: scheme.surfaceContainerHighest,
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: const Row(
                    children: <Widget>[
                      SizedBox(
                        width: 16,
                        height: 16,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      ),
                      SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          'Prüfe Einladungen & rufe Schlüsselpakete verschlüsselt über das Netzwerk ab…',
                          style: TextStyle(fontSize: 12.5),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
              if (_error != null) ...<Widget>[
                const SizedBox(height: 8),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: scheme.errorContainer,
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: Text(
                    _error!,
                    style: TextStyle(color: scheme.onErrorContainer),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: _saving ? null : () => Navigator.of(context).pop(),
          child: const Text('Abbrechen'),
        ),
        FilledButton(
          onPressed: _saving ? null : _submit,
          child: _saving
              ? const SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Gruppe erstellen'),
        ),
      ],
    );
  }
}

/// Adds a single new member to an existing group chat using their `subrosa://inv2/...` token.
Future<String?> showAddGroupMemberDialog(
  BuildContext context, {
  required String conversationId,
  required String groupTitle,
}) {
  return showDialog<String>(
    context: context,
    builder: (BuildContext ctx) => _AddGroupMemberDialog(
      conversationId: conversationId,
      groupTitle: groupTitle,
    ),
  );
}

class _AddGroupMemberDialog extends StatefulWidget {
  const _AddGroupMemberDialog({
    required this.conversationId,
    required this.groupTitle,
  });

  final String conversationId;
  final String groupTitle;

  @override
  State<_AddGroupMemberDialog> createState() => _AddGroupMemberDialogState();
}

class _AddGroupMemberDialogState extends State<_AddGroupMemberDialog> {
  final TextEditingController _tokenCtrl = TextEditingController();
  bool _saving = false;
  String? _error;

  @override
  void dispose() {
    _tokenCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final String raw = _tokenCtrl.text.trim();
    if (raw.isEmpty) {
      setState(() => _error = 'Bitte ein gültiges Einladungs-Token einfügen.');
      return;
    }
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      final String addedName = await api.addGroupMember(
        conversationId: widget.conversationId,
        inviteToken: raw,
      );
      if (!mounted) {
        return;
      }
      Navigator.of(context).pop(addedName);
    } catch (e) {
      if (!mounted) {
        return;
      }
      setState(() {
        _error = _cleanError(e);
        _saving = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final ColorScheme scheme = Theme.of(context).colorScheme;
    return AlertDialog(
      title: Text('Mitglied zu „${widget.groupTitle}“ hinzufügen'),
      content: SizedBox(
        width: 500,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Text(
              'Füge eine frische Einmal-Einladung der neuen Person ein. Die bestehende Gruppe wechselt damit automatisch in eine neue Schlüssel-Epoche.',
              style: Theme.of(context).textTheme.bodySmall,
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _tokenCtrl,
              enabled: !_saving,
              minLines: 3,
              maxLines: 5,
              decoration: const InputDecoration(
                labelText: 'Einladungs-Token (subrosa://inv2/...)',
                border: OutlineInputBorder(),
              ),
            ),
            if (_saving) ...<Widget>[
              const SizedBox(height: 10),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: scheme.surfaceContainerHighest,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: const Row(
                  children: <Widget>[
                    SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    ),
                    SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        'Rufe Schlüsselpaket ab & erneuere Gruppen-Epoche…',
                        style: TextStyle(fontSize: 12.5),
                      ),
                    ),
                  ],
                ),
              ),
            ],
            if (_error != null) ...<Widget>[
              const SizedBox(height: 10),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: scheme.errorContainer,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Text(
                  _error!,
                  style: TextStyle(color: scheme.onErrorContainer),
                ),
              ),
            ],
          ],
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: _saving ? null : () => Navigator.of(context).pop(),
          child: const Text('Abbrechen'),
        ),
        FilledButton(
          onPressed: _saving ? null : _submit,
          child: _saving
              ? const SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Hinzufügen'),
        ),
      ],
    );
  }
}

class _AddContactDialog extends StatefulWidget {
  const _AddContactDialog();

  @override
  State<_AddContactDialog> createState() => _AddContactDialogState();
}

class _AddContactDialogState extends State<_AddContactDialog> {
  final TextEditingController _tokenCtrl = TextEditingController();
  final TextEditingController _titleCtrl = TextEditingController();
  bool _saving = false;
  String? _error;

  @override
  void dispose() {
    _tokenCtrl.dispose();
    _titleCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final String raw = _tokenCtrl.text.trim();
    if (raw.isEmpty) {
      setState(() => _error = 'Bitte eine Kontakt-Einladung einfügen.');
      return;
    }
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      final api.ContactAddedDto result = await api.addContactAndStartChat(
        bundleToken: raw,
        title: _titleCtrl.text.trim().isEmpty ? null : _titleCtrl.text.trim(),
      );
      if (!mounted) {
        return;
      }
      Navigator.of(context).pop(result);
    } catch (e) {
      if (!mounted) {
        return;
      }
      setState(() {
        _error = _cleanError(e);
        _saving = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final ColorScheme scheme = Theme.of(context).colorScheme;
    return AlertDialog(
      title: const Text('Kontakt & Chat hinzufügen'),
      content: SizedBox(
        width: 500,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            TextField(
              controller: _tokenCtrl,
              enabled: !_saving,
              minLines: 3,
              maxLines: 5,
              decoration: const InputDecoration(
                labelText: 'Einladungs-Token (subrosa://inv2/...)',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _titleCtrl,
              enabled: !_saving,
              decoration: const InputDecoration(
                labelText: 'Lokaler Spitzname (optional)',
                hintText: 'Überschreibt den angezeigten Namen nur lokal',
                border: OutlineInputBorder(),
              ),
            ),
            if (_saving) ...<Widget>[
              const SizedBox(height: 12),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: scheme.surfaceContainerHighest,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Row(
                  children: <Widget>[
                    const SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        _tokenCtrl.text.trim().startsWith('subrosa://inv2/')
                            ? 'Verbinde zur Gegenstelle & lade Schlüsselpaket Ende-zu-Ende-verschlüsselt…'
                            : 'Prüfe Einladungs-Signatur & initialisiere Sitzung…',
                        style: const TextStyle(fontSize: 12.5),
                      ),
                    ),
                  ],
                ),
              ),
            ],
            if (_error != null) ...<Widget>[
              const SizedBox(height: 12),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: scheme.errorContainer,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Text(
                  _error!,
                  style: TextStyle(color: scheme.onErrorContainer),
                ),
              ),
            ],
          ],
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: _saving ? null : () => Navigator.of(context).pop(),
          child: const Text('Abbrechen'),
        ),
        FilledButton(
          onPressed: _saving ? null : _submit,
          child: _saving
              ? const SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Chat starten'),
        ),
      ],
    );
  }
}

/// Shows safety fingerprint(s), verification toggles, local alias/title override,
/// and clean deletion (`'updated'`, `'deleted'`, or `null`).
Future<String?> showContactSecurityDialog(
  BuildContext context, {
  required api.ConversationDto conversation,
}) {
  return showDialog<String>(
    context: context,
    builder: (BuildContext ctx) =>
        _ContactSecurityDialog(conversation: conversation),
  );
}

class _ContactSecurityDialog extends StatefulWidget {
  const _ContactSecurityDialog({required this.conversation});

  final api.ConversationDto conversation;

  @override
  State<_ContactSecurityDialog> createState() => _ContactSecurityDialogState();
}

class _ContactSecurityDialogState extends State<_ContactSecurityDialog> {
  late bool _verified;
  late TextEditingController _aliasCtrl;
  List<api.GroupMemberDto> _members = <api.GroupMemberDto>[];
  final Map<String, bool> _memberVerified = <String, bool>{};
  bool _loadingMembers = false;
  bool _saving = false;
  String? _error;

  bool get _isGroup => widget.conversation.uiKind == 'group';

  @override
  void initState() {
    super.initState();
    _verified = widget.conversation.trustState == 'verified';
    _aliasCtrl = TextEditingController(text: widget.conversation.title ?? '');
    if (_isGroup) {
      _loadMembers();
    }
  }

  Future<void> _loadMembers() async {
    setState(() => _loadingMembers = true);
    try {
      final List<api.GroupMemberDto> members = await api.listConversationMembers(
        conversationId: widget.conversation.conversationId,
      );
      if (!mounted) {
        return;
      }
      setState(() {
        _members = members;
        for (final api.GroupMemberDto m in members) {
          if (!m.isSelf) {
            _memberVerified[m.accountId] = m.trustState == 'verified';
          }
        }
        _loadingMembers = false;
      });
    } catch (e) {
      if (!mounted) {
        return;
      }
      setState(() {
        _error = _cleanError(e);
        _loadingMembers = false;
      });
    }
  }

  @override
  void dispose() {
    _aliasCtrl.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      if (_isGroup) {
        for (final MapEntry<String, bool> entry in _memberVerified.entries) {
          await api.setAccountVerified(
            accountId: entry.key,
            verified: entry.value,
          );
        }
      } else {
        await api.setContactVerified(
          conversationId: widget.conversation.conversationId,
          verified: _verified,
        );
      }
      final String alias = _aliasCtrl.text.trim();
      await api.setContactLocalAlias(
        conversationId: widget.conversation.conversationId,
        alias: alias.isEmpty ? null : alias,
      );
      if (!mounted) {
        return;
      }
      Navigator.of(context).pop('updated');
    } catch (e) {
      if (!mounted) {
        return;
      }
      setState(() {
        _error = _cleanError(e);
        _saving = false;
      });
    }
  }

  Future<void> _confirmAndDelete() async {
    final String displayTitle = widget.conversation.title ?? 'Chat';
    final bool? confirmed = await showDialog<bool>(
      context: context,
      builder: (BuildContext ctx) => AlertDialog(
        title: Text(_isGroup ? 'Gruppe löschen?' : 'Kontakt & Chat löschen?'),
        content: SizedBox(
          width: 400,
          child: Text(
            _isGroup
                ? 'Alle lokalen Nachrichten und Sitzungsdaten von „$displayTitle“ werden unwiderruflich entfernt. Eingehende Nachrichten zu dieser Gruppe werden danach abgewiesen.'
                : 'Alle lokalen Nachrichten, Sitzungsschlüssel und gespeicherten Kontaktdaten zu „$displayTitle“ werden unwiderruflich entfernt.',
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Abbrechen'),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(ctx).colorScheme.error,
              foregroundColor: Theme.of(ctx).colorScheme.onError,
            ),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('Unwiderruflich löschen'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) {
      return;
    }

    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      await api.deleteConversation(
        conversationId: widget.conversation.conversationId,
        deleteContact: !_isGroup,
      );
      if (!mounted) {
        return;
      }
      Navigator.of(context).pop('deleted');
    } catch (e) {
      if (!mounted) {
        return;
      }
      setState(() {
        _error = _cleanError(e);
        _saving = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final ColorScheme scheme = Theme.of(context).colorScheme;
    final String displayTitle = widget.conversation.title ?? 'Kontakt';

    return AlertDialog(
      title: Text(
        _isGroup
            ? 'Gruppe & Sicherheit: $displayTitle'
            : 'Sicherheit & Details: $displayTitle',
      ),
      content: SizedBox(
        width: 480,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              if (!_isGroup) ...<Widget>[
                const Text(
                  'Vergleicht diese Sicherheitsnummer über einen unabhängigen Kanal, '
                  'am besten persönlich oder per Anruf. Alle 30 Ziffern müssen übereinstimmen.',
                ),
                const SizedBox(height: 14),
                Container(
                  padding: const EdgeInsets.symmetric(vertical: 14, horizontal: 18),
                  decoration: BoxDecoration(
                    color: scheme.surfaceContainerHighest,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Column(
                    children: <Widget>[
                      SelectableText(
                        formatSafetyNumber(widget.conversation.safetyCode),
                        textAlign: TextAlign.center,
                        style: const TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 22,
                          height: 1.4,
                          letterSpacing: 2,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      if (widget.conversation.safetyEmojis != null) ...<Widget>[
                        const SizedBox(height: 8),
                        SelectableText(
                          widget.conversation.safetyEmojis!,
                          style: const TextStyle(fontSize: 24, letterSpacing: 6),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          'Die Symbole sind nur eine schnelle Vorschau. Entscheidend ist die Nummer.',
                          textAlign: TextAlign.center,
                          style: Theme.of(context).textTheme.bodySmall,
                        ),
                      ],
                    ],
                  ),
                ),
                const SizedBox(height: 14),
                SwitchListTile(
                  value: _verified,
                  contentPadding: EdgeInsets.zero,
                  title: const Text('Kontakt als verifiziert markieren'),
                  subtitle: const Text(
                    'Bleibt bei stiller Schlüssel-Erneuerung nach Backup-Wiederherstellung erhalten',
                  ),
                  onChanged: _saving
                      ? null
                      : (bool v) => setState(() => _verified = v),
                ),
              ] else ...<Widget>[
                Text(
                  'Mitglieder dieser Gruppe (${widget.conversation.memberCount})',
                  style: Theme.of(context).textTheme.titleSmall,
                ),
                const SizedBox(height: 8),
                if (_loadingMembers)
                  const Padding(
                    padding: EdgeInsets.all(16),
                    child: Center(child: CircularProgressIndicator()),
                  )
                else
                  for (final api.GroupMemberDto member in _members)
                    Container(
                      margin: const EdgeInsets.only(bottom: 8),
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: scheme.surfaceContainerHighest,
                        borderRadius: BorderRadius.circular(10),
                      ),
                      child: Row(
                        children: <Widget>[
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: <Widget>[
                                Text(
                                  member.isSelf
                                      ? '${member.displayName} (Du)'
                                      : member.displayName,
                                  style: const TextStyle(
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                if (!member.isSelf && member.safetyCode != null)
                                  Text(
                                    '${formatSafetyNumber(member.safetyCode)}\n${member.safetyEmojis ?? ''}',
                                    style: Theme.of(context)
                                        .textTheme
                                        .bodySmall
                                        ?.copyWith(fontFamily: 'monospace'),
                                  ),
                              ],
                            ),
                          ),
                          if (!member.isSelf)
                            Switch(
                              value: _memberVerified[member.accountId] ?? false,
                              onChanged: _saving
                                  ? null
                                  : (bool v) => setState(
                                        () => _memberVerified[member.accountId] = v,
                                      ),
                            ),
                        ],
                      ),
                    ),
              ],
              const SizedBox(height: 10),
              TextField(
                controller: _aliasCtrl,
                enabled: !_saving,
                decoration: InputDecoration(
                  labelText: _isGroup ? 'Gruppenname' : 'Lokaler Spitzname',
                  hintText: _isGroup
                      ? 'Anzeigename der Gruppe'
                      : 'Leer lassen für übermittelten Alias',
                  border: const OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 16),
              const Divider(),
              const SizedBox(height: 10),
              OutlinedButton.icon(
                style: OutlinedButton.styleFrom(
                  foregroundColor: scheme.error,
                  side: BorderSide(color: scheme.error.withValues(alpha: 0.6)),
                ),
                onPressed: _saving ? null : _confirmAndDelete,
                icon: const Icon(Icons.delete_outline, size: 18),
                label: Text(
                  _isGroup ? 'Gruppe löschen' : 'Kontakt & Chat löschen',
                ),
              ),
              if (_error != null) ...<Widget>[
                const SizedBox(height: 10),
                Text(_error!, style: TextStyle(color: scheme.error)),
              ],
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: _saving ? null : () => Navigator.of(context).pop(),
          child: const Text('Schließen'),
        ),
        FilledButton(
          onPressed: _saving ? null : _save,
          child: _saving
              ? const SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Speichern'),
        ),
      ],
    );
  }
}

/// Describes the local delivery queue state for an outgoing message.
String? outgoingQueueLabel(api.MessageDto message) => switch (message.deliveryDetail) {
  'waiting_for_peer' => 'Wartet auf Gegenstelle',
  'stored_locally' => 'Lokal gespeichert',
  'relay_stored' => 'Im Kreis hinterlegt',
  'relay_delivered' => 'Über Kreis zugestellt',
  'retry_available' || 'failed' => 'Versand fehlgeschlagen',
  _ => switch (message.deliveryStatus) {
    'queued' => 'Lokal gespeichert',
    'failed' => 'Versand fehlgeschlagen',
    _ => null,
  },
};

/// Shows exact delivery (`Zugestellt`) and read (`Gesehen`) timestamps for an outgoing message.
Future<void> showMessageReceiptDialog(
  BuildContext context, {
  required api.MessageDto message,
  bool readReceiptsEnabled = true,
}) async {
  await showDialog<void>(
    context: context,
    builder: (BuildContext ctx) => _MessageReceiptDialog(
      message: message,
      readReceiptsEnabled: readReceiptsEnabled,
    ),
  );
}

class _MessageReceiptDialog extends StatelessWidget {
  const _MessageReceiptDialog({
    required this.message,
    required this.readReceiptsEnabled,
  });

  final api.MessageDto message;
  final bool readReceiptsEnabled;

  String _formatTimestamp(int unixSecs) {
    final DateTime dt = DateTime.fromMillisecondsSinceEpoch(
      unixSecs * 1000,
    ).toLocal();
    final DateTime now = DateTime.now();
    final DateTime today = DateTime(now.year, now.month, now.day);
    final DateTime msgDay = DateTime(dt.year, dt.month, dt.day);
    final String hh = dt.hour.toString().padLeft(2, '0');
    final String mm = dt.minute.toString().padLeft(2, '0');

    final int diffDays = today.difference(msgDay).inDays;
    if (diffDays == 0) {
      return 'heute $hh:$mm';
    }
    if (diffDays == 1) {
      return 'gestern $hh:$mm';
    }
    final String dd = dt.day.toString().padLeft(2, '0');
    final String mo = dt.month.toString().padLeft(2, '0');
    return '$dd.$mo. $hh:$mm';
  }

  @override
  Widget build(BuildContext context) {
    final ColorScheme scheme = Theme.of(context).colorScheme;
    final bool isRead = readReceiptsEnabled && message.readAt != null;
    final bool isDelivered =
        message.deliveredAt != null || message.deliveryStatus == 'delivered';
    final bool isFailed = message.deliveryStatus == 'failed';

    final String seenText;
    if (!readReceiptsEnabled) {
      seenText = 'Deaktiviert';
    } else if (message.readAt != null) {
      seenText = _formatTimestamp(message.readAt!.toInt());
    } else {
      seenText = '—';
    }

    final String deliveredText;
    if (outgoingQueueLabel(message) case final String status) {
      deliveredText = status;
    } else if (message.deliveredAt != null) {
      deliveredText = _formatTimestamp(message.deliveredAt!.toInt());
    } else if (isDelivered) {
      deliveredText = 'Bestätigt';
    } else if (isFailed) {
      deliveredText = 'Fehlgeschlagen';
    } else {
      deliveredText = 'Warteschlange';
    }

    final String sentText = _formatTimestamp(message.createdAt.toInt());

    return AlertDialog(
      title: const Text('Nachrichtenstatus'),
      content: SizedBox(
        width: 340,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          decoration: BoxDecoration(
            color: scheme.surfaceContainerHighest,
            borderRadius: BorderRadius.circular(14),
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              _ReceiptRow(
                icon: Icons.done_all,
                iconColor: isRead
                    ? const Color(0xFF38BDF8)
                    : scheme.onSurfaceVariant.withValues(alpha: 0.6),
                label: 'Gesehen',
                value: seenText,
              ),
              const Divider(height: 16),
              _ReceiptRow(
                icon: isFailed ? Icons.error_outline : Icons.done_all,
                iconColor: isFailed
                    ? scheme.error
                    : (isDelivered
                        ? scheme.onSurface
                        : scheme.onSurfaceVariant.withValues(alpha: 0.6)),
                label: 'Zugestellt',
                value: deliveredText,
              ),
              const Divider(height: 16),
              _ReceiptRow(
                icon: Icons.schedule,
                iconColor: scheme.onSurfaceVariant,
                label: outgoingQueueLabel(message) == null ? 'Gesendet' : 'Gespeichert',
                value: sentText,
              ),
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Schließen'),
        ),
      ],
    );
  }
}

class _ReceiptRow extends StatelessWidget {
  const _ReceiptRow({
    required this.icon,
    required this.iconColor,
    required this.label,
    required this.value,
  });

  final IconData icon;
  final Color iconColor;
  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final ColorScheme scheme = Theme.of(context).colorScheme;
    return Row(
      children: <Widget>[
        Icon(icon, size: 20, color: iconColor),
        const SizedBox(width: 12),
        Expanded(
          child: Text(
            label,
            style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w500),
          ),
        ),
        Text(
          value,
          style: TextStyle(fontSize: 13, color: scheme.onSurfaceVariant),
        ),
      ],
    );
  }
}

/// Allows changing the user's mutable local pseudonym and read receipt privacy toggle.
Future<bool> showDisplayNameDialog(
  BuildContext context, {
  required String currentName,
  bool readReceiptsEnabled = true,
  bool lockOnSystemLock = false,
}) async {
  final bool? saved = await showDialog<bool>(
    context: context,
    builder: (BuildContext ctx) => _DisplayNameDialog(
      currentName: currentName,
      readReceiptsEnabled: readReceiptsEnabled,
      lockOnSystemLock: lockOnSystemLock,
    ),
  );
  return saved ?? false;
}

class _DisplayNameDialog extends StatefulWidget {
  const _DisplayNameDialog({
    required this.currentName,
    required this.readReceiptsEnabled,
    required this.lockOnSystemLock,
  });

  final String currentName;
  final bool readReceiptsEnabled;
  final bool lockOnSystemLock;

  @override
  State<_DisplayNameDialog> createState() => _DisplayNameDialogState();
}

class _DisplayNameDialogState extends State<_DisplayNameDialog> {
  late TextEditingController _ctrl;
  late bool _readReceipts;
  late bool _lockOnSystemLock;
  bool _saving = false;
  bool _secondProfileCreated = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _ctrl = TextEditingController(text: widget.currentName);
    _readReceipts = widget.readReceiptsEnabled;
    _lockOnSystemLock = widget.lockOnSystemLock;
  }

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    final String name = _ctrl.text.trim();
    if (name.isEmpty) {
      setState(() => _error = 'Bitte einen Anzeigenamen eingeben.');
      return;
    }
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      await api.setLocalDisplayName(displayName: name);
      await api.setReadReceiptsEnabled(enabled: _readReceipts);
      await api.setLockOnSystemLock(enabled: _lockOnSystemLock);
      if (mounted) {
        Navigator.of(context).pop(true);
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = _cleanError(e);
          _saving = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('Profil & Datenschutz'),
      content: SizedBox(
        width: 420,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            const Text(
              'Dieser lokale Alias wird niemals zentral registriert oder im Klartext veröffentlicht.',
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _ctrl,
              enabled: !_saving,
              decoration: const InputDecoration(
                labelText: 'Neuer Anzeigename',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 12),
            SwitchListTile(
              value: _readReceipts,
              contentPadding: EdgeInsets.zero,
              title: const Text('Lesebestätigungen senden'),
              subtitle: const Text(
                'Wer dies ausschaltet, sendet keine Gesehen-Quittungen und sieht selbst keine blauen Haken.',
              ),
              onChanged: _saving
                  ? null
                  : (bool v) => setState(() => _readReceipts = v),
            ),
            if (Platform.isMacOS)
              SwitchListTile(
                value: _lockOnSystemLock,
                contentPadding: EdgeInsets.zero,
                title: const Text('Bei Bildschirmsperre sperren'),
                subtitle: const Text(
                  'Sperrt Subrosa, wenn der Bildschirm gesperrt wird oder der Mac schläft. '
                  'Solange Subrosa gesperrt ist, kommen keine Nachrichten an.',
                ),
                onChanged: _saving
                    ? null
                    : (bool v) => setState(() => _lockOnSystemLock = v),
              ),
            const SizedBox(height: 8),
            Text(
              Platform.isMacOS
                  ? 'Notfall-Sperre: ⌃⌥⌘L, auch wenn Subrosa im Hintergrund ist, oder über die Menüleiste. '
                      'Sperrt sofort, blendet das Fenster aus, vergisst das gespeicherte Passwort und leert die Zwischenablage.'
                  : 'Notfall-Sperre: Strg+Alt+Umschalt+L, solange das Fenster aktiv ist. '
                      'Sperrt sofort und leert die Zwischenablage.',
              style: Theme.of(context).textTheme.bodySmall,
            ),
            const SizedBox(height: 4),
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton.icon(
                icon: const Icon(Icons.person_add_alt_outlined, size: 18),
                label: const Text('Zweites Profil einrichten…'),
                onPressed: _saving
                    ? null
                    : () async {
                        final bool created = await showSecondProfileDialog(context);
                        if (created && mounted) {
                          setState(() => _secondProfileCreated = true);
                        }
                      },
              ),
            ),
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton.icon(
                icon: const Icon(Icons.hub_outlined, size: 18),
                label: const Text('Kreis-Zustellung…'),
                onPressed: _saving ? null : () => showRelaySettingsDialog(context),
              ),
            ),
            if (_secondProfileCreated)
              Text(
                'Zweites Profil eingerichtet. Sperre Subrosa und entsperre mit dem neuen Passwort, um es zu öffnen.',
                style: Theme.of(context).textTheme.bodySmall,
              ),
            if (_error != null) ...<Widget>[
              const SizedBox(height: 10),
              Text(
                _error!,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            ],
          ],
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: _saving ? null : () => Navigator.of(context).pop(false),
          child: const Text('Abbrechen'),
        ),
        FilledButton(
          onPressed: _saving ? null : _save,
          child: const Text('Speichern'),
        ),
      ],
    );
  }
}

/// Sets up a second profile with its own password in the other profile slot.
///
/// The wording is identical in every profile, so the dialog does not reveal whether a
/// second profile already exists.
Future<bool> showSecondProfileDialog(BuildContext context) async {
  final bool? created = await showDialog<bool>(
    context: context,
    builder: (BuildContext ctx) => const _SecondProfileDialog(),
  );
  return created ?? false;
}

class _SecondProfileDialog extends StatefulWidget {
  const _SecondProfileDialog();

  @override
  State<_SecondProfileDialog> createState() => _SecondProfileDialogState();
}

class _SecondProfileDialogState extends State<_SecondProfileDialog> {
  final TextEditingController _nameCtrl = TextEditingController();
  final TextEditingController _passCtrl = TextEditingController();
  final TextEditingController _repeatCtrl = TextEditingController();
  bool _saving = false;
  String? _error;

  @override
  void dispose() {
    _nameCtrl.dispose();
    _passCtrl.dispose();
    _repeatCtrl.dispose();
    super.dispose();
  }

  Future<void> _create() async {
    if (_passCtrl.text != _repeatCtrl.text) {
      setState(() => _error = 'Die Passwörter stimmen nicht überein.');
      return;
    }
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      await api.createSecondProfile(
        masterPassword: _passCtrl.text,
        displayName: _nameCtrl.text,
        deviceLabel: '',
      );
      if (mounted) {
        Navigator.of(context).pop(true);
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = _cleanError(e);
          _saving = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final ColorScheme colors = Theme.of(context).colorScheme;
    return AlertDialog(
      title: const Text('Zweites Profil einrichten'),
      content: SizedBox(
        width: 440,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              const Text(
                'Ein zweites Profil hat eigene Kontakte, einen eigenen Namen und ein eigenes Passwort. '
                'Beim Entsperren entscheidet allein das Passwort, welches Profil sich öffnet. '
                'Von außen ist nicht zu erkennen, ob es ein zweites Profil gibt.',
              ),
              const SizedBox(height: 10),
              Text(
                'Ein eventuell schon vorhandenes anderes Profil auf diesem Gerät wird dabei '
                'unwiderruflich ersetzt. Dieses Profil bleibt erhalten.',
                style: TextStyle(color: colors.error),
              ),
              if (Platform.isMacOS) ...<Widget>[
                const SizedBox(height: 10),
                Text(
                  'Ein im Schlüsselbund gemerktes Passwort öffnet immer das Profil, zu dem es gehört. '
                  'Die Notfall-Sperre löscht diesen Eintrag.',
                  style: Theme.of(context).textTheme.bodySmall,
                ),
              ],
              const SizedBox(height: 14),
              TextField(
                controller: _nameCtrl,
                enabled: !_saving,
                decoration: const InputDecoration(
                  labelText: 'Anzeigename im zweiten Profil',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _passCtrl,
                enabled: !_saving,
                obscureText: true,
                onChanged: (_) => setState(() {}),
                decoration: const InputDecoration(
                  labelText: 'Passwort für das zweite Profil',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 6),
              PasswordStrengthBar(password: _passCtrl.text),
              const SizedBox(height: 12),
              TextField(
                controller: _repeatCtrl,
                enabled: !_saving,
                obscureText: true,
                decoration: const InputDecoration(
                  labelText: 'Passwort wiederholen',
                  border: OutlineInputBorder(),
                ),
              ),
              if (_error != null) ...<Widget>[
                const SizedBox(height: 10),
                Text(_error!, style: TextStyle(color: colors.error)),
              ],
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: _saving ? null : () => Navigator.of(context).pop(false),
          child: const Text('Abbrechen'),
        ),
        FilledButton(
          onPressed: _saving ? null : _create,
          child: _saving
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Einrichten'),
        ),
      ],
    );
  }
}

/// Exports an encrypted self-contained `*.subrosa-backup` file.
Future<String?> showBackupExportDialog(BuildContext context) {
  return showDialog<String>(
    context: context,
    builder: (BuildContext ctx) => const _BackupExportDialog(),
  );
}

class _BackupExportDialog extends StatefulWidget {
  const _BackupExportDialog();

  @override
  State<_BackupExportDialog> createState() => _BackupExportDialogState();
}

class _BackupExportDialogState extends State<_BackupExportDialog> {
  late TextEditingController _pathCtrl;
  final TextEditingController _passCtrl = TextEditingController();
  final TextEditingController _confirmCtrl = TextEditingController();
  bool _includeArchive = true;
  bool _saving = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    final String home = Platform.environment['HOME'] ?? '/tmp';
    final DateTime now = DateTime.now();
    final String stamp =
        '${now.year}${now.month.toString().padLeft(2, '0')}${now.day.toString().padLeft(2, '0')}';
    _pathCtrl = TextEditingController(
      text: '$home${Platform.pathSeparator}Desktop${Platform.pathSeparator}subrosa-$stamp.subrosa-backup',
    );
  }

  @override
  void dispose() {
    _pathCtrl.dispose();
    _passCtrl.dispose();
    _confirmCtrl.dispose();
    super.dispose();
  }

  Future<void> _export() async {
    final String pw = _passCtrl.text;
    if (pw.length < 10) {
      setState(() => _error = 'Backup-Passwort muss mindestens 10 Zeichen lang sein.');
      return;
    }
    if (pw != _confirmCtrl.text) {
      setState(() => _error = 'Die Backup-Passwörter stimmen nicht überein.');
      return;
    }
    final String path = _pathCtrl.text.trim();
    if (path.isEmpty) {
      setState(() => _error = 'Bitte einen Zieldateipfad angeben.');
      return;
    }
    if (pw.runes.length < 14) {
      final bool? proceed = await showDialog<bool>(
        context: context,
        builder: (BuildContext ctx) => AlertDialog(
          title: const Text('Kurzes Backup-Passwort verwenden?'),
          content: const SizedBox(
            width: 420,
            child: Text(
              'Die Backup-Datei enthält deinen dauerhaften Identitätsschlüssel. Ein kurzes Passwort erleichtert Offline-Rateversuche, falls die Datei in fremde Hände gerät.\n\nEmpfohlen sind mindestens 14–16 Zeichen oder eine mehrteilige Passphrase.',
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: const Text('Passwort verbessern'),
            ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(true),
              child: const Text('Trotzdem exportieren'),
            ),
          ],
        ),
      );
      if (proceed != true || !mounted) {
        return;
      }
    }
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      await api.exportAccountBackup(
        filePath: path,
        backupPassword: pw,
        includeChatArchive: _includeArchive,
      );
      if (mounted) {
        Navigator.of(context).pop(path);
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = _cleanError(e);
          _saving = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final ColorScheme scheme = Theme.of(context).colorScheme;
    return AlertDialog(
      title: const Text('Verschlüsseltes Account-Backup'),
      content: SizedBox(
        width: 500,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                'Sichert Identität, verifizierte Kontakte und Gruppenverzeichnis ohne laufende Sitzungsratchets. Nur für den Einzelgerät-Ersatzfall verwenden.',
                style: Theme.of(context).textTheme.bodySmall,
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _pathCtrl,
                enabled: !_saving,
                decoration: const InputDecoration(
                  labelText: 'Zieldatei (.subrosa-backup)',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _passCtrl,
                enabled: !_saving,
                obscureText: true,
                onChanged: (_) => setState(() {}),
                decoration: const InputDecoration(
                  labelText: 'Backup-Passwort (mind. 14 Zeichen empfohlen)',
                  border: OutlineInputBorder(),
                ),
              ),
              PasswordStrengthBar(password: _passCtrl.text),
              const SizedBox(height: 12),
              TextField(
                controller: _confirmCtrl,
                enabled: !_saving,
                obscureText: true,
                decoration: const InputDecoration(
                  labelText: 'Backup-Passwort bestätigen',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 8),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: const Text('Nachrichten-Textarchiv einschließen'),
                subtitle: const Text(
                  'Ohne aktive Ratchet-Schlüssel – nach Wiederherstellung erfolgt stiller Re-Sync.',
                ),
                value: _includeArchive,
                onChanged: _saving
                    ? null
                    : (bool v) => setState(() => _includeArchive = v),
              ),
              if (_saving) ...<Widget>[
                const SizedBox(height: 8),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: scheme.surfaceContainerHighest,
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: const Row(
                    children: <Widget>[
                      SizedBox(
                        width: 16,
                        height: 16,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      ),
                      SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          'Verschlüssele & speichere Backup-Datei…',
                          style: TextStyle(fontSize: 12.5),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
              if (_error != null) ...<Widget>[
                const SizedBox(height: 8),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: scheme.errorContainer,
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: Text(
                    _error!,
                    style: TextStyle(color: scheme.onErrorContainer),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: _saving ? null : () => Navigator.of(context).pop(),
          child: const Text('Abbrechen'),
        ),
        FilledButton(
          onPressed: _saving ? null : _export,
          child: _saving
              ? const SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Backup exportieren'),
        ),
      ],
    );
  }
}

/// Restores an account from an encrypted `*.subrosa-backup` file into a clean `dataDir`.
Future<api.ProfileStatusDto?> showBackupRestoreDialog(
  BuildContext context, {
  required String dataDir,
}) {
  return showDialog<api.ProfileStatusDto>(
    context: context,
    builder: (BuildContext ctx) => _BackupRestoreDialog(dataDir: dataDir),
  );
}

class _BackupRestoreDialog extends StatefulWidget {
  const _BackupRestoreDialog({required this.dataDir});

  final String dataDir;

  @override
  State<_BackupRestoreDialog> createState() => _BackupRestoreDialogState();
}

class _BackupRestoreDialogState extends State<_BackupRestoreDialog> {
  final TextEditingController _fileCtrl = TextEditingController();
  final TextEditingController _backupPassCtrl = TextEditingController();
  final TextEditingController _masterPassCtrl = TextEditingController();
  final TextEditingController _masterConfirmCtrl = TextEditingController();
  final TextEditingController _deviceCtrl =
      TextEditingController(text: 'MacBook (Neu)');
  bool _autoConnect = true;
  bool _loading = false;
  String? _error;

  @override
  void dispose() {
    _fileCtrl.dispose();
    _backupPassCtrl.dispose();
    _masterPassCtrl.dispose();
    _masterConfirmCtrl.dispose();
    _deviceCtrl.dispose();
    super.dispose();
  }

  Future<void> _restore() async {
    final String path = _fileCtrl.text.trim();
    if (path.isEmpty) {
      setState(() => _error = 'Bitte den Pfad zur .subrosa-backup-Datei angeben.');
      return;
    }
    if (_backupPassCtrl.text.isEmpty) {
      setState(() => _error = 'Bitte das Backup-Passwort eingeben.');
      return;
    }
    if (_masterPassCtrl.text.length < 8) {
      setState(() => _error = 'Das neue Master-Passwort muss mindestens 8 Zeichen lang sein.');
      return;
    }
    if (_masterPassCtrl.text != _masterConfirmCtrl.text) {
      setState(() => _error = 'Die neuen Master-Passwörter stimmen nicht überein.');
      return;
    }

    final bool? confirmed = await showDialog<bool>(
      context: context,
      builder: (BuildContext ctx) => AlertDialog(
        title: const Text('Backup-Wiederherstellung bestätigen'),
        content: const SizedBox(
          width: 430,
          child: Text(
            'Diese Wiederherstellung ersetzt ein verlorenes oder abgelöstes Einzelgerät:\n\n'
            '• Ein eventuell noch vorhandenes Altgerät mit demselben Profil darf danach nicht parallel verbunden sein.\n'
            '• Für alle gespeicherten Kontakte werden automatisch frische Sitzungsschlüssel ausgehandelt, ohne bestehende Verifikationen zu verlieren.',
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Abbrechen'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('Jetzt wiederherstellen'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) {
      return;
    }

    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final api.ProfileStatusDto status = await api.restoreAccountFromBackup(
        dataDir: widget.dataDir,
        masterPassword: _masterPassCtrl.text,
        backupFilePath: path,
        backupPassword: _backupPassCtrl.text,
        deviceLabel: _deviceCtrl.text.trim().isEmpty
            ? 'macOS'
            : _deviceCtrl.text.trim(),
        autoConnect: _autoConnect,
      );
      if (mounted) {
        Navigator.of(context).pop(status);
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = _cleanError(e);
          _loading = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final ColorScheme scheme = Theme.of(context).colorScheme;
    return AlertDialog(
      title: const Text('Aus Backup wiederherstellen'),
      content: SizedBox(
        width: 500,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                'Erzeugt frische Geräteschlüssel und erneuert automatisch alle Sitzungen bei bestehenden Kontakten.',
                style: Theme.of(context).textTheme.bodySmall,
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _fileCtrl,
                enabled: !_loading,
                decoration: const InputDecoration(
                  labelText: 'Pfad zur .subrosa-backup-Datei',
                  hintText: '/Users/.../Desktop/subrosa-....subrosa-backup',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _backupPassCtrl,
                enabled: !_loading,
                obscureText: true,
                decoration: const InputDecoration(
                  labelText: 'Backup-Passwort',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _deviceCtrl,
                enabled: !_loading,
                decoration: const InputDecoration(
                  labelText: 'Neuer Gerätename',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _masterPassCtrl,
                enabled: !_loading,
                obscureText: true,
                onChanged: (_) => setState(() {}),
                decoration: const InputDecoration(
                  labelText: 'Neues lokales Master-Passwort',
                  border: OutlineInputBorder(),
                ),
              ),
              PasswordStrengthBar(password: _masterPassCtrl.text),
              const SizedBox(height: 12),
              TextField(
                controller: _masterConfirmCtrl,
                enabled: !_loading,
                obscureText: true,
                decoration: const InputDecoration(
                  labelText: 'Neues Master-Passwort bestätigen',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 8),
              CheckboxListTile(
                value: _autoConnect,
                contentPadding: EdgeInsets.zero,
                controlAffinity: ListTileControlAffinity.leading,
                title: const Text('Netzwerk sofort verbinden & Kontakte benachrichtigen'),
                onChanged: _loading
                    ? null
                    : (bool? v) => setState(() => _autoConnect = v ?? true),
              ),
              if (_loading) ...<Widget>[
                const SizedBox(height: 8),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: scheme.surfaceContainerHighest,
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: const Row(
                    children: <Widget>[
                      SizedBox(
                        width: 16,
                        height: 16,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      ),
                      SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          'Entschlüssele Backup & erneuere Sitzungsschlüssel…',
                          style: TextStyle(fontSize: 12.5),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
              if (_error != null) ...<Widget>[
                const SizedBox(height: 8),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: scheme.errorContainer,
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: Text(
                    _error!,
                    style: TextStyle(color: scheme.onErrorContainer),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: _loading ? null : () => Navigator.of(context).pop(),
          child: const Text('Abbrechen'),
        ),
        FilledButton(
          onPressed: _loading ? null : _restore,
          child: _loading
              ? const SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Wiederherstellen'),
        ),
      ],
    );
  }
}

/// Configures direct vs. obfuscated bridge transports and corporate HTTP CONNECT proxy.
Future<bool> showNetworkSettingsDialog(BuildContext context) async {
  final bool? saved = await showDialog<bool>(
    context: context,
    builder: (BuildContext ctx) => const _NetworkSettingsDialog(),
  );
  return saved ?? false;
}

class _NetworkSettingsDialog extends StatefulWidget {
  const _NetworkSettingsDialog();

  @override
  State<_NetworkSettingsDialog> createState() => _NetworkSettingsDialogState();
}

class _NetworkSettingsDialogState extends State<_NetworkSettingsDialog> {
  String _mode = 'direct';
  String _fallback = 'ask';
  final TextEditingController _bridgesCtrl = TextEditingController();
  final TextEditingController _ptPathCtrl = TextEditingController();
  bool _proxyEnabled = false;
  final TextEditingController _proxyHostCtrl = TextEditingController();
  final TextEditingController _proxyPortCtrl = TextEditingController(text: '8080');
  final TextEditingController _proxyUserCtrl = TextEditingController();
  final TextEditingController _proxyPassCtrl = TextEditingController();
  bool _hasExistingProxyPassword = false;
  bool _clearProxyPassword = false;

  bool _loading = true;
  bool _saving = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _bridgesCtrl.dispose();
    _ptPathCtrl.dispose();
    _proxyHostCtrl.dispose();
    _proxyPortCtrl.dispose();
    _proxyUserCtrl.dispose();
    _proxyPassCtrl.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    try {
      final api.NetworkSettingsDto s = await api.getNetworkSettings();
      if (!mounted) {
        return;
      }
      setState(() {
        _mode = s.transportMode;
        _fallback = s.fallbackPolicy;
        _bridgesCtrl.text = s.bridgeLines.join('\n');
        _ptPathCtrl.text = s.ptBinaryPath ?? '';
        _proxyEnabled = s.proxyEnabled;
        _proxyHostCtrl.text = s.proxyHost ?? '';
        _proxyPortCtrl.text = s.proxyPort?.toString() ?? '8080';
        _proxyUserCtrl.text = s.proxyUsername ?? '';
        _hasExistingProxyPassword = s.hasProxyPassword;
        _loading = false;
      });
    } catch (e) {
      if (!mounted) {
        return;
      }
      setState(() {
        _error = _cleanError(e);
        _loading = false;
      });
    }
  }

  Future<void> _save() async {
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      int? parsedPort;
      if (_proxyEnabled) {
        parsedPort = int.tryParse(_proxyPortCtrl.text.trim());
        if (parsedPort == null || parsedPort < 1 || parsedPort > 65535) {
          throw StateError('Bitte einen gültigen Proxy-Port (1–65535) angeben.');
        }
      }

      final List<String> lines = _bridgesCtrl.text
          .split('\n')
          .map((String l) => l.trim())
          .where((String l) => l.isNotEmpty)
          .toList();

      final api.NetworkSettingsDto dto = api.NetworkSettingsDto(
        transportMode: _mode,
        bridgeLines: lines,
        ptBinaryPath:
            _ptPathCtrl.text.trim().isEmpty ? null : _ptPathCtrl.text.trim(),
        proxyEnabled: _proxyEnabled,
        proxyHost: _proxyHostCtrl.text.trim().isEmpty
            ? null
            : _proxyHostCtrl.text.trim(),
        proxyPort: parsedPort,
        proxyUsername: _proxyUserCtrl.text.trim().isEmpty
            ? null
            : _proxyUserCtrl.text.trim(),
        hasProxyPassword: _hasExistingProxyPassword,
        fallbackPolicy: _fallback,
      );

      final String? typedPass = _proxyPassCtrl.text.isEmpty
          ? null
          : _proxyPassCtrl.text;

      await api.saveNetworkSettings(
        dto: dto,
        proxyPassword: typedPass,
        keepExistingPassword: !_clearProxyPassword && typedPass == null,
      );

      if (!mounted) {
        return;
      }
      Navigator.of(context).pop(true);
    } catch (e) {
      if (!mounted) {
        return;
      }
      setState(() {
        _error = _cleanError(e);
        _saving = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final ColorScheme scheme = Theme.of(context).colorScheme;
    final bool isBridge = _mode != 'direct';

    return AlertDialog(
      title: const Text('Netzwerk & Proxy'),
      content: SizedBox(
        width: 540,
        child: _loading
            ? const Padding(
                padding: EdgeInsets.all(24),
                child: Center(child: CircularProgressIndicator()),
              )
            : SingleChildScrollView(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    DropdownButtonFormField<String>(
                      initialValue: _mode,
                      decoration: const InputDecoration(
                        labelText: 'Verbindungsmodus',
                        helperText: help.modeHelp,
                        helperMaxLines: 2,
                        border: OutlineInputBorder(),
                      ),
                      items: const <DropdownMenuItem<String>>[
                        DropdownMenuItem<String>(
                          value: 'direct',
                          child: Text('Direktverbindung (Standard)'),
                        ),
                        DropdownMenuItem<String>(
                          value: 'bridge_webtunnel',
                          child: Text('Getarnte Brücke: WebTunnel (HTTPS)'),
                        ),
                        DropdownMenuItem<String>(
                          value: 'bridge_obfs4',
                          child: Text('Getarnte Brücke: obfs4'),
                        ),
                        DropdownMenuItem<String>(
                          value: 'bridge_snowflake',
                          child: Text('Getarnte Brücke: Snowflake'),
                        ),
                      ],
                      onChanged: _saving
                          ? null
                          : (String? value) {
                              if (value != null) {
                                setState(() => _mode = value);
                              }
                            },
                    ),
                    if (!isBridge) ...<Widget>[
                      const SizedBox(height: 14),
                      DropdownButtonFormField<String>(
                        initialValue: _fallback,
                        decoration: const InputDecoration(
                          labelText: 'Wenn die Verbindung blockiert ist',
                          helperText: help.fallbackHelp,
                          helperMaxLines: 2,
                          border: OutlineInputBorder(),
                        ),
                        items: const <DropdownMenuItem<String>>[
                          DropdownMenuItem<String>(
                            value: 'ask',
                            child: Text('Erst nachfragen (Standard)'),
                          ),
                          DropdownMenuItem<String>(
                            value: 'auto',
                            child: Text('Automatisch auf Brücken wechseln'),
                          ),
                          DropdownMenuItem<String>(
                            value: 'off',
                            child: Text('Nie wechseln'),
                          ),
                        ],
                        onChanged: _saving
                            ? null
                            : (String? value) {
                                if (value != null) {
                                  setState(() => _fallback = value);
                                }
                              },
                      ),
                    ],
                    if (isBridge) ...<Widget>[
                      const SizedBox(height: 14),
                      TextField(
                        controller: _bridgesCtrl,
                        enabled: !_saving,
                        minLines: 3,
                        maxLines: 5,
                        decoration: InputDecoration(
                          labelText: 'Brücken-Zeilen (eine pro Zeile)',
                          hintText: 'z. B. webtunnel ...',
                          helperText: _mode == 'bridge_webtunnel'
                              ? help.webtunnelBridgeHelp
                              : help.builtinBridgeHelp,
                          helperMaxLines: 2,
                          border: OutlineInputBorder(),
                        ),
                      ),
                      const SizedBox(height: 12),
                      TextField(
                        controller: _ptPathCtrl,
                        enabled: !_saving,
                        decoration: const InputDecoration(
                          labelText: 'Pfad zum Transport-Modul (optional)',
                          hintText: 'Leer lassen für gebündeltes Modul',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ],
                    const SizedBox(height: 16),
                    const Divider(),
                    SwitchListTile(
                      value: _proxyEnabled,
                      contentPadding: EdgeInsets.zero,
                      title: const Text('Vorgeschalteter HTTP-Proxy (HTTP CONNECT)'),
                      subtitle: const Text(
                        'Für Unternehmensnetzwerke und restriktive Firewalls',
                      ),
                      onChanged: _saving
                          ? null
                          : (bool v) => setState(() => _proxyEnabled = v),
                    ),
                    if (_proxyEnabled) ...<Widget>[
                      const SizedBox(height: 8),
                      Row(
                        children: <Widget>[
                          Expanded(
                            flex: 3,
                            child: TextField(
                              controller: _proxyHostCtrl,
                              enabled: !_saving,
                              decoration: const InputDecoration(
                                labelText: 'Proxy-Host / IP',
                                hintText: 'proxy.firma.local',
                                border: OutlineInputBorder(),
                              ),
                            ),
                          ),
                          const SizedBox(width: 10),
                          Expanded(
                            child: TextField(
                              controller: _proxyPortCtrl,
                              enabled: !_saving,
                              keyboardType: TextInputType.number,
                              decoration: const InputDecoration(
                                labelText: 'Port',
                                border: OutlineInputBorder(),
                              ),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 12),
                      TextField(
                        controller: _proxyUserCtrl,
                        enabled: !_saving,
                        decoration: const InputDecoration(
                          labelText: 'Benutzername (optional)',
                          border: OutlineInputBorder(),
                        ),
                      ),
                      const SizedBox(height: 12),
                      TextField(
                        controller: _proxyPassCtrl,
                        enabled: !_saving,
                        obscureText: true,
                        decoration: InputDecoration(
                          labelText: 'Proxy-Passwort (optional)',
                          hintText: _hasExistingProxyPassword && !_clearProxyPassword
                              ? 'Gespeichertes Passwort beibehalten'
                              : null,
                          border: const OutlineInputBorder(),
                        ),
                      ),
                      if (_hasExistingProxyPassword)
                        CheckboxListTile(
                          value: _clearProxyPassword,
                          contentPadding: EdgeInsets.zero,
                          controlAffinity: ListTileControlAffinity.leading,
                          title: const Text('Gespeichertes Proxy-Passwort löschen'),
                          onChanged: _saving
                              ? null
                              : (bool? v) =>
                                  setState(() => _clearProxyPassword = v ?? false),
                        ),
                    ],
                    if (_error != null) ...<Widget>[
                      const SizedBox(height: 12),
                      Text(_error!, style: TextStyle(color: scheme.error)),
                    ],
                  ],
                ),
              ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: _saving ? null : () => Navigator.of(context).pop(false),
          child: const Text('Abbrechen'),
        ),
        FilledButton(
          onPressed: (_loading || _saving) ? null : _save,
          child: _saving
              ? const SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Speichern'),
        ),
      ],
    );
  }
}

String _cleanError(Object err) {
  if (err is StateError) {
    return err.message;
  }
  String text = err.toString().trim();
  if (text.startsWith('AnyhowException(') && text.endsWith(')')) {
    text = text.substring('AnyhowException('.length, text.length - 1).trim();
  }
  return text;
}

/// Shows a safety number as two lines of three five-digit groups.
String formatSafetyNumber(String? code) {
  if (code == null || code.isEmpty) {
    return '----- ----- -----\n----- ----- -----';
  }
  final List<String> groups = code.split(' ');
  if (groups.length != 6) {
    return code;
  }
  return '${groups.sublist(0, 3).join(' ')}\n${groups.sublist(3).join(' ')}';
}
