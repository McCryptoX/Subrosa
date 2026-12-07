import 'package:material_ui/material_ui.dart';

import '../bridge/api.dart' as api;
import '../desktop_shell.dart';
import '../widgets/dialogs.dart';

typedef UnlockCallback = Future<api.ProfileStatusDto> Function({
  required String dataDir,
  required String masterPassword,
  required String displayName,
  required String deviceLabel,
  required bool autoConnect,
});

/// Clean local profile setup, Argon2id unlock, and encrypted backup restore entry point.
class UnlockScreen extends StatefulWidget {
  const UnlockScreen({
    super.key,
    required this.dataDir,
    required this.profileExists,
    required this.onUnlocked,
    this.unlockAction,
    this.allowAutoUnlock = true,
  });

  final String dataDir;
  final bool profileExists;
  final ValueChanged<api.ProfileStatusDto> onUnlocked;
  final UnlockCallback? unlockAction;
  final bool allowAutoUnlock;

  @override
  State<UnlockScreen> createState() => _UnlockScreenState();
}

class _UnlockScreenState extends State<UnlockScreen> {
  final TextEditingController _passwordCtrl = TextEditingController();
  final TextEditingController _confirmCtrl = TextEditingController();
  final TextEditingController _nameCtrl = TextEditingController();
  final TextEditingController _deviceCtrl =
      TextEditingController(text: 'MacBook');

  bool _autoConnect = true;
  bool _rememberInKeychain = true;
  bool _hasSavedPassword = false;
  bool _obscurePassword = true;
  bool _loading = false;
  String? _statusMessage;
  String? _error;

  @override
  void initState() {
    super.initState();
    DesktopShell.updateMenuBarState(
      unlocked: false,
      networkState: 'offline',
      reachabilityState: 'offline',
      bootstrapPercent: 0,
      framesSent: 0,
      framesReceived: 0,
      bytesSentKb: 0,
      bytesRecvKb: 0,
      pendingOutbound: 0,
      unreadCount: 0,
    );
    if (widget.profileExists) {
      _initKeychainUnlock();
    }
  }

  Future<void> _initKeychainUnlock() async {
    final String? saved =
        await DesktopShell.readKeychainPassword(widget.dataDir);
    if (!mounted || saved == null || saved.isEmpty) {
      return;
    }
    setState(() {
      _hasSavedPassword = true;
    });
    if (widget.allowAutoUnlock) {
      await _unlockWithPassword(saved, fromKeychain: true);
    }
  }

  Future<void> _unlockWithPassword(
    String password, {
    bool fromKeychain = false,
  }) async {
    setState(() {
      _loading = true;
      _error = null;
      _statusMessage =
          fromKeychain ? 'Entsperre über Schlüsselbund…' : null;
    });

    try {
      final UnlockCallback fn = widget.unlockAction ?? api.unlockOrCreateProfile;
      final api.ProfileStatusDto status = await fn(
        dataDir: widget.dataDir,
        masterPassword: password,
        displayName: _nameCtrl.text.trim(),
        deviceLabel: _deviceCtrl.text.trim().isEmpty
            ? 'macOS'
            : _deviceCtrl.text.trim(),
        autoConnect: _autoConnect,
      );
      if (!fromKeychain) {
        if (_rememberInKeychain && DesktopShell.isSupportedDesktop) {
          await DesktopShell.saveKeychainPassword(widget.dataDir, password);
        } else if (!_rememberInKeychain && DesktopShell.isSupportedDesktop) {
          await DesktopShell.deleteKeychainPassword(widget.dataDir);
        }
      }
      if (!mounted) {
        return;
      }
      widget.onUnlocked(status);
    } catch (e) {
      if (!mounted) {
        return;
      }
      String msg = e.toString().trim();
      if (msg.startsWith('AnyhowException(') && msg.endsWith(')')) {
        msg = msg.substring('AnyhowException('.length, msg.length - 1).trim();
      }
      setState(() {
        _error = msg;
        _statusMessage = null;
        _loading = false;
      });
    }
  }

  Future<void> _unlockFromKeychainButton() async {
    final String? saved =
        await DesktopShell.readKeychainPassword(widget.dataDir);
    if (!mounted) {
      return;
    }
    if (saved == null || saved.isEmpty) {
      setState(() {
        _hasSavedPassword = false;
        _error = 'Kein gespeichertes Master-Passwort im Schlüsselbund gefunden.';
      });
      return;
    }
    await _unlockWithPassword(saved, fromKeychain: true);
  }

  Future<void> _forgetSavedPassword() async {
    await DesktopShell.deleteKeychainPassword(widget.dataDir);
    if (mounted) {
      setState(() {
        _hasSavedPassword = false;
        _rememberInKeychain = false;
      });
    }
  }

  @override
  void dispose() {
    _passwordCtrl.dispose();
    _confirmCtrl.dispose();
    _nameCtrl.dispose();
    _deviceCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final String pw = _passwordCtrl.text;
    if (pw.length < 8) {
      setState(() => _error = 'Master-Passwort muss mindestens 8 Zeichen lang sein.');
      return;
    }
    if (!widget.profileExists) {
      if (pw != _confirmCtrl.text) {
        setState(() => _error = 'Die beiden Passwörter stimmen nicht überein.');
        return;
      }
      if (_nameCtrl.text.trim().isEmpty) {
        setState(() => _error = 'Bitte einen Anzeigenamen angeben.');
        return;
      }
    }

    await _unlockWithPassword(pw);
  }

  Future<void> _openRestore() async {
    final api.ProfileStatusDto? restored = await showBackupRestoreDialog(
      context,
      dataDir: widget.dataDir,
    );
    if (restored != null && mounted) {
      widget.onUnlocked(restored);
    }
  }

  @override
  Widget build(BuildContext context) {
    final ColorScheme scheme = Theme.of(context).colorScheme;
    final bool isSetup = !widget.profileExists;

    return Scaffold(
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 440),
            child: Card(
              elevation: 0,
              color: scheme.surfaceContainerLow,
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(16),
                side: BorderSide(color: scheme.outlineVariant),
              ),
              child: Padding(
                padding: const EdgeInsets.all(28),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    Row(
                      children: <Widget>[
                        Container(
                          width: 44,
                          height: 44,
                          decoration: BoxDecoration(
                            color: scheme.primaryContainer,
                            borderRadius: BorderRadius.circular(12),
                          ),
                          child: Icon(
                            Icons.lock_outline,
                            color: scheme.onPrimaryContainer,
                          ),
                        ),
                        const SizedBox(width: 14),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Text(
                                'Subrosa',
                                style: Theme.of(context)
                                    .textTheme
                                    .headlineSmall
                                    ?.copyWith(fontWeight: FontWeight.w700),
                              ),
                              Text(
                                isSetup
                                    ? 'Neues lokales Profil einrichten'
                                    : 'Lokales Profil entsperren',
                                style: Theme.of(context)
                                    .textTheme
                                    .bodySmall
                                    ?.copyWith(color: scheme.onSurfaceVariant),
                              ),
                            ],
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 18),
                    if (isSetup) ...<Widget>[
                      Container(
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: scheme.surfaceContainerHighest
                              .withValues(alpha: 0.65),
                          borderRadius: BorderRadius.circular(12),
                          border: Border.all(color: scheme.outlineVariant),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Row(
                              children: <Widget>[
                                Icon(
                                  Icons.hub_outlined,
                                  size: 16,
                                  color: scheme.primary,
                                ),
                                const SizedBox(width: 8),
                                Expanded(
                                  child: Text(
                                    'Direktes Peer-to-Peer ohne zentrale Server',
                                    style: Theme.of(context)
                                        .textTheme
                                        .labelMedium
                                        ?.copyWith(fontWeight: FontWeight.w700),
                                  ),
                                ),
                              ],
                            ),
                            const SizedBox(height: 6),
                            Text(
                              '• Keine Telefonnummer, keine E-Mail und keine Server-Konten.\n'
                              '• Für Einladungen und direkte Zustellung müssen beide Seiten verbunden sein (Offline-Nachrichten warten automatisch in der Warteschlange).\n'
                              '• Beim Schließen des Fensters bleibt Subrosa über die Menüleiste erreichbar.',
                              style: Theme.of(context)
                                  .textTheme
                                  .bodySmall
                                  ?.copyWith(
                                    fontSize: 11.8,
                                    height: 1.38,
                                    color: scheme.onSurfaceVariant,
                                  ),
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(height: 16),
                      TextField(
                        controller: _nameCtrl,
                        enabled: !_loading,
                        textInputAction: TextInputAction.next,
                        decoration: const InputDecoration(
                          labelText: 'Anzeigename',
                          hintText: 'Lokaler Alias (frei änderbar)',
                          border: OutlineInputBorder(),
                        ),
                      ),
                      const SizedBox(height: 14),
                      TextField(
                        controller: _deviceCtrl,
                        enabled: !_loading,
                        textInputAction: TextInputAction.next,
                        decoration: const InputDecoration(
                          labelText: 'Gerätename',
                          hintText: 'z. B. MacBook Pro',
                          border: OutlineInputBorder(),
                        ),
                      ),
                      const SizedBox(height: 14),
                    ],
                    TextField(
                      controller: _passwordCtrl,
                      enabled: !_loading,
                      obscureText: _obscurePassword,
                      onChanged: isSetup ? (_) => setState(() {}) : null,
                      textInputAction: isSetup
                          ? TextInputAction.next
                          : TextInputAction.done,
                      onSubmitted: isSetup ? null : (_) => _submit(),
                      decoration: InputDecoration(
                        labelText: 'Master-Passwort',
                        helperText: isSetup
                            ? 'Empfehlung: mindestens 12 Zeichen oder Passphrase'
                            : null,
                        border: const OutlineInputBorder(),
                        suffixIcon: IconButton(
                          tooltip: _obscurePassword ? 'Anzeigen' : 'Verbergen',
                          icon: Icon(
                            _obscurePassword
                                ? Icons.visibility_outlined
                                : Icons.visibility_off_outlined,
                          ),
                          onPressed: () => setState(
                            () => _obscurePassword = !_obscurePassword,
                          ),
                        ),
                      ),
                    ),
                    if (isSetup) ...<Widget>[
                      PasswordStrengthBar(password: _passwordCtrl.text),
                      const SizedBox(height: 14),
                      TextField(
                        controller: _confirmCtrl,
                        enabled: !_loading,
                        obscureText: _obscurePassword,
                        textInputAction: TextInputAction.done,
                        onSubmitted: (_) => _submit(),
                        decoration: const InputDecoration(
                          labelText: 'Master-Passwort bestätigen',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ],
                    const SizedBox(height: 12),
                    CheckboxListTile(
                      value: _autoConnect,
                      enabled: !_loading,
                      contentPadding: EdgeInsets.zero,
                      controlAffinity: ListTileControlAffinity.leading,
                      title: const Text(
                        'Netzwerkverbindung nach dem Entsperren starten',
                      ),
                      onChanged: (bool? v) =>
                          setState(() => _autoConnect = v ?? true),
                    ),
                    if (DesktopShell.isSupportedDesktop)
                      CheckboxListTile(
                        value: _rememberInKeychain,
                        enabled: !_loading,
                        contentPadding: EdgeInsets.zero,
                        controlAffinity: ListTileControlAffinity.leading,
                        title: const Text(
                          'Master-Passwort im macOS-Schlüsselbund merken',
                        ),
                        subtitle: const Text(
                          'Startet künftig automatisch im Hintergrund ohne Kennworteingabe',
                        ),
                        onChanged: (bool? v) =>
                            setState(() => _rememberInKeychain = v ?? true),
                      ),
                    if (_statusMessage != null) ...<Widget>[
                      const SizedBox(height: 8),
                      Text(
                        _statusMessage!,
                        style: Theme.of(context)
                            .textTheme
                            .bodySmall
                            ?.copyWith(color: scheme.primary),
                      ),
                    ],
                    if (_error != null) ...<Widget>[
                      const SizedBox(height: 8),
                      Container(
                        padding: const EdgeInsets.all(12),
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
                    const SizedBox(height: 18),
                    FilledButton(
                      onPressed: _loading ? null : _submit,
                      style: FilledButton.styleFrom(
                        minimumSize: const Size.fromHeight(48),
                      ),
                      child: _loading
                          ? const SizedBox(
                              width: 20,
                              height: 20,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : Text(isSetup ? 'Profil erstellen' : 'Entsperren'),
                    ),
                    if (!isSetup && _hasSavedPassword) ...<Widget>[
                      const SizedBox(height: 10),
                      OutlinedButton.icon(
                        onPressed: _loading ? null : _unlockFromKeychainButton,
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size.fromHeight(44),
                        ),
                        icon: const Icon(Icons.vpn_key_outlined, size: 18),
                        label: const Text('Mit Schlüsselbund entsperren'),
                      ),
                      Align(
                        alignment: Alignment.center,
                        child: TextButton(
                          onPressed: _loading ? null : _forgetSavedPassword,
                          child: const Text('Gespeichertes Passwort entfernen'),
                        ),
                      ),
                    ],
                    if (isSetup) ...<Widget>[
                      const SizedBox(height: 10),
                      OutlinedButton.icon(
                        onPressed: _loading ? null : _openRestore,
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size.fromHeight(44),
                        ),
                        icon: const Icon(Icons.restore, size: 18),
                        label: const Text('Aus Backup wiederherstellen'),
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
