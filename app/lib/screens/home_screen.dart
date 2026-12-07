import 'dart:async';
import 'dart:io';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/services.dart';
import 'package:mime/mime.dart';

import 'package:material_ui/material_ui.dart';

import '../bridge/api.dart' as api;
import '../desktop_shell.dart';
import '../widgets/connection_monitor_dialog.dart';
import '../widgets/dialogs.dart';

/// Main split-view messaging workspace (conversations sidebar + text chat pane).
class HomeScreen extends StatefulWidget {
  const HomeScreen({
    super.key,
    required this.dataDir,
    required this.initialStatus,
    required this.onLocked,
  });

  final String dataDir;
  final api.ProfileStatusDto initialStatus;
  final VoidCallback onLocked;

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  final TextEditingController _composerCtrl = TextEditingController();
  final ScrollController _msgScrollCtrl = ScrollController();

  Timer? _pollTimer;
  late api.ProfileStatusDto _status;
  api.ConnectionTelemetryDto? _telemetry;
  List<api.ConversationDto> _conversations = <api.ConversationDto>[];
  List<api.MessageDto> _messages = <api.MessageDto>[];
  List<api.FileTransferDto> _files = [];
  bool _fileBusy = false;
  String? _selectedConversationId;
  final List<String> _pageCursors = [];
  bool _hasOlder = false;

  void _switchChat(String? id) {
    if (id == _selectedConversationId) return;
    _appliedRefresh = ++_refreshRequest;
    _selectedConversationId = id;
    _messages = [];
    _files = [];
    _hasOlder = false;
    _pageCursors.clear();
  }

  void _turnPage(bool older) {
    setState(() {
      _appliedRefresh = ++_refreshRequest;
      if (older) {
        _pageCursors.add(_messages.last.messageId);
      } else {
        _pageCursors.removeLast();
      }
      _messages = [];
      _hasOlder = false;
    });
    _refreshAll();
  }

  bool _sending = false;
  bool _syncing = false;
  bool _windowVisible = true;
  bool _emergencyLocking = false;
  int _refreshRequest = 0;
  int _appliedRefresh = 0;
  String? _bannerMessage;

  @override
  void initState() {
    super.initState();
    _status = widget.initialStatus;
    HardwareKeyboard.instance.addHandler(_handleEmergencyShortcut);
    _initDesktopIntegration();
    _refreshAll();
    _pollTimer = Timer.periodic(
      const Duration(seconds: 2),
      (_) => _refreshAll(),
    );
  }

  Future<void> _initDesktopIntegration() async {
    final bool visible = await DesktopShell.isWindowVisible();
    if (mounted) {
      setState(() => _windowVisible = visible);
    }
    DesktopShell.registerCallbacks(
      onSyncNow: () {
        if (!_syncing) {
          _syncNow();
        }
      },
      onOpenConnectionView: _openConnectionMonitor,
      onLockProfile: _lock,
      onEmergencyLock: _emergencyLock,
      onSystemLocked: () {
        if (_status.lockOnSystemLock) {
          _lock();
        }
      },
      onNetworkPathChanged: (bool available) async {
        if (!mounted) {
          return;
        }
        try {
          await api.handleSystemNetworkChange(available: available);
          if (mounted) {
            await _refreshAll();
          }
        } catch (error) {
          if (mounted) {
            setState(() => _bannerMessage = error.toString());
          }
        }
      },
      onWindowVisibilityChanged: (bool isVisible) {
        if (!mounted) {
          return;
        }
        setState(() => _windowVisible = isVisible);
        if (isVisible) {
          _refreshAll();
        } else {
          _pushMenuBarState();
        }
      },
    );
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    HardwareKeyboard.instance.removeHandler(_handleEmergencyShortcut);
    DesktopShell.clearCallbacks();
    _composerCtrl.dispose();
    _msgScrollCtrl.dispose();
    super.dispose();
  }

  Future<void> _pushMenuBarState() async {
    final api.ConnectionTelemetryDto? t = _telemetry;
    final int kbSent = t != null ? (t.bytesSentPadded ~/ BigInt.from(1024)).toInt() : 0;
    final int kbRecv =
        t != null ? (t.bytesReceivedPadded ~/ BigInt.from(1024)).toInt() : 0;
    await DesktopShell.updateMenuBarState(
      unlocked: _status.unlocked,
      networkState: _status.networkState,
      reachabilityState: _status.reachabilityState,
      bootstrapPercent: t?.bootstrapPercent ?? 0,
      framesSent: t?.framesSent.toInt() ?? 0,
      framesReceived: t?.framesReceived.toInt() ?? 0,
      bytesSentKb: kbSent,
      bytesRecvKb: kbRecv,
      pendingOutbound: _status.pendingOutbound,
      unreadCount: _status.unreadMessages,
    );
  }

  Future<void> _refreshAll() async {
    final int request = ++_refreshRequest;
    try {
      if (_windowVisible && _selectedConversationId != null) {
        await api.markConversationRead(
          conversationId: _selectedConversationId!,
        );
      }
      api.ProfileStatusDto st =
          await api.getProfileStatus(dataDir: widget.dataDir);
      if (!st.unlocked) {
        if (mounted && request > _appliedRefresh) {
          _appliedRefresh = request;
          widget.onLocked();
        }
        return;
      }
      final api.ConnectionTelemetryDto telemetry =
          await api.getConnectionTelemetry();
      final List<api.ConversationDto> convs = await api.listConversations();
      String? activeId = _selectedConversationId;
      if (activeId == null ||
          !convs.any((api.ConversationDto c) => c.conversationId == activeId)) {
        activeId = convs.isNotEmpty ? convs.first.conversationId : null;
        if (_windowVisible && activeId != null) {
          await api.markConversationRead(conversationId: activeId);
          st = await api.getProfileStatus(dataDir: widget.dataDir);
        }
      }

      final List<api.MessageDto> msgs = activeId != null
          ? await api.listMessagePage(
              conversationId: activeId,
              before: activeId == _selectedConversationId
                  ? _pageCursors.lastOrNull
                  : null,
            )
          : <api.MessageDto>[];

      final files = activeId == null
          ? <api.FileTransferDto>[]
          : await api.listFiles(conversationId: activeId);
      if (!mounted || request <= _appliedRefresh) {
        return;
      }

      _appliedRefresh = request;
      setState(() {
        _status = st;
        _telemetry = telemetry;
        _conversations = convs;
        if (_selectedConversationId != activeId) _pageCursors.clear();
        _selectedConversationId = activeId;
        _hasOlder = msgs.length > 50;
        _messages = msgs.take(50).toList();
        _files = files;
      });
      await _pushMenuBarState();
    } catch (_) {
      // Periodic poll ignores transient lock transitions.
    }
  }

  Future<void> _syncNow() async {
    setState(() => _syncing = true);
    try {
      if (_status.networkState != 'online' &&
          _status.networkState != 'connecting') {
        await api.startNetwork();
        await _refreshAll();
        if (mounted) {
          setState(() {
            _bannerMessage =
                'Verbindungsaufbau gestartet – ausstehende Nachrichten werden automatisch zugestellt.';
          });
        }
        return;
      }
      final api.SyncStatsDto stats = await api.syncNow();
      await _refreshAll();
      if (mounted) {
        final String msg;
        if (stats.attempted == 0) {
          msg = 'Keine fälligen Nachrichten in der Warteschlange.';
        } else if (stats.delivered == 0 && stats.retried > 0) {
          msg =
              'Gegenstelle aktuell nicht erreichbar (${stats.retried} wartend). Automatischer Neuversuch aktiv.';
        } else {
          msg =
              'Synchronisiert: ${stats.delivered} zugestellt, ${stats.retried} wartend.';
        }
        setState(() {
          _bannerMessage = msg;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() => _bannerMessage = e.toString());
      }
    } finally {
      if (mounted) {
        setState(() => _syncing = false);
      }
    }
  }

  Future<void> _openConnectionMonitor() async {
    await showConnectionMonitorDialog(
      context,
      onOpenNetworkSettings: _openNetworkSettings,
    );
    if (mounted) {
      await _refreshAll();
    }
  }

  Future<void> _openAddContact() async {
    final api.ContactAddedDto? added = await showAddContactDialog(context);
    if (added == null || !mounted) {
      return;
    }
    setState(() {
      _switchChat(added.conversationId);
      _bannerMessage =
          'Chat mit ${added.contactName} gestartet. Vergleicht die Sicherheitsnummer '
          '(unter „Sicherheitsnummer“ im Chat) über einen zweiten Kanal, persönlich oder per Anruf, '
          'bevor ihr den Kontakt als verifiziert markiert.';
    });
    await _refreshAll();
  }

  Future<void> _openCreateGroup() async {
    final api.GroupCreatedDto? created = await showCreateGroupDialog(context);
    if (created == null || !mounted) {
      return;
    }
    setState(() {
      _switchChat(created.conversationId);
      _bannerMessage =
          'Gruppe „${created.title}“ mit ${created.memberCount} Mitgliedern erstellt.';
    });
    await _refreshAll();
  }

  Future<void> _openAddGroupMember(api.ConversationDto conversation) async {
    final String? addedName = await showAddGroupMemberDialog(
      context,
      conversationId: conversation.conversationId,
      groupTitle: conversation.title ?? 'Gruppe',
    );
    if (addedName == null || !mounted) {
      return;
    }
    setState(() {
      _bannerMessage =
          'Mitglied ($addedName) wurde zur Gruppe hinzugefügt.';
    });
    await _refreshAll();
  }

  Future<void> _openNetworkSettings() async {
    final bool saved = await showNetworkSettingsDialog(context);
    if (!saved || !mounted) {
      return;
    }
    if (_status.networkState == 'online' || _status.networkState == 'connecting') {
      await api.startNetwork();
    }
    await _refreshAll();
    if (mounted) {
      setState(() => _bannerMessage = 'Netzwerkeinstellungen aktualisiert.');
    }
  }

  Future<void> _openBackupExport() async {
    final String? outPath = await showBackupExportDialog(context);
    if (outPath != null && mounted) {
      setState(() => _bannerMessage = 'Backup gespeichert unter: $outPath');
    }
  }

  Future<void> _openDisplayNameEdit() async {
    final bool saved = await showDisplayNameDialog(
      context,
      currentName: _status.displayName ?? '',
      readReceiptsEnabled: _status.readReceiptsEnabled,
      lockOnSystemLock: _status.lockOnSystemLock,
    );
    if (saved && mounted) {
      await _refreshAll();
      setState(
        () => _bannerMessage = 'Profil & Datenschutzeinstellungen aktualisiert.',
      );
    }
  }

  Future<void> _retryOutgoing(String messageId) async {
    try {
      await api.retryOutgoingMessage(messageId: messageId);
      await _refreshAll();
    } catch (error) {
      if (mounted) {
        setState(() => _bannerMessage = error.toString());
      }
    }
  }

  Future<void> _resolvePaused(String messageId, bool resend) async {
    try {
      await api.resolvePausedMessage(messageId: messageId, resend: resend);
      await _refreshAll();
    } catch (e) {
      if (mounted) {
        setState(() => _bannerMessage = e.toString());
      }
    }
  }

  /// Control-Option-Command-L on macOS (also global, see AppDelegate),
  /// Control-Alt-Shift-L on Windows and Linux while the window has focus.
  bool _handleEmergencyShortcut(KeyEvent event) {
    if (event is! KeyDownEvent || event.logicalKey != LogicalKeyboardKey.keyL) {
      return false;
    }
    final HardwareKeyboard keys = HardwareKeyboard.instance;
    final bool pressed = Platform.isMacOS
        ? keys.isControlPressed && keys.isAltPressed && keys.isMetaPressed
        : keys.isControlPressed && keys.isAltPressed && keys.isShiftPressed;
    if (!pressed) {
      return false;
    }
    _emergencyLock();
    return true;
  }

  /// Locks at once, forgets the saved password and clears the clipboard.
  Future<void> _emergencyLock() async {
    if (_emergencyLocking) {
      return;
    }
    _emergencyLocking = true;
    await Clipboard.setData(const ClipboardData(text: ''));
    await DesktopShell.deleteKeychainPassword(widget.dataDir);
    await _lock();
  }

  Future<void> _lock() async {
    await api.lockProfile();
    await DesktopShell.updateMenuBarState(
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
    if (mounted) {
      widget.onLocked();
    }
  }

  Future<void> _fileAction(Future<void> Function() action) async {
    if (_fileBusy) return;
    setState(() => _fileBusy = true);
    try {
      await action();
      await _refreshAll();
    } catch (error) {
      if (mounted) setState(() => _bannerMessage = error.toString());
    } finally {
      if (mounted) setState(() => _fileBusy = false);
    }
  }

  Future<void> _chooseFile(String chat) async {
    final file = await openFile();
    if (file != null && mounted) {
      await api.offerFile(
        conversationId: chat,
        path: file.path,
        mime: file.mimeType ?? lookupMimeType(file.name) ?? 'application/octet-stream',
      );
    }
  }

  Future<void> _saveFile(api.FileTransferDto file) async {
    final target = await getSaveLocation(suggestedName: file.name);
    if (target != null && mounted) {
      await api.exportFile(id: file.id, path: target.path);
    }
  }

  Future<void> _messageMenu(
    api.MessageDto msg,
    Offset position,
    bool canDeleteForAll,
  ) async {
    final String? chat = _selectedConversationId;
    final String? choice = await showMenu<String>(
      context: context,
      position: RelativeRect.fromLTRB(
        position.dx,
        position.dy,
        position.dx,
        position.dy,
      ),
      items: <PopupMenuEntry<String>>[
        const PopupMenuItem<String>(value: 'me', child: Text('Für mich löschen')),
        if (canDeleteForAll)
          const PopupMenuItem<String>(value: 'all', child: Text('Für alle löschen')),
      ],
    );
    if (choice == null || chat == null) return;
    try {
      if (choice == 'all') {
        await api.deleteMessagesForEveryone(
          conversationId: chat,
          messageIds: <String>[msg.messageId],
        );
      } else {
        await api.deleteMessagesLocally(
          conversationId: chat,
          messageIds: <String>[msg.messageId],
        );
      }
      await _refreshAll();
    } catch (error) {
      if (mounted) setState(() => _bannerMessage = error.toString());
    }
  }

  Future<void> _clearChatForBoth(String chat) async {
    final bool? confirmed = await showDialog<bool>(
      context: context,
      builder: (BuildContext context) => AlertDialog(
        title: const Text('Verlauf für beide leeren?'),
        content: const Text(
          'Alle Nachrichten und Dateien dieses Chats werden auf beiden Geräten gelöscht, '
          'auf dem anderen Gerät, sobald es erreichbar ist. Das lässt sich nicht rückgängig machen. '
          'Bereits gespeicherte Kopien und Screenshots bleiben bestehen.',
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Abbrechen'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Für beide leeren'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    try {
      await api.clearChatForEveryone(conversationId: chat);
      _pageCursors.clear();
      await _refreshAll();
    } catch (error) {
      if (mounted) setState(() => _bannerMessage = error.toString());
    }
  }

  static String _formatBytes(BigInt bytes) {
    final value = bytes.toDouble();
    if (value < 1024) return '${bytes.toInt()} Byte';
    if (value < 1024 * 1024) {
      return '${(value / 1024).toStringAsFixed(1).replaceAll('.', ',')} KiB';
    }
    return '${(value / (1024 * 1024)).toStringAsFixed(1).replaceAll('.', ',')} MiB';
  }

  Future<void> _removeFile(api.FileTransferDto file) async {
    final running = file.state == 'offered' || file.state == 'active';
    if (!file.outgoing && file.state == 'complete') {
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: const Text('Datei löschen?'),
          content: Text(
            '„${file.name}“ wird aus Subrosa entfernt. Bereits gespeicherte Kopien bleiben erhalten.',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: const Text('Abbrechen'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(context, true),
              child: const Text('Löschen'),
            ),
          ],
        ),
      );
      if (confirmed != true) return;
    }
    await api.removeFile(id: file.id);
    if (running && mounted) {
      setState(() => _bannerMessage = 'Übertragung abgebrochen.');
    }
  }

  Widget _fileRow(api.FileTransferDto file) {
    final percent = file.size == BigInt.zero
        ? 100
        : (file.confirmed * BigInt.from(100) ~/ file.size).toInt();
    final online = _status.networkState == 'online';
    final status = switch (file.state) {
      'preparing' => 'Wird vorbereitet · $percent %',
      'offered' =>
        file.outgoing ? 'Wartet auf Annahme' : 'Möchte dir eine Datei senden',
      'active' =>
        online
            ? 'Wird übertragen · $percent %'
            : 'Wartet auf Gegenseite · $percent %',
      'complete' => file.outgoing ? 'Zugestellt' : 'Vollständig empfangen',
      'declined' => 'Abgelehnt',
      'canceled' => 'Abgebrochen',
      _ => 'Unbekannter Zustand',
    };
    final running = const {
      'preparing',
      'offered',
      'active',
    }.contains(file.state);
    final buttons = <Widget>[
      if (!file.outgoing && file.state == 'offered') ...[
        IconButton(
          tooltip: 'Datei annehmen',
          icon: const Icon(Icons.check),
          onPressed: _fileBusy
              ? null
              : () => _fileAction(
                  () => api.answerFile(id: file.id, accept: true),
                ),
        ),
        IconButton(
          tooltip: 'Datei ablehnen',
          icon: const Icon(Icons.close),
          onPressed: _fileBusy
              ? null
              : () => _fileAction(
                  () => api.answerFile(id: file.id, accept: false),
                ),
        ),
      ],
      if (!file.outgoing && file.state == 'complete')
        IconButton(
          tooltip: 'Speichern unter …',
          icon: const Icon(Icons.save_alt),
          onPressed: _fileBusy
              ? null
              : () => _fileAction(() => _saveFile(file)),
        ),
      if (file.state != 'preparing' &&
          !(!file.outgoing && file.state == 'offered'))
        IconButton(
          tooltip: running ? 'Übertragung abbrechen' : 'Aus der Liste löschen',
          icon: Icon(running ? Icons.cancel_outlined : Icons.delete_outline),
          onPressed: _fileBusy
              ? null
              : () => _fileAction(() => _removeFile(file)),
        ),
    ];
    return ListTile(
      leading: const Icon(Icons.insert_drive_file_outlined),
      title: Text(file.name, maxLines: 1, overflow: TextOverflow.ellipsis),
      subtitle: Text('${_formatBytes(file.size)} · $status'),
      trailing: buttons.isEmpty ? null : Wrap(children: buttons),
    );
  }

  Future<void> _sendMessage() async {
    final String? convId = _selectedConversationId;
    final String text = _composerCtrl.text.trim();
    if (convId == null || text.isEmpty || _sending) {
      return;
    }

    setState(() => _sending = true);
    try {
      await api.sendTextMessage(conversationId: convId, bodyText: text);
      _composerCtrl.clear();
      _pageCursors.clear();
      _appliedRefresh = ++_refreshRequest;
      await _refreshAll();
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (_msgScrollCtrl.hasClients) {
          _msgScrollCtrl.jumpTo(0);
        }
      });
    } catch (e) {
      if (mounted) {
        setState(() => _bannerMessage = e.toString());
      }
    } finally {
      if (mounted) {
        setState(() => _sending = false);
      }
    }
  }

  api.ConversationDto? get _activeConversation {
    for (final api.ConversationDto c in _conversations) {
      if (c.conversationId == _selectedConversationId) {
        return c;
      }
    }
    return null;
  }

  @override
  Widget build(BuildContext context) {
    final ColorScheme scheme = Theme.of(context).colorScheme;
    final api.ConversationDto? active = _activeConversation;

    return Scaffold(
      body: Row(
          children: <Widget>[
            SizedBox(
              width: 318,
              child: Container(
                decoration: BoxDecoration(
                  color: scheme.surfaceContainerLow,
                  border: Border(
                    right: BorderSide(color: scheme.outlineVariant),
                  ),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    _buildSidebarHeader(scheme),
                    Padding(
                      padding: const EdgeInsets.fromLTRB(14, 6, 14, 12),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: <Widget>[
                          Row(
                            children: <Widget>[
                              Expanded(
                                child: FilledButton.tonalIcon(
                                  onPressed: _openAddContact,
                                  icon: const Icon(
                                    Icons.person_add_alt_1,
                                    size: 16,
                                  ),
                                  label: const Text(
                                    'Neuer Chat',
                                    maxLines: 1,
                                    softWrap: false,
                                    overflow: TextOverflow.ellipsis,
                                  ),
                                ),
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: FilledButton.tonalIcon(
                                  onPressed: _openCreateGroup,
                                  icon: const Icon(Icons.group_add, size: 16),
                                  label: const Text(
                                    'Neue Gruppe',
                                    maxLines: 1,
                                    softWrap: false,
                                    overflow: TextOverflow.ellipsis,
                                  ),
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 8),
                          OutlinedButton.icon(
                            onPressed: () => showMyInviteDialog(context),
                            icon: const Icon(Icons.qr_code, size: 18),
                            label: const Text('Einmal-Einladung'),
                          ),
                        ],
                      ),
                    ),
                    const Divider(height: 1),
                    Expanded(
                      child: _conversations.isEmpty
                          ? Center(
                              child: Padding(
                                padding: const EdgeInsets.all(20),
                                child: Text(
                                  'Noch keine Konversationen.\n\nErzeuge eine „Einmal-Einladung“ oder füge eine erhaltene Einladung über „Neuer Chat“ hinzu.',
                                  textAlign: TextAlign.center,
                                  style: Theme.of(context)
                                      .textTheme
                                      .bodySmall
                                      ?.copyWith(
                                        color: scheme.onSurfaceVariant,
                                      ),
                                ),
                              ),
                            )
                          : ListView.builder(
                              itemCount: _conversations.length,
                              itemBuilder: (BuildContext ctx, int idx) {
                                final api.ConversationDto conv =
                                    _conversations[idx];
                                final bool selected = conv.conversationId ==
                                    _selectedConversationId;
                                return _ConversationTile(
                                  conversation: conv,
                                  selected: selected,
                                  onTap: () {
                                    setState(() {
                                      _switchChat(conv.conversationId);
                                    });
                                    _refreshAll();
                                  },
                                );
                              },
                            ),
                    ),
                    const Divider(height: 1),
                    Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 8,
                        vertical: 6,
                      ),
                      child: Row(
                        children: <Widget>[
                          Expanded(
                            child: _SidebarFooterButton(
                              icon: Icons.tune,
                              label: 'Netzwerk',
                              onTap: _openNetworkSettings,
                            ),
                          ),
                          const SizedBox(width: 4),
                          Expanded(
                            child: _SidebarFooterButton(
                              icon: Icons.save_alt,
                              label: 'Backup',
                              onTap: _openBackupExport,
                            ),
                          ),
                          const SizedBox(width: 4),
                          Expanded(
                            child: _SidebarFooterButton(
                              icon: Icons.lock_outline,
                              label: 'Sperren',
                              onTap: _lock,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ),
            Expanded(
              child: Column(
                children: <Widget>[
                  if (_bannerMessage != null || _status.networkError != null)
                    MaterialBanner(
                      content: Text(
                        _bannerMessage ?? _status.networkError ?? '',
                      ),
                      actions: <Widget>[
                        TextButton(
                          onPressed: () =>
                              setState(() => _bannerMessage = null),
                          child: const Text('OK'),
                        ),
                      ],
                    ),
                  Expanded(
                    child: active == null
                        ? _buildEmptyChatPane(scheme)
                        : _buildActiveChatPane(scheme, active),
                  ),
                ],
              ),
            ),
          ],
        ),
    );
  }

  Widget _buildSidebarHeader(ColorScheme scheme) {
    // "Online" alone would overstate reachability: contacts can only deliver to this device
    // once the chat address is published, so the badge reflects that state honestly.
    final String reach = _status.reachabilityState;
    final (String label, Color bg, Color fg) = switch (_status.networkState) {
      'online' when reach == 'degraded_retry' => (
          'Eingeschränkt',
          const Color(0xFF4A3A12),
          const Color(0xFFFCD34D),
        ),
      'online' when reach == 'bootstrapping' => (
          'Wird eingerichtet',
          const Color(0xFF1E3556),
          const Color(0xFF93C5FD),
        ),
      'online' => (
          'Online',
          const Color(0xFF134E3A),
          const Color(0xFF6EE7B7),
        ),
      'connecting' => (
          'Verbinde…',
          const Color(0xFF1E3556),
          const Color(0xFF93C5FD),
        ),
      'error' => ('Fehler', scheme.errorContainer, scheme.onErrorContainer),
      _ => ('Offline', scheme.surfaceContainerHighest, scheme.onSurfaceVariant),
    };
    final bool isOfflineOrError =
        _status.networkState != 'online' && _status.networkState != 'connecting';

    return Padding(
      padding: const EdgeInsets.fromLTRB(14, 14, 14, 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Text(
                'Subrosa',
                style: Theme.of(context)
                    .textTheme
                    .titleLarge
                    ?.copyWith(fontWeight: FontWeight.w700),
              ),
              const Spacer(),
              ActionChip(
                backgroundColor: bg,
                side: BorderSide.none,
                tooltip: 'Overlay-Verbindung anzeigen',
                avatar: Container(
                  width: 8,
                  height: 8,
                  decoration: BoxDecoration(
                    color: fg,
                    shape: BoxShape.circle,
                    boxShadow: <BoxShadow>[
                      BoxShadow(
                        color: fg.withValues(alpha: 0.65),
                        blurRadius: 6,
                        spreadRadius: 1,
                      ),
                    ],
                  ),
                ),
                label: Text(
                  label,
                  style: TextStyle(color: fg, fontSize: 12),
                ),
                onPressed: _openConnectionMonitor,
              ),
            ],
          ),
          const SizedBox(height: 4),
          InkWell(
            onTap: _openDisplayNameEdit,
            borderRadius: BorderRadius.circular(6),
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: 2),
              child: Row(
                children: <Widget>[
                  Expanded(
                    child: Text(
                      '${_status.displayName ?? 'Benutzer'} · ${_status.deviceLabel ?? 'Gerät'}'
                      '${_status.pendingOutbound > 0 ? ' · ${_status.pendingOutbound} wartend' : ''}',
                      style: Theme.of(context)
                          .textTheme
                          .bodySmall
                          ?.copyWith(color: scheme.onSurfaceVariant),
                    ),
                  ),
                  Icon(Icons.edit_outlined, size: 14, color: scheme.onSurfaceVariant),
                ],
              ),
            ),
          ),
          if (isOfflineOrError || _status.pendingOutbound > 0) ...<Widget>[
            const SizedBox(height: 6),
            InkWell(
              onTap: _syncing ? null : _syncNow,
              borderRadius: BorderRadius.circular(8),
              child: Container(
                padding:
                    const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
                decoration: BoxDecoration(
                  color: scheme.surfaceContainerHighest.withValues(alpha: 0.7),
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Row(
                  children: <Widget>[
                    if (_syncing)
                      const SizedBox(
                        width: 13,
                        height: 13,
                        child: CircularProgressIndicator(strokeWidth: 1.8),
                      )
                    else
                      Icon(Icons.sync, size: 14, color: scheme.primary),
                    const SizedBox(width: 7),
                    Expanded(
                      child: Text(
                        isOfflineOrError
                            ? 'Offline – manuell synchronisieren'
                            : '${_status.pendingOutbound} wartend · Jetzt synchronisieren',
                        style: Theme.of(context).textTheme.labelSmall?.copyWith(
                              color: scheme.onSurface,
                              fontWeight: FontWeight.w600,
                            ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildEmptyChatPane(ColorScheme scheme) {
    return Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Icon(
            Icons.chat_bubble_outline,
            size: 48,
            color: scheme.onSurfaceVariant,
          ),
          const SizedBox(height: 12),
          Text(
            'Wähle links einen Chat aus oder starte eine neue Konversation.',
            style: TextStyle(color: scheme.onSurfaceVariant),
          ),
        ],
      ),
    );
  }

  Widget _buildActiveChatPane(
    ColorScheme scheme,
    api.ConversationDto conversation,
  ) {
    final String title = conversation.title ??
        'Chat (${conversation.conversationId.substring(0, conversation.conversationId.length.clamp(0, 12))})';
    final bool isVerified = conversation.trustState == 'verified';

    return Column(
      children: <Widget>[
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 12),
          decoration: BoxDecoration(
            border: Border(bottom: BorderSide(color: scheme.outlineVariant)),
          ),
          child: Row(
            children: <Widget>[
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Row(
                      children: <Widget>[
                        Flexible(
                          child: Text(
                            title,
                            overflow: TextOverflow.ellipsis,
                            style: Theme.of(context)
                                .textTheme
                                .titleMedium
                                ?.copyWith(fontWeight: FontWeight.w600),
                          ),
                        ),
                        if (isVerified) ...<Widget>[
                          const SizedBox(width: 6),
                          Icon(
                            Icons.verified,
                            size: 18,
                            color: scheme.primary,
                          ),
                        ],
                      ],
                    ),
                    Text(
                      '${conversation.uiKind == 'group' ? 'Gruppe · ${conversation.memberCount} Mitglieder' : 'Direktchat'}'
                      '${isVerified ? ' · Verifiziert' : ' · Nicht verifiziert'}'
                      ' · Epoche ${conversation.currentEpoch}',
                      style: Theme.of(context)
                          .textTheme
                          .bodySmall
                          ?.copyWith(color: scheme.onSurfaceVariant),
                    ),
                  ],
                ),
              ),
              if (conversation.uiKind == 'group') ...<Widget>[
                OutlinedButton.icon(
                  onPressed: () => _openAddGroupMember(conversation),
                  icon: const Icon(Icons.person_add_outlined, size: 18),
                  label: const Text('Mitglied'),
                ),
                const SizedBox(width: 8),
              ],
              OutlinedButton.icon(
                onPressed: () async {
                  final String? outcome = await showContactSecurityDialog(
                    context,
                    conversation: conversation,
                  );
                  if (!mounted || outcome == null) {
                    return;
                  }
                  if (outcome == 'deleted') {
                    setState(() {
                      _switchChat(null);
                      _bannerMessage =
                          'Chat und zugehörige Daten wurden lokal gelöscht.';
                    });
                  }
                  await _refreshAll();
                },
                icon: Icon(
                  isVerified
                      ? Icons.verified_user
                      : Icons.verified_user_outlined,
                  size: 18,
                ),
                label: Text(
                  conversation.uiKind == 'group'
                      ? 'Details & Sicherheit'
                      : 'Sicherheitsnummer',
                ),
              ),
              const SizedBox(width: 8),
              IconButton(
                tooltip: 'Jetzt synchronisieren',
                onPressed: _syncing ? null : _syncNow,
                icon: _syncing
                    ? const SizedBox(
                        width: 18,
                        height: 18,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Icon(Icons.sync),
              ),
              if (conversation.uiKind == 'direct')
                IconButton(
                  tooltip: 'Verlauf für beide leeren',
                  onPressed: () => _clearChatForBoth(conversation.conversationId),
                  icon: const Icon(Icons.delete_sweep_outlined),
                ),
            ],
          ),
        ),
        if (conversation.state == 'fork_detected')
          Container(
            width: double.infinity,
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            color: scheme.errorContainer,
            child: Row(
              children: <Widget>[
                Icon(Icons.call_split, size: 16, color: scheme.onErrorContainer),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    'Der Verschlüsselungsstand dieses Chats weicht von der Gegenseite ab. '
                    'Neue Nachrichten der anderen Teilnehmenden können derzeit nicht '
                    'angenommen werden. Eine automatische Zusammenführung gibt es noch nicht.',
                    style: TextStyle(fontSize: 12, color: scheme.onErrorContainer),
                  ),
                ),
              ],
            ),
          ),
        if (conversation.state == 'recovering')
          Container(
            width: double.infinity,
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            color: const Color(0xFF0F291E),
            child: const Row(
              children: <Widget>[
                Icon(Icons.sync_lock, size: 16, color: Color(0xFF6EE7B7)),
                SizedBox(width: 8),
                Expanded(
                  child: Text(
                    'Stiller Schlüssel-Abgleich aktiv – Sitzung wird automatisch bestätigt, sobald der Kontakt verbunden ist.',
                    style: TextStyle(fontSize: 12, color: Color(0xFFA7F3D0)),
                  ),
                ),
              ],
            ),
          ),
        if (_files.isNotEmpty && conversation.uiKind == 'direct')
          ConstrainedBox(
            constraints: const BoxConstraints(maxHeight: 160),
            child: ListView.builder(
              shrinkWrap: true,
              itemCount: _files.length,
              itemBuilder: (_, index) => _fileRow(_files[index]),
            ),
          ),
        if (_hasOlder || _pageCursors.isNotEmpty)
          Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              TextButton(
                onPressed: _hasOlder ? () => _turnPage(true) : null,
                child: const Text('Ältere Nachrichten'),
              ),
              TextButton(
                onPressed: _pageCursors.isNotEmpty
                    ? () => _turnPage(false)
                    : null,
                child: const Text('Neuere Nachrichten'),
              ),
            ],
          ),
        Expanded(
          child: _messages.isEmpty
              ? Center(
                  child: Text(
                    'Noch keine Nachrichten. Alle Texte werden Ende-zu-Ende verschlüsselt.',
                    style: TextStyle(color: scheme.onSurfaceVariant),
                  ),
                )
              : ListView.builder(
                  controller: _msgScrollCtrl,
                  reverse: true,
                  padding: const EdgeInsets.all(18),
                  itemCount: _messages.length,
                  itemBuilder: (BuildContext ctx, int idx) {
                    final api.MessageDto msg = _messages[idx];
                    final bool canDeleteForAll =
                        conversation.uiKind == 'direct' || msg.isOutgoing;
                    return GestureDetector(
                      onSecondaryTapDown: (TapDownDetails d) =>
                          _messageMenu(msg, d.globalPosition, canDeleteForAll),
                      onLongPressStart: (LongPressStartDetails d) =>
                          _messageMenu(msg, d.globalPosition, canDeleteForAll),
                      child: _MessageBubble(
                      message: msg,
                      showSenderName:
                          conversation.uiKind == 'group' && !msg.isOutgoing,
                      readReceiptsEnabled: _status.readReceiptsEnabled,
                      onRetry: () => _retryOutgoing(msg.messageId),
                      onResolvePaused: (bool resend) =>
                          _resolvePaused(msg.messageId, resend),
                    ),
                    );
                  },
                ),
        ),
        Container(
          padding: const EdgeInsets.fromLTRB(16, 10, 16, 16),
          decoration: BoxDecoration(
            border: Border(top: BorderSide(color: scheme.outlineVariant)),
          ),
          child: Row(
            children: <Widget>[
              if ((Platform.isMacOS || Platform.isWindows) &&
                  conversation.uiKind == 'direct' &&
                  conversation.state == 'active')
                IconButton(
                  tooltip: 'Datei senden (bis 100 MiB)',
                  icon: const Icon(Icons.attach_file),
                  onPressed: _fileBusy
                      ? null
                      : () => _fileAction(
                          () => _chooseFile(conversation.conversationId),
                        ),
                ),
              Expanded(
                child: TextField(
                  controller: _composerCtrl,
                  enabled: !_sending,
                  maxLines: 4,
                  minLines: 1,
                  textInputAction: TextInputAction.send,
                  onSubmitted: (_) => _sendMessage(),
                  decoration: const InputDecoration(
                    hintText: 'Nachricht schreiben…',
                    border: OutlineInputBorder(),
                    isDense: true,
                  ),
                ),
              ),
              const SizedBox(width: 10),
              FilledButton.icon(
                onPressed: _sending ? null : _sendMessage,
                icon: const Icon(Icons.send, size: 18),
                label: const Text('Senden'),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class _ConversationTile extends StatelessWidget {
  const _ConversationTile({
    required this.conversation,
    required this.selected,
    required this.onTap,
  });

  final api.ConversationDto conversation;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final ColorScheme scheme = Theme.of(context).colorScheme;
    final String label = conversation.title ??
        'Chat ${conversation.conversationId.substring(0, conversation.conversationId.length.clamp(0, 10))}';
    final bool verified = conversation.trustState == 'verified';

    return ListTile(
      selected: selected,
      selectedTileColor: scheme.secondaryContainer.withValues(alpha: 0.45),
      leading: CircleAvatar(
        backgroundColor: scheme.primaryContainer,
        child: conversation.uiKind == 'group'
            ? Icon(Icons.group, color: scheme.onPrimaryContainer, size: 20)
            : Text(
                label.isNotEmpty ? label.characters.first.toUpperCase() : 'S',
                style: TextStyle(color: scheme.onPrimaryContainer),
              ),
      ),
      title: Row(
        children: <Widget>[
          Expanded(
            child: Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
            ),
          ),
          if (verified)
            Icon(Icons.verified, size: 14, color: scheme.primary),
        ],
      ),
      subtitle: Text(
        '${conversation.uiKind == 'group' ? 'Gruppe · ${conversation.memberCount} Mitglieder' : 'Direktchat'}'
        '${switch (conversation.state) {
          'fork_detected' => ' · Abweichung',
          'recovering' => ' · Wird wiederhergestellt',
          _ => verified ? '' : ' · Nicht verifiziert',
        }}',
        style: TextStyle(
          fontSize: 12,
          color: conversation.state == 'fork_detected' ? scheme.error : null,
        ),
      ),
      onTap: onTap,
    );
  }
}

class _MessageBubble extends StatelessWidget {
  const _MessageBubble({
    required this.message,
    required this.showSenderName,
    required this.readReceiptsEnabled,
    required this.onResolvePaused,
    required this.onRetry,
  });

  final api.MessageDto message;
  final bool showSenderName;
  final bool readReceiptsEnabled;
  final ValueChanged<bool> onResolvePaused;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
    final ColorScheme scheme = Theme.of(context).colorScheme;

    if (message.deliveryStatus == 'system_notice') {
      final bool isKeyRenewal =
          message.bodyText.contains('Sitzungsschlüssel erneuert');
      return Center(
        child: Container(
          margin: const EdgeInsets.symmetric(vertical: 8),
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
          decoration: BoxDecoration(
            color: isKeyRenewal
                ? const Color(0xFF0F291E)
                : scheme.surfaceContainerHighest.withValues(alpha: 0.7),
            borderRadius: BorderRadius.circular(20),
            border: isKeyRenewal
                ? Border.all(
                    color: const Color(0xFF34D399).withValues(alpha: 0.45),
                  )
                : null,
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              if (isKeyRenewal) ...<Widget>[
                const Icon(
                  Icons.verified_user_outlined,
                  size: 14,
                  color: Color(0xFF6EE7B7),
                ),
                const SizedBox(width: 6),
              ],
              Flexible(
                child: Text(
                  message.bodyText,
                  style: Theme.of(context).textTheme.labelSmall?.copyWith(
                        color: isKeyRenewal
                            ? const Color(0xFFA7F3D0)
                            : scheme.onSurfaceVariant,
                      ),
                ),
              ),
            ],
          ),
        ),
      );
    }

    final bool mine = message.isOutgoing;
    final bool isPaused =
        message.deliveryStatus == 'paused_membership_changed';
    final DateTime dt = DateTime.fromMillisecondsSinceEpoch(
      message.createdAt.toInt() * 1000,
    ).toLocal();
    final String hh = dt.hour.toString().padLeft(2, '0');
    final String mm = dt.minute.toString().padLeft(2, '0');

    final bool isRead = readReceiptsEnabled && message.readAt != null;
    final bool isDelivered =
        (message.deliveryDetail == null || message.deliveryDetail == 'relay_delivered') &&
        message.deliveryStatus == 'delivered';
    final bool isFailed = message.deliveryStatus == 'failed' &&
        message.deliveryDetail != 'relay_stored';
    final String? pendingLabel = outgoingQueueLabel(message);
    final Color metaColor =
        (mine ? scheme.onPrimaryContainer : scheme.onSurfaceVariant)
            .withValues(alpha: 0.78);
    final IconData statusIcon = isFailed
        ? Icons.error_outline
        : ((isRead || isDelivered) ? Icons.done_all : Icons.schedule);
    final Color statusIconColor = isRead
        ? const Color(0xFF38BDF8)
        : (isFailed ? scheme.error : metaColor);

    return Align(
      alignment: mine ? Alignment.centerRight : Alignment.centerLeft,
      child: Container(
        margin: const EdgeInsets.only(bottom: 10),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
        constraints: const BoxConstraints(maxWidth: 480),
        decoration: BoxDecoration(
          color: isPaused
              ? scheme.tertiaryContainer
              : (mine ? scheme.primaryContainer : scheme.surfaceContainerHigh),
          borderRadius: BorderRadius.circular(14),
        ),
        child: Column(
          crossAxisAlignment:
              mine ? CrossAxisAlignment.end : CrossAxisAlignment.start,
          children: <Widget>[
            if (showSenderName && message.senderDisplayName != null) ...<Widget>[
              Text(
                message.senderDisplayName!,
                style: Theme.of(context).textTheme.labelSmall?.copyWith(
                      color: scheme.primary,
                      fontWeight: FontWeight.w700,
                    ),
              ),
              const SizedBox(height: 2),
            ],
            SelectableText(
              message.bodyText,
              style: TextStyle(
                color: isPaused
                    ? scheme.onTertiaryContainer
                    : (mine ? scheme.onPrimaryContainer : scheme.onSurface),
              ),
            ),
            const SizedBox(height: 4),
            if (mine && !isPaused)
              Tooltip(
                message: 'Zustell- & Lesestatus anzeigen',
                child: InkWell(
                  onTap: () => showMessageReceiptDialog(
                    context,
                    message: message,
                    readReceiptsEnabled: readReceiptsEnabled,
                  ),
                  borderRadius: BorderRadius.circular(6),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 2,
                      vertical: 1,
                    ),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        Text(
                          pendingLabel == null ? '$hh:$mm' : '$hh:$mm · $pendingLabel',
                          style: TextStyle(fontSize: 11, color: metaColor),
                        ),
                        const SizedBox(width: 4),
                        Icon(statusIcon, size: 15, color: statusIconColor),
                      ],
                    ),
                  ),
                ),
              )
            else
              Text(
                isPaused
                    ? '$hh:$mm · Pausiert (Mitgliedschaft geändert)'
                    : '$hh:$mm',
                style: TextStyle(fontSize: 11, color: metaColor),
              ),
            if (mine && message.deliveryDetail == 'retry_available')
              TextButton(onPressed: onRetry, child: const Text('Erneut versuchen')),
            if (isPaused) ...<Widget>[
              const SizedBox(height: 8),
              Wrap(
                spacing: 8,
                children: <Widget>[
                  TextButton(
                    onPressed: () => onResolvePaused(true),
                    child: const Text('An aktuelle Gruppe senden'),
                  ),
                  TextButton(
                    onPressed: () => onResolvePaused(false),
                    child: const Text('Verwerfen'),
                  ),
                ],
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _SidebarFooterButton extends StatelessWidget {
  const _SidebarFooterButton({
    required this.icon,
    required this.label,
    required this.onTap,
  });

  final IconData icon;
  final String label;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final ColorScheme scheme = Theme.of(context).colorScheme;
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(8),
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 6, horizontal: 4),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            Icon(icon, size: 18, color: scheme.primary),
            const SizedBox(height: 3),
            Text(
              label,
              maxLines: 1,
              softWrap: false,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 11,
                fontWeight: FontWeight.w500,
                color: scheme.primary,
              ),
            ),
          ],
        ),
      ),
    );
  }
}
