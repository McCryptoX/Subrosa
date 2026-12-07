import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:subrosa_app/bridge/api.dart' as api;
import 'package:subrosa_app/bridge/frb_generated.dart';
import 'package:subrosa_app/desktop_shell.dart';
import 'package:subrosa_app/screens/unlock_screen.dart';
import 'package:subrosa_app/widgets/connection_monitor_dialog.dart';
import 'package:subrosa_app/widgets/dialogs.dart';

void _assertNoForbiddenOpsecTerms(WidgetTester tester) {
  final Iterable<Text> allTexts = tester.widgetList<Text>(find.byType(Text));
  for (final Text widget in allTexts) {
    final String text = (widget.data ?? '').toLowerCase();
    expect(
      text.contains('tor'),
      isFalse,
      reason: 'Found forbidden term in: $text',
    );
    expect(
      text.contains('onion'),
      isFalse,
      reason: 'Found forbidden term in: $text',
    );
    expect(
      text.contains('crypto'),
      isFalse,
      reason: 'Found forbidden term in: $text',
    );
    expect(
      text.contains('secret'),
      isFalse,
      reason: 'Found forbidden term in: $text',
    );
    expect(
      text.contains('vault'),
      isFalse,
      reason: 'Found forbidden term in: $text',
    );
  }
}

class _PassphraseTestApi implements RustLibApi {
  @override
  Future<int> crateApiEstimatePassphraseStrength({
    required String passphrase,
  }) async {
    return passphrase == 'passwordpasswordpassword' ? 1 : 4;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  testWidgets(
    'UnlockScreen renders neutral German setup & backup restore UI cleanly',
    (WidgetTester tester) async {
      RustLib.initMock(api: _PassphraseTestApi());
      addTearDown(RustLib.dispose);
      await tester.pumpWidget(
        MaterialApp(
          theme: ThemeData.dark(useMaterial3: true),
          home: UnlockScreen(
            dataDir: '/tmp/subrosa-widget-test',
            profileExists: false,
            onUnlocked: (_) {},
          ),
        ),
      );

      expect(find.text('Subrosa'), findsOneWidget);
      expect(find.text('Neues lokales Profil einrichten'), findsOneWidget);
      expect(
        find.text('Direktes Peer-to-Peer ohne zentrale Server'),
        findsOneWidget,
      );
      expect(find.text('Anzeigename'), findsOneWidget);
      expect(find.text('Master-Passwort'), findsOneWidget);
      expect(find.text('Profil erstellen'), findsOneWidget);
      expect(find.text('Aus Backup wiederherstellen'), findsOneWidget);
      if (DesktopShell.isSupportedDesktop) {
        expect(
          find.text('Master-Passwort im macOS-Schlüsselbund merken'),
          findsOneWidget,
        );
      }

      // Live passphrase strength feedback (weak -> strong)
      await tester.enterText(
        find.widgetWithText(TextField, 'Master-Passwort'),
        'passwordpasswordpassword',
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 200));
      await tester.pump();
      expect(find.textContaining('Passwort-Stärke: Schwach'), findsOneWidget);

      await tester.enterText(
        find.widgetWithText(TextField, 'Master-Passwort'),
        'sparkle magma oyster flannel orbit cobblestone',
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 200));
      await tester.pump();
      expect(find.text('Passwort-Stärke: Stark'), findsOneWidget);
      _assertNoForbiddenOpsecTerms(tester);
    },
  );

  testWidgets(
    'ConnectionMonitorDialogFrame renders inside showDialog without exceptions',
    (WidgetTester tester) async {
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      final api.ConnectionTelemetryDto dto = api.ConnectionTelemetryDto(
        networkState: 'online',
        bootstrapPercent: 100,
        bootstrapPhase: 'Verbindungskern bereit',
        mainEndpointState: 'published',
        inviteEndpointState: 'published',
        transportMode: 'direct',
        proxyActive: false,
        connectedSinceUnix: PlatformInt64Util.from(1733486400),
        lastActivityUnix: PlatformInt64Util.from(1733486460),
        framesSent: BigInt.from(3),
        framesReceived: BigInt.from(2),
        bytesSentPadded: BigInt.from(12288),
        bytesReceivedPadded: BigInt.from(8192),
        lastRoundtripMs: 412,
        pendingOutbound: 1,
        events: <api.ConnectionEventDto>[
          api.ConnectionEventDto(
            timestampUnix: PlatformInt64Util.from(1733486460),
            kind: 'tx',
            message: '4 KB verschlüsselt zugestellt (412 ms)',
          ),
        ],
      );

      await tester.pumpWidget(
        MaterialApp(
          theme: ThemeData.dark(useMaterial3: true),
          home: Scaffold(
            body: Builder(
              builder: (BuildContext ctx) => ElevatedButton(
                onPressed: () {
                  showDialog<void>(
                    context: ctx,
                    builder: (_) => ConnectionMonitorDialogFrame(
                      telemetry: dto,
                      onClose: () => Navigator.of(ctx).pop(),
                      onOpenNetworkSettings: () {},
                      onSyncNow: () {},
                      onToggleConnection: () {},
                    ),
                  );
                },
                child: const Text('Verbindung öffnen'),
              ),
            ),
          ),
        ),
      );

      await tester.tap(find.text('Verbindung öffnen'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 250));

      expect(tester.takeException(), isNull);
      expect(find.text('Overlay-Verbindung & Schaltkreis'), findsOneWidget);
      expect(find.text('SCHALTKREIS AKTIV'), findsOneWidget);
      expect(find.text('100 %'), findsOneWidget);
      expect(find.text('412 ms'), findsOneWidget);
      expect(find.text('Live-Ereignisprotokoll'), findsOneWidget);
      expect(
        find.text('4 KB verschlüsselt zugestellt (412 ms)'),
        findsOneWidget,
      );
      expect(find.text('Netzwerk-Einstellungen'), findsOneWidget);
      expect(find.text('Synchronisieren'), findsOneWidget);
      expect(find.text('Trennen'), findsOneWidget);
      expect(find.text('Schließen'), findsOneWidget);
      _assertNoForbiddenOpsecTerms(tester);
    },
  );

  testWidgets(
    'showCreateGroupDialog adds member fields cleanly without OpSec leaks',
    (WidgetTester tester) async {
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      await tester.pumpWidget(
        MaterialApp(
          theme: ThemeData.dark(useMaterial3: true),
          home: Scaffold(
            body: Builder(
              builder: (BuildContext ctx) => ElevatedButton(
                onPressed: () => showCreateGroupDialog(ctx),
                child: const Text('Gruppe öffnen'),
              ),
            ),
          ),
        ),
      );

      await tester.tap(find.text('Gruppe öffnen'));
      await tester.pumpAndSettle();

      expect(tester.takeException(), isNull);
      expect(find.text('Neue Gruppe erstellen'), findsOneWidget);
      expect(find.text('Gruppenname'), findsOneWidget);
      expect(find.text('Einladungs-Token Mitglied 1'), findsOneWidget);
      expect(find.text('Einladungs-Token Mitglied 2'), findsOneWidget);

      await tester.tap(find.text('Weiteres Mitglied'));
      await tester.pumpAndSettle();

      expect(tester.takeException(), isNull);
      expect(find.text('Einladungs-Token Mitglied 3'), findsOneWidget);
      _assertNoForbiddenOpsecTerms(tester);
    },
  );

  testWidgets(
    'showContactSecurityDialog renders direct delete button cleanly',
    (WidgetTester tester) async {
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      final api.ConversationDto conv = api.ConversationDto(
        conversationId: 'conv-test-1',
        uiKind: 'direct',
        title: 'Katja',
        currentEpoch: BigInt.from(2),
        state: 'active',
        trustState: 'unverified',
        memberCount: 2,
        safetyCode: '1234 5678',
        safetyEmojis: '🦊 🌲 🛡️ 🚀',
      );

      await tester.pumpWidget(
        MaterialApp(
          theme: ThemeData.dark(useMaterial3: true),
          home: Scaffold(
            body: Builder(
              builder: (BuildContext ctx) => ElevatedButton(
                onPressed: () =>
                    showContactSecurityDialog(ctx, conversation: conv),
                child: const Text('Sicherheit öffnen'),
              ),
            ),
          ),
        ),
      );

      await tester.tap(find.text('Sicherheit öffnen'));
      await tester.pumpAndSettle();

      expect(tester.takeException(), isNull);
      expect(find.text('Sicherheit & Details: Katja'), findsOneWidget);
      expect(find.text('Kontakt & Chat löschen'), findsOneWidget);
      _assertNoForbiddenOpsecTerms(tester);
    },
  );

  test('DesktopShell derives deterministic Keychain account IDs', () {
    final String a1 = DesktopShell.keychainAccountForDataDir(
      '/Users/test/Support/Subrosa',
    );
    final String a2 = DesktopShell.keychainAccountForDataDir(
      '/Users/test/Support/Subrosa',
    );
    final String b = DesktopShell.keychainAccountForDataDir(
      '/Users/other/Support/Subrosa',
    );
    expect(a1, equals(a2));
    expect(a1, isNot(equals(b)));
    expect(a1, startsWith('profile-v1-'));
    expect(a1.length, equals('profile-v1-'.length + 16));
  });

  testWidgets(
    'showMessageReceiptDialog displays Gesehen, Zugestellt and Gesendet cleanly',
    (WidgetTester tester) async {
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      final int nowSec = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final api.MessageDto msg = api.MessageDto(
        messageId: 'msg-1',
        conversationId: 'conv-1',
        senderAccountId: 'acc-1',
        senderDeviceId: 'dev-1',
        senderDisplayName: 'Alex',
        isOutgoing: true,
        bodyText: 'Testnachricht',
        deliveryStatus: 'delivered',
        createdAt: PlatformInt64Util.from(nowSec - 600),
        deliveredAt: PlatformInt64Util.from(nowSec - 300),
        readAt: PlatformInt64Util.from(nowSec - 60),
      );

      await tester.pumpWidget(
        MaterialApp(
          theme: ThemeData.dark(useMaterial3: true),
          home: Scaffold(
            body: Builder(
              builder: (BuildContext ctx) => ElevatedButton(
                onPressed: () => showMessageReceiptDialog(
                  ctx,
                  message: msg,
                  readReceiptsEnabled: true,
                ),
                child: const Text('Status öffnen'),
              ),
            ),
          ),
        ),
      );

      await tester.tap(find.text('Status öffnen'));
      await tester.pumpAndSettle();

      expect(tester.takeException(), isNull);
      expect(find.text('Nachrichtenstatus'), findsOneWidget);
      expect(find.text('Gesehen'), findsOneWidget);
      expect(find.text('Zugestellt'), findsOneWidget);
      expect(find.text('Gesendet'), findsOneWidget);
      _assertNoForbiddenOpsecTerms(tester);
    },
  );

  testWidgets(
    'ConnectionMonitorDialogFrame shows offline manual sync state cleanly',
    (WidgetTester tester) async {
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      bool syncTapped = false;
      final api.ConnectionTelemetryDto offlineDto = api.ConnectionTelemetryDto(
        networkState: 'offline',
        bootstrapPercent: 0,
        bootstrapPhase: 'Getrennt',
        mainEndpointState: 'offline',
        inviteEndpointState: 'offline',
        transportMode: 'bridge_webtunnel',
        proxyActive: true,
        framesSent: BigInt.zero,
        framesReceived: BigInt.zero,
        bytesSentPadded: BigInt.zero,
        bytesReceivedPadded: BigInt.zero,
        pendingOutbound: 3,
        events: const <api.ConnectionEventDto>[],
      );

      await tester.pumpWidget(
        MaterialApp(
          theme: ThemeData.dark(useMaterial3: true),
          home: Scaffold(
            body: Builder(
              builder: (BuildContext ctx) => ConnectionMonitorDialogFrame(
                telemetry: offlineDto,
                onClose: () {},
                onOpenNetworkSettings: () {},
                onSyncNow: () => syncTapped = true,
                onToggleConnection: () {},
              ),
            ),
          ),
        ),
      );
      await tester.pump(const Duration(milliseconds: 100));

      expect(find.text('Offline – manuell synchronisieren'), findsOneWidget);
      expect(find.text('WebTunnel-Brücke · Proxy'), findsWidgets);
      await tester.tap(find.text('Synchronisieren'));
      await tester.pump();
      expect(syncTapped, isTrue);
      _assertNoForbiddenOpsecTerms(tester);
    },
  );
}
