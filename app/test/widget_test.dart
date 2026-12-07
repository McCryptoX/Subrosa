import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:subrosa_app/bridge/api.dart' as api;
import 'package:subrosa_app/bridge/frb_generated.dart';
import 'package:subrosa_app/desktop_shell.dart';
import 'package:subrosa_app/screens/unlock_screen.dart';
import 'package:subrosa_app/widgets/connection_monitor_dialog.dart';
import 'package:subrosa_app/widgets/dialogs.dart';
import 'package:subrosa_app/widgets/network_help.dart';
import 'package:subrosa_app/widgets/relay_settings_dialog.dart';

void _assertNoForbiddenOpsecTerms(WidgetTester tester) {
  final Iterable<Text> allTexts = tester.widgetList<Text>(find.byType(Text));
  for (final Text widget in allTexts) {
    if (allowedNetworkHelpTexts.contains(widget.data)) {
      continue;
    }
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

class _InvitationTestApi implements RustLibApi {
  String _state = 'active';

  @override
  Future<List<api.InvitationStatusDto>> crateApiListInvitations() async =>
      <api.InvitationStatusDto>[
        api.InvitationStatusDto(
          inviteId: 'inv-123456',
          expiresAt: PlatformInt64Util.from(1893456000),
          state: _state,
        ),
      ];

  @override
  Future<void> crateApiRevokeInvitation({required String inviteId}) async {
    if (inviteId == 'inv-123456') {
      _state = 'revoked';
    }
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _RelaySettingsTestApi implements RustLibApi {
  bool enabled = false;
  List<String> holders = [];

  @override
  Future<api.RelaySettingsDto> crateApiGetRelaySettings() async =>
      const api.RelaySettingsDto(
        enabled: false,
        cacheMib: 50,
        bucketBits: 6,
        contacts: [
          api.RelayContactDto(
            accountId: 'halter',
            name: 'Kontakt A',
            holder: false,
            excluded: false,
          ),
        ],
      );

  @override
  Future<void> crateApiSaveRelaySettings({
    required bool enabled,
    required int cacheMib,
    required int bucketBits,
    required List<String> holders,
    required List<String> excluded,
  }) async {
    this.enabled = enabled;
    this.holders = holders;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  testWidgets('Kreis ist standardmäßig aus und speichert gewählten Halter', (tester) async {
    final mock = _RelaySettingsTestApi();
    RustLib.initMock(api: mock);
    addTearDown(RustLib.dispose);
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(body: Builder(builder: (context) => TextButton(
        onPressed: () => showRelaySettingsDialog(context),
        child: const Text('Kreis öffnen'),
      ))),
    ));
    await tester.tap(find.text('Kreis öffnen'));
    await tester.pumpAndSettle();
    expect(tester.widget<SwitchListTile>(find.byType(SwitchListTile)).value, isFalse);
    await tester.tap(find.text('Am Kreis teilnehmen'));
    await tester.tap(find.text('Halter'));
    await tester.tap(find.text('Speichern'));
    await tester.pumpAndSettle();
    expect(mock.enabled, isTrue);
    expect(mock.holders, ['halter']);
  });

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
        bytesSentPadded: BigInt.from((40 + 44 + 48) * 1024),
        bytesReceivedPadded: BigInt.from((40 + 44) * 1024),
        lastRoundtripMs: 412,
        pendingOutbound: 1,
        events: <api.ConnectionEventDto>[
          api.ConnectionEventDto(
            timestampUnix: PlatformInt64Util.from(1733486460),
            kind: 'tx',
            message: '48 KiB verschlüsselt zugestellt (412 ms)',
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
      expect(find.text('Online'), findsOneWidget);
      expect(find.text('Chats: Bereit'), findsOneWidget);
      expect(find.text('Netzwerk bereit'), findsOneWidget);
      expect(find.text('Datenverkehr'), findsOneWidget);
      expect(find.text('↑ 132 KiB   ↓ 84 KiB'), findsOneWidget);
      expect(find.text('412 ms'), findsOneWidget);
      expect(find.text('Ereignisprotokoll'), findsOneWidget);
      expect(
        find.text('48 KiB verschlüsselt zugestellt (412 ms)'),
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
        safetyCode: '12345 67890 12345 67890 12345 67890',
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
    'Endpoint recovery leaves the online badge green and shows receive status separately',
    (WidgetTester tester) async {
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      Future<void> render(String networkState, String mainEndpointState) async {
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: ConnectionMonitorPanel(
                telemetry: api.ConnectionTelemetryDto(
                  networkState: networkState,
                  bootstrapPercent: 100,
                  bootstrapPhase: 'Verbindungskern bereit',
                  mainEndpointState: mainEndpointState,
                  mainEndpointSinceUnix: PlatformInt64Util.from(
                    DateTime.now().millisecondsSinceEpoch ~/ 1000,
                  ),
                  mainEndpointProblem: mainEndpointState == 'degraded_retry'
                      ? 'Die Veröffentlichung im Netzwerk ist fehlgeschlagen.'
                      : null,
                  inviteEndpointState: 'published',
                  transportMode: 'direct',
                  proxyActive: false,
                  framesSent: BigInt.zero,
                  framesReceived: BigInt.zero,
                  bytesSentPadded: BigInt.zero,
                  bytesReceivedPadded: BigInt.zero,
                  pendingOutbound: 0,
                  events: const <api.ConnectionEventDto>[],
                ),
              ),
            ),
          ),
        );
      }

      await render('online', 'degraded_retry');
      final Finder onlineBadge = find.text('Online');
      expect(onlineBadge, findsOneWidget);
      expect(
        tester.widget<Text>(onlineBadge).style?.color,
        const Color(0xFF34D399),
      );
      expect(find.text('Chats: Eingeschränkt'), findsOneWidget);
      expect(find.textContaining('Einladungen: Bereit'), findsOneWidget);
      expect(find.textContaining('erneuert'), findsNothing);
      expect(find.textContaining('Eingeschränkt seit'), findsOneWidget);
      expect(
        find.textContaining('Veröffentlichung im Netzwerk ist fehlgeschlagen'),
        findsOneWidget,
      );

      await render('online', 'bootstrapping');
      expect(onlineBadge, findsOneWidget);
      expect(find.text('Chats: Wird eingerichtet'), findsOneWidget);

      await render('connecting', 'bootstrapping');
      expect(onlineBadge, findsNothing);
      expect(find.textContaining('Verbinde…'), findsOneWidget);

      await render('error', 'offline');
      expect(onlineBadge, findsNothing);
      expect(find.text('Verbindungsfehler'), findsOneWidget);
      expect(tester.takeException(), isNull);
      _assertNoForbiddenOpsecTerms(tester);
    },
  );

  testWidgets('An open invitation can be withdrawn from the list', (
    WidgetTester tester,
  ) async {
    RustLib.initMock(api: _InvitationTestApi());
    addTearDown(RustLib.dispose);
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: Builder(
            builder: (context) => TextButton(
              onPressed: () => showMyInviteDialog(context),
              child: const Text('Einladungen öffnen'),
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('Einladungen öffnen'));
    await tester.pumpAndSettle();
    expect(find.text('Gültig'), findsOneWidget);
    await tester.tap(find.text('Zurückziehen'));
    await tester.pumpAndSettle();
    expect(find.text('Zurückgezogen'), findsOneWidget);
    expect(find.text('Zurückziehen'), findsNothing);
    await tester.tap(find.text('Schließen'));
    await tester.pumpAndSettle();
  });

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

      expect(find.text('Offline'), findsOneWidget);
      expect(find.text('Offline – manuell synchronisieren'), findsOneWidget);
      expect(find.text('WebTunnel-Brücke · Proxy'), findsWidgets);
      await tester.tap(find.text('Synchronisieren'));
      await tester.pump();
      expect(syncTapped, isTrue);
      _assertNoForbiddenOpsecTerms(tester);
    },
  );

  testWidgets(
    'Second profile dialog warns identically and needs matching passwords',
    (WidgetTester tester) async {
      await tester.pumpWidget(
        MaterialApp(
          theme: ThemeData.dark(useMaterial3: true),
          home: Scaffold(
            body: Builder(
              builder: (BuildContext ctx) => ElevatedButton(
                onPressed: () => showSecondProfileDialog(ctx),
                child: const Text('Einrichten öffnen'),
              ),
            ),
          ),
        ),
      );

      await tester.tap(find.text('Einrichten öffnen'));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(find.text('Zweites Profil einrichten'), findsOneWidget);
      expect(find.textContaining('unwiderruflich ersetzt'), findsOneWidget);
      _assertNoForbiddenOpsecTerms(tester);

      await tester.enterText(
        find.widgetWithText(TextField, 'Passwort wiederholen'),
        'abweichend',
      );
      await tester.tap(find.text('Einrichten'));
      await tester.pumpAndSettle();
      expect(find.text('Die Passwörter stimmen nicht überein.'), findsOneWidget);
    },
  );
}
