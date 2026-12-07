import 'dart:async';
import 'package:flutter/services.dart';

import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../bridge/api.dart' as api;

/// Shows the live animated overlay connection & multi-hop circuit monitor.
Future<void> showConnectionMonitorDialog(
  BuildContext context, {
  required VoidCallback onOpenNetworkSettings,
}) async {
  await showDialog<void>(
    context: context,
    builder: (BuildContext ctx) => _ConnectionMonitorDialog(
      onOpenNetworkSettings: onOpenNetworkSettings,
    ),
  );
}

class _ConnectionMonitorDialog extends StatefulWidget {
  const _ConnectionMonitorDialog({required this.onOpenNetworkSettings});

  final VoidCallback onOpenNetworkSettings;

  @override
  State<_ConnectionMonitorDialog> createState() =>
      _ConnectionMonitorDialogState();
}

class _ConnectionMonitorDialogState extends State<_ConnectionMonitorDialog> {
  api.ConnectionTelemetryDto _telemetry = _emptyTelemetry();
  Timer? _pollTimer;
  bool _busy = false;
  int _pollRequest = 0;
  int _appliedPoll = 0;
  bool _syncing = false;
  String? _actionBanner;

  @override
  void initState() {
    super.initState();
    _poll();
    _pollTimer = Timer.periodic(
      const Duration(seconds: 1),
      (_) => _poll(),
    );
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    super.dispose();
  }

  Future<void> _poll() async {
    final int request = ++_pollRequest;
    try {
      final api.ConnectionTelemetryDto next =
          await api.getConnectionTelemetry();
      if (!mounted || request <= _appliedPoll) {
        return;
      }
      _appliedPoll = request;
      setState(() => _telemetry = next);
    } catch (_) {
      // Keep the latest snapshot if a poll coincides with shutdown.
    }
  }

  Future<void> _toggleConnection() async {
    setState(() {
      _busy = true;
      _actionBanner = null;
    });
    try {
      if (_telemetry.networkState == 'online' ||
          _telemetry.networkState == 'connecting') {
        await api.stopNetwork();
      } else {
        await api.startNetwork();
      }
      await _poll();
    } catch (e) {
      if (mounted) {
        setState(() => _actionBanner = _cleanMonitorError(e));
      }
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _syncNow() async {
    setState(() {
      _syncing = true;
      _actionBanner = null;
    });
    try {
      if (_telemetry.networkState != 'online' &&
          _telemetry.networkState != 'connecting') {
        await api.startNetwork();
        await _poll();
        if (mounted) {
          setState(() {
            _actionBanner =
                'Verbindungsaufbau gestartet – ausstehende Nachrichten werden automatisch zugestellt.';
          });
        }
        return;
      }
      final api.SyncStatsDto stats = await api.syncNow();
      await _poll();
      if (mounted) {
        setState(() {
          if (stats.attempted == 0) {
            _actionBanner = 'Keine fälligen Nachrichten in der Warteschlange.';
          } else if (stats.delivered == 0 && stats.retried > 0) {
            _actionBanner =
                'Gegenstelle derzeit nicht erreichbar (${stats.retried} wartend). Automatischer Neuversuch aktiv.';
          } else {
            _actionBanner =
                'Synchronisiert: ${stats.delivered} zugestellt, ${stats.retried} wartend.';
          }
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() => _actionBanner = _cleanMonitorError(e));
      }
    } finally {
      if (mounted) {
        setState(() => _syncing = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return ConnectionMonitorDialogFrame(
      telemetry: _telemetry,
      actionBanner: _actionBanner,
      busy: _busy,
      syncing: _syncing,
      onClose: () => Navigator.of(context).pop(),
      onOpenNetworkSettings: () {
        Navigator.of(context).pop();
        widget.onOpenNetworkSettings();
      },
      onSyncNow: _syncNow,
      onToggleConnection: _toggleConnection,
    );
  }
}

/// Complete modal dialog frame for the overlay connection monitor (testable inside `showDialog`).
class ConnectionMonitorDialogFrame extends StatelessWidget {
  const ConnectionMonitorDialogFrame({
    super.key,
    required this.telemetry,
    this.actionBanner,
    this.busy = false,
    this.syncing = false,
    required this.onClose,
    required this.onOpenNetworkSettings,
    required this.onSyncNow,
    required this.onToggleConnection,
  });

  final api.ConnectionTelemetryDto telemetry;
  final String? actionBanner;
  final bool busy;
  final bool syncing;
  final VoidCallback onClose;
  final VoidCallback onOpenNetworkSettings;
  final VoidCallback onSyncNow;
  final VoidCallback onToggleConnection;

  @override
  Widget build(BuildContext context) {
    final ColorScheme scheme = Theme.of(context).colorScheme;
    final bool isActive = telemetry.networkState == 'online' ||
        telemetry.networkState == 'connecting';

    return Dialog(
      backgroundColor: const Color(0xFF0E1411),
      surfaceTintColor: Colors.transparent,
      insetPadding: const EdgeInsets.symmetric(horizontal: 24, vertical: 20),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(18),
        side: const BorderSide(color: Color(0xFF1F332A)),
      ),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 760, maxHeight: 720),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Padding(
              padding: const EdgeInsets.fromLTRB(20, 12, 12, 10),
              child: Row(
                children: <Widget>[
                  _PulsingBeacon(networkState: telemetry.networkState),
                  const SizedBox(width: 10),
                  const Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(
                          'Overlay-Verbindung & Schaltkreis',
                          style: TextStyle(
                            fontSize: 18,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                        Text(
                          'Ende-zu-Ende-verschlüsseltes 3-Hop-Routing ohne Clearnet',
                          style: TextStyle(
                            fontSize: 12,
                            color: Color(0xFF94A39B),
                          ),
                        ),
                      ],
                    ),
                  ),
                  IconButton(
                    tooltip: 'Schließen',
                    onPressed: onClose,
                    icon: const Icon(Icons.close, size: 20),
                  ),
                ],
              ),
            ),
            const Divider(height: 1, color: Color(0xFF1C2C24)),
            Flexible(
              child: SingleChildScrollView(
                padding: const EdgeInsets.fromLTRB(20, 10, 20, 10),
                child: ConnectionMonitorPanel(
                  telemetry: telemetry,
                  actionBanner: actionBanner,
                ),
              ),
            ),
            const Divider(height: 1, color: Color(0xFF1C2C24)),
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 10, 16, 12),
              child: SizedBox(
                width: double.infinity,
                child: Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 8,
                  runSpacing: 8,
                  children: <Widget>[
                    TextButton.icon(
                      onPressed: onOpenNetworkSettings,
                      icon: const Icon(Icons.tune, size: 17),
                      label: const Text('Netzwerk-Einstellungen'),
                    ),
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: <Widget>[
                        OutlinedButton.icon(
                          onPressed: (!syncing && !busy) ? onSyncNow : null,
                          icon: syncing
                              ? const SizedBox(
                                  width: 14,
                                  height: 14,
                                  child: CircularProgressIndicator(
                                    strokeWidth: 2,
                                  ),
                                )
                              : const Icon(Icons.sync, size: 17),
                          label: const Text('Synchronisieren'),
                        ),
                        FilledButton.tonalIcon(
                          onPressed: busy ? null : onToggleConnection,
                          style: isActive
                              ? FilledButton.styleFrom(
                                  backgroundColor: scheme.errorContainer
                                      .withValues(alpha: 0.7),
                                  foregroundColor: scheme.onErrorContainer,
                                )
                              : null,
                          icon: busy
                              ? const SizedBox(
                                  width: 14,
                                  height: 14,
                                  child: CircularProgressIndicator(
                                    strokeWidth: 2,
                                  ),
                                )
                              : Icon(
                                  isActive
                                      ? Icons.power_settings_new
                                      : Icons.bolt,
                                  size: 17,
                                ),
                          label: Text(isActive ? 'Trennen' : 'Verbinden'),
                        ),
                        TextButton(
                          onPressed: onClose,
                          child: const Text('Schließen'),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Visual body of the live overlay connection monitor (extracted for clean testing).
class ConnectionMonitorPanel extends StatefulWidget {
  const ConnectionMonitorPanel({
    super.key,
    required this.telemetry,
    this.actionBanner,
  });

  final api.ConnectionTelemetryDto telemetry;
  final String? actionBanner;

  @override
  State<ConnectionMonitorPanel> createState() => _ConnectionMonitorPanelState();
}

class _ConnectionMonitorPanelState extends State<ConnectionMonitorPanel>
    with TickerProviderStateMixin {
  late final AnimationController _loopController;
  late final AnimationController _pulseController;
  BigInt _lastTrafficTotal = BigInt.zero;

  @override
  void initState() {
    super.initState();
    _loopController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 3600),
    )..repeat();
    _pulseController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1100),
    );
    _lastTrafficTotal =
        widget.telemetry.framesSent + widget.telemetry.framesReceived;
  }

  @override
  void didUpdateWidget(ConnectionMonitorPanel oldWidget) {
    super.didUpdateWidget(oldWidget);
    final BigInt nextTotal =
        widget.telemetry.framesSent + widget.telemetry.framesReceived;
    if (nextTotal > _lastTrafficTotal) {
      _lastTrafficTotal = nextTotal;
      _pulseController.forward(from: 0);
    } else if (nextTotal < _lastTrafficTotal) {
      _lastTrafficTotal = nextTotal;
    }
  }

  @override
  void dispose() {
    _loopController.dispose();
    _pulseController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final api.ConnectionTelemetryDto t = widget.telemetry;
    final ColorScheme scheme = Theme.of(context).colorScheme;
    final String? effectiveError = widget.actionBanner ?? t.lastError;

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        _buildCircuitHero(t),
        if (t.networkState == 'offline') ...<Widget>[
          const SizedBox(height: 10),
          _buildOfflineHint(t.pendingOutbound),
        ],
        if (t.fallbackOffer != null) ...<Widget>[
          const SizedBox(height: 10),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Row(
                children: <Widget>[
                  const Icon(Icons.alt_route),
                  const SizedBox(width: 10),
                  const Expanded(
                    child: Text(
                      'Die Verbindung scheint blockiert. Subrosa kann es über eine eingebaute Brücke versuchen.',
                    ),
                  ),
                  const SizedBox(width: 10),
                  FilledButton(
                    onPressed: () async {
                      try {
                        await api.acceptNetworkFallback();
                      } catch (_) {
                        // Der Verbindungsmonitor zeigt den Fehler beim nächsten Abruf.
                      }
                    },
                    child: Text('Über ${t.fallbackOffer} verbinden'),
                  ),
                ],
              ),
            ),
          ),
        ],
        if (effectiveError != null && effectiveError.isNotEmpty) ...<Widget>[
          const SizedBox(height: 10),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
            decoration: BoxDecoration(
              color: t.networkState == 'error'
                  ? scheme.errorContainer.withValues(alpha: 0.45)
                  : const Color(0xFF17261E),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(
                color: t.networkState == 'error'
                    ? scheme.error.withValues(alpha: 0.6)
                    : const Color(0xFF285E45),
              ),
            ),
            child: Row(
              children: <Widget>[
                Icon(
                  t.networkState == 'error'
                      ? Icons.warning_amber_rounded
                      : Icons.info_outline,
                  size: 16,
                  color: t.networkState == 'error'
                      ? scheme.error
                      : const Color(0xFF6EE7B7),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    effectiveError,
                    style: const TextStyle(fontSize: 12.5),
                  ),
                ),
              ],
            ),
          ),
        ],
        const SizedBox(height: 10),
        _buildKpiGrid(t),
        const SizedBox(height: 10),
        _buildEventConsole(t),
      ],
    );
  }

  Widget _buildCircuitHero(api.ConnectionTelemetryDto t) {
    final (String badgeText, Color accentColor) = switch (t.networkState) {
      'online' => ('Online', const Color(0xFF34D399)),
      'connecting' => (
          'Verbinde… · ${t.bootstrapPercent} %',
          const Color(0xFF93C5FD),
        ),
      'error' => ('Verbindungsfehler', const Color(0xFFF87171)),
      _ => ('Offline', const Color(0xFF9CA3AF)),
    };

    return Container(
      height: 206,
      decoration: BoxDecoration(
        gradient: const LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: <Color>[
            Color(0xFF07110C),
            Color(0xFF0B1C15),
            Color(0xFF08120E),
          ],
        ),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: accentColor.withValues(alpha: 0.35),
          width: 1.2,
        ),
        boxShadow: <BoxShadow>[
          BoxShadow(
            color: accentColor.withValues(alpha: 0.08),
            blurRadius: 24,
            spreadRadius: 1,
          ),
        ],
      ),
      clipBehavior: Clip.antiAlias,
      child: Stack(
        children: <Widget>[
          Positioned.fill(
            child: AnimatedBuilder(
              animation: Listenable.merge(
                <Listenable>[_loopController, _pulseController],
              ),
              builder: (BuildContext context, Widget? child) {
                return CustomPaint(
                  painter: _CircuitVisualizerPainter(
                    telemetry: t,
                    loopPhase: _loopController.value,
                    pulsePhase: _pulseController.value,
                  ),
                );
              },
            ),
          ),
          Positioned(
            top: 12,
            left: 14,
            child: _GlassBadge(
              color: accentColor,
              label: badgeText,
              showDot: true,
            ),
          ),
          Positioned(
            top: 12,
            right: 14,
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                if (t.lastRoundtripMs != null) ...<Widget>[
                  _GlassBadge(
                    color: const Color(0xFF60A5FA),
                    label: 'RTT ${t.lastRoundtripMs} ms',
                  ),
                  const SizedBox(width: 6),
                ],
                _GlassBadge(
                  color: const Color(0xFF6EE7B7),
                  label: _formatTransportMode(t),
                ),
              ],
            ),
          ),
          const Positioned(
            left: 12,
            right: 12,
            bottom: 10,
            child: Wrap(
              spacing: 6,
              runSpacing: 6,
              alignment: WrapAlignment.center,
              children: <Widget>[
                _LayerTag(icon: Icons.alt_route, label: '3-Hop-Routing'),
                _LayerTag(icon: Icons.view_module, label: '40 KiB Grundklasse'),
                _LayerTag(icon: Icons.shield_outlined, label: 'CNSA 2.0 · BSI'),
                _LayerTag(icon: Icons.public_off, label: 'Kein Clearnet'),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildKpiGrid(api.ConnectionTelemetryDto t) {
    final String mainLabel = _endpointLabel(t.mainEndpointState);
    final String inviteLabel = _endpointLabel(t.inviteEndpointState);
    final BigInt kibSent = t.bytesSentPadded ~/ BigInt.from(1024);
    final BigInt kibRx = t.bytesReceivedPadded ~/ BigInt.from(1024);

    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final bool twoCol = constraints.maxWidth >= 520;
        final double width =
            twoCol ? (constraints.maxWidth - 10) / 2 : constraints.maxWidth;
        return Wrap(
          spacing: 10,
          runSpacing: 10,
          children: <Widget>[
            SizedBox(
              width: width,
              child: _KpiCard(
                icon: Icons.rocket_launch_outlined,
                title: 'Verbindungsaufbau',
                accent: const Color(0xFF34D399),
                primaryValue: t.networkState == 'online'
                    ? 'Netzwerk bereit'
                    : '${t.bootstrapPercent} %',
                subtitle: t.bootstrapPhase,
                progress: (t.bootstrapPercent.clamp(0, 100)) / 100.0,
                trailingText: t.networkState == 'online'
                    ? _formatUptime(t.connectedSinceUnix)
                    : null,
              ),
            ),
            SizedBox(
              width: width,
              child: _KpiCard(
                icon: Icons.hub_outlined,
                title: 'Empfang',
                accent: const Color(0xFF94A39B),
                primaryValue: 'Chats: $mainLabel',
                subtitleMaxLines: 5,
                subtitle: <String>[
                  'Einladungen: $inviteLabel',
                  if (t.mainEndpointState == 'degraded_retry') ...<String>[
                    if (_formatElapsed(t.mainEndpointSinceUnix) case final String since)
                      'Eingeschränkt seit $since',
                    if (t.mainEndpointProblem case final String reason) reason,
                  ],
                ].join('\n'),
              ),
            ),
            SizedBox(
              width: width,
              child: _KpiCard(
                icon: Icons.swap_vert_circle_outlined,
                title: 'Datenverkehr',
                accent: const Color(0xFF60A5FA),
                primaryValue: '↑ $kibSent KiB   ↓ $kibRx KiB',
                subtitle:
                    '${t.framesSent} gesendet · ${t.framesReceived} empfangen',
              ),
            ),
            SizedBox(
              width: width,
              child: _KpiCard(
                icon: Icons.speed_outlined,
                title: 'Latenz & Warteschlange',
                accent: const Color(0xFFFCD34D),
                primaryValue: t.lastRoundtripMs != null
                    ? '${t.lastRoundtripMs} ms'
                    : '— ms',
                subtitle:
                    '${t.pendingOutbound} ausgehend wartend · ${_formatIdleSince(t.lastActivityUnix)}',
              ),
            ),
          ],
        );
      },
    );
  }

  Widget _buildOfflineHint(int pendingOutbound) {
    const Color color = Color(0xFF9CA3AF);
    final String detail = pendingOutbound > 0
        ? '$pendingOutbound Nachricht(en) warten lokal verschlüsselt auf Verbindung'
        : 'Klicke auf „Synchronisieren“ oder „Verbinden“, um erreichbar zu sein';

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
      decoration: BoxDecoration(
        color: const Color(0xFF0B1410),
        borderRadius: BorderRadius.circular(11),
        border: Border.all(color: color.withValues(alpha: 0.38)),
      ),
      child: Row(
        children: <Widget>[
          const Icon(Icons.cloud_off_outlined, size: 17, color: color),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                const Text(
                  'Offline – manuell synchronisieren',
                  style: TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w700,
                    color: color,
                  ),
                ),
                Text(
                  detail,
                  style: const TextStyle(
                    fontSize: 11.5,
                    color: Color(0xFFA7B8B0),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Future<void> _copyDiagnosticReport() async {
    final ScaffoldMessengerState? messenger = ScaffoldMessenger.maybeOf(context);
    try {
      final String report = await api.connectionDiagnosticReport();
      await Clipboard.setData(ClipboardData(text: report));
      if (mounted) {
        messenger?.showSnackBar(const SnackBar(content: Text('Diagnosebericht kopiert.')));
      }
    } catch (_) {
      if (mounted) {
        messenger?.showSnackBar(const SnackBar(content: Text('Diagnosebericht konnte nicht kopiert werden.')));
      }
    }
  }

  Widget _buildEventConsole(api.ConnectionTelemetryDto t) {
    final List<api.ConnectionEventDto> items =
        t.events.reversed.take(10).toList(growable: false);

    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: const Color(0xFF070C0A),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: const Color(0xFF1D2C24)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Wrap(
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 10,
            children: <Widget>[
              const Text(
                'Ereignisprotokoll',
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: Color(0xFFA7F3D0),
                ),
              ),
              TextButton.icon(
                onPressed: _copyDiagnosticReport,
                icon: const Icon(Icons.copy, size: 14),
                label: const Text('Diagnosebericht kopieren'),
              ),
            ],
          ),
          const SizedBox(height: 8),
          if (items.isEmpty)
            const Text(
              'Noch keine Verbindungsereignisse in dieser Sitzung.',
              style: TextStyle(fontSize: 12, color: Color(0xFF6B7C74)),
            )
          else
            ConstrainedBox(
              constraints: const BoxConstraints(maxHeight: 96),
              child: SingleChildScrollView(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: items.map((api.ConnectionEventDto ev) {
                    final (Color dotColor, String tag) = switch (ev.kind) {
                      'tx' => (const Color(0xFF60A5FA), 'TX'),
                      'rx' => (const Color(0xFF34D399), 'RX'),
                      'warn' => (const Color(0xFFFCD34D), 'WARN'),
                      'error' => (const Color(0xFFF87171), 'ERR'),
                      'phase' => (const Color(0xFFA7F3D0), 'INIT'),
                      _ => (const Color(0xFF6EE7B7), 'INFO'),
                    };
                    return Padding(
                      padding: const EdgeInsets.only(bottom: 4),
                      child: Row(
                        children: <Widget>[
                          Text(
                            _formatHms(ev.timestampUnix.toInt()),
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 11,
                              color: Color(0xFF6B7C74),
                            ),
                          ),
                          const SizedBox(width: 8),
                          Container(
                            width: 40,
                            alignment: Alignment.center,
                            padding: const EdgeInsets.symmetric(vertical: 1),
                            decoration: BoxDecoration(
                              color: dotColor.withValues(alpha: 0.14),
                              borderRadius: BorderRadius.circular(4),
                            ),
                            child: Text(
                              tag,
                              style: TextStyle(
                                fontSize: 10,
                                fontWeight: FontWeight.w700,
                                color: dotColor,
                              ),
                            ),
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              ev.message,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 12,
                                color: Color(0xFFD5E3DC),
                              ),
                            ),
                          ),
                        ],
                      ),
                    );
                  }).toList(growable: false),
                ),
              ),
            ),
        ],
      ),
    );
  }
}

class _CircuitVisualizerPainter extends CustomPainter {
  _CircuitVisualizerPainter({
    required this.telemetry,
    required this.loopPhase,
    required this.pulsePhase,
  });

  final api.ConnectionTelemetryDto telemetry;
  final double loopPhase;
  final double pulsePhase;

  @override
  void paint(Canvas canvas, Size size) {
    _paintGrid(canvas, size);

    final double topMargin = 44;
    final double bottomMargin = 40;
    final double midY =
        topMargin + (size.height - topMargin - bottomMargin) * 0.5;
    final double spanX = size.width - 130;
    final double leftX = 65;

    final Offset pLocal = Offset(leftX, midY);
    final Offset pHop1 = Offset(leftX + spanX * 0.24, midY - 22);
    final Offset pHop2 = Offset(leftX + spanX * 0.49, midY + 22);
    final Offset pHop3 = Offset(leftX + spanX * 0.74, midY);
    final Offset pMain = Offset(size.width - 72, midY - 26);
    final Offset pInvite = Offset(size.width - 72, midY + 26);

    final bool isOnline = telemetry.networkState == 'online';
    final bool isConnecting = telemetry.networkState == 'connecting';
    final bool isError = telemetry.networkState == 'error';
    final int pct = telemetry.bootstrapPercent;

    final Color baseAccent = isError
        ? const Color(0xFFF87171)
        : (isOnline
            ? const Color(0xFF34D399)
            : (isConnecting
                ? const Color(0xFF93C5FD)
                : const Color(0xFF4B5E55)));

    // Radial ambient glow centered behind Hop 2 / Hop 3
    if (isOnline || isConnecting) {
      final Paint glowPaint = Paint()
        ..shader = RadialGradient(
          colors: <Color>[
            baseAccent.withValues(alpha: 0.16),
            Colors.transparent,
          ],
        ).createShader(
          Rect.fromCircle(center: pHop2, radius: size.width * 0.42),
        );
      canvas.drawRect(Offset.zero & size, glowPaint);
    }

    final bool h1On = isOnline || (isConnecting && pct >= 15);
    final bool h2On = isOnline || (isConnecting && pct >= 45);
    final bool h3On = isOnline || (isConnecting && pct >= 75);
    final bool mainOn = telemetry.mainEndpointState == 'published';
    final bool inviteOn = telemetry.inviteEndpointState == 'published';

    final Path seg1 = _curveBetween(pLocal, pHop1, -14);
    final Path seg2 = _curveBetween(pHop1, pHop2, 18);
    final Path seg3 = _curveBetween(pHop2, pHop3, -14);
    final Path segMain = _curveBetween(pHop3, pMain, -10);
    final Path segInvite = _curveBetween(pHop3, pInvite, 10);

    _drawLink(canvas, seg1, h1On ? baseAccent : const Color(0xFF22332B), h1On);
    _drawLink(canvas, seg2, h2On ? baseAccent : const Color(0xFF22332B), h2On);
    _drawLink(canvas, seg3, h3On ? baseAccent : const Color(0xFF22332B), h3On);
    _drawLink(
      canvas,
      segMain,
      mainOn ? const Color(0xFF34D399) : const Color(0xFF22332B),
      mainOn,
    );
    _drawLink(
      canvas,
      segInvite,
      inviteOn ? const Color(0xFF60A5FA) : const Color(0xFF22332B),
      inviteOn,
    );

    if (isOnline || isConnecting) {
      if (h1On) {
        _drawComet(canvas, seg1, loopPhase, baseAccent);
      }
      if (h2On) {
        _drawComet(canvas, seg2, (loopPhase + 0.33) % 1.0, baseAccent);
      }
      if (h3On) {
        _drawComet(canvas, seg3, (loopPhase + 0.66) % 1.0, baseAccent);
      }
      if (mainOn) {
        _drawComet(
          canvas,
          segMain,
          (loopPhase + 0.18) % 1.0,
          const Color(0xFF6EE7B7),
        );
      }
      if (inviteOn) {
        _drawComet(
          canvas,
          segInvite,
          (loopPhase + 0.55) % 1.0,
          const Color(0xFF60A5FA),
        );
      }
    }

    if (pulsePhase > 0.0 && pulsePhase < 1.0) {
      final double ringR = 14 + pulsePhase * 28;
      final Paint burst = Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 2.0 * (1.0 - pulsePhase)
        ..color =
            const Color(0xFF60A5FA).withValues(alpha: 0.7 * (1.0 - pulsePhase));
      canvas.drawCircle(pLocal, ringR, burst);
      canvas.drawCircle(pMain, ringR, burst);
    }

    _drawNode(
      canvas,
      pLocal,
      'Dieses Gerät',
      active: isOnline || isConnecting,
      color: baseAccent,
      radius: 11,
      rotateArc: isConnecting,
    );
    _drawNode(
      canvas,
      pHop1,
      'Knoten 1 · Eingang',
      active: h1On,
      color: baseAccent,
      radius: 10,
      rotateArc: isConnecting && h1On && !h2On,
    );
    _drawNode(
      canvas,
      pHop2,
      'Knoten 2 · Mittel',
      active: h2On,
      color: baseAccent,
      radius: 10,
      rotateArc: isConnecting && h2On && !h3On,
    );
    _drawNode(
      canvas,
      pHop3,
      'Knoten 3 · Rendezvous',
      active: h3On,
      color: baseAccent,
      radius: 10,
      rotateArc: isConnecting && h3On && !mainOn,
    );
    _drawNode(
      canvas,
      pMain,
      'Haupt-Endpunkt',
      active: mainOn,
      color: const Color(0xFF34D399),
      radius: 9.5,
      rotateArc: telemetry.mainEndpointState == 'bootstrapping',
    );
    _drawNode(
      canvas,
      pInvite,
      'Einladung',
      active: inviteOn,
      color: const Color(0xFF60A5FA),
      radius: 8.5,
      rotateArc: telemetry.inviteEndpointState == 'bootstrapping',
    );
  }

  void _paintGrid(Canvas canvas, Size size) {
    final Paint gridPaint = Paint()
      ..color = const Color(0xFF6EE7B7).withValues(alpha: 0.045)
      ..strokeWidth = 1;
    const double step = 28;
    for (double x = 0; x < size.width; x += step) {
      canvas.drawLine(Offset(x, 0), Offset(x, size.height), gridPaint);
    }
    for (double y = 0; y < size.height; y += step) {
      canvas.drawLine(Offset(0, y), Offset(size.width, y), gridPaint);
    }
  }

  Path _curveBetween(Offset a, Offset b, double bendY) {
    final Offset ctrl = Offset((a.dx + b.dx) / 2, (a.dy + b.dy) / 2 + bendY);
    return Path()
      ..moveTo(a.dx, a.dy)
      ..quadraticBezierTo(ctrl.dx, ctrl.dy, b.dx, b.dy);
  }

  void _drawLink(Canvas canvas, Path path, Color color, bool active) {
    if (active) {
      final Paint glow = Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 6
        ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 5)
        ..color = color.withValues(alpha: 0.28);
      canvas.drawPath(path, glow);
    }
    final Paint line = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = active ? 2.1 : 1.4
      ..color = active ? color.withValues(alpha: 0.75) : color;
    canvas.drawPath(path, line);
  }

  void _drawComet(Canvas canvas, Path path, double t, Color color) {
    for (final metric in path.computeMetrics()) {
      final pos = metric.getTangentForOffset(metric.length * t)?.position;
      if (pos == null) {
        continue;
      }
      final Paint halo = Paint()
        ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 6)
        ..color = color.withValues(alpha: 0.85);
      canvas.drawCircle(pos, 5.2, halo);
      final Paint core = Paint()..color = Colors.white;
      canvas.drawCircle(pos, 2.4, core);
    }
  }

  void _drawNode(
    Canvas canvas,
    Offset center,
    String label, {
    required bool active,
    required Color color,
    required double radius,
    required bool rotateArc,
  }) {
    final Color effective = active ? color : const Color(0xFF475850);

    if (active) {
      final Paint aura = Paint()
        ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 9)
        ..color = effective.withValues(alpha: 0.45);
      canvas.drawCircle(center, radius + 4, aura);
    }

    final Paint ring = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.6
      ..color = effective.withValues(alpha: active ? 0.9 : 0.45);
    canvas.drawCircle(center, radius + 3.5, ring);

    if (rotateArc) {
      final Paint spinner = Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 2.2
        ..strokeCap = StrokeCap.round
        ..color = effective;
      canvas.drawArc(
        Rect.fromCircle(center: center, radius: radius + 7),
        loopPhase * math.pi * 2,
        math.pi * 0.85,
        false,
        spinner,
      );
    }

    final Paint fill = Paint()
      ..color = active ? const Color(0xFF10281E) : const Color(0xFF131B17);
    canvas.drawCircle(center, radius, fill);

    final Paint core = Paint()
      ..color = active ? effective : const Color(0xFF394640);
    canvas.drawCircle(center, radius * 0.52, core);

    final TextPainter tp = TextPainter(
      text: TextSpan(
        text: label,
        style: TextStyle(
          fontSize: 10.5,
          fontWeight: active ? FontWeight.w600 : FontWeight.w500,
          color: active ? const Color(0xFFE2EFE8) : const Color(0xFF7B8E85),
        ),
      ),
      textAlign: TextAlign.center,
      textDirection: TextDirection.ltr,
    )..layout(maxWidth: 112);
    tp.paint(
      canvas,
      Offset(center.dx - tp.width / 2, center.dy + radius + 7),
    );
  }

  @override
  bool shouldRepaint(_CircuitVisualizerPainter oldDelegate) =>
      oldDelegate.loopPhase != loopPhase ||
      oldDelegate.pulsePhase != pulsePhase ||
      oldDelegate.telemetry != telemetry;
}

class _PulsingBeacon extends StatefulWidget {
  const _PulsingBeacon({required this.networkState});

  final String networkState;

  @override
  State<_PulsingBeacon> createState() => _PulsingBeaconState();
}

class _PulsingBeaconState extends State<_PulsingBeacon>
    with SingleTickerProviderStateMixin {
  late final AnimationController _controller;

  @override
  void initState() {
    super.initState();
    _controller = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1600),
    )..repeat(reverse: true);
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final Color color = switch (widget.networkState) {
      'online' => const Color(0xFF34D399),
      'connecting' => const Color(0xFF93C5FD),
      'error' => const Color(0xFFF87171),
      _ => const Color(0xFF9CA3AF),
    };
    return AnimatedBuilder(
      animation: _controller,
      builder: (BuildContext ctx, Widget? child) {
        final double glow = widget.networkState == 'offline'
            ? 0.2
            : 0.35 + _controller.value * 0.5;
        return Container(
          width: 12,
          height: 12,
          decoration: BoxDecoration(
            color: color,
            shape: BoxShape.circle,
            boxShadow: <BoxShadow>[
              BoxShadow(
                color: color.withValues(alpha: glow),
                blurRadius: 10,
                spreadRadius: 2,
              ),
            ],
          ),
        );
      },
    );
  }
}

class _GlassBadge extends StatelessWidget {
  const _GlassBadge({
    required this.color,
    required this.label,
    this.showDot = false,
  });

  final Color color;
  final String label;
  final bool showDot;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 4),
      decoration: BoxDecoration(
        color: const Color(0xFF0A1410).withValues(alpha: 0.84),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withValues(alpha: 0.42)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          if (showDot) ...<Widget>[
            Container(
              width: 7,
              height: 7,
              decoration: BoxDecoration(color: color, shape: BoxShape.circle),
            ),
            const SizedBox(width: 6),
          ],
          Text(
            label,
            style: TextStyle(
              fontSize: 10.5,
              fontWeight: FontWeight.w700,
              letterSpacing: 0.4,
              color: color,
            ),
          ),
        ],
      ),
    );
  }
}

class _LayerTag extends StatelessWidget {
  const _LayerTag({required this.icon, required this.label});

  final IconData icon;
  final String label;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: const Color(0xFF0E1D17).withValues(alpha: 0.9),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: const Color(0xFF213C30)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Icon(icon, size: 12, color: const Color(0xFF6EE7B7)),
          const SizedBox(width: 4),
          Text(
            label,
            style: const TextStyle(fontSize: 10.5, color: Color(0xFFC5DDD1)),
          ),
        ],
      ),
    );
  }
}

class _KpiCard extends StatelessWidget {
  const _KpiCard({
    required this.icon,
    required this.title,
    required this.accent,
    required this.primaryValue,
    required this.subtitle,
    this.subtitleMaxLines = 1,
    this.progress,
    this.trailingText,
  });

  final IconData icon;
  final String title;
  final Color accent;
  final String primaryValue;
  final String subtitle;
  final int subtitleMaxLines;
  final double? progress;
  final String? trailingText;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: const Color(0xFF121B17),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: const Color(0xFF21312A)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(icon, size: 15, color: accent),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  title,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 11.5,
                    color: Color(0xFF93A69D),
                  ),
                ),
              ),
              if (trailingText != null && trailingText!.isNotEmpty)
                Text(
                  trailingText!,
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w600,
                    color: accent,
                  ),
                ),
            ],
          ),
          const SizedBox(height: 6),
          Text(
            primaryValue,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(
              fontSize: 15,
              fontWeight: FontWeight.w700,
              color: Color(0xFFEAF3EE),
            ),
          ),
          const SizedBox(height: 3),
          Text(
            subtitle,
            maxLines: subtitleMaxLines,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(fontSize: 11.5, color: Color(0xFF8EA198)),
          ),
          if (progress != null) ...<Widget>[
            const SizedBox(height: 7),
            ClipRRect(
              borderRadius: BorderRadius.circular(4),
              child: LinearProgressIndicator(
                value: progress,
                minHeight: 5,
                backgroundColor: const Color(0xFF1E2D26),
                color: accent,
              ),
            ),
          ],
        ],
      ),
    );
  }
}

api.ConnectionTelemetryDto _emptyTelemetry() => api.ConnectionTelemetryDto(
      networkState: 'offline',
      bootstrapPercent: 0,
      bootstrapPhase: 'Initialisiere…',
      mainEndpointState: 'offline',
      inviteEndpointState: 'offline',
      transportMode: 'direct',
      proxyActive: false,
      framesSent: BigInt.zero,
      framesReceived: BigInt.zero,
      bytesSentPadded: BigInt.zero,
      bytesReceivedPadded: BigInt.zero,
      pendingOutbound: 0,
      events: const <api.ConnectionEventDto>[],
    );

String _formatTransportMode(api.ConnectionTelemetryDto t) {
  final String mode = switch (t.transportMode) {
    'bridge_obfs4' || 'obfs4' => 'Obfs4-Brücke',
    'bridge_webtunnel' || 'webtunnel' => 'WebTunnel-Brücke',
    'bridge_snowflake' || 'snowflake' => 'Snowflake-Brücke',
    _ => 'Direkt-Routing',
  };
  return t.proxyActive ? '$mode · Proxy' : mode;
}

String _formatIdleSince(Object? lastActivity) {
  if (lastActivity == null) {
    return 'noch keine Aktivität';
  }
  final int sec = lastActivity is int
      ? lastActivity
      : int.tryParse(lastActivity.toString()) ?? 0;
  if (sec <= 0) {
    return 'noch keine Aktivität';
  }
  final int nowSec = DateTime.now().millisecondsSinceEpoch ~/ 1000;
  final int diff = (nowSec - sec).clamp(0, 86400 * 30);
  if (diff < 60) {
    return 'aktiv gerade eben';
  }
  final int mins = diff ~/ 60;
  if (mins < 60) {
    return 'aktiv vor ${mins}m';
  }
  final int hours = mins ~/ 60;
  return 'aktiv vor ${hours}h';
}

String _endpointLabel(String state) => switch (state) {
      'published' => 'Bereit',
      'bootstrapping' => 'Wird eingerichtet',
      'degraded_retry' => 'Eingeschränkt',
      _ => 'Nicht verfügbar',
    };

String? _formatUptime(Object? connectedSince) {
  final String? duration = _formatElapsed(connectedSince);
  return duration == null ? null : 'Seit $duration';
}

String? _formatElapsed(Object? connectedSince) {
  if (connectedSince == null) {
    return null;
  }
  final int sec = connectedSince is int
      ? connectedSince
      : int.tryParse(connectedSince.toString()) ?? 0;
  if (sec <= 0) {
    return null;
  }
  final int nowSec = DateTime.now().millisecondsSinceEpoch ~/ 1000;
  final int diff = (nowSec - sec).clamp(0, 86400 * 30);
  if (diff < 60) {
    return '$diff s';
  }
  final int mins = diff ~/ 60;
  if (mins < 60) {
    return '$mins min';
  }
  final int hours = mins ~/ 60;
  return '$hours h ${mins % 60} min';
}

String _formatHms(int unixSeconds) {
  final DateTime dt =
      DateTime.fromMillisecondsSinceEpoch(unixSeconds * 1000).toLocal();
  final String hh = dt.hour.toString().padLeft(2, '0');
  final String mm = dt.minute.toString().padLeft(2, '0');
  final String ss = dt.second.toString().padLeft(2, '0');
  return '$hh:$mm:$ss';
}

String _cleanMonitorError(Object err) {
  String text = err.toString().trim();
  if (text.startsWith('AnyhowException(') && text.endsWith(')')) {
    text = text.substring('AnyhowException('.length, text.length - 1).trim();
  }
  return text;
}
