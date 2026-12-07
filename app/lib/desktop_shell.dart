import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// Thin macOS desktop integration bridge (Keychain auto-unlock, menu bar live status,
/// and background hide-on-close lifecycle) with zero third-party packages.
class DesktopShell {
  DesktopShell._();

  static const MethodChannel _channel = MethodChannel('org.subrosa.app/desktop');

  static bool _handlerRegistered = false;
  static VoidCallback? _onSyncNow;
  static VoidCallback? _onOpenConnectionView;
  static VoidCallback? _onLockProfile;
  static VoidCallback? _onEmergencyLock;
  static VoidCallback? _onSystemLocked;
  static Future<void> Function(bool)? _onNetworkPathChanged;
  static ValueChanged<bool>? _onWindowVisibilityChanged;

  static bool get isSupportedDesktop => !kIsWeb && Platform.isMacOS;

  /// Deterministic 64-bit (2x 32-bit FNV-1a) identifier for a profile directory so
  /// macOS Keychain lookups stay identical across app restarts.
  static String keychainAccountForDataDir(String dataDir) {
    final List<int> bytes = utf8.encode(dataDir);
    int h1 = 0x811c9dc5;
    int h2 = 0x9e3779b9;
    for (final int b in bytes) {
      h1 ^= b;
      h1 = (h1 * 0x01000193) & 0xffffffff;
      h2 ^= (b + 0x55) & 0xff;
      h2 = (h2 * 0x01000193) & 0xffffffff;
    }
    return 'profile-v1-${h1.toRadixString(16).padLeft(8, '0')}${h2.toRadixString(16).padLeft(8, '0')}';
  }

  /// Registers native menu bar action and window visibility callbacks.
  static void registerCallbacks({
    VoidCallback? onSyncNow,
    VoidCallback? onOpenConnectionView,
    VoidCallback? onLockProfile,
    VoidCallback? onEmergencyLock,
    VoidCallback? onSystemLocked,
    Future<void> Function(bool)? onNetworkPathChanged,
    ValueChanged<bool>? onWindowVisibilityChanged,
  }) {
    _onSyncNow = onSyncNow;
    _onOpenConnectionView = onOpenConnectionView;
    _onLockProfile = onLockProfile;
    _onEmergencyLock = onEmergencyLock;
    _onSystemLocked = onSystemLocked;
    _onNetworkPathChanged = onNetworkPathChanged;
    _onWindowVisibilityChanged = onWindowVisibilityChanged;

    if (_handlerRegistered || !isSupportedDesktop) {
      return;
    }
    _handlerRegistered = true;
    _channel.setMethodCallHandler((MethodCall call) async {
      switch (call.method) {
        case 'actionSyncNow':
          _onSyncNow?.call();
        case 'actionOpenConnectionView':
          _onOpenConnectionView?.call();
        case 'actionLockProfile':
          _onLockProfile?.call();
        case 'actionEmergencyLock':
          _onEmergencyLock?.call();
        case 'systemLocked':
          _onSystemLocked?.call();
        case 'networkPathChanged':
          await _onNetworkPathChanged?.call(call.arguments == true);
        case 'windowVisibilityChanged':
          final bool visible = call.arguments as bool? ?? true;
          _onWindowVisibilityChanged?.call(visible);
      }
      return null;
    });
  }

  /// Clears HomeScreen callbacks when returning to the lock screen.
  static void clearCallbacks() {
    _onSyncNow = null;
    _onOpenConnectionView = null;
    _onLockProfile = null;
    _onEmergencyLock = null;
    _onSystemLocked = null;
    _onNetworkPathChanged = null;
    _onWindowVisibilityChanged = null;
  }

  /// Stores the profile master password in the macOS Login Keychain.
  static Future<bool> saveKeychainPassword(
    String dataDir,
    String password,
  ) async {
    if (!isSupportedDesktop) {
      return false;
    }
    try {
      final bool? ok = await _channel.invokeMethod<bool>(
        'saveKeychainPassword',
        <String, Object>{
          'account': keychainAccountForDataDir(dataDir),
          'password': password,
        },
      );
      return ok ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  /// Reads the stored profile master password from the macOS Login Keychain, if present.
  static Future<String?> readKeychainPassword(String dataDir) async {
    if (!isSupportedDesktop) {
      return null;
    }
    try {
      return await _channel.invokeMethod<String>(
        'readKeychainPassword',
        <String, Object>{'account': keychainAccountForDataDir(dataDir)},
      );
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  /// Removes any saved master password for `dataDir` from the macOS Login Keychain.
  static Future<bool> deleteKeychainPassword(String dataDir) async {
    if (!isSupportedDesktop) {
      return false;
    }
    try {
      final bool? ok = await _channel.invokeMethod<bool>(
        'deleteKeychainPassword',
        <String, Object>{'account': keychainAccountForDataDir(dataDir)},
      );
      return ok ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  /// Queries whether the main window is currently visible & focused.
  static Future<bool> isWindowVisible() async {
    if (!isSupportedDesktop) {
      return true;
    }
    try {
      final bool? visible =
          await _channel.invokeMethod<bool>('isWindowVisible');
      return visible ?? true;
    } on MissingPluginException {
      return true;
    } on PlatformException {
      return true;
    }
  }

  /// Pushes live profile, overlay network, traffic & unread counts to the macOS menu bar icon.
  static Future<void> updateMenuBarState({
    required bool unlocked,
    required String networkState,
    required String reachabilityState,
    required int bootstrapPercent,
    required int framesSent,
    required int framesReceived,
    required int bytesSentKb,
    required int bytesRecvKb,
    required int pendingOutbound,
    required int unreadCount,
  }) async {
    if (!isSupportedDesktop) {
      return;
    }
    try {
      await _channel.invokeMethod<void>(
        'updateMenuBarState',
        <String, Object>{
          'unlocked': unlocked,
          'networkState': networkState,
          'reachabilityState': reachabilityState,
          'bootstrapPercent': bootstrapPercent,
          'framesSent': framesSent,
          'framesReceived': framesReceived,
          'bytesSentKb': bytesSentKb,
          'bytesRecvKb': bytesRecvKb,
          'pendingOutbound': pendingOutbound,
          'unreadCount': unreadCount,
        },
      );
    } on MissingPluginException {
      // Ignore in widget tests / non-macOS hosts.
    } on PlatformException {
      // Ignore transient window channel races.
    }
  }
}
