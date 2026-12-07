import 'dart:io';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';

import 'bridge/frb_generated.dart';

bool _initialized = false;

/// Loads the native `subrosa_core` library cleanly on macOS, iOS, Android, Windows, and Linux
/// without hardcoded machine paths.
Future<void> ensureNativeBackendInitialized() async {
  if (_initialized) {
    return;
  }
  final ExternalLibrary? externalLibrary = _openPlatformLibrary();
  await RustLib.init(externalLibrary: externalLibrary);
  _initialized = true;
}

ExternalLibrary? _openPlatformLibrary() {
  if (Platform.isMacOS) {
    final String exeDir = File(Platform.resolvedExecutable).parent.path;
    final List<String> candidates = <String>[
      // Release / bundled macOS .app path (portable to any second Mac)
      '$exeDir/../Frameworks/libsubrosa_core.dylib',
      // @rpath standard name
      'libsubrosa_core.dylib',
      // Local workspace development fallbacks
      '${Directory.current.path}/../target/release/libsubrosa_core.dylib',
      '${Directory.current.path}/../target/debug/libsubrosa_core.dylib',
    ];
    for (final String candidate in candidates) {
      if (candidate == 'libsubrosa_core.dylib' || File(candidate).existsSync()) {
        try {
          return ExternalLibrary.open(candidate);
        } catch (_) {
          // Try next candidate.
        }
      }
    }
    return null;
  }

  if (Platform.isIOS) {
    return ExternalLibrary.process(iKnowHowToUseIt: true);
  }
  if (Platform.isWindows) {
    return ExternalLibrary.open('subrosa_core.dll');
  }
  if (Platform.isLinux) {
    final String bundled =
        '${File(Platform.resolvedExecutable).parent.path}/lib/libsubrosa_core.so';
    return ExternalLibrary.open(
      File(bundled).existsSync() ? bundled : 'libsubrosa_core.so',
    );
  }
  if (Platform.isAndroid) {
    return ExternalLibrary.open('libsubrosa_core.so');
  }
  return null;
}

/// Resolves the default profile directory under Application Support, overridable via
/// `SUBROSA_DATA_DIR` for isolated multi-instance testing on a single host.
String? overrideDataDirFromEnv() {
  final String? envDir = Platform.environment['SUBROSA_DATA_DIR'];
  if (envDir != null && envDir.trim().isNotEmpty) {
    return envDir.trim();
  }
  return null;
}

String joinAppPath(String base, String child) {
  final String sep = Platform.pathSeparator;
  return base.endsWith(sep) ? '$base$child' : '$base$sep$child';
}
