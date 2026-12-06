import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:path_provider/path_provider.dart';

import 'bridge/api.dart' as api;
import 'rust_loader.dart';
import 'screens/home_screen.dart';
import 'screens/unlock_screen.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await ensureNativeBackendInitialized();
  api.initBridgeRuntime();

  final String dataDir = await _resolveDataDir();
  final bool profileExists = api.isProfileInitialized(dataDir: dataDir);

  runApp(SubrosaApp(dataDir: dataDir, profileExists: profileExists));
}

Future<String> _resolveDataDir() async {
  final String? envOverride = overrideDataDirFromEnv();
  if (envOverride != null) {
    await Directory(envOverride).create(recursive: true);
    return envOverride;
  }
  final Directory supportDir = await getApplicationSupportDirectory();
  final String path = joinAppPath(supportDir.path, 'Subrosa');
  await Directory(path).create(recursive: true);
  return path;
}

/// Root Subrosa desktop/mobile application shell.
class SubrosaApp extends StatefulWidget {
  const SubrosaApp({
    super.key,
    required this.dataDir,
    required this.profileExists,
  });

  final String dataDir;
  final bool profileExists;

  @override
  State<SubrosaApp> createState() => _SubrosaAppState();
}

class _SubrosaAppState extends State<SubrosaApp> {
  api.ProfileStatusDto? _unlockedStatus;
  late bool _profileExists;
  bool _allowAutoUnlock = true;

  @override
  void initState() {
    super.initState();
    _profileExists = widget.profileExists;
  }

  @override
  Widget build(BuildContext context) {
    final ThemeData darkTheme = ThemeData(
      useMaterial3: true,
      brightness: Brightness.dark,
      colorScheme: ColorScheme.fromSeed(
        seedColor: const Color(0xFF10B981),
        brightness: Brightness.dark,
      ),
    );

    return MaterialApp(
      title: 'Subrosa',
      debugShowCheckedModeBanner: false,
      theme: darkTheme,
      home: _unlockedStatus == null
          ? UnlockScreen(
              dataDir: widget.dataDir,
              profileExists: _profileExists,
              allowAutoUnlock: _allowAutoUnlock,
              onUnlocked: (api.ProfileStatusDto status) {
                setState(() {
                  _profileExists = true;
                  _allowAutoUnlock = true;
                  _unlockedStatus = status;
                });
              },
            )
          : HomeScreen(
              dataDir: widget.dataDir,
              initialStatus: _unlockedStatus!,
              onLocked: () {
                setState(() {
                  _profileExists = api.isProfileInitialized(
                    dataDir: widget.dataDir,
                  );
                  _allowAutoUnlock = false;
                  _unlockedStatus = null;
                });
              },
            ),
    );
  }
}
