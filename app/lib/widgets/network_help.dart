/// Explanatory help texts for the network settings dialog.
///
/// This is the only UI file that may name the underlying network technology.
/// The texts appear only as small helper lines inside the settings dialog,
/// never in titles, status labels, the window title, or the app name.
/// The naming check in CI and the widget tests skip exactly this file.
library;

const String modeHelp =
    'Direkt: Subrosa nutzt das Tor-Netz ohne Tarnung. '
    'Brücken verbergen, dass du Tor nutzt.';

const String fallbackHelp =
    'Wenn das Tor-Netz blockiert ist, wechselt Subrosa auf eingebaute '
    'Brücken (erst Snowflake, dann obfs4).';

const String webtunnelBridgeHelp =
    'Brücken-Zeilen gibt es unter bridges.torproject.org';

const String builtinBridgeHelp =
    'Leer lassen für die eingebauten Brücken. '
    'Eigene Zeilen gibt es unter bridges.torproject.org';

/// All texts above, so tests can tell allowed help texts from other UI text.
const Set<String> allowedNetworkHelpTexts = <String>{
  modeHelp,
  fallbackHelp,
  webtunnelBridgeHelp,
  builtinBridgeHelp,
};
