import Carbon.HIToolbox
import Cocoa
import FlutterMacOS
import Network
import Security

@main
class AppDelegate: FlutterAppDelegate, NSWindowDelegate {
  private static let keychainService = "org.subrosa.app"

  private weak var mainWindow: NSWindow?
  private var desktopChannel: FlutterMethodChannel?
  private var statusItem: NSStatusItem?

  private var statusMenuItem: NSMenuItem?
  private var receptionMenuItem: NSMenuItem?
  private var trafficMenuItem: NSMenuItem?
  private var unreadMenuItem: NSMenuItem?
  private var syncMenuItem: NSMenuItem?
  private var lockMenuItem: NSMenuItem?
  private var emergencyHotKey: EventHotKeyRef?
  private var emergencyHotKeyHandler: EventHandlerRef?

  private var allowFullQuit = false
  private var animTimer: Timer?
  private let networkPaths = NWPathMonitor()
  private var lastNetworkPath: NWPath?
  private var networkRefreshTimer: Timer?
  private var animPhase = false
  private var trafficPulseUntil = Date.distantPast

  private var stateUnlocked = false
  private var stateNetwork = "offline"
  private var stateReachability = "offline"
  private var stateBootstrapPercent = 0
  private var stateFramesSent = 0
  private var stateFramesReceived = 0
  private var stateBytesSentKb = 0
  private var stateBytesRecvKb = 0
  private var statePendingOutbound = 0
  private var stateUnreadCount = 0

  override func applicationDidFinishLaunching(_ notification: Notification) {
    super.applicationDidFinishLaunching(notification)
    setupStatusBar()
    NSWorkspace.shared.notificationCenter.addObserver(
      self,
      selector: #selector(handleWorkspaceWillPowerOff(_:)),
      name: NSWorkspace.willPowerOffNotification,
      object: nil
    )
    NSWorkspace.shared.notificationCenter.addObserver(
      self,
      selector: #selector(handleWorkspaceDidWake(_:)),
      name: NSWorkspace.didWakeNotification,
      object: nil
    )
    networkPaths.pathUpdateHandler = { [weak self] path in
      DispatchQueue.main.async { [weak self] in
        guard let self = self else { return }
        let previous = self.lastNetworkPath
        self.lastNetworkPath = path
        guard let previous = previous, previous != path else { return }
        if path.status == .satisfied {
          self.scheduleNetworkRefresh()
        } else {
          self.networkRefreshTimer?.invalidate()
          self.desktopChannel?.invokeMethod("networkPathChanged", arguments: false)
        }
      }
    }
    networkPaths.start(queue: DispatchQueue(label: "org.subrosa.app.network-path"))
    registerEmergencyHotKey()
    observeSystemLock()
    refreshMenuBarPresentation()
  }

  // MARK: Emergency lock

  /// Registers the global shortcut Control-Option-Command-L. It works while another
  /// app is in front and needs no accessibility permission.
  private func registerEmergencyHotKey() {
    var eventType = EventTypeSpec(
      eventClass: OSType(kEventClassKeyboard),
      eventKind: UInt32(kEventHotKeyPressed)
    )
    let selfPointer = Unmanaged.passUnretained(self).toOpaque()
    InstallEventHandler(
      GetApplicationEventTarget(),
      { _, _, userData in
        guard let userData = userData else { return noErr }
        let delegate = Unmanaged<AppDelegate>.fromOpaque(userData).takeUnretainedValue()
        DispatchQueue.main.async { delegate.triggerEmergencyLock() }
        return noErr
      },
      1,
      &eventType,
      selfPointer,
      &emergencyHotKeyHandler
    )
    let hotKeyId = EventHotKeyID(signature: OSType(0x5342_524C), id: 1)
    RegisterEventHotKey(
      UInt32(kVK_ANSI_L),
      UInt32(controlKey | optionKey | cmdKey),
      hotKeyId,
      GetApplicationEventTarget(),
      0,
      &emergencyHotKey
    )
  }

  /// Hides the window and forgets the saved password at once, natively, so this
  /// still works if the Flutter side is busy. Flutter then locks the profile.
  @objc private func triggerEmergencyLock() {
    hideMainWindow()
    deleteAllKeychainPasswords()
    desktopChannel?.invokeMethod("actionEmergencyLock", arguments: nil)
  }

  private func observeSystemLock() {
    DistributedNotificationCenter.default().addObserver(
      self,
      selector: #selector(handleSystemLock(_:)),
      name: NSNotification.Name("com.apple.screenIsLocked"),
      object: nil
    )
    let workspace = NSWorkspace.shared.notificationCenter
    for name in [NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification] {
      workspace.addObserver(self, selector: #selector(handleSystemLock(_:)), name: name, object: nil)
    }
  }

  @objc private func handleSystemLock(_ notification: Notification) {
    desktopChannel?.invokeMethod("systemLocked", arguments: nil)
  }

  @objc private func handleWorkspaceDidWake(_ notification: Notification) {
    DispatchQueue.main.async { [weak self] in self?.scheduleNetworkRefresh() }
  }

  private func scheduleNetworkRefresh() {
    networkRefreshTimer?.invalidate()
    networkRefreshTimer = Timer.scheduledTimer(withTimeInterval: 3, repeats: false) {
      [weak self] _ in
      guard let self = self, self.lastNetworkPath?.status != .unsatisfied else { return }
      self.desktopChannel?.invokeMethod("networkPathChanged", arguments: true)
    }
  }

  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return false
  }

  override func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    if allowFullQuit {
      animTimer?.invalidate()
      animTimer = nil
      return .terminateNow
    }
    hideMainWindow()
    return .terminateCancel
  }

  override func applicationShouldHandleReopen(
    _ sender: NSApplication,
    hasVisibleWindows flag: Bool
  ) -> Bool {
    showMainWindow()
    return true
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }

  func windowShouldClose(_ sender: NSWindow) -> Bool {
    hideMainWindow()
    return false
  }

  func windowDidBecomeKey(_ notification: Notification) {
    notifyWindowVisibility(visible: true)
  }

  func attach(window: NSWindow, controller: FlutterViewController) {
    mainWindow = window
    window.delegate = self
    if statusItem == nil {
      setupStatusBar()
    }

    let channel = FlutterMethodChannel(
      name: "org.subrosa.app/desktop",
      binaryMessenger: controller.engine.binaryMessenger
    )
    channel.setMethodCallHandler { [weak self] call, result in
      self?.handleMethodCall(call, result: result)
    }
    desktopChannel = channel
    refreshMenuBarPresentation()
  }

  @objc private func handleWorkspaceWillPowerOff(_ notification: Notification) {
    allowFullQuit = true
  }

  private func setupStatusBar() {
    guard statusItem == nil else {
      return
    }
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    statusItem = item

    let menu = NSMenu()

    let openItem = NSMenuItem(
      title: "Subrosa öffnen",
      action: #selector(onOpenWindowClicked),
      keyEquivalent: "o"
    )
    openItem.target = self
    menu.addItem(openItem)

    menu.addItem(NSMenuItem.separator())

    let stItem = NSMenuItem(title: "Status: Gesperrt", action: nil, keyEquivalent: "")
    stItem.isEnabled = false
    statusMenuItem = stItem
    menu.addItem(stItem)

    let rxItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    rxItem.isEnabled = false
    rxItem.isHidden = true
    receptionMenuItem = rxItem
    menu.addItem(rxItem)

    let trItem = NSMenuItem(
      title: "Datenverkehr: ↑ 0 KB · ↓ 0 KB · 0 wartend",
      action: nil,
      keyEquivalent: ""
    )
    trItem.isEnabled = false
    trafficMenuItem = trItem
    menu.addItem(trItem)

    let unItem = NSMenuItem(
      title: "",
      action: #selector(onOpenWindowClicked),
      keyEquivalent: ""
    )
    unItem.target = self
    unItem.isHidden = true
    unreadMenuItem = unItem
    menu.addItem(unItem)

    menu.addItem(NSMenuItem.separator())

    let sItem = NSMenuItem(
      title: "Jetzt synchronisieren",
      action: #selector(onSyncClicked),
      keyEquivalent: "r"
    )
    sItem.target = self
    sItem.isEnabled = false
    syncMenuItem = sItem
    menu.addItem(sItem)

    let connItem = NSMenuItem(
      title: "Verbindungs-Ansicht öffnen",
      action: #selector(onOpenConnectionViewClicked),
      keyEquivalent: ""
    )
    connItem.target = self
    menu.addItem(connItem)

    let lItem = NSMenuItem(
      title: "Profil sperren",
      action: #selector(onLockClicked),
      keyEquivalent: ""
    )
    lItem.target = self
    lItem.isEnabled = false
    lockMenuItem = lItem
    menu.addItem(lItem)

    let emergencyItem = NSMenuItem(
      title: "Notfall-Sperre",
      action: #selector(triggerEmergencyLock),
      keyEquivalent: "l"
    )
    emergencyItem.keyEquivalentModifierMask = [.control, .option, .command]
    emergencyItem.target = self
    menu.addItem(emergencyItem)

    menu.addItem(NSMenuItem.separator())

    let quitItem = NSMenuItem(
      title: "Subrosa vollständig beenden",
      action: #selector(onFullQuitClicked),
      keyEquivalent: ""
    )
    quitItem.target = self
    menu.addItem(quitItem)

    item.menu = menu
  }

  private func showMainWindow() {
    mainWindow?.makeKeyAndOrderFront(nil)
    NSApp.activate(ignoringOtherApps: true)
    notifyWindowVisibility(visible: true)
  }

  private func hideMainWindow() {
    mainWindow?.orderOut(nil)
    notifyWindowVisibility(visible: false)
  }

  private func notifyWindowVisibility(visible: Bool) {
    desktopChannel?.invokeMethod("windowVisibilityChanged", arguments: visible)
  }

  @objc private func onOpenWindowClicked() {
    showMainWindow()
  }

  @objc private func onSyncClicked() {
    desktopChannel?.invokeMethod("actionSyncNow", arguments: nil)
  }

  @objc private func onOpenConnectionViewClicked() {
    showMainWindow()
    desktopChannel?.invokeMethod("actionOpenConnectionView", arguments: nil)
  }

  @objc private func onLockClicked() {
    desktopChannel?.invokeMethod("actionLockProfile", arguments: nil)
  }

  @objc private func onFullQuitClicked() {
    allowFullQuit = true
    NSApp.terminate(nil)
  }

  private func handleMethodCall(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "saveKeychainPassword":
      guard
        let args = call.arguments as? [String: Any],
        let account = args["account"] as? String,
        let password = args["password"] as? String
      else {
        result(FlutterError(code: "invalid_args", message: "missing args", details: nil))
        return
      }
      result(saveKeychainPassword(account: account, password: password))

    case "readKeychainPassword":
      guard
        let args = call.arguments as? [String: Any],
        let account = args["account"] as? String
      else {
        result(nil)
        return
      }
      result(readKeychainPassword(account: account))

    case "deleteKeychainPassword":
      guard
        let args = call.arguments as? [String: Any],
        let account = args["account"] as? String
      else {
        result(false)
        return
      }
      result(deleteKeychainPassword(account: account))

    case "isWindowVisible":
      let visible = (mainWindow?.isVisible ?? false) && NSApp.isActive
      result(visible)

    case "updateMenuBarState":
      if let args = call.arguments as? [String: Any] {
        applyStateUpdate(args)
      }
      result(nil)

    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func applyStateUpdate(_ args: [String: Any]) {
    let unlocked = args["unlocked"] as? Bool ?? false
    let net = args["networkState"] as? String ?? "offline"
    let reach = args["reachabilityState"] as? String ?? "offline"
    let pct = args["bootstrapPercent"] as? Int ?? 0
    let fSent = args["framesSent"] as? Int ?? 0
    let fRecv = args["framesReceived"] as? Int ?? 0
    let kbSent = args["bytesSentKb"] as? Int ?? 0
    let kbRecv = args["bytesRecvKb"] as? Int ?? 0
    let pending = args["pendingOutbound"] as? Int ?? 0
    let unread = args["unreadCount"] as? Int ?? 0

    if unlocked && (fSent > stateFramesSent || fRecv > stateFramesReceived) {
      trafficPulseUntil = Date().addingTimeInterval(2.6)
    }

    let isVisible = (mainWindow?.isVisible ?? false) && NSApp.isActive
    if unlocked && unread > stateUnreadCount && !isVisible {
      NSSound(named: NSSound.Name("Pop"))?.play()
    }

    stateUnlocked = unlocked
    stateNetwork = net
    stateReachability = reach
    stateBootstrapPercent = pct
    stateFramesSent = fSent
    stateFramesReceived = fRecv
    stateBytesSentKb = kbSent
    stateBytesRecvKb = kbRecv
    statePendingOutbound = pending
    stateUnreadCount = unlocked ? max(0, unread) : 0

    refreshMenuBarPresentation()
    updateAnimationTimer()
  }

  private func updateAnimationTimer() {
    let isPulsingTraffic = stateNetwork == "online" && Date() < trafficPulseUntil
    let isWorking =
      stateUnlocked
      && (stateNetwork == "connecting" || isPulsingTraffic)

    if isWorking {
      if animTimer == nil {
        animTimer = Timer.scheduledTimer(
          withTimeInterval: 0.65,
          repeats: true
        ) { [weak self] _ in
          guard let self = self else {
            return
          }
          self.animPhase.toggle()
          self.refreshMenuBarPresentation()
          self.updateAnimationTimer()
        }
      }
    } else {
      animTimer?.invalidate()
      animTimer = nil
      animPhase = false
    }
  }

  private func refreshMenuBarPresentation() {
    let statusLabel: String
    if !stateUnlocked {
      statusLabel = "Gesperrt"
    } else if stateNetwork == "online" {
      statusLabel = "Online"
    } else if stateNetwork == "connecting" {
      statusLabel = "Verbinde… (\(stateBootstrapPercent) %)"
    } else if stateNetwork == "error" {
      statusLabel = "Verbindungsfehler"
    } else {
      statusLabel = "Offline"
    }

    statusMenuItem?.title = "Status: \(statusLabel)"
    receptionMenuItem?.isHidden = !stateUnlocked || stateNetwork != "online"
    switch stateReachability {
    case "published":
      receptionMenuItem?.title = "Chat-Empfang: Bereit"
    case "bootstrapping":
      receptionMenuItem?.title = "Chat-Empfang: Wird eingerichtet"
    case "degraded_retry":
      receptionMenuItem?.title = "Chat-Empfang: Eingeschränkt"
    default:
      receptionMenuItem?.title = "Chat-Empfang: Nicht verfügbar"
    }
    trafficMenuItem?.title =
      "Datenverkehr: ↑ \(stateBytesSentKb) KB · ↓ \(stateBytesRecvKb) KB · \(statePendingOutbound) wartend"
    syncMenuItem?.isEnabled = stateUnlocked && stateNetwork == "online"
    lockMenuItem?.isEnabled = stateUnlocked

    if stateUnreadCount > 0 {
      let suffix = stateUnreadCount == 1 ? "neue Nachricht" : "neue Nachrichten"
      unreadMenuItem?.title = "Ungelesen: \(stateUnreadCount) \(suffix)"
      unreadMenuItem?.isHidden = false
      NSApp.dockTile.badgeLabel = "\(stateUnreadCount)"
    } else {
      unreadMenuItem?.isHidden = true
      NSApp.dockTile.badgeLabel = nil
    }

    guard let button = statusItem?.button else {
      return
    }

    let isPulsingTraffic = stateNetwork == "online" && Date() < trafficPulseUntil
    let symbolName: String
    if !stateUnlocked {
      symbolName = "lock.shield"
    } else if stateUnreadCount > 0 {
      symbolName = "envelope.badge.fill"
    } else if isPulsingTraffic {
      symbolName =
        animPhase ? "arrow.up.arrow.down.circle.fill" : "checkmark.shield.fill"
    } else if stateNetwork == "connecting" {
      symbolName =
        animPhase ? "antenna.radiowaves.left.and.right" : "circle.dotted"
    } else if stateNetwork == "online" {
      symbolName = "checkmark.shield.fill"
    } else if stateNetwork == "error" {
      symbolName = "exclamationmark.shield.fill"
    } else {
      symbolName = "shield"
    }

    let image =
      NSImage(systemSymbolName: symbolName, accessibilityDescription: "Subrosa")
      ?? NSImage(systemSymbolName: "shield", accessibilityDescription: "Subrosa")
    image?.isTemplate = true
    button.image = image
    button.imagePosition = stateUnreadCount > 0 ? .imageLeading : .imageOnly
    button.title = stateUnreadCount > 0 ? " \(stateUnreadCount)" : ""
    button.toolTip = "Subrosa — \(statusLabel)"
  }

  private func saveKeychainPassword(account: String, password: String) -> Bool {
    guard let data = password.data(using: .utf8) else {
      return false
    }
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.keychainService,
      kSecAttrAccount as String: account,
    ]
    SecItemDelete(query as CFDictionary)

    var addQuery = query
    addQuery[kSecValueData as String] = data
    addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    let status = SecItemAdd(addQuery as CFDictionary, nil)
    return status == errSecSuccess
  }

  private func readKeychainPassword(account: String) -> String? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.keychainService,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard
      status == errSecSuccess,
      let data = item as? Data,
      let str = String(data: data, encoding: .utf8)
    else {
      return nil
    }
    return str
  }

  private func deleteAllKeychainPasswords() {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.keychainService,
    ]
    SecItemDelete(query as CFDictionary)
  }

  private func deleteKeychainPassword(account: String) -> Bool {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.keychainService,
      kSecAttrAccount as String: account,
    ]
    let status = SecItemDelete(query as CFDictionary)
    return status == errSecSuccess || status == errSecItemNotFound
  }
}
