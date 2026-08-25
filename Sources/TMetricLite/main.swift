
import AppKit
import WebKit
import Foundation
import Security
import CryptoKit
import Network
import ApplicationServices

enum BuildMode {
    static let name = "Stock-like"
    static let slug = "Stock"
    static let bundleID = "local.tmetriclite.stock"
    static let sampleInterval: TimeInterval = 1.0
    static let stockAdaptive = true
}

struct TMetricUser {
    let id: Int
    let activeAccountId: Int
}

struct ActivitySnapshot: Equatable {
    let processName: String
    let processFileName: String
    let windowTitle: String
}

struct TimelineKey: Hashable {
    let bucket: Date
    let processName: String
    let processFileName: String
    let windowTitle: String
}

struct TimelineValue {
    var activitySeconds: Int
    var totalSeconds: Int
}

final class KeychainStore {
    private let service = "TMetricLiteNative"
    private let account = "default"

    func readRefreshToken() -> String? {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    func saveRefreshToken(_ token: String) {
        let data = Data(token.utf8)
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let attrs: [String: Any] = [kSecValueData as String: data]
        let status = SecItemUpdate(q as CFDictionary, attrs as CFDictionary)
        if status == errSecItemNotFound {
            var add = q
            add[kSecValueData as String] = data
            SecItemAdd(add as CFDictionary, nil)
        }
    }
}

final class OneShotFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var fired = false

    func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !fired else { return false }
        fired = true
        return true
    }
}

final class CallbackServer {
    private var listener: NWListener?
    private var continuation: CheckedContinuation<URL, Error>?

    enum ServerError: Error { case cannotBind, invalidRequest }

    func waitForCallback() async throws -> (URL, Int) {
        for p in [35413, 20456, 886] {
            if let tuple = try? await bind(port: p) { return tuple }
        }
        throw ServerError.cannotBind
    }

    private func bind(port: Int) async throws -> (URL, Int) {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) else {
            throw ServerError.cannotBind
        }
        let l = try NWListener(using: .tcp, on: nwPort)
        listener = l

        return try await withCheckedThrowingContinuation { (ready: CheckedContinuation<(URL, Int), Error>) in
            let readyFlag = OneShotFlag()

            l.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if readyFlag.claim() {
                        ready.resume(returning: (URL(string: "http://127.0.0.1:\(port)")!, port))
                    }
                case .failed(let error):
                    if readyFlag.claim() {
                        ready.resume(throwing: error)
                    }
                default:
                    break
                }
            }

            l.newConnectionHandler = { [weak self] connection in
                self?.handle(connection)
            }
            l.start(queue: DispatchQueue(label: "tmetric.oauth.callback"))
        }
    }

    func nextCallbackURL() async throws -> URL {
        try await withCheckedThrowingContinuation { c in
            continuation = c
        }
    }

    private func handle(_ connection: NWConnection) {
        connection.start(queue: DispatchQueue(label: "tmetric.oauth.connection"))
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, _, _ in
            guard let self, let data, let text = String(data: data, encoding: .utf8) else {
                self?.continuation?.resume(throwing: ServerError.invalidRequest)
                self?.continuation = nil
                return
            }
            let line = text.components(separatedBy: "\r\n").first ?? ""
            let parts = line.split(separator: " ")
            guard parts.count >= 2,
                  let url = URL(string: "http://127.0.0.1" + String(parts[1])) else {
                self.continuation?.resume(throwing: ServerError.invalidRequest)
                self.continuation = nil
                return
            }

            let body = "<html><body><h3>TMetric Lite authorized.</h3><p>You can close this tab.</p></body></html>"
            let response = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
            connection.send(content: Data(response.utf8), completion: .contentProcessed { _ in
                connection.cancel()
            })

            self.continuation?.resume(returning: url)
            self.continuation = nil
            self.listener?.cancel()
            self.listener = nil
        }
    }
}

actor AuthManager {
    static let shared = AuthManager()
    private let keychain = KeychainStore()
    private var accessToken: String?
    private var expiry = Date.distantPast
    private var refreshToken: String?

    private let issuer = URL(string: "https://id.tmetric.com/core")!
    private let clientId = "tmetric_desktop2"
    private let scope = "main_api openid profile email offline_access"

    struct Discovery: Decodable {
        let authorization_endpoint: String
        let token_endpoint: String
    }

    struct TokenResponse: Decodable {
        let access_token: String
        let expires_in: Int?
        let refresh_token: String?
    }

    func token(interactive: Bool) async throws -> String {
        if let accessToken, expiry.timeIntervalSinceNow > 60 { return accessToken }

        if refreshToken == nil { refreshToken = keychain.readRefreshToken() }
        if let refreshToken {
            do { return try await refresh(using: refreshToken) }
            catch {
                self.refreshToken = nil
            }
        }

        guard interactive else { throw NSError(domain: "TMetricLite", code: 401) }
        return try await login()
    }

    private func discovery() async throws -> Discovery {
        let url = issuer.appendingPathComponent(".well-known/openid-configuration")
        let (data, _) = try await URLSession.shared.data(from: url)
        return try JSONDecoder().decode(Discovery.self, from: data)
    }

    private func refresh(using token: String) async throws -> String {
        let d = try await discovery()
        guard let endpoint = URL(string: d.token_endpoint) else { throw URLError(.badURL) }
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = form([
            "client_id": clientId,
            "grant_type": "refresh_token",
            "refresh_token": token
        ])
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw NSError(domain: "TMetricLite", code: 401)
        }
        return try accept(data)
    }

    private func login() async throws -> String {
        let d = try await discovery()
        let callback = CallbackServer()
        let (redirectBase, _) = try await callback.waitForCallback()

        let verifier = randomURLSafe(64)
        let digest = SHA256.hash(data: Data(verifier.utf8))
        let challenge = Data(digest).base64URLEncodedString()

        let state = randomURLSafe(24)
        var comps = URLComponents(string: d.authorization_endpoint)!
        comps.queryItems = [
            URLQueryItem(name: "client_id", value: clientId),
            URLQueryItem(name: "redirect_uri", value: redirectBase.absoluteString),
            URLQueryItem(name: "scope", value: scope),
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "code_challenge", value: challenge),
            URLQueryItem(name: "code_challenge_method", value: "S256")
        ]
        guard let authURL = comps.url else { throw URLError(.badURL) }

        _ = await MainActor.run { NSWorkspace.shared.open(authURL) }
        let callbackURL = try await callback.nextCallbackURL()
        let items = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false)?.queryItems ?? []
        let returnedState = items.first(where: { $0.name == "state" })?.value
        guard returnedState == state,
              let code = items.first(where: { $0.name == "code" })?.value else {
            throw NSError(domain: "TMetricLite", code: 400)
        }

        guard let tokenURL = URL(string: d.token_endpoint) else { throw URLError(.badURL) }
        var request = URLRequest(url: tokenURL)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = form([
            "client_id": clientId,
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirectBase.absoluteString,
            "code_verifier": verifier
        ])
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw NSError(domain: "TMetricLite", code: 401)
        }
        return try accept(data)
    }

    private func accept(_ data: Data) throws -> String {
        let r = try JSONDecoder().decode(TokenResponse.self, from: data)
        accessToken = r.access_token
        expiry = Date().addingTimeInterval(TimeInterval(r.expires_in ?? 3600))
        if let refresh = r.refresh_token {
            refreshToken = refresh
            keychain.saveRefreshToken(refresh)
        }
        return r.access_token
    }

    private func form(_ values: [String: String]) -> Data {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
        let text = values.map { key, value in
            "\(key.addingPercentEncoding(withAllowedCharacters: allowed)!)=\(value.addingPercentEncoding(withAllowedCharacters: allowed)!)"
        }.joined(separator: "&")
        return Data(text.utf8)
    }

    private func randomURLSafe(_ count: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: count)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return Data(bytes).base64URLEncodedString()
    }
}

extension Data {
    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

actor TMetricAPI {
    static let shared = TMetricAPI()
    private let base = URL(string: "https://app.tmetric.com/api/")!

    func user(interactive: Bool = false) async throws -> TMetricUser {
        let data = try await request("v3/user", interactive: interactive)
        let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        guard let id = number(object?["id"]),
              let account = number(object?["activeAccountId"]) else {
            throw NSError(domain: "TMetricLite", code: 422)
        }
        return TMetricUser(id: id, activeAccountId: account)
    }

    func isTimerRunning(accountId: Int) async throws -> Bool {
        let data = try await request("v3/accounts/\(accountId)/timeentries/latest")
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              !object.isEmpty else { return false }
        return object["endTime"] == nil || object["endTime"] is NSNull
    }

    func postTimeline(accountId: Int, body: [[String: Any]]) async throws {
        let token = try await AuthManager.shared.token(interactive: false)
        let url = base.appendingPathComponent("timeline/\(accountId)")
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (_, response) = try await URLSession.shared.data(for: req)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw NSError(domain: "TMetricLite", code: (response as? HTTPURLResponse)?.statusCode ?? 500)
        }
    }

    private func request(_ path: String, interactive: Bool = false) async throws -> Data {
        let token = try await AuthManager.shared.token(interactive: interactive)
        var req = URLRequest(url: base.appendingPathComponent(path))
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        let (data, response) = try await URLSession.shared.data(for: req)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw NSError(domain: "TMetricLite", code: (response as? HTTPURLResponse)?.statusCode ?? 500)
        }
        return data
    }

    private func number(_ x: Any?) -> Int? {
        if let n = x as? NSNumber { return n.intValue }
        if let s = x as? String { return Int(s) }
        return nil
    }
}

final class ActivityCapture {
    private var lastSnapshot = ActivitySnapshot(processName: "", processFileName: "", windowTitle: "")

    func capture() -> ActivitySnapshot {
        guard let app = NSWorkspace.shared.frontmostApplication else { return lastSnapshot }
        let process = app.localizedName ?? app.bundleIdentifier ?? "Unknown"
        let file = app.executableURL?.lastPathComponent ?? ""
        let title = focusedWindowTitle(pid: app.processIdentifier) ?? ""
        let site = browserHost(bundleID: app.bundleIdentifier)
        let processName = site ?? process
        let snapshot = ActivitySnapshot(processName: processName, processFileName: file, windowTitle: title)
        lastSnapshot = snapshot
        return snapshot
    }

    func idleSeconds() -> Double {
        let types: [CGEventType] = [.keyDown, .mouseMoved, .leftMouseDown, .rightMouseDown, .scrollWheel, .flagsChanged]
        return types.map {
            CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: $0)
        }.min() ?? 0
    }

    private func focusedWindowTitle(pid: pid_t) -> String? {
        let appElement = AXUIElementCreateApplication(pid)
        var window: CFTypeRef?
        guard AXUIElementCopyAttributeValue(appElement, kAXFocusedWindowAttribute as CFString, &window) == .success,
              let win = window else { return nil }
        var title: CFTypeRef?
        guard AXUIElementCopyAttributeValue(win as! AXUIElement, kAXTitleAttribute as CFString, &title) == .success else {
            return nil
        }
        return title as? String
    }

    private func browserHost(bundleID: String?) -> String? {
        guard let bundleID else { return nil }
        let safari = ["com.apple.Safari", "com.apple.SafariTechnologyPreview"]
        let chromium = [
            "com.google.Chrome", "com.google.Chrome.beta", "com.google.Chrome.dev", "com.google.Chrome.canary",
            "com.brave.Browser", "com.brave.Browser.beta", "com.brave.Browser.nightly",
            "com.microsoft.edgemac", "com.microsoft.edgemac.Beta", "com.microsoft.edgemac.Dev", "com.microsoft.edgemac.Canary",
            "com.operasoftware.Opera", "com.vivaldi.Vivaldi"
        ]

        let source: String
        if safari.contains(bundleID) {
            source = #"tell application id "\#(bundleID)" to get URL of current tab of front window"#
        } else if chromium.contains(bundleID) {
            source = #"tell application id "\#(bundleID)" to get URL of active tab of front window"#
        } else {
            return nil
        }

        var error: NSDictionary?
        guard let result = NSAppleScript(source: source)?.executeAndReturnError(&error).stringValue,
              let url = URL(string: result),
              let host = url.host else { return nil }
        return host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
    }
}

actor TimelineBuffer {
    static let shared = TimelineBuffer()
    private var items: [TimelineKey: TimelineValue] = [:]
    private var currentAccount: Int?

    func add(snapshot: ActivitySnapshot, activitySeconds: Int, totalSeconds: Int, accountId: Int) async {
        currentAccount = accountId
        let bucket = tenMinuteBucket(Date())
        let key = TimelineKey(
            bucket: bucket,
            processName: String(snapshot.processName.prefix(255)),
            processFileName: String(snapshot.processFileName.prefix(255)),
            windowTitle: String(snapshot.windowTitle.prefix(1000))
        )
        var value = items[key] ?? TimelineValue(activitySeconds: 0, totalSeconds: 0)
        value.activitySeconds += activitySeconds
        value.totalSeconds += totalSeconds
        items[key] = value

        let oldBuckets = Set(items.keys.map(\.bucket)).filter { $0 < bucket }
        for old in oldBuckets {
            try? await flush(bucket: old, accountId: accountId)
        }
    }

    func flushAll() async {
        guard let account = currentAccount else { return }
        for bucket in Set(items.keys.map(\.bucket)).sorted() {
            try? await flush(bucket: bucket, accountId: account)
        }
    }

    private func flush(bucket: Date, accountId: Int) async throws {
        let matching = items.filter { $0.key.bucket == bucket }
        guard !matching.isEmpty else { return }

        let details: [[String: Any]] = matching.map { key, value in
            [
                "timelineProcess": [
                    "processName": key.processName,
                    "processFileName": key.processFileName
                ],
                "timelineWindow": ["windowText": key.windowTitle],
                "activitySeconds": value.activitySeconds,
                "totalSeconds": value.totalSeconds
            ]
        }

        let packet: [String: Any] = [
            "startTime": localISOString(bucket),
            "details": details
        ]

        try await TMetricAPI.shared.postTimeline(accountId: accountId, body: [packet])
        for key in matching.keys { items.removeValue(forKey: key) }
    }

    private func tenMinuteBucket(_ date: Date) -> Date {
        let cal = Calendar.current
        let comps = cal.dateComponents([.year, .month, .day, .hour, .minute], from: date)
        let minute = (comps.minute ?? 0) / 10 * 10
        return cal.date(from: DateComponents(
            year: comps.year, month: comps.month, day: comps.day,
            hour: comps.hour, minute: minute, second: 0
        )) ?? date
    }

    private func localISOString(_ date: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd'T'HH:mm:ss"
        return f.string(from: date)
    }
}

@MainActor
final class TrackerController: NSObject {
    var statusChanged: ((String) -> Void)?
    private let capture = ActivityCapture()
    private var snapshot = ActivitySnapshot(processName: "", processFileName: "", windowTitle: "")
    private var sampleTimer: Timer?
    private var timerStateTimer: Timer?
    private var adaptiveTask: Task<Void, Never>?
    private var user: TMetricUser?
    private var timerRunning = false

    func requestAccessibility() {
        let key = kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String
        _ = AXIsProcessTrustedWithOptions([key: true] as CFDictionary)
    }

    func start(interactive: Bool) {
        requestAccessibility()
        Task {
            do {
                let token = try await AuthManager.shared.token(interactive: interactive)
                _ = token
                let u = try await TMetricAPI.shared.user()
                await MainActor.run {
                    self.user = u
                    self.statusChanged?("Tracker ready · \(BuildMode.name)")
                    self.startLoops()
                }
                await self.refreshTimerState()
            } catch {
                await MainActor.run {
                    self.statusChanged?("Tracker login required · \(BuildMode.name)")
                }
            }
        }
    }

    private func startLoops() {
        sampleTimer?.invalidate()
        timerStateTimer?.invalidate()
        adaptiveTask?.cancel()

        if BuildMode.stockAdaptive {
            adaptiveTask = Task { [weak self] in
                var delay: TimeInterval = 0.5
                var previous: ActivitySnapshot?
                while !Task.isCancelled {
                    guard let self else { return }
                    let s = self.capture.capture()
                    await MainActor.run { self.snapshot = s }
                    delay = (s == previous) ? min(3.5, delay + 0.5) : 0.5
                    previous = s
                    try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
                }
            }
        } else {
            snapshot = capture.capture()
        }

        sampleTimer = Timer.scheduledTimer(withTimeInterval: BuildMode.sampleInterval, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.sample()
            }
        }

        timerStateTimer = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                await self.refreshTimerState()
            }
        }
    }

    private func sample() {
        guard timerRunning, let user else { return }

        if !BuildMode.stockAdaptive {
            snapshot = capture.capture()
        }

        let total = max(1, Int(BuildMode.sampleInterval.rounded()))
        let idle = capture.idleSeconds()
        let active = max(0, min(total, total - Int(idle.rounded(.down))))

        let s = snapshot
        Task {
            await TimelineBuffer.shared.add(
                snapshot: s,
                activitySeconds: active,
                totalSeconds: total,
                accountId: user.activeAccountId
            )
        }
    }

    private func refreshTimerState() async {
        guard let user else { return }
        do {
            let running = try await TMetricAPI.shared.isTimerRunning(accountId: user.activeAccountId)
            await MainActor.run {
                self.timerRunning = running
                self.statusChanged?("\(running ? "● Tracking" : "○ Timer stopped") · \(BuildMode.name)")
            }
        } catch {
            await MainActor.run {
                self.statusChanged?("API retry · \(BuildMode.name)")
            }
        }
    }

    func flush() {
        Task { await TimelineBuffer.shared.flushAll() }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKUIDelegate {
    private var window: NSWindow!
    private var webView: WKWebView!
    private var statusLabel: NSTextField!
    private var loginButton: NSButton!
    private let tracker = TrackerController()

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)

        let content = NSView()
        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1050, height: 760),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "TMetric Lite — \(BuildMode.name)"
        window.center()
        window.contentView = content

        let bar = NSView()
        bar.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(bar)

        statusLabel = NSTextField(labelWithString: "Starting tracker · \(BuildMode.name)")
        statusLabel.translatesAutoresizingMaskIntoConstraints = false
        bar.addSubview(statusLabel)

        loginButton = NSButton(title: "Login tracker", target: self, action: #selector(loginTracker))
        loginButton.translatesAutoresizingMaskIntoConstraints = false
        bar.addSubview(loginButton)

        let config = WKWebViewConfiguration()
        config.websiteDataStore = .default()
        webView = WKWebView(frame: .zero, configuration: config)
        webView.translatesAutoresizingMaskIntoConstraints = false
        webView.navigationDelegate = self
        webView.uiDelegate = self
        content.addSubview(webView)

        NSLayoutConstraint.activate([
            bar.topAnchor.constraint(equalTo: content.topAnchor),
            bar.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            bar.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            bar.heightAnchor.constraint(equalToConstant: 38),

            statusLabel.leadingAnchor.constraint(equalTo: bar.leadingAnchor, constant: 12),
            statusLabel.centerYAnchor.constraint(equalTo: bar.centerYAnchor),

            loginButton.trailingAnchor.constraint(equalTo: bar.trailingAnchor, constant: -10),
            loginButton.centerYAnchor.constraint(equalTo: bar.centerYAnchor),

            webView.topAnchor.constraint(equalTo: bar.bottomAnchor),
            webView.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            webView.bottomAnchor.constraint(equalTo: content.bottomAnchor)
        ])

        tracker.statusChanged = { [weak self] text in self?.statusLabel.stringValue = text }
        tracker.start(interactive: false)

        webView.load(URLRequest(url: URL(string: "https://app.tmetric.com/")!))
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func loginTracker() {
        tracker.start(interactive: true)
    }

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        guard let url = navigationAction.request.url else {
            decisionHandler(.allow)
            return
        }

        let scheme = url.scheme?.lowercased() ?? ""

        // TMetric/OIDC popup flows commonly start from about:blank.
        // Never send this pseudo-URL to LaunchServices/Finder.
        if scheme == "about" {
            decisionHandler(.allow)
            return
        }

        if scheme == "http" || scheme == "https" {
            decisionHandler(.allow)
            return
        }

        // Only real external/custom URL schemes go to macOS.
        if !scheme.isEmpty {
            NSWorkspace.shared.open(url)
            decisionHandler(.cancel)
            return
        }

        decisionHandler(.allow)
    }

    // Keep target=_blank/window.open login flows inside the same WKWebView.
    // Returning nil without loading the request would otherwise discard them.
    func webView(
        _ webView: WKWebView,
        createWebViewWith configuration: WKWebViewConfiguration,
        for navigationAction: WKNavigationAction,
        windowFeatures: WKWindowFeatures
    ) -> WKWebView? {
        guard navigationAction.targetFrame == nil,
              let url = navigationAction.request.url else {
            return nil
        }

        let scheme = url.scheme?.lowercased() ?? ""
        if scheme == "about" {
            return nil
        }

        if scheme == "http" || scheme == "https" {
            self.webView.load(navigationAction.request)
            return nil
        }

        if !scheme.isEmpty {
            NSWorkspace.shared.open(url)
        }
        return nil
    }

    func applicationWillTerminate(_ notification: Notification) {
        tracker.flush()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@main
struct TMetricLiteMain {
    @MainActor
    static func main() {
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.run()
    }
}
