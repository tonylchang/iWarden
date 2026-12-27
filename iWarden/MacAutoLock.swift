#if os(macOS)
import AppKit
import WardenSecurity

/// Feeds macOS lifecycle into the auto-lock policy. The iOS `scenePhase`
/// hooks don't fire for screen lock, system sleep, fast user switching, or
/// user idleness on macOS — without this the vault would stay unlocked
/// indefinitely once opened.
///
/// Away events are reference-counted because they overlap (closing the lid
/// locks the screen, sleeps the displays, *and* sleeps the system): the
/// timeout clock starts when the first reason begins and the elapsed check
/// runs when the last one ends. That way waking a Mac that is still sitting
/// at the login window doesn't end the away period early — only the actual
/// screen unlock does.
@MainActor
final class MacAutoLock: NSObject {
    static let shared = MacAutoLock()

    private enum AwayReason {
        case screenLocked, systemAsleep, displaysAsleep, sessionInactive
    }

    private weak var model: AppModel?
    private var awayReasons: Set<AwayReason> = []
    private var idleTimer: Timer?
    private var started = false

    /// Matches every input event type, for the system idle-time query.
    private static let anyInputEvent = CGEventType(rawValue: ~0)

    func start(model: AppModel) {
        self.model = model // may replace one that couldn't open its store
        guard !started else { return }
        started = true

        // Screen lock/unlock has no formal API constant; these
        // notification names are long-stable and are the only signal
        // available to a sandboxed app.
        let distributed = DistributedNotificationCenter.default()
        distributed.addObserver(self, selector: #selector(screenLocked), name: .init("com.apple.screenIsLocked"), object: nil)
        distributed.addObserver(self, selector: #selector(screenUnlocked), name: .init("com.apple.screenIsUnlocked"), object: nil)

        let workspace = NSWorkspace.shared.notificationCenter
        workspace.addObserver(self, selector: #selector(systemWillSleep), name: NSWorkspace.willSleepNotification, object: nil)
        workspace.addObserver(self, selector: #selector(systemDidWake), name: NSWorkspace.didWakeNotification, object: nil)
        workspace.addObserver(self, selector: #selector(screensDidSleep), name: NSWorkspace.screensDidSleepNotification, object: nil)
        workspace.addObserver(self, selector: #selector(screensDidWake), name: NSWorkspace.screensDidWakeNotification, object: nil)
        workspace.addObserver(self, selector: #selector(sessionResigned), name: NSWorkspace.sessionDidResignActiveNotification, object: nil)
        workspace.addObserver(self, selector: #selector(sessionActivated), name: NSWorkspace.sessionDidBecomeActiveNotification, object: nil)

        // App activation (unhide / bring to front) is the dependable macOS
        // foreground signal — `scenePhase` doesn't reliably reach `.active`
        // here. It drives both the AutoFill-publish retry and the push
        // reconnect + catch-up sync (see AppModel.appBecameActive).
        NotificationCenter.default.addObserver(
            self, selector: #selector(appActivated),
            name: NSApplication.didBecomeActiveNotification, object: nil
        )

        // The away events can't observe someone simply walking off, so a
        // tick samples the system-wide idle time against the timeout. The
        // interval bounds how far past the configured timeout a lock can
        // slip: at 5s (with the shortest timeout being one minute) the vault
        // locks within a few seconds of the deadline rather than up to the
        // next coarse tick. The query itself is cheap, and the tolerance
        // still lets the OS coalesce wakeups when the machine is busy.
        let timer = Timer(timeInterval: 5, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.idleTick() }
        }
        timer.tolerance = 1
        RunLoop.main.add(timer, forMode: .common)
        idleTimer = timer
    }

    // MARK: Away bookkeeping

    private func begin(_ reason: AwayReason) {
        let wasAway = !awayReasons.isEmpty
        awayReasons.insert(reason)
        if !wasAway { model?.sceneDidEnterBackground() }
    }

    private func end(_ reason: AwayReason) {
        guard awayReasons.remove(reason) != nil else { return }
        if awayReasons.isEmpty { model?.sceneDidBecomeActive() }
    }

    @objc private func screenLocked() { begin(.screenLocked) }
    @objc private func screenUnlocked() { end(.screenLocked) }
    @objc private func systemWillSleep() { begin(.systemAsleep) }
    @objc private func systemDidWake() { end(.systemAsleep) }
    @objc private func screensDidSleep() { begin(.displaysAsleep) }
    @objc private func screensDidWake() { end(.displaysAsleep) }
    @objc private func sessionResigned() { begin(.sessionInactive) }
    @objc private func sessionActivated() { end(.sessionInactive) }
    @objc private func appActivated() { model?.appBecameActive() }

    // MARK: Idle

    private func idleTick() {
        guard let anyInput = Self.anyInputEvent else { return }
        // While the Mac is away (screen locked, asleep, or at the login window)
        // there is no input to measure, but the timeout still has to be
        // enforced — otherwise it is merely *evaluated* on return, and the
        // vault key plus the decrypted item array stay resident for as long as
        // the machine sits locked. That is exactly the stolen-while-away case.
        // Unlike iOS, this process keeps running, so the deadline can actually
        // be honored when it falls due.
        guard awayReasons.isEmpty else {
            model?.enforceAwayTimeoutIfNeeded()
            return
        }
        let idleSeconds = CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: anyInput)
        model?.systemIdleTick(idleSeconds: idleSeconds)
    }
}
#endif
