// Vault lifecycle / session / auto-lock for the standalone KAT Wallet.
//
// Honest scope: this module holds NO secrets. It persists only two
// non-secret things in localStorage:
//   - settings: { autoLockMinutes } under SETTINGS_KEY
//   - session marker: { lastActiveTimestamp } under SESSION_KEY
// The mnemonic/seed live only in app.js memory while unlocked; a fresh
// boot is therefore ALWAYS locked when a vault exists, no matter how
// fresh the persisted timestamp is — the timestamp can only force a
// lock sooner (expired session on boot/remount/visibility return), it
// can never unlock anything. There is no dApp connection feature in the
// standalone wallet, so there are no connected sites to manage here.

export const AUTO_LOCK_OPTIONS = [0, 1, 5, 15, 60, 'never'];
export const DEFAULT_AUTO_LOCK_MINUTES = 15;
export const SETTINGS_KEY = 'kat-wallet-settings-v1';
export const SESSION_KEY = 'kat-wallet-session-v1';
export const HEARTBEAT_MS = 5000;
export const TOUCH_DEBOUNCE_MS = 5000;

// Accepts the option values as stored/selected (numbers, numeric
// strings, 'never'). Anything else falls back to the default — a
// corrupted or hand-edited settings blob must fail safe (15 min),
// never silently become 'never'.
export function normalizeAutoLock(value) {
  if (value === 'never') return 'never';
  const n = typeof value === 'string' && value.trim() !== '' ? Number(value) : value;
  return AUTO_LOCK_OPTIONS.includes(n) ? n : DEFAULT_AUTO_LOCK_MINUTES;
}

export function loadSettings(storage) {
  try {
    const raw = storage?.getItem(SETTINGS_KEY);
    const parsed = raw ? JSON.parse(raw) : null;
    return { autoLockMinutes: normalizeAutoLock(parsed?.autoLockMinutes) };
  } catch {
    return { autoLockMinutes: DEFAULT_AUTO_LOCK_MINUTES };
  }
}

export function saveSettings(storage, settings) {
  const clean = { autoLockMinutes: normalizeAutoLock(settings?.autoLockMinutes) };
  try { storage?.setItem(SETTINGS_KEY, JSON.stringify(clean)); } catch { /* storage unavailable — setting stays in memory */ }
  return clean;
}

export function loadLastActive(storage) {
  try {
    const raw = storage?.getItem(SESSION_KEY);
    const parsed = raw ? JSON.parse(raw) : null;
    const ts = parsed?.lastActiveTimestamp;
    return Number.isFinite(ts) ? ts : null;
  } catch {
    return null;
  }
}

export function saveLastActive(storage, ts) {
  try { storage?.setItem(SESSION_KEY, JSON.stringify({ lastActiveTimestamp: ts })); } catch { /* in-memory timestamp still governs this session */ }
}

export function clearLastActive(storage) {
  try { storage?.removeItem(SESSION_KEY); } catch { /* nothing else to do */ }
}

// Expiry rule, fail-closed:
//  - 'never' never expires (explicit user choice, warned in the UI).
//  - 0 expires immediately (the next heartbeat/visibility/boot check).
//  - a missing/invalid lastActiveTimestamp is expired: no proof of
//    recent activity means no session.
//  - a future timestamp (clock moved backwards) is expired: idle time
//    cannot be trusted, so lock rather than extend.
export function isSessionExpired({ autoLockMinutes, lastActiveTimestamp, now = Date.now() }) {
  const limit = normalizeAutoLock(autoLockMinutes);
  if (limit === 'never') return false;
  if (!Number.isFinite(lastActiveTimestamp) || !Number.isFinite(now)) return true;
  if (lastActiveTimestamp > now) return true;
  return now - lastActiveTimestamp >= limit * 60_000;
}

export function sessionExpiresAt({ autoLockMinutes, lastActiveTimestamp }) {
  const limit = normalizeAutoLock(autoLockMinutes);
  if (limit === 'never' || !Number.isFinite(lastActiveTimestamp)) return null;
  return lastActiveTimestamp + limit * 60_000;
}

// State routing. An expired session overrides an unlocked one: the
// caller must lock (clear secrets) before rendering any account data.
export function routeForState({ hasVault, unlocked, expired }) {
  if (!hasVault) return 'setup';
  if (!unlocked || expired) return 'unlock';
  return 'main';
}

// Session manager: heartbeat + visibility checks (dual redundancy —
// a throttled/backgrounded interval cannot keep a session alive past
// its limit, because the visibility return re-validates the timestamp
// before any touch), debounced activity touches, and lock callback.
// Timers/clock/storage are injectable for tests.
export class VaultSession {
  constructor({
    storage = null,
    now = () => Date.now(),
    onLock = () => {},
    isUnlocked = () => false,
    heartbeatMs = HEARTBEAT_MS,
    touchDebounceMs = TOUCH_DEBOUNCE_MS,
    setIntervalFn = (fn, ms) => setInterval(fn, ms),
    clearIntervalFn = (id) => clearInterval(id),
  } = {}) {
    this.storage = storage;
    this.now = now;
    this.onLock = onLock;
    this.isUnlocked = isUnlocked;
    this.heartbeatMs = heartbeatMs;
    this.touchDebounceMs = touchDebounceMs;
    this.setIntervalFn = setIntervalFn;
    this.clearIntervalFn = clearIntervalFn;
    this.settings = loadSettings(storage);
    this.lastActiveTimestamp = loadLastActive(storage);
    this.lastPersistedAt = 0;
    this.heartbeatId = null;
  }

  get autoLockMinutes() { return this.settings.autoLockMinutes; }

  setAutoLock(value) {
    this.settings = saveSettings(this.storage, { autoLockMinutes: value });
    return this.settings.autoLockMinutes;
  }

  expired(at = this.now()) {
    return isSessionExpired({
      autoLockMinutes: this.autoLockMinutes,
      lastActiveTimestamp: this.lastActiveTimestamp,
      now: at,
    });
  }

  // Boot/mount validation — call BEFORE rendering account data.
  // Returns the route; an expired marker is cleared so it cannot be
  // replayed, and if something is somehow unlocked with an expired
  // session the lock callback fires first.
  validateOnBoot({ hasVault, unlocked }) {
    const expired = this.expired();
    if (expired) {
      this.lastActiveTimestamp = null;
      clearLastActive(this.storage);
      if (unlocked) this.onLock('expired');
    }
    return routeForState({ hasVault, unlocked, expired });
  }

  startSession() {
    this.touchSession({ force: true });
    this.startHeartbeat();
  }

  // Activity touch, debounced: in-memory lastActive always moves (so
  // steady activity never locks mid-use), but the persisted marker is
  // written at most once per debounce window. A crash therefore leaves
  // a marker up to one window stale — that only locks earlier, never
  // later. Touches while locked are ignored: clicking around the
  // unlock screen must not manufacture a session.
  touchSession({ force = false } = {}) {
    if (!this.isUnlocked()) return false;
    const at = this.now();
    this.lastActiveTimestamp = at;
    if (force || at - this.lastPersistedAt >= this.touchDebounceMs) {
      saveLastActive(this.storage, at);
      this.lastPersistedAt = at;
    }
    return true;
  }

  flushSession() {
    if (this.isUnlocked() && Number.isFinite(this.lastActiveTimestamp)) {
      saveLastActive(this.storage, this.lastActiveTimestamp);
      this.lastPersistedAt = this.now();
    }
  }

  // Returns true when the session was expired (and the lock fired, if
  // unlocked). Safe to call from heartbeat, visibility, focus, and
  // before sensitive actions (signing, network switch).
  checkExpiry(reason = 'expired') {
    if (!this.expired()) return false;
    const wasUnlocked = this.isUnlocked();
    this.markLocked();
    if (wasUnlocked) this.onLock(reason);
    return true;
  }

  handleVisibilityChange(visibilityState) {
    if (visibilityState === 'hidden') {
      // Persist the true last-active time so time spent hidden counts
      // against the limit even if the heartbeat is throttled away.
      this.flushSession();
      return false;
    }
    if (visibilityState === 'visible') {
      // Validate FIRST — returning to the tab is only activity if the
      // session is still alive.
      if (this.checkExpiry('expired')) return true;
      this.touchSession();
    }
    return false;
  }

  startHeartbeat() {
    if (this.heartbeatId !== null) return;
    this.heartbeatId = this.setIntervalFn(() => {
      if (!this.isUnlocked()) { this.stopHeartbeat(); return; }
      this.checkExpiry('expired');
    }, this.heartbeatMs);
    // Node/jsdom: never keep a process alive just for the heartbeat.
    if (this.heartbeatId && typeof this.heartbeatId.unref === 'function') this.heartbeatId.unref();
  }

  stopHeartbeat() {
    if (this.heartbeatId !== null) {
      this.clearIntervalFn(this.heartbeatId);
      this.heartbeatId = null;
    }
  }

  // Lock bookkeeping: stop the heartbeat and drop the session marker.
  // Secret clearing itself is the caller's job (app.js lockVault).
  markLocked() {
    this.stopHeartbeat();
    this.lastActiveTimestamp = null;
    this.lastPersistedAt = 0;
    clearLastActive(this.storage);
  }
}
