"""Instagram side (instagrapi, private mobile API). Every call is blocking, so callers run these in a thread.
Logins keep a saved session (device + cookies) so the account is not logged in fresh each time; codes Instagram asks
for (2FA or a security challenge) are fetched from the owner through `code_cb(kind, detail) -> str`."""
from __future__ import annotations

import base64
import io
import logging
import os
import re
import threading

import httpx

log = logging.getLogger("ig")

try:
    from instagrapi import Client
    from instagrapi import exceptions as E
except Exception:  # pragma: no cover - lets tests import without instagrapi
    Client = None
    E = None

# Marks saved sessions made by this version of the login code.
SESSION_MARK = "prs_login_v"
SESSION_VERSION = 3


class IGError(Exception):
    """kind: auth (bad login), challenge, feedback (action blocked), throttled, target (broken link),
    private (target private), login_required, network, other."""

    def __init__(self, kind: str, msg: str = ""):
        super().__init__(msg or kind)
        self.kind = kind


def classify(exc: Exception) -> IGError:
    if isinstance(exc, IGError):
        return exc
    name = exc.__class__.__name__
    text = str(exc)[:200]
    if name in ("BadPassword", "BadCredentials", "UnknownError") and "password" in text.lower():
        return IGError("auth", text)
    if name in ("BadPassword", "BadCredentials", "InvalidUsername", "UserNotFound") and "login" in text.lower():
        return IGError("auth", text)
    if name in ("BadPassword", "BadCredentials"):
        return IGError("auth", text)
    if name in ("ChallengeRequired", "ChallengeError", "ChallengeUnknownStep", "ChallengeSelfieCaptcha",
                "SelectContactPointRecoveryForm", "RecaptchaChallengeForm", "CaptchaChallengeRequired",
                "SubmitPhoneNumberForm", "ChallengeRedirection", "AccountContactPointRequired",
                "ConsentRequired", "GeoBlockRequired", "CheckpointRequired"):
        return IGError("challenge", text)
    if name in ("FeedbackRequired", "SentryBlock"):
        return IGError("feedback", text)
    if name in ("PleaseWaitFewMinutes", "RateLimitError", "ClientThrottledError"):
        return IGError("throttled", text)
    if name in ("LoginRequired", "ClientLoginRequired", "ReloginAttemptExceeded"):
        return IGError("login_required", text)
    if name in ("UserNotFound", "MediaNotFound", "NotFoundError", "ClientNotFoundError", "MediaUnavailable",
                "InvalidMediaId"):
        return IGError("target", text)
    if name in ("PrivateError", "PrivateAccount"):
        return IGError("private", text)
    if name in ("ClientConnectionError", "ConnectionError", "ProxyAddressIsBlocked", "ClientRequestTimeout",
                "ReadTimeout", "ConnectTimeout"):
        return IGError("network", text)
    if name == "ClientNeedsUpgradeError":
        return IGError("other", "Instagram rejected the login (needs_upgrade): " + text)
    return IGError("other", f"{name}: {text}")


def target_from_url(url: str) -> tuple[str, str]:
    """('post', url) for a post/reel/tv link, ('user', username) for a profile link."""
    u = (url or "").strip()
    if re.search(r"instagram\.com/(?:[^/]+/)?(p|reel|reels|tv)/[A-Za-z0-9_-]+", u):
        return "post", u
    m = re.search(r"instagram\.com/([A-Za-z0-9._]{1,30})/?(?:\?|$|#)", u)
    if m and m.group(1).lower() not in ("p", "reel", "reels", "tv", "stories", "explore", "accounts"):
        return "user", m.group(1).lower()
    m = re.match(r"^@?([A-Za-z0-9._]{1,30})$", u)
    if m:
        return "user", m.group(1).lower()
    return "unknown", u


def _http_timeouts(cl, seconds: float = 45):
    """instagrapi's requests sessions have no network timeout (its request_timeout is a sleep); a dead connection
    would block the worker thread forever. Give every HTTP call a timeout."""
    for name in ("private", "public", "graphql"):
        sess = getattr(cl, name, None)
        if sess is None or getattr(sess, "_prs_timeout", False):
            continue
        orig = sess.request

        def req(method, url, _orig=orig, **kw):
            if kw.get("timeout") is None:
                kw["timeout"] = seconds
            return _orig(method, url, **kw)
        sess.request = req
        sess._prs_timeout = True


def _make_client(settings: dict | None, proxy: str | None):
    if Client is None:
        raise IGError("other", "instagrapi not installed")
    cl = Client()
    cl.delay_range = [2, 5]
    cl.request_timeout = 20
    _http_timeouts(cl)
    if proxy:
        cl.set_proxy(proxy)
    if settings:
        cl.set_settings(settings)
    return cl


class Account:
    """One logged-in Instagram account. Thread-safe: one action at a time per account."""

    def __init__(self, username: str, password: str, settings: dict | None, proxy: str | None, code_cb):
        self.username = username.lower().lstrip("@")
        self.password = password or ""
        self.proxy = proxy or None
        self.code_cb = code_cb
        self.lock = threading.Lock()
        self.cl = None
        self._settings = settings
        self.user_id = None

    # ---- login ------------------------------------------------------------------------------------------
    def _handlers(self, cl):
        def challenge_code(username, choice=None):
            where = getattr(choice, "name", None) or str(choice or "email/SMS")
            return self.code_cb("challenge", where.lower()) or ""

        def change_password(username):
            return ""

        cl.challenge_code_handler = challenge_code
        cl.change_password_handler = change_password

    def _new_client(self, settings: dict | None):
        cl = _make_client(settings, self.proxy)
        self._handlers(cl)
        return cl

    def login(self, force_fresh: bool = False, sessionid: str | None = None) -> dict:
        """Log in with a given session ID, the saved session, or the password. Returns settings to persist."""
        sessionid = (sessionid or "").strip().strip('"')
        with self.lock:
            try:
                if sessionid:
                    cl = self._session_login(sessionid)
                else:
                    cl = self._restore(force_fresh) or self._fresh_login()
            except IGError:
                raise
            except Exception as e:  # noqa: BLE001
                # Class name only, so a session ID can never end up in the logs.
                log.warning("Instagram login failed: %s", e.__class__.__name__)
                raise classify(e) from e

            self.cl = cl
            self.user_id = str(cl.user_id) if cl.user_id else None
            self._settings = cl.get_settings()
            self._settings[SESSION_MARK] = SESSION_VERSION
            return self._settings

    def _session_login(self, sessionid: str):
        cl = self._new_client(None)
        cl.login_by_sessionid(sessionid)
        found = cl.account_info().username.lower()
        if found != self.username:
            raise IGError("auth", f"that session ID belongs to @{found}")
        return cl

    def _restore(self, force_fresh: bool):
        """Reuse the saved session without a password. Returns None if there is nothing usable."""
        saved = self._settings
        if not saved or saved.get(SESSION_MARK) != SESSION_VERSION:
            return None
        if force_fresh and self.password:
            return None
        cl = self._new_client(saved)
        try:
            cl.account_info()
        except Exception as e:  # noqa: BLE001
            if classify(e).kind == "login_required":
                return None
            raise
        return cl

    def _fresh_login(self):
        key = "IG_SESSIONID_" + self.username.upper().replace(".", "_")
        env_sessionid = os.environ.get(key, "").strip()
        if env_sessionid:
            return self._session_login(env_sessionid)

        if not self.password:
            raise IGError("login_required", "session expired, send a new session ID")

        cl = self._new_client(None)
        try:
            cl.login(self.username, self.password)
        except Exception as e:  # noqa: BLE001
            if E is not None and isinstance(e, E.TwoFactorRequired):
                code = self.code_cb("2fa", "your authenticator app or SMS")
                if not code:
                    raise IGError("challenge", "no 2FA code given") from e
                cl.login(self.username, self.password, verification_code=code.strip())
            else:
                raise
        return cl

    def settings(self) -> dict | None:
        return self._settings

    # ---- profile ----------------------------------------------------------------------------------------
    def profile(self) -> dict:
        with self.lock:
            self._need()
            try:
                info = self.cl.user_info(self.cl.user_id)
            except Exception as e:  # noqa: BLE001
                raise classify(e) from e
            return {"user_id": str(info.pk), "full_name": info.full_name or "", "is_private": bool(info.is_private),
                    "followers": info.follower_count, "following": info.following_count,
                    "posts": info.media_count, "pic_url": str(info.profile_pic_url_hd or info.profile_pic_url or "")}

    # ---- actions ----------------------------------------------------------------------------------------
    def _need(self):
        if self.cl is None:
            raise IGError("login_required", "not logged in")

    def follow(self, target: str) -> bool:
        with self.lock:
            self._need()
            try:
                uid = self.cl.user_id_from_username(target)
                return bool(self.cl.user_follow(uid))
            except Exception as e:  # noqa: BLE001
                raise classify(e) from e

    def like(self, url: str) -> bool:
        with self.lock:
            self._need()
            try:
                pk = self.cl.media_pk_from_url(url)
                media_id = self.cl.media_id(pk)
                return bool(self.cl.media_like(media_id))
            except Exception as e:  # noqa: BLE001
                raise classify(e) from e

    def do(self, action: str, url: str) -> bool:
        kind, value = target_from_url(url)
        if action == "follow":
            if kind != "user":
                raise IGError("target", f"not a profile link: {url[:80]}")
            return self.follow(value)
        if action == "like":
            if kind != "post":
                raise IGError("target", f"not a post link: {url[:80]}")
            return self.like(url)
        raise IGError("other", f"unsupported action {action}")


def thumb_b64(url: str, size: int = 160, proxy: str | None = None) -> str:
    """Download a profile picture and return a small JPEG as a data URL (stored, so it never expires)."""
    if not url:
        return ""
    try:
        from PIL import Image
        with httpx.Client(timeout=20, follow_redirects=True, proxy=proxy or None) as c:
            r = c.get(url)
            r.raise_for_status()
        im = Image.open(io.BytesIO(r.content)).convert("RGB")
        im.thumbnail((size, size))
        buf = io.BytesIO()
        im.save(buf, "JPEG", quality=82)
        return "data:image/jpeg;base64," + base64.b64encode(buf.getvalue()).decode()
    except Exception as e:  # noqa: BLE001
        log.info("avatar fetch failed: %s", e.__class__.__name__)
        return ""
