"""Read-only banking client with local authentication and an enforced HTTP allowlist."""

from __future__ import annotations


import base64


import json


import os


import threading


import time


import urllib.parse


from dataclasses import dataclass, field


from typing import Any


from urllib.parse import urlparse


import requests


from . import tls


from .endpoints import BUILTIN_ENDPOINTS, APP_VERSION


from .observability import _redact_value


from .readonly import ReadOnlySession, validate_template_path


DATA_SECTIONS = {
    "account_details": "account_details",
    "appointments": "appointment_deliveries",
    "autopayments": "autopayments",
    "broker_margin": "broker_margin",
    "bundles": "bundles_all",
    "business_info": "business_account_info",
    "cards": "available_cards",
    "cars": "my_cars",
    "contacts": "contact_list",
    "credit_rating": "credit_rating",
    "credit_schedule": "credit_payment_schedule",
    "finhealth_invest": "finhealth_invest_turnover",
    "finhealth_presets": "finhealth_account_presets",
    "finhealth_total": "finhealth_balance_total",
    "finhealth_turnover": "finhealth_balance_turnover",
    "full_debt_amount": "full_debt_amount",
    "gifts": "gift_for_recipient",
    "homes": "my_homes",
    "invest_accounts": "investbox_accounts",
    "invest_offers": "investbox_offers",
    "invest_yield": "investbox_product_yield",
    "invoices": "invoices_to_pay",
    "loans": "active_loans",
    "manager": "manager_info",
    "merchant_subs": "detected_merchant_subscriptions",
    "offers": "client_offers",
    "pension": "invest_pension_profile",
    "profile": "user_profile",
    "promocodes": "promocodes",
    "providers": "providers_compatible",
    "requisites": "get_requisites",
    "sbp": "sbp_subscriptions",
    "sbp_me2me": "sbp_me2me",
    "services": "services",
    "shared": "shared_resources",
    "shared_owned": "shared_resources_owned",
    "shortcuts": "payment_shortcuts",
    "statement_exist": "statement_exist",
    "statements": "statements",
    "subscription_bills": "subscription_all_bills",
    "subscriptions": "subscription_all",
    "templates": "payment_templates",
}


MOBILE_BASE = "https://api.t-bank-app.ru"


ID_BASE = "https://id.t-bank-app.ru"


DEFAULT_TOKEN_URL = f"{ID_BASE}/auth/token/mobile"


_MINT_LOCK = threading.RLock()


_WIDE_COOKIES = ("__P__wuid", "api_sso_id", "sso_used")


def wide_cookies(cookie_str: str) -> str:
    """Keep only the cookies every host is supposed to get, in their given order."""
    out = []
    for part in (cookie_str or "").split(";"):
        part = part.strip()
        if part.split("=", 1)[0].strip() in _WIDE_COOKIES:
            out.append(part)
    return "; ".join(out)


_CA_BUNDLE = tls.BUNDLE if os.path.exists(tls.BUNDLE) else None


def _builtin_fingerprint(device_id: str) -> str:
    """A static, generic iOS device-attributes blob used as the anti-fraud
    fingerprint at auth/step (and at refresh). It is device attributes only
    (timezone, screen, OS version, the device id) — not a secret, not a
    challenge-response. A real device produces a similar blob; a plausible
    generic one is accepted for scoring."""
    import uuid as _uuid

    blob = {
        "identifierForVendor": device_id,
        "tDeviceId": device_id,
        "mobileDeviceOs": "iOS",
        "systemVersion": "17.5.1",
        "appVersion": APP_VERSION,
        "bundleId": "com.idamob.tinkoff.android",
        "timeZoneName": "Europe/Moscow",
        "language": "ru",
        "root_flag": "false",
        "jailbreak": "false",
        "emulator": 0,
        "debug": 0,
        "lockedDevice": 1,
        "autologinUsed": False,
        "screenWidth": 390,
        "screenHeight": 844,
        "screenResolution": "1170*2532",
        "screenDpi": 3,
        "systemFontSize": 17,
        "labelFontSize": 17,
        "frontCameraAvailable": True,
        "backCameraAvailable": True,
        "userAgent": "iPhone/iOS(17.5.1)/TCSMB",
        "deviceModel": "iPhone",
        "vendor": "t_ios",
        "platform": "ios",
        "randomId": _uuid.uuid4().hex,
    }
    return json.dumps(blob, ensure_ascii=False, separators=(",", ":"))


class TbankApiError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.result_code = code
        self.message = message


class SessionExpired(TbankApiError):
    """refresh_token / session no longer valid -> re-login (login+confirm_otp)."""


class UnreadableResponse(TbankApiError, requests.exceptions.RequestException):
    """The server answered and the answer could not be read.

    Deliberately BOTH a TbankApiError and a RequestException, because on the money
    path those two mean opposite things. The money tools classify a TbankApiError as
    «the bank answered with an error envelope, so nothing moved» and a
    RequestException as «the request may have arrived, the outcome is unknown».

    A body we cannot parse is the second kind, even on HTTP 200 — a proxy or WAF
    interstitial means something processed the request; what it did is exactly what
    we cannot see. Raising a plain TbankApiError here told the user their money was
    safe on the one occasion nobody can know that."""


_LIVE_QUERY = {"sessionid", "wuid"}


_LIVE_HEADERS = {"authorization", "cookie"}


_IOS_VERSION = "26.5.2"


_LEGACY_QUERY = os.environ.get("TBANK_QUERY_PROFILE", "").lower() == "legacy"


_NATIVE_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"


_JSON_ACCEPT = "application/json"


_HOST_ACCEPT = {
    "lifestyle.t-bank-app.ru": _JSON_ACCEPT,
    "id.t-bank-app.ru": _JSON_ACCEPT,
    "www.tbank.ru": "*/*",
    "webview.t-bank-app.ru": "*/*",
    "trains.t-bank-app.ru": "*/*",
    "trains.tbank.ru": "*/*",
}


_PATH_ACCEPT = {
    ("lifestyle.t-bank-app.ru", "/api/orders/list"): _NATIVE_ACCEPT,
    ("lifestyle.t-bank-app.ru", "/api/order"): _NATIVE_ACCEPT,
    ("lifestyle.t-bank-app.ru", "/api/event/movie"): _NATIVE_ACCEPT,
}


def _accept_profile_hosts() -> set[str] | None:
    """None ⇒ profile off (send json, as before). Empty set ⇒ on everywhere."""
    raw = os.environ.get("TBANK_ACCEPT_PROFILE", "").strip().lower()
    if not raw or raw == "json":
        return None
    if raw == "auto":
        return set()
    return {h.strip() for h in raw.split(",") if h.strip()}


def _accept_for(hostname: str, path: str = "") -> str:
    """The Accept for this host+path. Always returns a value, so the session-level
    default (set on requests.Session at construction) never fills the gap — changing
    only this function would otherwise be a no-op."""
    enabled = _accept_profile_hosts()
    if enabled is None or (enabled and hostname not in enabled):
        return _JSON_ACCEPT
    hit = _PATH_ACCEPT.get((hostname, str(path or "")))
    return hit or _HOST_ACCEPT.get(hostname, _NATIVE_ACCEPT)


def _wants_wuid(host: str, path: str) -> bool:
    """Does the real app send `wuid` to this host+path?

    Only www.tbank.ru, and only under /api/common/. It is absent from all 410
    captured api.t-bank-app.ru requests and all 235 lifestyle ones, and from the
    /api/supreme/lifestyle/* checkout paths on www.tbank.ru itself."""
    hn = (urlparse(host).hostname or host or "").lower()
    return hn == "www.tbank.ru" and str(path or "").startswith("/api/common/")


_STRICT_XAPP_HOSTS = {
    "social-api.t-bank-app.ru",
    "api-invest-gw.t-bank-app.ru",
    "myauto.t-bank-app.ru",
    "polls.tbank.ru",
    # The app sends X-App-Name/Version here too (captures2.xml #44). It was the one
    # host in either capture that does and was missing from this list.
    "cx-evolution-api.t-bank-app.ru",
}


def _next_step_hint(resp: dict) -> str:
    """What the caller must do next, from the `step` the bank names in an
    /auth/step response. Shared by login() and confirm_step() — the latter used to
    dump the raw JSON instead, so the normal otp → password hop surfaced to the
    agent as «API error (NO_CODE): {…}» with the answer inside the blob."""
    step = str((resp or {}).get("step", "") or "")
    if step == "password":
        # The password must NOT travel through the agent or the chat — login()
        # and the README both say so. confirm_password exists for the login CLI
        # (tbank-mcp-login, or login_cli.py in a repo checkout), which reads the
        # password from a terminal the model never sees. Telling the agent
        # «Вызови confirm_password(<пароль>)» here invited exactly the leak the
        # rest of the flow is built to avoid.
        return (
            "Следующий шаг — password. Пароль вводится НЕ через агента: "
            "запусти tbank-mcp-login (или login_cli.py из репозитория) "
            "в своём терминале."
        )
    if step == "totp":
        # No MCP tool sends it: the account seen live asked for the password right
        # after, and that goes through the login CLI anyway.
        return (
            "Следующий шаг — totp (код из приложения-аутентификатора). "
            "Запусти tbank-mcp-login (или login_cli.py из репозитория) "
            "в своём терминале."
        )
    tool = {
        "otp": "confirm_otp(<код из СМС>)",
        "pin": "confirm_pin(<PIN приложения>)",
    }.get(step)
    if tool:
        return f"Следующий шаг — {step}. Вызови {tool}."
    return (
        f"Следующий шаг — '{step or 'неизвестен'}'. Подходящий тул: confirm_otp / "
        f"confirm_pin; пароль — только через tbank-mcp-login / login_cli.py, "
        f"не через чат. Ответ: {json.dumps(resp, ensure_ascii=False)[:200]}"
    )


def _wait_for_propagation(
    probe, *, timeout_s: float = 8.0, interval_s: float = 0.3
) -> None:
    """Poll `probe` until it stops raising, or the deadline passes.

    A freshly-minted session needs a moment before mobile reads accept it
    (else INSUFFICIENT_PRIVILEGES) — a blind sleep either waits when it
    didn't need to, or not long enough. This degrades to "waited the full
    deadline and proceeded anyway" on timeout, so it is never worse than the
    blind sleep it replaces."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            probe()
            return
        except Exception:
            pass
        if time.monotonic() >= deadline:
            return
        time.sleep(interval_s)


def _excerpt(text, limit: int = 200) -> str:
    """A cut that says how much it dropped.

    `s[:200]` is indistinguishable from the whole thing, which is the entire
    complaint the truncation audit made about the rest of the codebase — and these
    are DIAGNOSTIC strings, where the missing part is often the interesting part: a
    proxy interstitial cut at 200 characters looks like the server said nothing.
    server._cut marks with a bare «…»; here the size is worth naming, because the
    reader is deciding whether to go and look at the full response."""
    s = str(text or "")
    if len(s) <= limit:
        return s
    return f"{s[:limit]}… (+{len(s) - limit} симв.)"


@dataclass
class MobileSession:
    mobile_sessionid: str

    refresh_token: str

    access_token: str = ""

    expires_in: int = 7199

    device_id: str = ""

    old_device_id: str = ""

    fingerprint: str = ""  # the static anti-fraud JSON blob

    client_id: str = ""  # from Basic auth (e.g. "gorod-app")

    basic_auth: str = ""  # full "Basic ..." header value

    client_version: str = ""

    vendor: str = ""

    origin: str = ""

    platform: str = ""

    app_name: str = ""

    app_version: str = ""

    connection_type: str = "WiFi"

    ccc: str = "true"

    cpswc: str = "true"

    inache: str = (
        "drivetransitt"  # app routing/feature flag (constant) — sent on every request
    )

    cookie_str: str = ""  # the cookie header to replay on reads/refresh

    sso_login_cookie: str = ""  # the LOGIN (auth_code) cookie set incl. SSO_SESSION (long-lived) — for silent re-login

    auth_step_fingerprint: str = (
        ""  # the static fingerprint blob sent at auth/step (silent re-login)
    )

    token_url: str = DEFAULT_TOKEN_URL

    base_url: str = MOBILE_BASE

    proxy: str | None = None

    _http: requests.Session = field(default_factory=ReadOnlySession, repr=False)

    _minted_at: float = 0.0  # persisted to session.json (not just runtime)

    def __post_init__(self) -> None:
        # self-bootstrap defaults: a fresh device_id + a built-in device
        # fingerprint blob (no capture needed). login()/confirm_otp() populate
        # the SSO_SESSION + session from a real phone+OTP login.
        import uuid as _uuid

        # Persistence hook, set by the owner (server._require). Every re-mint
        # rotates the refresh_token, so a re-mint that is not written to disk
        # burns the token for the NEXT process — see _persist().
        self._on_persist = None
        # If _minted_at is 0 (loaded from legacy session without timestamp),
        # don't set it to now — that would make an old token look fresh.
        # Leave it 0 — ensure_fresh will refresh before first use.
        self._memo: dict = {}
        if not self.device_id:
            self.device_id = str(_uuid.uuid4()).upper()
        if not self.old_device_id:
            self.old_device_id = self.device_id
        if not self.fingerprint:
            self.fingerprint = _builtin_fingerprint(self.device_id)
        if not self.auth_step_fingerprint:
            self.auth_step_fingerprint = _builtin_fingerprint(self.device_id)
        self._http.headers.update(
            {
                "User-Agent": "okhttp/4.12.0",
                "Accept": "application/json",
                "x-lang": "ru",
            }
        )
        if self.proxy:
            self._http.proxies = {"http": self.proxy, "https": self.proxy}
        # Build the CA bundle on startup = system store + the pinned roots in
        # ca/roots/. Cheap and offline (no openssl, no network), so it is safe to
        # do every time and it keeps a fresh install working: the bundle is
        # generated into the user data dir and does not exist until this runs.
        # The adapter retries once on an SSL failure by rebuilding from the SAME
        # trusted material — it never learns a certificate from the peer.
        _bundle_path = _CA_BUNDLE  # latched at import; may be None on a fresh machine
        try:
            from . import tls as _tls

            _tls.rebuild_bundle()
            self._http.mount("https://", _tls.RobustTLSAdapter())
            _bundle_path = _tls.BUNDLE  # canonical path — now exists (rebuild built it)
        except Exception as e:
            # Swallowed on purpose (system store may still cover the host being
            # called), but never silently: an unwritable bundle path otherwise
            # resurfaces later as CERTIFICATE_VERIFY_FAILED misread as interception.
            tls._log(
                f"bundle rebuild failed ({e}) — verify falls back to a previously "
                f"built bundle if one exists, else the system trust store"
            )
        # Set verify AFTER rebuild_bundle, re-checked at runtime. The module-level
        # _CA_BUNDLE is evaluated ONCE at import: on a fresh machine where ca/bundle.pem
        # didn't exist yet, it latches to None and the old `if _CA_BUNDLE: verify=...`
        # (run BEFORE rebuild) never set verify → requests fell back to system CAs (no
        # Russian Trusted Root CA) → SSL CERTIFICATE_VERIFY_FAILED. (#latch-bug)
        if _bundle_path and os.path.exists(_bundle_path):
            self._http.verify = _bundle_path
        # Normalize token_url: a legacy session.json may have stored an explicit
        # "" (the old default). An empty value would make refresh() POST to "",
        # so force the canonical default. The dataclass default alone can't
        # override an explicit empty string passed at construction time.
        if not self.token_url:
            self.token_url = DEFAULT_TOKEN_URL
        # DON'T set _minted_at = time.time() here — it would make old tokens
        # look fresh on reload. _minted_at is set by login/refresh/renew,
        # or stays 0 (from legacy session) → ensure_fresh will refresh before use.
        if not self._minted_at:
            self._minted_at = (
                0  # explicit: 0 means "unknown age → refresh before first use"
            )
        # login state (cid + otp token persisted between login() and confirm_otp())
        self._login_cid: str = ""
        self._login_token: str = ""
        self._login_cookie: str = ""

    def _persist(self) -> None:
        """Write the session out after a re-mint, if the owner installed a hook.

        This is not an optimisation — it is required for correctness. `refresh()`
        rotates the refresh_token, so a process that re-mints and exits without
        saving leaves the NEXT process holding a spent token; that one then has to
        fall back to the slower silent_relogin, and if the SSO cookie has also
        lapsed it fails outright and every tool starts answering SESSION EXPIRED.
        """
        hook = getattr(self, "_on_persist", None)
        if hook is None:
            return
        try:
            hook()
        except Exception:
            # Persisting is best-effort: a read-only HOME must not break reads.
            pass

    def _refresh_body(self) -> dict:
        # EXACT fields of the refresh grant (10 fields). client_id is
        # in the Basic header, not the body. No client_assertion, no redirect_uri.
        return {
            "grant_type": "refresh_token",
            "refresh_token": self.refresh_token,
            "device_id": self.device_id,
            "appName": self.app_name,
            "appVersion": self.app_version,
            "origin": self.origin,
            "platform": self.platform,
            "vendor": self.vendor,
            "client_version": self.client_version,
            "fingerprint": self.fingerprint,
        }

    def refresh(self) -> dict:
        """Re-mint the mobile sessionid headlessly (proven to work). Stores the
        rotated refresh_token + new sessionid + access_token."""
        headers = {
            "Authorization": self.basic_auth or self._basic_auth(),
            "Accept": "application/json",
            "X-SSO-No-Adapter": "true",
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "okhttp/4.12.0",
            "x-lang": "ru",
        }
        if self._wide_cookie():
            headers["Cookie"] = self._wide_cookie()
        r = self._http.post(
            self.token_url, data=self._refresh_body(), headers=headers, timeout=30
        )
        tok = self._unwrap(r)
        if not isinstance(tok, dict) or (
            "access_token" not in tok and "mobile" not in tok
        ):
            err = tok.get("error") if isinstance(tok, dict) else None
            msg = (
                (
                    tok.get("error_description")
                    or tok.get("status")
                    or "(no token in response)"
                )
                if isinstance(tok, dict)
                else str(tok)[:200]
            )
            if str(err).lower() in ("invalid_grant", "invalid token"):
                raise SessionExpired(str(err), str(msg))
            raise TbankApiError(
                str(err) if err else "NOT_A_TOKEN_RESPONSE", str(msg)[:300]
            )
        self.access_token = tok.get("access_token", self.access_token)
        self.refresh_token = tok.get("refresh_token", self.refresh_token)
        self.expires_in = tok.get("expires_in", self.expires_in) or self.expires_in
        mobile = tok.get("mobile") or {}
        self.mobile_sessionid = mobile.get("sessionid", self.mobile_sessionid)
        self._minted_at = time.time()
        self._persist()  # the refresh_token just rotated — never lose it
        return tok

    def _basic_auth(self) -> str:
        return "Basic " + base64.b64encode(f"{self.client_id}:".encode()).decode()

    def ensure_fresh(self, max_age_s: int = 6000) -> None:
        """Re-mint the session before the access_token expires (~2h).

        Prefers refresh() — the refresh_token grant — simply because it is ONE
        request, against silent_relogin's authorize → step → token dance plus a 3 s
        propagation sleep. silent_relogin stays as the fallback for a dead or
        rotated refresh_token.

        Both grants mint an equally privileged sessionid (measured: CLIENT with
        portalSessionExpiresInSeconds 659 vs 656). An earlier version of this
        comment claimed only refresh() yielded CLIENT — that was a misreading of
        ensure_client_session's ~11-minute window, see there.

        This only tracks the ~2h access_token. Tools that need a CLIENT-level
        SESSION must call ensure_client_session() instead — that window is ~11
        minutes and lapses long before the token does.
        _minted_at == 0 means unknown age (legacy session) → always re-mint."""
        if not self._needs_mint(max_age_s):
            return
        with _MINT_LOCK:
            # Checked again INSIDE the lock. Without this the lock only queues the
            # threads: each would take its turn and re-mint, rotating the
            # refresh_token once per waiter instead of once in total.
            if not self._needs_mint(max_age_s):
                return
            try:
                self.refresh()
            except Exception:
                if not (self.sso_login_cookie and self.auth_step_fingerprint):
                    raise
                self.silent_relogin()

    def _needs_mint(self, max_age_s: int = 6000) -> bool:
        return self._minted_at == 0 or time.time() - self._minted_at > min(
            max_age_s, max(60, self.expires_in - 600)
        )

    def ensure_client_session(self) -> str:
        """Guarantee a CLIENT-level sessionid, for the few endpoints that check it.

        The sessionid's CLIENT window is MUCH shorter than the access_token that
        ensure_fresh() tracks: /v1/ping reports `portalSessionExpiresInSeconds`
        ≈ 659 right after a re-mint — about 11 minutes — against the token's ~2h.
        Once it lapses the same sessionid reads back as accessLevel ANONYMOUS /
        userId 1111, and only the handful of session-validating endpoints notice
        (card_credentials, prefill/profile documents, session_status); everything
        else keeps working on the Bearer, which is why the lapse looks like a
        random failure rather than an expiry.

        So: ping, and re-mint if the window has closed. Costs one extra request,
        and only the tools that actually need CLIENT should call it."""
        self.ensure_fresh()

        def level():
            try:
                return (self.keepalive() or {}).get("accessLevel")
            except TbankApiError:
                return None

        current = level()
        if current == "CLIENT":
            return current
        self.refresh()
        return level() or "UNKNOWN"

    def _tpl(self, key: str) -> dict:
        if key not in BUILTIN_ENDPOINTS:
            raise TbankApiError("READ_ONLY", f"Endpoint is not approved: {key}")
        return BUILTIN_ENDPOINTS[key]

    def _mobile_ua(self) -> str:
        """The mobile User-Agent derived from the session (NOT hardcoded):
        ``iPhone/iOS(<ver>)/TCSMB/<appVersion>(<build>)``. The numeric build is
        derived from app_version (7.31.6 -> 7316000); the iOS device version is the
        constant ``_IOS_VERSION``. Returns '' for non-iOS / unknown app_version."""
        if self.platform != "ios" or not self.app_version:
            return ""
        try:
            a, b, c = (int(x) for x in self.app_version.split("."))
            build = a * 1_000_000 + b * 10_000 + c * 1_000
        except ValueError:
            return ""
        return f"iPhone/iOS({_IOS_VERSION})/TCSMB/{self.app_version}({build})"

    def _mobile_headers(self, host_url: str = "", path: str = "") -> dict:
        """Mobile-client headers the real app sends, derived from session attrs.
        ``X-Lang``/``Accept-Language``/``Accept``/mobile ``User-Agent`` are sent on
        basically every API host → injected always. But ``X-App-Name``/``Version``/
        ``Platform`` are sent ONLY on ``_STRICT_XAPP_HOSTS`` (capture-verified
        per-host profile). Injecting them elsewhere diverges from the app and breaks
        the grocery cart on lifestyle. An explicit template header still wins
        (setdefault below)."""
        hn = (urlparse(host_url).hostname or host_url or "").lower()
        h: dict[str, str] = {
            "X-Lang": "ru",
            "Accept-Language": "ru",
            "Accept": _accept_for(hn, path),
        }
        if hn in _STRICT_XAPP_HOSTS:
            if self.app_name:
                h["X-App-Name"] = self.app_name
            if self.app_version:
                h["X-App-Version"] = self.app_version
            if self.platform:
                h["X-Platform"] = self.platform
        ua = self._mobile_ua()
        if ua:
            h["User-Agent"] = ua
        return h

    def _call_read(
        self,
        template_key: str,
        *,
        overrides: dict | None = None,
        body: dict | list | None = None,
        path_override: str | None = None,
        return_response: bool = False,
    ) -> Any:
        """Call an approved read; only contact-document paths accept an override."""
        if path_override is not None:
            validate_template_path(template_key, path_override)
        tpl = self._tpl(template_key)
        params = {
            k: v for k, v in tpl.get("params", {}).items() if k not in _LIVE_QUERY
        }
        lean = bool(tpl.get("no_base_params"))
        if not lean:
            params[tpl.get("session_param") or "sessionid"] = self.mobile_sessionid
            params["deviceId"] = self.device_id
            params["oldDeviceId"] = self.old_device_id or self.device_id
        elif tpl.get("session_param"):
            params[tpl["session_param"]] = self.mobile_sessionid
        host = tpl.get("host") or self.base_url
        path = path_override or tpl["path"]
        if path_override is not None:
            bad = ("..", "//") + tuple("?#")
            if path_override != "/" and (
                not path_override.startswith("/")
                or any((t in path_override for t in bad))
                or "%2f" in path_override.lower()
                or ("%2e" in path_override.lower())
            ):
                raise TbankApiError(
                    "BAD_PATH", f"недопустимый путь запроса: {path_override!r}"
                )
        if _LEGACY_QUERY or _wants_wuid(host, path):
            params["wuid"] = self.device_id
        base = [
            ("appName", self.app_name),
            ("appVersion", self.app_version),
            ("origin", self.origin),
            ("platform", self.platform),
            ("ccc", self.ccc),
            ("cpswc", self.cpswc),
            ("connectionType", self.connection_type),
            ("inache", self.inache),
        ]
        if _LEGACY_QUERY:
            base += [("vendor", self.vendor), ("client_version", self.client_version)]
        for k, v in base:
            if v and k not in params and (not lean):
                params[k] = v
        if overrides:
            params.update(overrides)
        headers = {
            k: v
            for k, v in tpl.get("headers", {}).items()
            if k.lower() not in _LIVE_HEADERS
        }
        for k, v in self._mobile_headers(host, path).items():
            headers.setdefault(k, v)
        if not tpl.get("no_bearer"):
            headers["Authorization"] = "Bearer " + self.access_token
        cookie = self._cookie_for(host)
        if cookie:
            headers["Cookie"] = cookie
        url = f"{host.rstrip('/')}/{path.lstrip('/')}"
        method = (tpl.get("method") or "GET").upper()
        post_body = body
        if method == "POST" and post_body is None and tpl.get("body"):
            raw = tpl["body"]
            try:
                post_body = json.loads(raw) if isinstance(raw, str) else raw
            except json.JSONDecodeError:
                post_body = raw

        def send():
            if method == "POST":
                if tpl.get("form"):
                    data = {
                        k: json.dumps(v, ensure_ascii=False)
                        if isinstance(v, (dict, list))
                        else v
                        for k, v in (post_body or {}).items()
                    }
                    return self._http.post(
                        url, params=params, data=data, headers=headers, timeout=30
                    )
                return self._http.post(
                    url, params=params, json=post_body, headers=headers, timeout=30
                )
            return self._http.get(url, params=params, headers=headers, timeout=30)

        r = send()
        if (
            getattr(r, "status_code", None) == 403
            and tpl.get("session_param")
            and (not getattr(self, "_raising_level", False))
        ):
            self._raising_level = True
            try:
                if self.ensure_client_session() == "CLIENT":
                    params[tpl["session_param"]] = self.mobile_sessionid
                    r = send()
            except TbankApiError:
                pass
            finally:
                self._raising_level = False
        if return_response:
            return r
        if tpl.get("raw"):
            r.raise_for_status()
            return r.content
        return self._unwrap(r)

    def _wide_cookie(self) -> str:
        """cookie_str, narrowed to what every host is supposed to receive.

        Applied where the value is USED, not only where it is assigned: a
        session.json written before this existed still holds the whole login jar,
        and it is loaded straight into the field."""
        return wide_cookies(self.cookie_str)

    def _cookie_for(self, host: str) -> str:
        return self._wide_cookie()

    def silent_relogin(self) -> dict:
        """Silent gorod-app re-login (NO OTP): uses the long-lived SSO_SESSION +
        the static fingerprint blob. auth/authorize(gorod-app, SSO_SESSION) ->
        auth/step(fingerprint) -> code -> /auth/token/mobile (auth_code) ->
        fresh SSO-valid access_token + mobile sessionid + refresh_token.

        This is how the phone re-mints a login access_token for the messenger
        tmsg. Persistent as long as the SSO_SESSION cookie is alive (days/weeks).
        """
        if not self.sso_login_cookie or not self.auth_step_fingerprint:
            raise TbankApiError(
                "NO_SSO_SESSION",
                "no SSO_SESSION cookie / fingerprint "
                "— call login(phone)+confirm_otp(otp) first to get SSO_SESSION.",
            )
        claims = (
            '{"id_token":{"given_name":{"essential":true},'
            '"phone_number":{"essential":true},"picture":{"essential":true},'
            '"api_sso_id":{"essential":true}}}'
        )
        state = str(__import__("uuid").uuid4()).upper()
        params = {
            "claims": claims,
            "client_version": self.client_version,
            "state": state,
            "redirect_uri": "mobile://",
            "response_type": "code",
            "cpswc": "true",
            "device_id": self.device_id,
            "client_id": self.client_id or "gorod-app",
            "ccc": "true",
            "response_mode": "json",
            "display": "json",
            "vendor": self.vendor,
        }
        # use a session with the SSO cookies in the jar (so SSO_CONVERSATION_CSRF
        # from the authorize Set-Cookie auto-attaches to the step call)
        base = {"Accept": "application/json", "User-Agent": "okhttp/4.12.0"}
        r = self._http.get(
            "https://id.t-bank-app.ru/auth/authorize",
            params=params,
            headers={**base, "Cookie": self.sso_login_cookie},
            timeout=30,
        )
        rj = self._unwrap(r)
        cid = rj.get("cid")
        if not cid:
            raise TbankApiError("NO_CID", f"authorize: {json.dumps(rj)[:200]}")
        # copy SSO cookies into the session jar so the step auto-sends CSRF
        for c in self.sso_login_cookie.split(";"):
            c = c.strip()
            if "=" in c:
                k, v = c.split("=", 1)
                self._http.cookies.set(k, v, domain="id.t-bank-app.ru")
        body = "step=fingerprint&fingerprint=" + urllib.parse.quote(
            self.auth_step_fingerprint, safe=""
        )
        r2 = self._http.post(
            f"https://id.t-bank-app.ru/auth/step?cid={cid}&ccc=true&cpswc=true",
            data=body,
            headers={**base, "Content-Type": "application/x-www-form-urlencoded"},
            timeout=30,
        )
        r2j = self._unwrap(r2)
        code = r2j.get("code")
        if not code:
            raise TbankApiError("NO_CODE", f"step: {json.dumps(r2j)[:200]}")
        tb = (
            f"device_id={self.device_id}&client_version={self.client_version}"
            f"&grant_type=authorization_code&appVersion={self.app_version or APP_VERSION}"
            f"&origin={self.origin}&vendor={self.vendor}&code={code}"
            f"&platform={self.platform}&appName={self.app_name}"
            f"&redirect_uri=mobile%3A%2F%2F"
        )
        r3 = self._http.post(
            "https://id.t-bank-app.ru/auth/token/mobile?ccc=true&cpswc=true",
            data=tb,
            headers={
                **base,
                "Authorization": self._basic_auth(),
                "Content-Type": "application/x-www-form-urlencoded",
                "X-SSO-No-Adapter": "true",
                "Cookie": self.sso_login_cookie,
            },
            timeout=30,
        )
        tok = self._unwrap(r3)
        if not isinstance(tok, dict) or "access_token" not in tok:
            raise TbankApiError("NO_TOKEN", f"token/mobile: {str(tok)[:200]}")
        # silent_relogin gives a session valid for BOTH reads and the messenger
        # tmsg (unlike the refresh_grant session, which is read-only). Update the
        # unified session: access_token + mobile.sessionid + refresh_token.
        self.access_token = tok["access_token"]
        self.refresh_token = tok.get("refresh_token", self.refresh_token)
        self.expires_in = tok.get("expires_in", self.expires_in) or self.expires_in
        mobile = tok.get("mobile") or {}
        self.mobile_sessionid = mobile.get("sessionid", self.mobile_sessionid)
        self._minted_at = time.time()
        # the freshly-minted session needs a moment to propagate before mobile
        # reads accept it (else INSUFFICIENT_PRIVILEGES) — poll instead of a
        # blind wait, since most of the time it's ready sooner than 3s.
        _wait_for_propagation(self.keepalive)
        self._persist()  # same reason as in refresh(): the token rotated
        return tok

    def login(self, phone: str) -> str:
        """Start a real SSO login (no capture needed). POSTs the phone number to
        auth/step; the bank sends an SMS OTP. Returns a message asking to call
        confirm_otp(otp) with the code. Stores cid + the otp-step token.
        phone = full international form, e.g. +79991234567."""
        base = {"Accept": "application/json", "User-Agent": "okhttp/4.12.0"}
        claims = (
            '{"id_token":{"given_name":{"essential":true},'
            '"phone_number":{"essential":true},"picture":{"essential":true},'
            '"api_sso_id":{"essential":true}}}'
        )
        state = str(__import__("uuid").uuid4()).upper()
        params = {
            "claims": claims,
            "client_version": self.client_version,
            "state": state,
            "redirect_uri": "mobile://",
            "response_type": "code",
            "cpswc": "true",
            "device_id": self.device_id,
            "client_id": self.client_id or "gorod-app",
            "ccc": "true",
            "response_mode": "json",
            "display": "json",
            "vendor": self.vendor,
        }
        # authorize (no SSO_SESSION) — the jar captures SSO_CONVERSATION_CSRF
        r = self._http.get(
            f"{ID_BASE}/auth/authorize", params=params, headers=base, timeout=30
        )
        rj = self._unwrap(r)
        cid = rj.get("cid")
        if not cid:
            raise TbankApiError("NO_CID", f"authorize: {json.dumps(rj)[:200]}")
        self._login_cid = cid
        # step=phone — triggers the SMS OTP
        body = (
            "step=phone&phone="
            + urllib.parse.quote(phone, safe="")
            + "&fingerprint="
            + urllib.parse.quote(self.auth_step_fingerprint, safe="")
        )
        r2 = self._http.post(
            f"{ID_BASE}/auth/step?cid={cid}&ccc=true&cpswc=true",
            data=body,
            headers={**base, "Content-Type": "application/x-www-form-urlencoded"},
            timeout=30,
        )
        r2j = self._unwrap(r2)
        self._login_token = r2j.get("token", "") or ""
        return _next_step_hint(r2j)

    def confirm_step(self, kind: str, value: str) -> dict:
        """Finish the login: submit the OTP (kind='otp'), authenticator-app code
        (kind='totp'), PIN (kind='pin') or password (kind='password'), get the auth code, exchange it at
        auth/token/mobile -> session. Captures SSO_SESSION. Chains the token
        from each step's response to the next."""
        if not self._login_cid:
            raise TbankApiError("NO_LOGIN", "call login(phone) first")
        base = {"Accept": "application/json", "User-Agent": "okhttp/4.12.0"}
        # The form field is named after the step, except totp: the bank wants
        # `totpCode` (the SSO web form's field) and answers `totp=` with a 400.
        field = {"totp": "totpCode"}.get(kind, kind)
        body = f"step={kind}&{field}=" + urllib.parse.quote(str(value), safe="")
        if self._login_token:
            body += f"&token={self._login_token}"
        r = self._http.post(
            f"{ID_BASE}/auth/step?cid={self._login_cid}&ccc=true&cpswc=true",
            data=body,
            headers={**base, "Content-Type": "application/x-www-form-urlencoded"},
            timeout=30,
        )
        # parse the response directly (auth/step doesn't use resultCode envelope)
        try:
            rj = r.json()
        except Exception:
            raise TbankApiError("HTTP_" + str(r.status_code), r.text[:300])
        # chain the token from this response to the next step
        new_token = rj.get("token", "")
        if new_token:
            self._login_token = new_token
        # if error in the response, raise with full detail — redact BEFORE the
        # 300-char cut, not after: a token/phone that lands near the boundary
        # would otherwise survive as a truncated (still readable) fragment.
        if rj.get("error"):
            raise TbankApiError(
                str(rj.get("error")),
                json.dumps(_redact_value(rj), ensure_ascii=False)[:300],
            )
        code = rj.get("code")
        if not code and str(rj.get("step", "") or "") == "complete":
            # Every factor is accepted and the bank names one more hop, `complete`,
            # that carries no user input: POST `step=complete` to the same cid, and
            # the code arrives in THAT answer ({code, session_state}). Seen live
            # after the password step on an account whose password answer did not
            # carry the code — the capture's account never hit it, so nothing here
            # sent the hop. It is the same request neolegoff_bank's auth_complete()
            # sends, and it goes bare — no value, no chained token — which is the
            # shape proven there. Before this the flow surfaced as NEXT_STEP
            # 'complete', and the login CLI, matching the substring "pin" in the
            # generic hint's «confirm_pin», answered with a PIN the bank had not
            # asked for and got invalid_request.
            r = self._http.post(
                f"{ID_BASE}/auth/step?cid={self._login_cid}&ccc=true&cpswc=true",
                data="step=complete",
                headers={**base, "Content-Type": "application/x-www-form-urlencoded"},
                timeout=30,
            )
            try:
                rj = r.json()
            except Exception:
                raise TbankApiError("HTTP_" + str(r.status_code), r.text[:300])
            # Chain the token like every other step: if this answer names a FURTHER
            # step instead of the code, the caller's next confirm_step must not
            # replay the one from before the hop.
            if rj.get("token"):
                self._login_token = rj["token"]
            if rj.get("error"):
                raise TbankApiError(
                    str(rj.get("error")),
                    json.dumps(_redact_value(rj), ensure_ascii=False)[:300],
                )
            code = rj.get("code")
        if not code:
            # Not an error: the login is alive and the bank named the NEXT step in
            # the response. This used to dump the raw JSON under "NO_CODE", so the
            # ordinary first-device flow (otp → password) read to the agent as a
            # failure, with the tool it needed to call next sitting unread in the
            # blob. login() has parsed the same field all along.
            raise TbankApiError("NEXT_STEP", _next_step_hint(rj))
        # exchange the code for the mobile session
        tb = (
            f"device_id={self.device_id}&client_version={self.client_version}"
            f"&grant_type=authorization_code&appVersion={self.app_version or APP_VERSION}"
            f"&origin={self.origin}&vendor={self.vendor}&code={code}"
            f"&platform={self.platform}&appName={self.app_name}"
            f"&redirect_uri=mobile%3A%2F%2F"
        )
        r3 = self._http.post(
            f"{ID_BASE}/auth/token/mobile?ccc=true&cpswc=true",
            data=tb,
            headers={
                **base,
                "Authorization": self._basic_auth(),
                "Content-Type": "application/x-www-form-urlencoded",
                "X-SSO-No-Adapter": "true",
            },
            timeout=30,
        )
        tok = self._unwrap(r3)
        if not isinstance(tok, dict) or "access_token" not in tok:
            raise TbankApiError("NO_TOKEN", f"token/mobile: {str(tok)[:200]}")
        self.access_token = tok["access_token"]
        self.refresh_token = tok.get("refresh_token", self.refresh_token)
        self.expires_in = tok.get("expires_in", self.expires_in) or self.expires_in
        mobile = tok.get("mobile") or {}
        self.mobile_sessionid = mobile.get("sessionid", self.mobile_sessionid)
        self._minted_at = time.time()
        # capture the SSO_SESSION cookie from the jar (set during login) for
        # silent re-login + messenger.
        self.sso_login_cookie = "; ".join(
            f"{c.name}={c.value}"
            for c in self._http.cookies
            if c.domain and "t-bank-app.ru" in c.domain
        )
        # NOT the whole jar. sso_login_cookie keeps every cookie because
        # silent_relogin replays it against id.t-bank-app.ru, which is the one host
        # that issued SSO_SESSION and the one host that should ever see it again.
        self.cookie_str = wide_cookies(self.sso_login_cookie)
        self._login_cid = self._login_token = ""
        _wait_for_propagation(self.keepalive)  # propagation, like silent_relogin
        return tok

    def operations_histogram(
        self,
        account_id: str | None,
        start_ms: int,
        end_ms: int,
        period: str = "day",
        group_by: str = "category",
    ) -> dict:
        # the app scopes this one by "accounts" (plural) and always sends timeZone
        ov = {
            "start": str(start_ms),
            "end": str(end_ms),
            "period": period,
            "groupBy": group_by,
            "config": "allNotInner",
            "timeZone": "+03:00",
        }
        if account_id:
            ov["accounts"] = account_id
        return self._call_read("operations_histogram", overrides=ov)

    def invest_accounts(self) -> list[dict]:
        """The brokerage and InvestBox accounts, unwrapped from payload.accounts.

        _as_list knows about `list` and `payload`; this endpoint answers
        {"accounts": [...]}, which it therefore returned as ONE element — the whole
        envelope — so the caller printed a single row with no brokerAccountId. That
        id is the only argument invest_portfolio/operations/securities take, so the
        entire investment side was unreachable through its own entry point while
        get_data("invest_accounts") held the same data all along.

        Unwrapped here rather than by teaching _as_list about "accounts": the shape
        belongs to this endpoint, and a generic rule would start guessing at every
        other payload that happens to carry a key by that name."""
        data = self._call_read("investbox_accounts")
        if isinstance(data, dict) and isinstance(data.get("accounts"), list):
            return [a for a in data["accounts"] if isinstance(a, dict)]
        return self._as_list(data)

    def invest_portfolio(
        self,
        broker_account_id: str,
        date_from: str,
        date_to: str,
        currency: str = "RUB",
        resolution: str = "MONTH",
    ) -> dict:
        """Portfolio statistics. `date_from`/`date_to` are ISO **DATES** (2026-01-31).

        They used to be passed the millisecond timestamps every other read here
        takes, and /api/v1/user/portfolio/statistics answered 400 «неверный формат
        входных данных» — which _json_out then printed as if it were the portfolio.
        The captured call also carries resolution and include_cash_in_periods; without
        them the response has no `dates` series at all."""
        return self._call_read(
            "ca_portfolio_statistics",
            overrides={
                "brokerAccountId": broker_account_id,
                "from": date_from,
                "to": date_to,
                "currency": currency,
                "resolution": resolution,
                "include_cash_in_periods": "true",
            },
        )

    OPERATIONS_ALL_LIMIT = 200

    def invest_operations(
        self, broker_account_id: str, operation_type: str = "", limit: int = 50
    ) -> tuple[list[dict], bool]:
        """(operations, has_next). has_next comes from the answer's envelope — the
        request itself is untouched (no cursor param: its wire name is not in any
        capture; raising `limit` is the confirmed way to see more).

        limit<=0 sends OPERATIONS_ALL_LIMIT upstream, not a literal 0 — the bank
        does not treat 0 as "no cap", it treats it as "almost nothing" (one
        malformed row instead of the real history, confirmed live)."""
        upstream_limit = limit if limit > 0 else self.OPERATIONS_ALL_LIMIT
        ov = {"brokerAccountId": broker_account_id, "limit": str(upstream_limit)}
        if operation_type:
            ov["operationType"] = operation_type
        data = self._call_read("ca_operations", overrides=ov)
        # {"items": [...], "hasNext": …, "nextCursor": …} — _as_list does not know
        # this key and returned the envelope as a single element, so the caller
        # printed one row reading «- [] ? |». hasNext used to be dropped here too,
        # so the tool could not say the bank was holding more operations back.
        if isinstance(data, dict) and isinstance(data.get("items"), list):
            return (
                [o for o in data["items"] if isinstance(o, dict)],
                bool(data.get("hasNext")),
            )
        return self._as_list(data), False

    def invest_securities(self, broker_account_id: str = "") -> list[dict]:
        """Positions, as [{brokerAccountId, name, positions: [...]}, …].

        The endpoint takes NO account filter — the captured call sends only sort
        parameters and returns every portfolio. Passing brokerAccountId to it did not
        error, it just came back with `portfolios: []`, so the tool reported an empty
        portfolio for an account holding millions. Filtering is ours, done here."""
        data = self._call_read(
            "purchased_securities",
            overrides={
                "stocksSort": "by_name",
                "stocksSortOrder": "asc",
                "bondsSort": "by_name",
                "bondsSortOrder": "asc",
                "etfSort": "by_name",
                "etfSortOrder": "asc",
            },
        )
        out = []
        for p in (data.get("portfolios") or []) if isinstance(data, dict) else []:
            acc = (p.get("brokerAccount") or {}) if isinstance(p, dict) else {}
            if broker_account_id and str(acc.get("brokerAccountId")) != str(
                broker_account_id
            ):
                continue
            out.append(
                {
                    "brokerAccountId": acc.get("brokerAccountId"),
                    "name": acc.get("name") or acc.get("brokerCyrillic") or "",
                    "positions": [
                        x for x in (p.get("positions") or []) if isinstance(x, dict)
                    ],
                }
            )
        return out

    def session_status(self) -> dict:
        # www.tbank.ru/api/common/v1/session_status (web gateway) — confirmed WORKING
        # with the mobile session: the SSO cookie in cookie_str authenticates it.
        # (Audit flagged www.tbank.ru as a 'different realm', but live use proves it
        # returns accessLevel/SSO TTL/userId — do NOT reroute or 'fix'.)
        return self._call_read("session_status")

    def _call_userinfo(self) -> dict:
        """GET /userinfo/userinfo (id.t-bank-app.ru) — the gorod-app SSO IdP OIDC
        UserInfo. Capture-verified shape: client_id=<gorod-app> + ccc/cpswc +
        Authorization: Bearer + the t-bank-app.ru jar cookies (which carry the SSO
        tracking set). The generic _call_read OMITS client_id and adds mobile-BFF
        params, which the IdP rejects with HTTP 401 (research-workflow confirmed
        across 3 captures). Reuses self.client_id (= gorod-app), no new literal."""
        r = self._http.get(
            "https://id.t-bank-app.ru/userinfo/userinfo",
            params={
                "ccc": "true",
                "cpswc": "true",
                "client_id": self.client_id or "gorod-app",
            },
            headers={
                "Accept": "*/*",
                "Authorization": "Bearer " + self.access_token,
                **({"Cookie": self._wide_cookie()} if self._wide_cookie() else {}),
            },
            timeout=30,
        )
        return self._unwrap(r)

    def keepalive(self) -> Any:
        """POST v1/ping — keep the mobile session alive (unsigned)."""
        return self._call_read("ping")

    def push_unread_count(self) -> dict:
        """Unread push-notification count."""
        return self._call_read("push_unread_count")

    @staticmethod
    def _as_list(d: Any) -> list[dict]:
        if isinstance(d, list):
            return d
        if isinstance(d, dict):
            # grocery API: payload = {"list": [...]} → _unwrap returns {"list": [...]}
            if "list" in d and isinstance(d["list"], list):
                return d["list"]
            pl = d.get("payload")
            if isinstance(pl, list):
                return pl
            if isinstance(pl, dict):
                return [pl]
            if "payload" in d:
                return [d["payload"]]
            return [d]
        return []

    def list_accounts(self) -> list[dict]:
        data = self._call_read("accounts_light")
        if isinstance(data, dict):
            return data.get("payload") or data.get("accounts") or [data]
        return data

    def list_operations(
        self, account_id: str | None, start_ms: int, end_ms: int
    ) -> list[dict]:
        """Operations for a period, filtered to one account.

        ``isSuspicious`` is a per-operation FIELD, not a filter flag to set: passing
        ``isSuspicious=true`` narrows the result to fraud-flagged operations, which is
        normally none — the capture has one such request (item 105) returning an empty
        list while every request without it returns 273-440 operations. Sending it
        unconditionally made this tool always answer "no operations".

        The real app also does not scope /v1/operations by account (it fetches all and
        filters client-side on the operation's ``account`` field) — so do the same."""
        ov = {"start": str(start_ms), "end": str(end_ms)}
        data = self._call_read("operations", overrides=ov)
        if isinstance(data, dict):
            pl = data.get("payload")
            ops = pl if isinstance(pl, list) else ([pl] if pl else [])
        else:
            ops = data if isinstance(data, list) else []
        if account_id:
            kept = [
                o
                for o in ops
                if isinstance(o, dict) and str(o.get("account", "")) == str(account_id)
            ]
            # The fetch is unscoped and the filter runs here, so an id of the wrong
            # KIND — a card id where an account id belongs — matches nothing and the
            # answer reads as «этот счёт не использовался», not «такого счёта нет».
            # A non-empty fetch that filters to nothing is the one case where those
            # differ, and only this layer can tell them apart.
            if ops and not kept:
                present = sorted(
                    {
                        str(o.get("account"))
                        for o in ops
                        if isinstance(o, dict) and o.get("account")
                    }
                )
                raise TbankApiError(
                    "NO_SUCH_ACCOUNT",
                    f"среди {len(ops)} операций за период нет ни одной по счёту "
                    f"{account_id!r}. Счета с операциями: {', '.join(present[:8])}"
                    + (" …" if len(present) > 8 else "")
                    + ". Похоже, передан id не того вида — id счёта берётся из "
                    "list_accounts(), а не из list_cards().",
                )
            ops = kept
        return ops

    @staticmethod
    def _histogram_side(side: dict | None) -> tuple[float, dict[str, float]]:
        """Sum one side of an operations_histogram payload by category.

        The shape is a TREE, not a list: {summary:{value}, intervals:[{summary,
        aggregated:[{groupBy, amount:{value}, category:{id,name}}], start, end}]}
        — one interval per `period` (31 of them for a 30-day daily request), each
        holding that day's categories. Iterating the side itself yields the two
        dict KEYS, which is what the previous version did: every entry failed the
        isinstance(dict) test, so the tool reported Total 0 and no categories on
        a payload whose summary was 3.87M RUB (captures.xml #52).
        """
        if not isinstance(side, dict):
            return 0.0, {}
        by_cat: dict[str, float] = {}
        for iv in side.get("intervals") or []:
            if not isinstance(iv, dict):
                continue
            for a in iv.get("aggregated") or []:
                if not isinstance(a, dict):
                    continue
                name = (
                    (a.get("category") or {}).get("name")
                    or a.get("groupBy")
                    or a.get("groupByKey")
                    or "?"
                )
                amt = a.get("amount") or {}
                try:
                    val = abs(float(amt.get("value") if isinstance(amt, dict) else amt))
                except (TypeError, ValueError):
                    continue
                by_cat[name] = by_cat.get(name, 0.0) + val
        # The bank's own total is authoritative; summing the tree is the fallback
        # (they agree to the kopeck on the capture, but a partial page would not).
        summary = side.get("summary") or {}
        try:
            total = abs(float(summary.get("value")))
        except (TypeError, ValueError):
            total = sum(by_cat.values())
        return total, by_cat

    def spending_categories(
        self, account_id: str | None, start_ms: int, end_ms: int
    ) -> dict:
        """operations_histogram?groupBy=category, flattened to per-category totals."""
        # Reuse operations_histogram's ONE override builder rather than repeating the
        # config/timeZone/accounts literals — two copies had already started to drift
        # (this one hardcoded period="day"), and the request shape must not depend on
        # which caller assembled it.
        data = self.operations_histogram(
            account_id, start_ms, end_ms, period="day", group_by="category"
        )
        payload = data.get("payload", data) if isinstance(data, dict) else {}
        total, by_cat = self._histogram_side(payload.get("spending"))
        earned, _ = self._histogram_side(payload.get("earning"))
        cats = [
            {
                "category": name,
                "amount": round(amount, 2),
                "share_pct": round(amount / total * 100, 2) if total else 0.0,
            }
            for name, amount in by_cat.items()
        ]
        currency = (
            ((payload.get("spending") or {}).get("summary") or {}).get("currency") or {}
        ).get("name") or "RUB"
        return {
            "period": {"start_ms": start_ms, "end_ms": end_ms},
            "total_spent": round(total, 2),
            "currency": currency,
            "categories": sorted(cats, key=lambda x: x["amount"], reverse=True),
            "total_earned": round(earned, 2),
        }

    _AUTH_STATUS = (401, 403)

    def _unwrap(self, resp: requests.Response) -> Any:
        ok = 200 <= resp.status_code < 300
        try:
            data = resp.json()
        except ValueError:
            resp.raise_for_status()
            raise UnreadableResponse(
                "HTTP_" + str(resp.status_code), _excerpt(resp.text, 500)
            )
        if isinstance(data, dict):
            code = (
                data.get("resultCode")
                or data.get("ResultCode")
                or data.get("error")
                or ""
            )
            if code and str(code).lower() not in ("ok", "0", "success", ""):
                msg = (
                    data.get("errorMessage")
                    or data.get("error_description")
                    or data.get("plainMessage")
                    or ""
                )
                lc = str(code)
                if (
                    lc in _SESSION_EXPIRED
                    or "session" in lc.lower()
                    or "authoriz" in lc.lower()
                    or (lc == "invalid_grant")
                ):
                    raise SessionExpired(lc, str(msg))
                raise TbankApiError(lc, str(msg))
            st = data.get("status")
            if isinstance(st, str) and st.lower() == "error":
                err = (
                    data.get("payload") if isinstance(data.get("payload"), dict) else {}
                )
                ec = str(err.get("code") or "Error")
                em = str(err.get("message") or err.get("plainMessage") or "")
                if (
                    ec in _SESSION_EXPIRED
                    or "session" in ec.lower()
                    or "authoriz" in ec.lower()
                ):
                    raise SessionExpired(ec, em)
                raise TbankApiError(ec, em)
            if not ok:
                raise self._status_error(resp, data)
            if "payload" in data:
                return data["payload"]
            if "result" in data:
                return data["result"]
            return data
        if not ok:
            raise self._status_error(resp, data)
        return data

    def _status_error(self, resp: requests.Response, data: Any) -> TbankApiError:
        """The error for a non-2xx whose body did not declare one itself."""
        msg = ""
        if isinstance(data, dict):
            for key in (
                "errorMessage",
                "message",
                "error_description",
                "plainMessage",
                "detail",
            ):
                if data.get(key):
                    msg = str(data[key])
                    break
            # The server's own code is the machine-readable half and is what an
            # agent can act on ("FAQ_NOT_FOUND" says retrying is pointless, where
            # the prose does not). Keep both when both exist.
            if data.get("errorCode"):
                msg = f"{data['errorCode']}: {msg}" if msg else str(data["errorCode"])
        code = str(resp.status_code)
        if not msg:
            msg = resp.text
        # Excerpted once, here, on the way out — not at each of the branches above.
        # The first version marked only the fallback, so a body carrying a 4 KB
        # `message` field sailed through whole while a raw body was cut: the same
        # defect, one level up, and invisible until a test fed it 4 000 characters.
        msg = _excerpt(msg)
        if resp.status_code in self._AUTH_STATUS:
            return SessionExpired("HTTP_" + code, msg)
        return TbankApiError("HTTP_" + code, msg)

    def cards(self) -> list[dict]:
        """Every card across every account, annotated with its account.

        ONE request. accounts_light already embeds the cards under `cards` (and
        `card` for an ExternalAccount), so the old fan-out — one /v1/account_cards
        per account, 12 extra round-trips on this user, most of them 400s for
        deposits and invest accounts — bought nothing. It bought less, in fact:
        the per-account response carries only id/ucid/position/flags, while the
        embedded one also has name, status, paymentSystem, the masked number and
        the expiry, which is what list_cards actually prints.

        account_cards() stays for the fields only it has (availableBalance,
        canBeRemoved); it is just no longer on this path."""
        out: list[dict] = []
        for acc in self.list_accounts():
            aid = str(acc.get("id") or "")
            if not aid:
                continue
            embedded = acc.get("cards")
            if not isinstance(embedded, list):
                one = acc.get("card")
                embedded = [one] if isinstance(one, dict) else []
            money = (
                acc.get("moneyAmount")
                if isinstance(acc.get("moneyAmount"), dict)
                else {}
            )
            for c in embedded:
                if not isinstance(c, dict):
                    continue
                c = dict(c)
                c["account"] = aid
                c["accountName"] = acc.get("name") or ""
                c["accountType"] = acc.get("accountType") or ""
                # The per-account endpoint had availableBalance; the embedded card
                # does not. The account's balance is the right number anyway — cards
                # in a multicard cluster all spend from it.
                c.setdefault("availableBalance", money.get("value"))
                c["currency"] = (
                    (money.get("currency") or {}).get("name")
                    if isinstance(money.get("currency"), dict)
                    else ""
                )
                out.append(c)
        return out

    def card_limits(self, ucid: str) -> list[dict]:
        data = self._call_read("card_limits", overrides={"ucid": str(ucid)})
        return data if isinstance(data, list) else []

    def account_requisites(
        self, account_id: str, currencies: tuple = ("RUB",)
    ) -> list[dict]:
        """Bank details for an account. The `account` param repeats once per
        currency (`<id>;RUB`) — a list value becomes repeated query params."""
        accounts = [f"{account_id};{c}" for c in currencies]
        data = self._call_read(
            "account_group_requisites", overrides={"account": accounts}
        )
        return data if isinstance(data, list) else []

    def prefill_contact_id(self) -> str:
        """The contact id every prefill/profile path is built from.

        Memoised: documents() needs it for BOTH the document list and the holder's
        brief, so one tool call issued the identical request twice."""
        memo = getattr(self, "_memo", None)
        if memo is not None and memo.get("prefill_contact_id"):
            return memo["prefill_contact_id"]
        data = self._call_read("prefill_contact")
        contacts = (data or {}).get("contacts") or []
        if not contacts:
            raise TbankApiError("NO_CONTACT", "prefill profile returned no contact")
        cid = str(contacts[0].get("id") or "")
        if memo is not None:
            memo["prefill_contact_id"] = cid
        return cid

    def identity_documents(self) -> dict:
        """Every document the bank holds, grouped by kind (RusNationalID,
        RusDriversLic, RusInternationalID, RusSNILS, RusINN, RusOSAGO, …).

        Includes RELATIVES' documents the client once entered, so the caller must
        separate them — see documents() in server.py, which matches on birthDate."""
        cid = self.prefill_contact_id()
        data = self._call_read(
            "prefill_documents",
            path_override=f"/api/prefill/profile/contact/{cid}/document/all",
        )
        return (data or {}).get("documents") or {}

    def identity_brief(self) -> dict:
        """The account holder's own birthDate/sex — the key that tells their
        documents apart from a relative's."""
        cid = self.prefill_contact_id()
        data = self._call_read(
            "prefill_userinfo_brief",
            path_override=f"/api/prefill/profile/contact/{cid}/userinfo/brief",
        )
        return (data or {}).get("brief") or {}

    def bank_documents(self) -> list[dict]:
        """Bank-issued certificates (справки). Answers with a BARE list."""
        data = self._call_read("bank_documents")
        return data if isinstance(data, list) else []

    def insurance_policies(self) -> Any:
        """Active insurance policies. This host capitalises its envelope
        (`Payload`/`ResultCode`), so _unwrap passes the whole body through."""
        return self._call_read("insurance_policies")

    _SECTION_ARG = {
        "providers": "ids",
        "requisites": "pointer",
        "statements": "account",
        "account_details": "id",
        "full_debt_amount": "account",
        "statement_exist": "account",
        "sbp_me2me": "pointer",
    }

    _SECTION_NEEDS_CLIENT = {
        "invoices",
        "subscription_bills",
        "subscriptions",
        "templates",
        "autopayments",
        "sbp",
        "requisites",
        "manager",
        "offers",
    }

    def get_data(self, section: str, arg: str = "", days: int = 30) -> Any:
        section = section.lower()
        if section not in DATA_SECTIONS:
            raise TbankApiError(
                "UNKNOWN_SECTION",
                "Allowed sections: " + ", ".join(sorted(DATA_SECTIONS)),
            )
        if section == "profile":
            return self._call_userinfo()
        if section in self._SECTION_NEEDS_CLIENT:
            self.ensure_client_session()
        arg_key = self._SECTION_ARG.get(section)
        overrides = {}
        if arg_key:
            if not arg:
                raise TbankApiError(
                    "ARG_REQUIRED", f"{section} requires {arg_key} in arg"
                )
            overrides[arg_key] = arg
            if section == "statements":
                start, _ = ms_for_period(days)
                overrides.update(dateFrom=str(start), itemsOrder="desc")
        return self._call_read(DATA_SECTIONS[section], overrides=overrides)


_SESSION_EXPIRED = {
    "NOT_AUTHORIZED",
    "SESSION_EXPIRED",
    "SESSION_NOT_FOUND",
    "NO_SESSION",
    "UNAUTHORIZED",
    "DEVICE_LINK_REMOVED",
    "REAUTH",
    "INVALID_SESSION",
    "invalid_grant",
    "invalid_token",
}


def ms_for_period(days: int = 30) -> tuple[int, int]:
    end = int(time.time() * 1000)
    return end - days * 86400 * 1000, end
