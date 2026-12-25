"""Reject every HTTP request outside the reviewed read/authentication surface."""

import re
from urllib.parse import urlsplit

import requests

from .endpoints import BUILTIN_ENDPOINTS


class ReadOnlyViolation(RuntimeError):
    pass


_DYNAMIC_PATHS = {
    "prefill_documents": r"/api/prefill/profile/contact/[A-Za-z0-9_-]{1,128}/document/all",
    "prefill_userinfo_brief": r"/api/prefill/profile/contact/[A-Za-z0-9_-]{1,128}/userinfo/brief",
}
_AUTH_ROUTES = frozenset(
    {
        ("GET", "id.t-bank-app.ru", "/auth/authorize"),
        ("POST", "id.t-bank-app.ru", "/auth/step"),
        ("POST", "id.t-bank-app.ru", "/auth/token/mobile"),
    }
)
_READ_ROUTES = frozenset(
    (tpl.get("method", "GET").upper(), urlsplit(tpl["host"]).netloc, tpl["path"])
    for key, tpl in BUILTIN_ENDPOINTS.items()
    if key not in _DYNAMIC_PATHS
)
_PARAMETERIZED_ROUTES = tuple(
    (
        BUILTIN_ENDPOINTS[key].get("method", "GET").upper(),
        urlsplit(BUILTIN_ENDPOINTS[key]["host"]).netloc,
        re.compile(pattern),
    )
    for key, pattern in _DYNAMIC_PATHS.items()
)


def validate_template_path(key: str, path: str) -> None:
    pattern = _DYNAMIC_PATHS.get(key)
    if not pattern or not re.fullmatch(pattern, path):
        raise ReadOnlyViolation("Path override is not approved for this read endpoint")


def validate_request(method: str, url: str) -> None:
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.username
        or parsed.password
        or parsed.fragment
    ):
        raise ReadOnlyViolation("Only approved HTTPS requests are allowed")
    route = (method.upper(), parsed.netloc, parsed.path)
    if route in _READ_ROUTES or route in _AUTH_ROUTES:
        return
    if any(
        method.upper() == verb
        and parsed.netloc == host
        and pattern.fullmatch(parsed.path)
        for verb, host, pattern in _PARAMETERIZED_ROUTES
    ):
        return
    raise ReadOnlyViolation(
        "HTTP endpoint or method is not approved in this read-only build"
    )


class ReadOnlySession(requests.Session):
    def request(self, method, url, **kwargs):
        validate_request(method, url)
        kwargs["allow_redirects"] = False
        return super().request(method, url, **kwargs)

    def send(self, request, **kwargs):
        validate_request(request.method, request.url)
        kwargs["allow_redirects"] = False
        response = super().send(request, **kwargs)
        if 300 <= response.status_code < 400:
            response.close()
            raise ReadOnlyViolation(
                "HTTP redirects are disabled in this read-only build"
            )
        return response
