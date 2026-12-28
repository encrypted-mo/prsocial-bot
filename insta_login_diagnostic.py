"""Safe, one-attempt Instagram login diagnostics.

This module is imported by main.py. Do not run it as a standalone script.
It does not write session settings or save credentials.
"""

import contextlib
import logging
import os
import re
import warnings
from urllib.parse import urlsplit

from instagrapi.exceptions import ChallengeRequired


SAFE_ERROR_TYPES = {
    "bad_password",
    "challenge_required",
    "checkpoint_required",
    "login_required",
    "needs_upgrade",
    "two_factor_required",
    "rate_limit_error",
    "sentry_block",
    "feedback_required",
}

SAFE_STEPS = {
    "select_verify_method",
    "verify_code",
    "submit_phone",
    "submit_phone_number",
    "verify_email",
    "verify_sms",
    "change_password",
    "force_set_new_password",
    "delta_login_review",
    "select_contact_point_recovery",
}

SAFE_HOSTS = {
    "i.instagram.com",
    "b.i.instagram.com",
    "www.instagram.com",
}


def manual_checkpoint(*args, **kwargs):
    """Stop rather than automatically completing a security challenge."""
    raise ChallengeRequired(
        "Manual verification required; diagnostic mode does not submit codes."
    )


def _safe_choice(value, choices):
    if value is None:
        return None
    if isinstance(value, str) and value in choices:
        return value
    return "other"


def _message_category(value):
    if not isinstance(value, str) or not value:
        return None

    text = value.lower()

    categories = (
        ("your version of instagram is out of date", "app_out_of_date"),
        ("challenge_required", "challenge_required"),
        ("login_required", "login_required"),
        ("two_factor_required", "two_factor_required"),
        ("feedback_required", "feedback_required"),
        ("please wait a few minutes", "rate_limited"),
        ("too many requests", "rate_limited"),
        ("bad password", "bad_password"),
        ("incorrect password", "incorrect_password"),
        ("manual verification", "manual_verification"),
    )

    for marker, category in categories:
        if marker in text:
            return category

    return "other"


def _summarize_json(data):
    if not isinstance(data, dict):
        return {"type": type(data).__name__}

    challenge = data.get("challenge")
    if not isinstance(challenge, dict):
        challenge = {}

    native_flow = challenge.get("native_flow")

    return {
        "type": "dict",
        "empty": not bool(data),
        "message_category": _message_category(data.get("message")),
        "error_type": _safe_choice(
            data.get("error_type"), SAFE_ERROR_TYPES
        ),
        "status": _safe_choice(data.get("status"), {"ok", "fail"}),
        "step_name": _safe_choice(data.get("step_name"), SAFE_STEPS),
        "challenge_native_flow": (
            native_flow
            if isinstance(native_flow, bool) or native_flow is None
            else "other"
        ),
        "challenge_api_path_present": bool(challenge.get("api_path")),
    }


def _endpoint_category(path):
    known_endpoints = (
        ("/accounts/login/", "accounts_login"),
        ("/accounts/two_factor_login/", "two_factor_login"),
        ("/accounts/current_user/", "current_user"),
        ("/challenge/", "challenge"),
        ("/bloks/", "bloks"),
        ("/launcher/sync/", "launcher_sync"),
        ("/qe/sync/", "qe_sync"),
    )

    for marker, label in known_endpoints:
        if marker in path:
            return label

    return "other"


def _summarize_response(response):
    try:
        parsed = response.json()
        body_summary = _summarize_json(parsed)
    except Exception:
        body_summary = {"type": "non_json"}

    try:
        url = urlsplit(str(response.url))
        host = url.hostname
        path = url.path
    except Exception:
        host = None
        path = ""

    content_type = response.headers.get("Content-Type", "")
    content_type = content_type.split(";", 1)[0].strip().lower()

    if content_type not in {
        "application/json",
        "text/json",
        "text/html",
        "text/plain",
    }:
        content_type = "other"

    method = None
    try:
        method = response.request.method
    except Exception:
        pass

    if method not in {"GET", "POST"}:
        method = "other"

    return {
        "host": host if host in SAFE_HOSTS else "other",
        "endpoint": _endpoint_category(path),
        "method": method,
        "http_status": response.status_code,
        "content_type": content_type,
        "body_bytes": len(response.content),
        "json": body_summary,
        "retry_after_present": "Retry-After" in response.headers,
    }


@contextlib.contextmanager
def _quiet_library():
    """Prevent library logs from exposing raw response or proxy details."""
    previous = logging.root.manager.disable
    logging.disable(logging.CRITICAL)

    try:
        with open(os.devnull, "w") as sink:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with contextlib.redirect_stdout(sink):
                    with contextlib.redirect_stderr(sink):
                        yield
    finally:
        logging.disable(previous)


def bound_requests(session, *, total_timeout=None):
    """Give requests.Session calls a finite timeout without changing retry policy."""
    original = session.request

    def request(*args, **kwargs):
        if kwargs.get("timeout") is None:
            kwargs["timeout"] = (
                total_timeout if total_timeout is not None else (10, 30)
            )
        return original(*args, **kwargs)

    session.request = request


def diagnose(client, username, password):
    """Observe exactly one login() call and return a sanitized report."""

    report = {
        "outcome": "error",
        "responses": [],
        "client_profile": {
            "app_version": bool(
                getattr(client, "device_settings", {}).get("app_version")
            ),
            "bloks_versioning_id_present": bool(
                getattr(client, "bloks_versioning_id", None)
            ),
            "private_transport": (
                getattr(client, "private_transport", None)
                if getattr(client, "private_transport", None)
                in {"curl", "requests", "utls"}
                else "other"
            ),
        },
    }

    sessions = []
    for name in ("private", "public"):
        session = getattr(client, name, None)
        if session is not None:
            sessions.append(session)

    def capture(response, *args, **kwargs):
        try:
            summary = _summarize_response(response)
        except Exception:
            summary = {"inspection_error": True}

        report["responses"].append(summary)
        return response

    previous_handler = getattr(client, "handle_exception", None)

    def stop_on_error(instance, exc):
        raise exc

    registered = []

    try:
        if previous_handler is not None:
            client.handle_exception = stop_on_error

        for session in sessions:
            session.hooks.setdefault("response", []).append(capture)
            registered.append(session)

        with _quiet_library():
            try:
                result = client.login(username, password)
                report["outcome"] = (
                    "success" if result else "false_return"
                )

            except Exception as exc:
                # Never return exception text: it can contain private data.
                report["exception"] = {
                    "type": type(exc).__name__,
                    "category": _message_category(str(exc)),
                }

    finally:
        if previous_handler is not None:
            client.handle_exception = previous_handler

        for session in registered:
            try:
                session.hooks["response"].remove(capture)
            except (KeyError, ValueError):
                pass

    report["last_response"] = _summarize_json(
        getattr(client, "last_json", None)
    )

    return report
