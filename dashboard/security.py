"""Security controls for the local AllamSec dashboard."""

import secrets
import hmac

from flask import abort, request, session


TRUSTED_HOSTS = (
    "127.0.0.1",
    "localhost",
)


def configure_dashboard_security(app):
    """Install dashboard request and response protections."""

    app.config.update(
        SECRET_KEY=secrets.token_hex(32),
        TRUSTED_HOSTS=list(TRUSTED_HOSTS),
        SESSION_COOKIE_NAME="allamsec_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=False,
        MAX_FORM_MEMORY_SIZE=64 * 1024,
        MAX_FORM_PARTS=100,
    )

    def csrf_token():
        token = session.get("_csrf_token")

        if not token:
            token = secrets.token_hex(32)
            session["_csrf_token"] = token

        return token

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def validate_request():
        if request.method in ("GET", "HEAD", "OPTIONS"):
            return None

        # Preserve normal 404 and 405 responses.
        if request.endpoint is None:
            return None

        fetch_site = request.headers.get("Sec-Fetch-Site")

        if fetch_site and fetch_site not in (
            "same-origin",
            "none",
        ):
            abort(403, description="Cross-origin request rejected.")

        origin = request.headers.get("Origin")

        if origin is not None:
            expected_origin = request.host_url.rstrip("/")

            if origin != expected_origin:
                abort(403, description="Invalid request origin.")

        expected = session.get("_csrf_token", "")
        supplied = request.form.get("csrf_token", "")

        if (
            not expected
            or not supplied
            or not supplied.isascii()
            or len(supplied) != len(expected)
            or not hmac.compare_digest(expected, supplied)
        ):
            abort(403, description="Invalid CSRF token.")

        return None

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"

        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=()"
        )

        response.headers["Cross-Origin-Resource-Policy"] = (
            "same-origin"
        )

        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; "
            "script-src 'self'; "
            "script-src-attr 'none'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "frame-src 'none'; "
            "frame-ancestors 'none'; "
            "base-uri 'none'; "
            "form-action 'self'; "
            "worker-src 'none'"
        )

        response.headers["Cache-Control"] = "no-store"

        return response
