#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
alwaysdata_login.py — Automate login to admin.alwaysdata.com with the Brave
browser, driven by Playwright (Python).

WHAT IT DOES
    Opens Brave, goes to https://admin.alwaysdata.com/login/, fills in your
    email + password, submits the form, and verifies that the panel home page
    loaded (i.e. the login form is gone). Failures are retried, logged, and a
    screenshot of the last state is saved as login_failure.png.

CREDENTIALS (never hardcode them in the script)
    ALWAYSDATA_EMAIL      your alwaysdata login email
    ALWAYSDATA_PASSWORD   your alwaysdata password
    If either variable is unset you will be prompted interactively.

USAGE
    # visible browser (watch it type)
    ALWAYSDATA_EMAIL=you@example.com ALWAYSDATA_PASSWORD='secret' \
        python3 alwaysdata_login.py

    # headless (cron / CI)
    ALWAYSDATA_EMAIL=you@example.com ALWAYSDATA_PASSWORD='secret' \
        python3 alwaysdata_login.py --headless

    # keep the session for 2 weeks + custom log location
    python3 alwaysdata_login.py --remember --log-file /tmp/ad_login.log

OPTIONS
    --email E         override ALWAYSDATA_EMAIL
    --headless        run without a visible window
    --remember        tick "Stay logged in for 2 weeks"
    --retries N       login attempts before giving up (default 3)
    --timeout S       per-step page timeout in seconds (default 30)
    --brave-path P    explicit Brave binary (else $BRAVE_PATH, else auto-find;
                      falls back to Playwright's bundled Chromium with a warning)
    --log-file P      log file path (default: alwaysdata_login.log next to script)
    --screenshot P    failure screenshot path (default: login_failure.png next to script)

EXIT CODES
    0  success
    1  invalid credentials (no retry — retrying cannot help)
    2  environment problem (Brave not found / Playwright broken)
    3  transient failure after all retries (network, timeout, ...)
    4  2FA/TOTP prompt detected — this script does not type TOTP codes;
        either use it from a trusted browser profile or disable 2FA /
        provide an app-specific credential if alwaysdata offers one.

SETUP (Linux)
    pip install playwright
    # Brave: install via your distro, e.g.  apt install brave-browser
    # (Arch: pacman -S brave-browser — or download from https://brave.com)
    # Optional native deps for headless Chromium:
    python3 -m playwright install-deps chromium

CRON EXAMPLE (every day at 07:30, headless)
    30 7 * * *  ALWAYSDATA_EMAIL=you@example.com ALWAYSDATA_PASSWORD='secret' \
        /usr/bin/python3 /path/to/alwaysdata_login.py --headless >> /tmp/ad_cron.out 2>&1
"""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Optional

from playwright.sync_api import (
    Error as PlaywrightError,
    Page,
    TimeoutError as PlaywrightTimeout,
    sync_playwright,
)

# ---------------------------------------------------------------------------
# Constants — the alwaysdata login form is a Django form whose field IDs are
# stable and independent of the UI language (verified against the live page).
# ---------------------------------------------------------------------------
LOGIN_URL = "https://admin.alwaysdata.com/login/"

SEL_FORM = "form#form-login"
SEL_EMAIL = "input#id_login"
SEL_PASSWORD = "input#id_password"
SEL_REMEMBER = "input#id_alive"
SEL_SUBMIT = "form#form-login button[type=submit]"
# Generic one-time-code detector (TOTP/2FA pages), case-insensitive attributes:
SEL_OTP = (
    'input[autocomplete="one-time-code"], '
    'input[name*="otp" i], '
    'input[inputmode="numeric"]'
)
# Generic error banner / Django form error list. alwaysdata renders login
# errors inside <div class="errors"> inside the form (verified on the live page):
#   <div class="errors"><h3>The form contains some errors.</h3>
#     <ul><li>Your credentials are incorrect.</li></ul></div>
SEL_ALERT = (
    "form#form-login .errors, "
    ".alert, .alert-danger, .errorlist, .text-danger"
)

# Where to look for the Brave binary on Linux.
BRAVE_CANDIDATES = (
    "brave-origin",        # Debian/Ubuntu package name
    "brave",                # Arch/Fedora common name
    "brave-bin",            # AUR package name
    "brave-origin-stable",
    "/usr/bin/brave-origin",
    "/usr/bin/brave",
    "/usr/bin/brave-bin",
    "/usr/local/bin/brave-origin",
    "/opt/brave.com/brave/brave-origin",
    "/snap/bin/brave",
)


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------
class LoginError(Exception):
    """Base class: something went wrong during the login attempt."""


class InvalidCredentials(LoginError):
    """The server rejected the email/password pair."""


class TwoFactorRequired(LoginError):
    """A TOTP / 2FA prompt appeared — not automated by this script."""


class TransientLoginError(LoginError):
    """Timeouts, navigation hiccups, unexpected page state — worth retrying."""


# ---------------------------------------------------------------------------
# Logging — console (INFO) + file (DEBUG) so cron runs stay auditable.
# ---------------------------------------------------------------------------
def setup_logging(log_file: Path) -> logging.Logger:
    log = logging.getLogger("alwaysdata_login")
    log.setLevel(logging.DEBUG)
    log.handlers.clear()

    console = logging.StreamHandler(sys.stdout)
    console.setLevel(logging.INFO)
    console.setFormatter(logging.Formatter("%(levelname)s  %(message)s"))
    log.addHandler(console)

    log_file.parent.mkdir(parents=True, exist_ok=True)
    filehandler = logging.FileHandler(log_file, encoding="utf-8")
    filehandler.setLevel(logging.DEBUG)
    filehandler.setFormatter(
        logging.Formatter("%(asctime)s  %(levelname)-8s  %(message)s")
    )
    log.addHandler(filehandler)
    return log


# ---------------------------------------------------------------------------
# Credentials
# ---------------------------------------------------------------------------
def get_credentials(args: argparse.Namespace, log: logging.Logger) -> tuple[str, str]:
    email = args.email or os.environ.get("ALWAYSDATA_EMAIL", "").strip()
    password = os.environ.get("ALWAYSDATA_PASSWORD", "")

    if not email:
        email = input("alwaysdata email: ").strip()
    if not password:
        password = getpass.getpass("alwaysdata password: ")

    if not email or not password:
        raise LoginError("email and/or password missing — set "
                         "ALWAYSDATA_EMAIL / ALWAYSDATA_PASSWORD or answer the prompts.")
    log.debug("credentials resolved for %s", email)
    return email, password


# ---------------------------------------------------------------------------
# Brave discovery
# ---------------------------------------------------------------------------
def find_brave(explicit: Optional[str]) -> Optional[str]:
    """Return a Brave binary path, or None to fall back to bundled Chromium."""
    if explicit:
        if Path(explicit).is_file() or shutil.which(explicit):
            return explicit
        return None  # explicit path was wrong — caller decides what to do

    for candidate in BRAVE_CANDIDATES:
        found = shutil.which(candidate) if "/" not in candidate else (
            Path(candidate).is_file() and candidate
        )
        if found:
            return str(found)
    return None


# ---------------------------------------------------------------------------
# Browser / page helpers
# ---------------------------------------------------------------------------
def launch_browser(playwright, brave_path: Optional[str], headless: bool, log: logging.Logger):
    args = [
        "--disable-blink-features=AutomationControlled",
        "--disable-dev-shm-usage",
        "--no-first-run",
        "--no-default-browser-check",
    ]
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        args.append("--no-sandbox")  # running as root (container) needs this

    kwargs: dict = {"headless": headless, "args": args}
    if brave_path:
        kwargs["executable_path"] = brave_path
        log.debug("launching Brave: %s (headless=%s)", brave_path, headless)
    else:
        log.warning("Brave binary not found — falling back to Playwright's bundled Chromium.")
    return playwright.chromium.launch(**kwargs)


def grab_screenshot(page: Page, path: Path, log: logging.Logger) -> None:
    """Best-effort full-page screenshot of the failed state."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(path), full_page=True)
        log.info("failure screenshot saved: %s", path)
    except Exception as exc:  # screenshot must never mask the real error
        log.debug("screenshot failed: %s", exc)


def first_alert_text(page: Page) -> str:
    """Return the text of the first visible error banner, if any."""
    try:
        for candidate in page.locator(SEL_ALERT).all():
            if candidate.is_visible():
                text = (candidate.inner_text() or "").strip()
                if text:
                    return " | ".join(line.strip() for line in text.splitlines() if line.strip())
    except PlaywrightError:
        pass
    return ""


def otp_present(page: Page) -> bool:
    try:
        for candidate in page.locator(SEL_OTP).all():
            if candidate.is_visible():
                return True
    except PlaywrightError:
        pass
    return False


# ---------------------------------------------------------------------------
# The login attempt itself
# ---------------------------------------------------------------------------
def attempt_login(
    browser,
    email: str,
    password: str,
    remember: bool,
    timeout_s: int,
    screenshot_path: Path,
    log: logging.Logger,
) -> bool:
    """
    Run one full login attempt against an already-launched browser.

    Returns True on success. Raises InvalidCredentials / TwoFactorRequired /
    TransientLoginError otherwise (after saving a screenshot).
    """
    context = browser.new_context(locale="en-US")
    context.set_default_timeout(timeout_s * 1000)
    page = context.new_page()

    try:
        log.debug("navigating to %s", LOGIN_URL)
        page.goto(LOGIN_URL, wait_until="domcontentloaded")

        # If a previous session cookie is still valid, alwaysdata bounces us
        # away from /login/ straight to the panel — that counts as success.
        if "/login/" not in page.url and not page.query_selector(SEL_FORM):
            log.info("already authenticated (session cookie still valid)")
            return True

        page.fill(SEL_EMAIL, email)
        page.fill(SEL_PASSWORD, password)
        log.debug("credentials filled")

        if remember:
            try:
                page.check(SEL_REMEMBER)
            except PlaywrightError:
                log.debug("remember-me checkbox not clickable — skipping")

        page.click(SEL_SUBMIT)
        log.debug("submit clicked, waiting for redirect / error banner …")

        # Race three outcomes: redirect away from /login/ (success), error
        # banner (rejection), or a 2FA prompt. Polling instead of one long
        # wait_for_url() makes wrong credentials fail fast (~1s) instead of
        # burning the entire page timeout.
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            if "/login/" not in page.url:
                break  # redirected — success path (or a 2FA sub-step)
            if first_alert_text(page):
                break  # server rejected the form — handled below
            if otp_present(page):
                break  # 2FA prompt — handled below
            page.wait_for_timeout(250)

        # 2FA page? (may still live under /login/, hence the input check)
        if otp_present(page):
            grab_screenshot(page, screenshot_path, log)
            raise TwoFactorRequired(
                "a 2FA / one-time-code prompt appeared — this script does not "
                "type TOTP codes. Log in manually once from a persistent "
                "profile, or disable 2FA for automated use."
            )

        if "/login/" in page.url or page.query_selector(SEL_FORM):
            alert = first_alert_text(page)
            grab_screenshot(page, screenshot_path, log)
            if alert:
                raise InvalidCredentials(f"server says: {alert}")
            raise TransientLoginError(
                "still on the login page after submit (no error banner found)"
            )

        # Final sanity check: the login form must be gone now.
        if page.query_selector(SEL_FORM):
            grab_screenshot(page, screenshot_path, log)
            raise TransientLoginError("login form still present after redirect")

        log.debug("redirected to %s — login verified", page.url)
        return True

    except (InvalidCredentials, TwoFactorRequired):
        raise
    except PlaywrightTimeout as exc:
        grab_screenshot(page, screenshot_path, log)
        raise TransientLoginError(f"page timeout: {exc}".split("\n")[0]) from exc
    except PlaywrightError as exc:
        grab_screenshot(page, screenshot_path, log)
        raise TransientLoginError(f"browser error: {str(exc).splitlines()[0]}") from exc
    finally:
        context.close()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def parse_args(argv: Optional[list] = None) -> argparse.Namespace:
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="Automate login to admin.alwaysdata.com using Brave + Playwright.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--email", help="alwaysdata email (default: $ALWAYSDATA_EMAIL or prompt)")
    parser.add_argument("--headless", action="store_true", help="run without a visible window")
    parser.add_argument("--remember", action="store_true",
                        help='tick "Stay logged in for 2 weeks"')
    parser.add_argument("--retries", type=int, default=3, help="login attempts (default: 3)")
    parser.add_argument("--timeout", type=int, default=30,
                        help="per-step page timeout in seconds (default: 30)")
    parser.add_argument("--brave-path", default=os.environ.get("BRAVE_PATH"),
                        help="explicit Brave binary path (default: auto-detect)")
    parser.add_argument("--log-file", default=str(here / "alwaysdata_login.log"),
                        help="log file path")
    parser.add_argument("--screenshot", default=str(here / "login_failure.png"),
                        help="failure screenshot path")
    return parser.parse_args(argv)


def main(argv: Optional[list] = None) -> int:
    args = parse_args(argv)
    log = setup_logging(Path(args.log_file))
    log.debug("---- run started (pid %s) ----", os.getpid())

    try:
        email, password = get_credentials(args, log)
    except LoginError as exc:
        log.error("%s", exc)
        return 2

    brave_path = find_brave(args.brave_path)
    if args.brave_path and not brave_path:
        log.error("Brave binary not found at: %s", args.brave_path)
        return 2
    log.debug("brave binary: %s", brave_path or "<bundled chromium fallback>")

    retries = max(1, args.retries)
    for attempt in range(1, retries + 1):
        log.info("attempt %d/%d — logging in as %s%s …",
                 attempt, retries, email, " (headless)" if args.headless else "")
        try:
            with sync_playwright() as playwright:
                browser = launch_browser(playwright, brave_path, args.headless, log)
                try:
                    attempt_login(
                        browser=browser,
                        email=email,
                        password=password,
                        remember=args.remember,
                        timeout_s=args.timeout,
                        screenshot_path=Path(args.screenshot),
                        log=log,
                    )
                finally:
                    browser.close()
            log.info("SUCCESS: logged in to admin.alwaysdata.com")
            return 0
        except InvalidCredentials as exc:
            log.error("FAILURE: invalid credentials — %s", exc)
            return 1
        except TwoFactorRequired as exc:
            log.error("FAILURE: %s", exc)
            return 4
        except (TransientLoginError, PlaywrightError) as exc:
            log.warning("attempt %d failed: %s", attempt, exc)
            if attempt < retries:
                wait = 2 * attempt
                log.info("retrying in %ds …", wait)
                time.sleep(wait)
        except KeyboardInterrupt:
            log.warning("interrupted by user")
            return 3

    log.error("FAILURE: all %d attempts exhausted", retries)
    return 3


if __name__ == "__main__":
    sys.exit(main())
