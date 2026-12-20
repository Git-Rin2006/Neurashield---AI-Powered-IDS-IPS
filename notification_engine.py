#!/usr/bin/env python3
"""Bounded Telegram/HTTPS-webhook delivery with a safe console fallback."""

from __future__ import annotations

import json
import os
import re
import threading
import urllib.parse
import urllib.request
from typing import Dict, Any, Optional

TELEGRAM_BOT_TOKEN = os.environ.get("NEURASHIELD_TELEGRAM_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("NEURASHIELD_TELEGRAM_CHAT_ID", "")
_dispatch_slots = threading.BoundedSemaphore(4)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Tokens and incident evidence must not be forwarded to a redirected host.
        return None


def _plain(value: Any, limit: int = 700) -> str:
    text = str(value if value is not None else "Not recorded")
    # No ANSI escapes, embedded line prefixes or control characters in logs.
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
    return "".join(char if char.isprintable() else " " for char in text)[:limit]


def _markdown(value: str) -> str:
    return re.sub(r"([_*\[\]()~`>#+\-=|{}.!\\])", r"\\\1", value)


class NotificationEngine:
    """Synchronous, no-retry dispatch: at most four concurrent calls, two channels.

    Every channel has a <=5 second timeout and a bounded response/payload. Failed
    or unconfigured remote delivery logs the actual alert/action locally. No
    exception message, token-bearing URL or remote response is put in error logs.
    """

    def __init__(self, bot_token: Optional[str] = None, chat_id: Optional[str] = None,
                 *, webhook_url: Optional[str] = None):
        self.bot_token = bot_token if bot_token is not None else os.environ.get("NEURASHIELD_TELEGRAM_TOKEN", TELEGRAM_BOT_TOKEN)
        self.chat_id = chat_id if chat_id is not None else os.environ.get("NEURASHIELD_TELEGRAM_CHAT_ID", TELEGRAM_CHAT_ID)
        self.webhook_url = webhook_url if webhook_url is not None else os.environ.get("NEURASHIELD_WEBHOOK_URL", "")
        try:
            self.timeout = max(0.1, min(float(os.environ.get("NEURASHIELD_NOTIFICATION_TIMEOUT", "3")), 5.0))
        except ValueError:
            self.timeout = 3.0
        self._opener = urllib.request.build_opener(_NoRedirect())

    def _fields(self, incident: Dict[str, Any]) -> Dict[str, str]:
        fields = {key: _plain(incident.get(key) or default, 500 if key == "evidence" else 160) for key, default in (
            ("threat", "UNKNOWN_THREAT"), ("severity", "UNKNOWN"), ("rule_id", "Not recorded"),
            ("source_ip", "Not recorded"), ("detection_method", "Not recorded"),
            ("evidence", "No evidence summary provided"), ("action_taken", "Not recorded"),
        )}
        for key, value in fields.items():
            if self.bot_token:
                value = value.replace(self.bot_token, "[REDACTED]")
            fields[key] = value
        return fields

    @staticmethod
    def _message(fields: Dict[str, str], markdown: bool = False) -> str:
        labels = {"threat": "Threat", "severity": "Severity", "rule_id": "Rule ID", "source_ip": "Source IP",
                  "detection_method": "Detection", "evidence": "Evidence", "action_taken": "Action"}
        esc = _markdown if markdown else lambda value: value
        return "NEURASHIELD SECURITY ALERT\n" + "\n".join(f"{label}: {esc(fields[key])}" for key, label in labels.items())

    def _post(self, url: str, payload: Dict[str, Any], channel: str) -> Dict[str, Any]:
        encoded = json.dumps(payload, ensure_ascii=True).encode("utf-8")
        if len(encoded) > 16384:
            return {"sent": False, "channel": channel, "status": "PAYLOAD_TOO_LARGE"}
        request = urllib.request.Request(url, data=encoded, headers={"Content-Type": "application/json"}, method="POST")
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                code = response.status
                body = response.read(8193)
                if len(body) > 8192:
                    return {"sent": False, "channel": channel, "status": "RESPONSE_TOO_LARGE"}
                if not 200 <= code < 300:
                    return {"sent": False, "channel": channel, "status": f"HTTP_{code}"}
                if channel == "TELEGRAM":
                    try:
                        result = json.loads(body)
                        if not isinstance(result, dict) or result.get("ok") is not True:
                            return {"sent": False, "channel": channel, "status": "API_REJECTED"}
                    except (ValueError, UnicodeError):
                        return {"sent": False, "channel": channel, "status": "INVALID_RESPONSE"}
                return {"sent": True, "channel": channel, "status": "DELIVERED"}
        except Exception as exc:
            category = type(exc).__name__
            print(f"[NOTIFICATION ERROR] {channel} dispatch failed ({category}).")
            return {"sent": False, "channel": channel, "status": "DISPATCH_FAILED", "error": category}

    def send_alert(self, incident: Dict[str, Any]) -> Dict[str, Any]:
        fields = self._fields(incident)

        def console() -> None:
            print(f"[NOTIFICATION DISPATCH] Alert logged locally:\n{self._message(fields)}")

        if not _dispatch_slots.acquire(blocking=False):
            console()
            return {"sent": False, "channel": "CONSOLE_LOG", "status": "DISPATCH_BUSY", "console_logged": True}
        try:
            channels = []
            if self.bot_token and self.chat_id:
                if re.fullmatch(r"[A-Za-z0-9_:-]{1,256}", self.bot_token) is None:
                    channels.append({"sent": False, "channel": "TELEGRAM", "status": "INVALID_CONFIGURATION"})
                else:
                    channels.append(self._post(f"https://api.telegram.org/bot{self.bot_token}/sendMessage", {
                        "chat_id": _plain(self.chat_id, 128), "text": self._message(fields, markdown=True), "parse_mode": "MarkdownV2"
                    }, "TELEGRAM"))
            if self.webhook_url:
                try:
                    parsed = urllib.parse.urlsplit(self.webhook_url)
                    valid_url = (parsed.scheme == "https" and bool(parsed.hostname)
                                 and not parsed.username and not parsed.password and not parsed.fragment
                                 and not any(char.isspace() or ord(char) < 32 for char in self.webhook_url))
                except (ValueError, TypeError):
                    valid_url = False
                if not valid_url:
                    channels.append({"sent": False, "channel": "WEBHOOK", "status": "HTTPS_REQUIRED"})
                else:
                    channels.append(self._post(self.webhook_url, {"event": "security_incident", "incident": fields,
                                                                "text": self._message(fields)}, "WEBHOOK"))
            if not channels:
                console()
                return {"sent": True, "channel": "CONSOLE_LOG", "status": "LOGGED_LOCAL", "console_logged": True,
                        "message": "Notification logged locally; configure Telegram or an HTTPS webhook for remote delivery."}
            if not all(item["sent"] for item in channels):
                console()
            if len(channels) == 1:
                return {**channels[0], "console_logged": not channels[0]["sent"]}
            sent = all(item["sent"] for item in channels)
            return {"sent": sent, "channel": "MULTI", "status": "DELIVERED" if sent else "PARTIAL_OR_FAILED",
                    "channels": channels, "console_logged": not sent}
        finally:
            _dispatch_slots.release()


_notifier = NotificationEngine()


def send_security_notification(incident: Dict[str, Any]) -> Dict[str, Any]:
    """Compatibility helper for the configured notification engine."""
    return _notifier.send_alert(incident)
