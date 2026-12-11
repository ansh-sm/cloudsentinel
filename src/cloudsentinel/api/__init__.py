"""Versioned FastAPI service exposing CloudSentinel posture, findings, history, and async scans."""

from cloudsentinel.api.app import create_app

__all__ = ["create_app"]
