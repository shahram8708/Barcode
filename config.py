import os
from datetime import timedelta


class Config:
    SECRET_KEY = os.environ.get("BARCODE_SECRET_KEY", "change-this-secret")
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "BARCODE_DATABASE_URI", f"sqlite:///{os.path.join(os.path.dirname(__file__), 'barcode.db')}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    ADMIN_USERNAME = os.environ.get("BARCODE_ADMIN_USER", "admin")
    ADMIN_PASSWORD_HASH = os.environ.get(
        "BARCODE_ADMIN_PASS_HASH",
        # Default: password is admin123; override via env BARCODE_ADMIN_PASS_HASH with werkzeug hashed value.
        "scrypt:32768:8:1$562XROIT47hiZn3q$182c3f7527f7daa6897d66bc42571a694a8d43c118391d68ea1b470f5ed35f99d37f77393d285731c8cfab804547eb5c08413d44dc6e01eaa4383bb6e1fffc28",
    )
    PORT = int(os.environ.get("BARCODE_PORT", 8000))
    API_RATE_LIMIT_MAX = int(os.environ.get("BARCODE_API_RATE_MAX", 30))
    API_RATE_LIMIT_WINDOW = int(os.environ.get("BARCODE_API_RATE_WINDOW", 60))
    SESSION_PERMANENT = False
    PERMANENT_SESSION_LIFETIME = timedelta(hours=4)
