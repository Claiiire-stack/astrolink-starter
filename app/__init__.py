"""
App factory. This wires up Flask, the database, and login management.
You shouldn't need to change this file.
"""

import os
from flask import Flask
from flask_login import LoginManager
from app.models import db, bcrypt, User


def create_app():
    app = Flask(__name__)

    secret = os.environ.get("SECRET_KEY", "")
    if secret in ("", "dev-key-change-me", "change-this-to-something-random"):
        raise RuntimeError("SECRET_KEY is not set to a real random value. Put one in .env")
    app.config["SECRET_KEY"] = secret
    from flask_wtf.csrf import CSRFProtect
    CSRFProtect(app)

    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
        "DATABASE_URL", "sqlite:///astrolink.db"
    )
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    db.init_app(app)
    bcrypt.init_app(app)

    login_manager = LoginManager()
    login_manager.login_view = "auth.login"
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id):
        user = db.session.get(User, int(user_id))
        if user and user.employment_status != "employed":
            return None
        return user

    # Auth routes (login, register, logout) — provided for you
    from app.auth import auth_bp
    app.register_blueprint(auth_bp)

    # Your routes go here — register new blueprints below
    # Example:
    #   from app.your_feature import your_bp
    #   app.register_blueprint(your_bp)
    from app.stations import stations_bp
    app.register_blueprint(stations_bp)
    from app.commands import commands_bp
    app.register_blueprint(commands_bp)
    from app.approvals import approvals_bp
    app.register_blueprint(approvals_bp)

    with app.app_context():
        db.create_all()

    return app
