from __future__ import annotations

import os
from typing import Any

from flask import Flask, jsonify, request
from sqlalchemy import DateTime, Integer, String, create_engine, func, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column


class Base(DeclarativeBase):
    """Base declarative class for SQLAlchemy models."""


class Item(Base):
    """Demo resource stored in PostgreSQL (or SQLite in local unit tests)."""

    __tablename__ = "items"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(120), nullable=False)
    created_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize item to a JSON-compatible dictionary."""
        return {
            "id": self.id,
            "title": self.title,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__)

    default_db_url = os.environ.get("DATABASE_URL", "sqlite:///local_dev.db")
    app.config.from_mapping(
        DATABASE_URL=default_db_url,
        TESTING=False,
    )
    if test_config:
        app.config.update(test_config)

    engine = create_engine(app.config["DATABASE_URL"], pool_pre_ping=True)
    app.extensions["db_engine"] = engine

    # Ensure tables exist for the demo application
    Base.metadata.create_all(engine)

    @app.get("/")
    def index():
        return jsonify(
            {
                "service": "devsecops-demo-api",
                "status": "running",
                "endpoints": ["/health", "/api/items"],
            }
        )

    @app.get("/health")
    def health():
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return jsonify({"status": "ok", "database": "connected"}), 200
        except Exception:
            return jsonify({"status": "degraded", "database": "unavailable"}), 503

    @app.get("/api/items")
    def list_items():
        with Session(engine) as session:
            items = session.scalars(select(Item).order_by(Item.id.asc())).all()
            return jsonify({"items": [item.to_dict() for item in items]}), 200

    @app.post("/api/items")
    def create_item():
        payload = request.get_json(silent=True) or {}
        raw_title = payload.get("title")
        if not isinstance(raw_title, str) or not raw_title.strip():
            return jsonify({"error": "Le champ 'title' est requis."}), 400

        title = raw_title.strip()
        if len(title) > 120:
            return jsonify({"error": "Le champ 'title' ne doit pas dépasser 120 caractères."}), 400

        with Session(engine) as session:
            item = Item(title=title)
            session.add(item)
            session.commit()
            session.refresh(item)
            return jsonify(item.to_dict()), 201

    return app

