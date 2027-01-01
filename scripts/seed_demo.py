"""Seed development demo accounts and synthetic sample tickets.

Usage:
  python scripts/seed_demo.py
"""

from __future__ import annotations

import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app.core.config import get_settings
from app.db.session import Base, SessionLocal, engine
import app.models  # noqa: F401
from app.services.key_service import sync_signing_keys_metadata
from app.services.seed_service import seed_sample_data, seed_users


def main() -> None:
    settings = get_settings()
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        sync_signing_keys_metadata(db)
        users = seed_users(db)
        if settings.is_production:
            print(f"Production mode: bootstrapped {len(users)} user(s) from environment variables only.")
        else:
            seed_sample_data(db, users)
            print("Development demo seeding complete.")
            print("Demo accounts (LOCAL DEV ONLY):")
            print("  Admin:     admin_demo     / RailGuard@Admin2027!")
            print("  Operator:  operator_demo  / RailGuard@Oper2027!")
            print("  Inspector: inspector_demo / RailGuard@Insp2027!")
    finally:
        db.close()


if __name__ == "__main__":
    main()
