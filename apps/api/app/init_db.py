"""Create local MVP tables. Use migrations before production deployment."""
from app.db import Base, engine
from app import models  # noqa: F401 - register model metadata


def main() -> None:
    Base.metadata.create_all(bind=engine)
    print("Database tables created/verified.")


if __name__ == "__main__":
    main()
