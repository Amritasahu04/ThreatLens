import sqlite3

from pathlib import Path
from contextlib import contextmanager


PROJECT_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_DB_PATH = (
    PROJECT_ROOT / "data" / "threatlens.db"
)


class Database:

    def __init__(self, path=None):

        self.path = Path(
            path if path is not None else DEFAULT_DB_PATH
        )

    @contextmanager
    def connect(self):

        self.path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        connection = sqlite3.connect(
            str(self.path),
            timeout=10
        )

        connection.row_factory = sqlite3.Row

        try:

            connection.execute("PRAGMA foreign_keys = ON")

            yield connection

            connection.commit()

        except Exception:

            connection.rollback()
            raise

        finally:

            connection.close()

    def initialize(self):

        with self.connect() as connection:

            connection.executescript("""
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    target_url TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    completed_at TEXT,
                    total_findings INTEGER NOT NULL,
                    report_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS
                idx_scans_target_created
                ON scans(target_url, created_at);

                CREATE INDEX IF NOT EXISTS
                idx_scans_status
                ON scans(status);
            """)