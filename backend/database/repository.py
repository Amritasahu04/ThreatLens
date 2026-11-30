from backend.database.connection import Database

from backend.models.scan import ScanResult, ScanStatus
from backend.utils.url_utils import normalize_url


class ScanRepository:

    def __init__(self, database=None):

        self.database = (
            database if database is not None
            else Database()
        )

        self.database.initialize()

    def save(self, scan: ScanResult):

        with self.database.connect() as connection:

            connection.execute(
                """
                INSERT INTO scans (
                    id,
                    target_url,
                    status,
                    created_at,
                    completed_at,
                    total_findings,
                    report_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    completed_at = excluded.completed_at,
                    total_findings = excluded.total_findings,
                    report_json = excluded.report_json
                """,
                (
                    scan.id,
                    scan.target.url,
                    scan.status.value,
                    scan.created_at.isoformat(),
                    (
                        scan.completed_at.isoformat()
                        if scan.completed_at else None
                    ),
                    scan.total_findings,
                    scan.model_dump_json()
                )
            )

        return scan.id

    def get(self, scan_id: str) -> ScanResult | None:

        with self.database.connect() as connection:

            row = connection.execute(
                """
                SELECT report_json
                FROM scans
                WHERE id = ?
                """,
                (scan_id,)
            ).fetchone()

        if row is None:
            return None

        return ScanResult.model_validate_json(
            row["report_json"]
        )

    def history(
        self,
        target_url: str,
        limit: int = 50,
        completed_only: bool = True
    ) -> list[ScanResult]:

        target_url = normalize_url(target_url)
        limit = max(1, min(limit, 500))

        query = """
            SELECT report_json
            FROM scans
            WHERE target_url = ?
        """

        parameters = [target_url]

        if completed_only:

            query += " AND status = ?"

            parameters.append(
                ScanStatus.COMPLETED.value
            )

        query += """
            ORDER BY created_at DESC, id DESC
            LIMIT ?
        """

        parameters.append(limit)

        with self.database.connect() as connection:

            rows = connection.execute(
                query,
                parameters
            ).fetchall()

        return [
            ScanResult.model_validate_json(
                row["report_json"]
            )
            for row in rows
        ]

    def delete(self, scan_id: str) -> bool:

        with self.database.connect() as connection:

            cursor = connection.execute(
                "DELETE FROM scans WHERE id = ?",
                (scan_id,)
            )

            return cursor.rowcount > 0