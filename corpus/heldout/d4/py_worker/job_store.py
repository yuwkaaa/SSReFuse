"""In-memory job storage helper for the D4 Python worker app."""
from __future__ import annotations

JOBS: dict[str, str] = {}


def put_job(url: str) -> str:
    job_id = str(len(JOBS) + 1)
    JOBS[job_id] = url
    return job_id


def get_job(job_id: str) -> str:
    return JOBS.get(job_id, "")
