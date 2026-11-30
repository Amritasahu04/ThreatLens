"""Separate local dashboard entry point; preserves the original application."""
from backend.main import app
from backend.api.dashboard import router

app.include_router(router)
