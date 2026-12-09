import os
from pathlib import Path
from dotenv import load_dotenv

# Load environment variables from .env file
base_dir = Path(__file__).resolve().parent.parent
load_dotenv(base_dir / ".env")

PORT = int(os.getenv("PORT", "8000"))
HOST = os.getenv("HOST", "127.0.0.1")

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "ALLOWED_ORIGINS",
        "http://localhost:8501,http://127.0.0.1:8501,http://localhost:8000,http://127.0.0.1:8000",
    ).split(",")
    if origin.strip()
]

JWT_EXPIRE_SECONDS = int(os.getenv("JWT_EXPIRE_SECONDS", "28800"))

DATABASE_PATH = str(base_dir / "data" / "analyses.db")
JWT_SECRET_PATH = str(base_dir / "data" / ".jwt_secret")
Path(base_dir / "data").mkdir(parents=True, exist_ok=True)
