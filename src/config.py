from pathlib import Path
import os
from dotenv import load_dotenv

# 1. Project root & load .env credentials
PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

# 2. Central DATASET_SIZE switch ("sample" | "8gb" | "20gb")
VALID_SIZES = ("sample", "8gb", "20gb")
DATASET_SIZE = os.getenv("DATASET_SIZE", "sample").strip().lower()
if DATASET_SIZE not in VALID_SIZES:
    raise ValueError(f"DATASET_SIZE must be one of {VALID_SIZES}, got: {DATASET_SIZE!r}")

# 3. Data & output paths (automatically adapt to DATASET_SIZE)
DATA_DIR = PROJECT_ROOT / "data"
RAW_DATA_DIR = DATA_DIR / "sample" if DATASET_SIZE == "sample" else DATA_DIR / "raw" / DATASET_SIZE
PROCESSED_DIR = DATA_DIR / "processed" / DATASET_SIZE
REJECTS_DIR = DATA_DIR / "rejects" / DATASET_SIZE
EXPORTS_DIR = DATA_DIR / "exports" / DATASET_SIZE
REPORTS_DIR = PROJECT_ROOT / "reports" / DATASET_SIZE

# 4. Reproducibility & ETL constants
RANDOM_SEED = 42
CHUNK_SIZE = 100_000
PARSER_VERSION = "1.0.0"

# 5. Database connections (credentials loaded from .env)
MONGO_USER = os.getenv("MONGO_ROOT_USER", "iot_admin")
MONGO_PASSWORD = os.getenv("MONGO_ROOT_PASSWORD", "")
MONGO_PORT = int(os.getenv("MONGO_PORT", "27017"))
MONGO_DB = f"{os.getenv('MONGO_DB', 'iot23')}_{DATASET_SIZE}"
MONGO_URI = f"mongodb://{MONGO_USER}:{MONGO_PASSWORD}@localhost:{MONGO_PORT}/?authSource=admin"

NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "")
NEO4J_BOLT_PORT = int(os.getenv("NEO4J_BOLT_PORT", "7687"))
NEO4J_URI = f"bolt://localhost:{NEO4J_BOLT_PORT}"

REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD", "")


def ensure_output_dirs() -> None:
    """Create output folders for the active DATASET_SIZE if missing."""
    for folder in (PROCESSED_DIR, REJECTS_DIR, EXPORTS_DIR, REPORTS_DIR):
        folder.mkdir(parents=True, exist_ok=True)


if __name__ == "__main__":
    print(f"PROJECT_ROOT  : {PROJECT_ROOT}")
    print(f"DATASET_SIZE  : {DATASET_SIZE}")
    print(f"RAW_DATA_DIR  : {RAW_DATA_DIR}")
    print(f"PROCESSED_DIR : {PROCESSED_DIR}")
    print(f"MONGO_DB      : {MONGO_DB}")
    print(f"NEO4J_URI     : {NEO4J_URI}")
    print(f"REDIS         : {REDIS_HOST}:{REDIS_PORT}")
    print(f"RANDOM_SEED   : {RANDOM_SEED}")