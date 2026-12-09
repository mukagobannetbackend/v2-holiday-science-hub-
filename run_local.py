import os
import sys
import secrets
from pathlib import Path

from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parent
INSTANCE = ROOT / "instance"

# Create local storage directories.
INSTANCE.mkdir(parents=True, exist_ok=True)

# Never inherit production or PostgreSQL test database connections.
os.environ.pop("DATABASE_URL", None)
os.environ.pop("HSH_TEST_DATABASE_URL", None)

# Explicit local-only configuration.
os.environ["APP_ENV"] = "development"
os.environ.setdefault(
    "HSH_PUBLIC_BASE_URL", "http://127.0.0.1:5000"
)
os.environ["HUB_DATABASE_PATH"] = str(
    INSTANCE / "control-centre-preview.db"
)
os.environ["HUB_UPLOAD_DIR"] = str(
    INSTANCE / "control-centre-preview-uploads"
)
os.environ["SEED_DEMO_DATA"] = "false"


def local_secret(filename, generator):
    path = INSTANCE / filename

    if path.exists():
        value = path.read_text().strip()
    else:
        value = generator()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as file:
            file.write(value)

    os.chmod(path, 0o600)
    return value


# Stable local-only keys, retained across Codespace restarts.
flask_key = local_secret(
    "local_flask_secret.key",
    lambda: secrets.token_urlsafe(48)
)

mfa_key = local_secret(
    "local_mfa_encryption.key",
    lambda: Fernet.generate_key().decode()
)

# Validate the local MFA encryption key.
Fernet(mfa_key.encode())

os.environ["FLASK_SECRET_KEY"] = flask_key
os.environ["MFA_ENCRYPTION_KEY"] = mfa_key

# Import only after local configuration is established.
from app import create_app

app = create_app()

if len(sys.argv) > 1:
    if sys.argv[1] == "create-admin" and len(sys.argv) == 2:
        app.cli.main(
            args=["create-platform-admin"],
            prog_name="python run_local.py"
        )
    else:
        print("Usage:")
        print("  python run_local.py")
        print("  python run_local.py create-admin")
        sys.exit(2)
else:
    print("\nHoliday Science Hub local preview")
    print("Database: instance/control-centre-preview.db")
    print("Address: http://127.0.0.1:5000")
    print("Platform login: /platform/login")
    print("Press CTRL+C to stop.\n")

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False,
        use_reloader=False
    )
