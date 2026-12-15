import subprocess
from pathlib import Path

import pytest

DATA_FOLDER = Path(__file__).parent / "data"


def self_signed_certificate(key: Path, certificate: Path):
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-nodes",
            "-days",
            "2",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(certificate),
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        capture_output=True,
    )


@pytest.fixture(scope="session", autouse=True)
def tls_certificates():
    """
    The SSL test server's certificate (ok) and another one that doesn't sign it (wrong), made
    on every run so they never expire. They are ignored by git
    """
    self_signed_certificate(DATA_FOLDER / "ok.key", DATA_FOLDER / "ok.crt")
    self_signed_certificate(DATA_FOLDER / "other.key", DATA_FOLDER / "wrong.crt")
