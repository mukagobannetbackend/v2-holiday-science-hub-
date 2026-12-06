import re

import pytest

from app import create_app


@pytest.fixture()
def csrf_client(tmp_path):
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "csrf-security-test-secret",
        "DATABASE_PATH": str(tmp_path / "csrf-test.db"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "SEED_DEMO_DATA": False,
        "WTF_CSRF_ENABLED": True,
    })
    return app.test_client()


def test_platform_login_rejects_post_without_csrf_token(csrf_client):
    response = csrf_client.post(
        "/platform/login",
        data={
            "email": "admin@example.test",
            "password": "incorrect-password",
        },
    )

    assert response.status_code == 400
    assert b"CSRF" in response.data or b"csrf" in response.data


def test_platform_login_accepts_valid_csrf_token(csrf_client):
    page = csrf_client.get("/platform/login")
    assert page.status_code == 200

    match = re.search(
        rb'name="csrf_token"\s+value="([^"]+)"',
        page.data,
    )
    assert match is not None

    response = csrf_client.post(
        "/platform/login",
        data={
            "csrf_token": match.group(1).decode(),
            "email": "admin@example.test",
            "password": "incorrect-password",
        },
    )

    assert response.status_code == 200
    assert b"Platform sign-in failed" in response.data
