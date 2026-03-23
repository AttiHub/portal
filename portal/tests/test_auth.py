import pytest
from tests.conftest import login_user


class TestLogin:

    def test_login_page_renders(self, client):
        resp = client.get("/login")
        assert resp.status_code == 200

    def test_login_success(self, client, admin_user):
        resp = login_user(client, "testadmin", "TestAdmin2024!")
        assert resp.status_code in (302, 200)

    def test_login_bad_password(self, client, admin_user):
        resp = login_user(client, "testadmin", "wrongpassword")
        assert resp.status_code == 401

    def test_login_nonexistent_user(self, client):
        resp = login_user(client, "nobody", "password")
        assert resp.status_code == 401

    def test_account_lockout(self, client, admin_user):
        for _ in range(6):
            login_user(client, "testadmin", "wrongpassword")
        resp = login_user(client, "testadmin", "TestAdmin2024!")
        assert resp.status_code == 403


class TestTokenAuth:

    def test_get_token(self, client, admin_user):
        resp = client.post("/api/auth/token",
                           json={"username": "testadmin", "password": "TestAdmin2024!"},
                           content_type="application/json")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "token" in data

    def test_token_bad_credentials(self, client, admin_user):
        resp = client.post("/api/auth/token",
                           json={"username": "testadmin", "password": "wrong"},
                           content_type="application/json")
        assert resp.status_code == 401


class TestPasswordChange:

    def test_change_password_too_short(self, client, admin_user):
        login_user(client, "testadmin", "TestAdmin2024!")
        resp = client.post("/api/auth/change-password",
                           json={"current_password": "TestAdmin2024!", "new_password": "short"},
                           content_type="application/json")
        assert resp.status_code == 400
