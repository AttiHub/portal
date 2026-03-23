import pytest
from tests.conftest import login_user


class TestPersonnelList:

    def test_list_requires_auth(self, client):
        resp = client.get("/api/personnel/")
        assert resp.status_code in (302, 401)

    def test_list_personnel(self, client, admin_user):
        login_user(client, "testadmin", "TestAdmin2024!")
        resp = client.get("/api/personnel/")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "personnel" in data

    def test_search_by_name(self, client, admin_user):
        login_user(client, "testadmin", "TestAdmin2024!")
        resp = client.get("/api/personnel/search?q=Admin&field=name")
        assert resp.status_code == 200


class TestPersonnelManagement:

    def test_get_person(self, client, admin_user):
        login_user(client, "testadmin", "TestAdmin2024!")
        resp = client.get("/api/personnel/%s" % admin_user.uuid)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["username"] == "testadmin"

    def test_create_person_requires_admin(self, client, analyst_user):
        login_user(client, "testanalyst", "TestAnalyst2024!")
        resp = client.post("/api/personnel/",
                           json={
                               "username": "newuser",
                               "email": "new@meridian.mil",
                               "first_name": "New",
                               "last_name": "User",
                           },
                           content_type="application/json")
        assert resp.status_code == 403

    def test_create_person_as_admin(self, client, admin_user):
        login_user(client, "testadmin", "TestAdmin2024!")
        resp = client.post("/api/personnel/",
                           json={
                               "username": "newperson",
                               "email": "newperson@meridian.mil",
                               "first_name": "New",
                               "last_name": "Person",
                               "role": "ANALYST",
                               "clearance_level": 3,
                           },
                           content_type="application/json")
        assert resp.status_code == 201
        data = resp.get_json()
        assert "temporary_password" in data

    def test_update_own_profile(self, client, analyst_user):
        login_user(client, "testanalyst", "TestAnalyst2024!")
        resp = client.put(
            "/api/personnel/%s" % analyst_user.uuid,
            json={"phone_dsn": "555-0199"},
            content_type="application/json"
        )
        assert resp.status_code == 200


class TestBulkUpdate:

    def test_bulk_update_requires_admin(self, client, analyst_user):
        login_user(client, "testanalyst", "TestAnalyst2024!")
        resp = client.post("/api/personnel/bulk-update",
                           json={"updates": []},
                           content_type="application/json")
        assert resp.status_code == 403
