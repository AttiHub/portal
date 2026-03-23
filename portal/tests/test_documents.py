import pytest
import io
from tests.conftest import login_user


class TestDocumentList:

    def test_list_requires_auth(self, client):
        resp = client.get("/api/documents/")
        assert resp.status_code in (302, 401)

    def test_list_documents(self, client, admin_user, sample_document):
        login_user(client, "testadmin", "TestAdmin2024!")
        resp = client.get("/api/documents/")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "documents" in data
        assert data["total"] >= 1

    def test_list_with_search(self, client, admin_user, sample_document):
        login_user(client, "testadmin", "TestAdmin2024!")
        resp = client.get("/api/documents/?q=Intelligence")
        assert resp.status_code == 200

    def test_list_filtered_by_status(self, client, admin_user, sample_document):
        login_user(client, "testadmin", "TestAdmin2024!")
        resp = client.get("/api/documents/?status=DRAFT")
        assert resp.status_code == 200


class TestDocumentAccess:

    def test_get_document(self, client, admin_user, sample_document):
        login_user(client, "testadmin", "TestAdmin2024!")
        resp = client.get("/api/documents/%s" % sample_document.uuid)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["title"] == "Test Intelligence Report"

    def test_get_nonexistent_document(self, client, admin_user):
        login_user(client, "testadmin", "TestAdmin2024!")
        resp = client.get("/api/documents/00000000-0000-0000-0000-000000000000")
        assert resp.status_code == 404


class TestDocumentUpload:

    def test_upload_requires_file(self, client, admin_user):
        login_user(client, "testadmin", "TestAdmin2024!")
        resp = client.post("/api/documents/", data={})
        assert resp.status_code == 400

    def test_upload_rejects_bad_extension(self, client, admin_user):
        login_user(client, "testadmin", "TestAdmin2024!")
        data = {
            "file": (io.BytesIO(b"test"), "malware.exe"),
            "title": "Test",
            "classification": "0",
        }
        resp = client.post("/api/documents/", data=data, content_type="multipart/form-data")
        assert resp.status_code == 400


class TestDocumentUpdate:

    def test_update_document(self, client, admin_user, sample_document):
        login_user(client, "testadmin", "TestAdmin2024!")
        resp = client.put(
            "/api/documents/%s" % sample_document.uuid,
            json={"title": "Updated Title"},
            content_type="application/json"
        )
        assert resp.status_code == 200

    def test_analyst_cannot_update_others_doc(self, client, analyst_user, sample_document):
        login_user(client, "testanalyst", "TestAnalyst2024!")
        resp = client.put(
            "/api/documents/%s" % sample_document.uuid,
            json={"title": "Hacked Title"},
            content_type="application/json"
        )
        assert resp.status_code == 403
