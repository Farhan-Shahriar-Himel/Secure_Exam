import json
from secureexam import create_app


def test_registration_downloads_private_key_and_attacker_can_login(tmp_path):
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret",
        "DATABASE": str(tmp_path / "test.sqlite3"),
    })
    client = app.test_client()
    response = client.post("/register", data={
        "name": "Attacker Demo", "password": "strong-pass-123", "role": "attacker"
    }, follow_redirects=True)
    assert response.status_code == 200
    login = client.post("/login", data={"name": "Attacker Demo", "password": "strong-pass-123"})
    assert login.status_code == 302
    dashboard = client.get("/attacker")
    assert dashboard.status_code == 200
    assert b"Intercepted messages" in dashboard.data


def test_controller_registration_returns_private_key_json(tmp_path):
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret",
        "DATABASE": str(tmp_path / "test.sqlite3"),
    })
    response = app.test_client().post("/register", data={
        "name": "Test Controller", "password": "strong-pass-123",
        "role": "controller", "key_size": "48"
    })
    assert response.status_code == 200
    payload = json.loads(response.data)
    assert payload["type"] == "secureexam-private-key"
    assert payload["private_key"]["n"]
    assert payload["private_key"]["p"]


def test_teacher_to_controller_encrypted_delivery(tmp_path):
    from io import BytesIO
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret",
        "DATABASE": str(tmp_path / "workflow.sqlite3"),
    })
    client = app.test_client()

    teacher_response = client.post("/register", data={
        "name": "Dr. Example", "password": "teacher-pass-123", "role": "teacher"
    })
    teacher_keys = json.loads(teacher_response.data)
    controller_response = client.post("/register", data={
        "name": "Test Controller", "password": "controller-pass-123",
        "role": "controller", "key_size": "48"
    })
    controller_keys = json.loads(controller_response.data)

    with app.app_context():
        from secureexam.db import get_db
        teacher_id = get_db().execute("SELECT id FROM users WHERE name='Dr. Example'").fetchone()[0]
        controller_id = get_db().execute("SELECT id FROM users WHERE name='Test Controller'").fetchone()[0]

    client.post("/login", data={"name": "Dr. Example", "password": "teacher-pass-123"})
    upload = client.post("/upload", data={
        "receiver_id": str(controller_id),
        "paper": (BytesIO(b"CSE-321 final exam paper"), "CSE-321_Final.txt"),
        "teacher_key": (BytesIO(json.dumps(teacher_keys).encode()), "teacher_private.json"),
    }, content_type="multipart/form-data")
    assert upload.status_code == 200
    assert b"Paper encrypted and sent" in upload.data

    with app.app_context():
        paper = get_db().execute("SELECT id,ciphertext FROM papers WHERE sender_id=?", (teacher_id,)).fetchone()
        assert paper is not None
        assert b"CSE-321 final exam paper" not in paper["ciphertext"].encode()

    client.post("/login", data={"name": "Test Controller", "password": "controller-pass-123"})
    opened = client.post(f"/open/{paper['id']}", data={
        "controller_key": (BytesIO(json.dumps(controller_keys).encode()), "controller_private.json")
    }, content_type="multipart/form-data")
    assert opened.status_code == 200
    assert opened.data == b"CSE-321 final exam paper"

    with app.app_context():
        assert get_db().execute("SELECT status FROM papers WHERE id=?", (paper["id"],)).fetchone()[0] == "Verified"
