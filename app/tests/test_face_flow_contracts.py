def test_face_login_start(client):
    response = client.post("/auth/login/face/start", json={
        "username_or_email": "john@example.com"
    })
    assert response.status_code == 200
    data = response.json()
    assert "session_id" in data
    assert len(data["challenge_sequence"]) >= 1