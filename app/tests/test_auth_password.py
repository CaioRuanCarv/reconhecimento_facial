def test_login_password_invalid(client):
    response = client.post("/auth/login/password", json={
        "username_or_email": "john@example.com",
        "password": "wrong-password"
    })
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "AUTH_INVALID_CREDENTIALS"