"""Phase 1 must keep working exactly as before."""


def test_health(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["app"] == "YOUSSEF AI"
    assert body["provider"] == "mock"


def test_index_page(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "YOUSSEF AI" in response.text


def test_static_file(client):
    response = client.get("/static/index.html")
    assert response.status_code == 200
    assert "YOUSSEF AI" in response.text


def test_memory_crud(client):
    created = client.post("/api/memories", json={"content": "الاختبار بيحب القهوة السادة"})
    assert created.status_code == 200
    assert created.json() == {"saved": True}

    listed = client.get("/api/memories")
    assert listed.status_code == 200
    items = listed.json()
    assert any("القهوة السادة" in item["content"] for item in items)

    memory_id = items[0]["id"]
    deleted = client.delete(f"/api/memories/{memory_id}")
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True}


def test_chat_with_mock_provider(client):
    response = client.post("/api/chat", json={"message": "ازيك يا يوسف"})
    assert response.status_code == 200
    body = response.json()
    assert body["conversation_id"] >= 1
    assert "وضع الاختبار" in body["answer"]


def test_chat_rejects_empty_message(client):
    response = client.post("/api/chat", json={"message": ""})
    assert response.status_code == 422


def test_conversation_history(client):
    sent = client.post("/api/chat", json={"message": "جملة للاختبار"})
    conversation_id = sent.json()["conversation_id"]

    history = client.get(f"/api/conversations/{conversation_id}")
    assert history.status_code == 200
    roles = [item["role"] for item in history.json()]
    assert roles == ["user", "assistant"]

    listing = client.get("/api/conversations")
    assert listing.status_code == 200
    assert any(item["id"] == conversation_id for item in listing.json())
