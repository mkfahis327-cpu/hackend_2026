import pytest
from fastapi.testclient import TestClient
from app.main import app, validate_public_target

client=TestClient(app)

def test_health_endpoint():
    response=client.get('/api/health')
    assert response.status_code==200
    assert response.json()['status']=='ok'

def test_reject_localhost():
    with pytest.raises(Exception):
        validate_public_target('http://localhost')

def test_reject_non_http_scheme():
    with pytest.raises(Exception):
        validate_public_target('file:///etc/passwd')
