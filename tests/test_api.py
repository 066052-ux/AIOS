import pytest

from kee.api import API_VERSION, KEEAPIError, execute_request


def test_execute_request_returns_versioned_response():
    response = execute_request({
        "api_version": API_VERSION,
        "request_id": "req-001",
        "payload": {"query": "explain compound interest"},
    })

    assert response["api_version"] == API_VERSION
    assert response["request_id"] == "req-001"
    assert response["status"] == "completed"
    assert response["result"]["task_type"] == "LEARNING"


@pytest.mark.parametrize("invalid_envelope", [
    None,
    {},
    {"api_version": "2.0", "request_id": "req-1", "payload": {"query": "x"}},
    {"api_version": API_VERSION, "request_id": "", "payload": {"query": "x"}},
    {"api_version": API_VERSION, "request_id": "req-1", "payload": []},
])
def test_execute_request_rejects_invalid_envelopes(invalid_envelope):
    with pytest.raises(KEEAPIError):
        execute_request(invalid_envelope)


def test_execute_request_preserves_pipeline_validation_errors():
    with pytest.raises(ValueError, match="pipeline requires a non-empty query"):
        execute_request({
            "api_version": API_VERSION,
            "request_id": "req-002",
            "payload": {},
        })
