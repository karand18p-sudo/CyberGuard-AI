
from backend.app.graph.state import AgentState


def test_agent_state_supports_url_analysis():
    state: AgentState = {
        "investigation_id": 1,
        "org_id": 10,
        "investigation_type": "url",
        "url": "https://example.com",
        "status": "pending",
        "agent_results": {},
        "findings": {},
    }

    assert state["investigation_type"] == "url"
    assert state["url"] == "https://example.com"
    assert state["investigation_id"] == 1


def test_agent_state_supports_email_analysis():
    state: AgentState = {
        "investigation_id": 2,
        "org_id": 10,
        "investigation_type": "email",
        "raw_email": "From: test@example.com\nSubject: Test",
        "status": "pending",
        "agent_results": {},
        "findings": {},
    }

    assert state["investigation_type"] == "email"
    assert "Subject: Test" in state["raw_email"]
    assert state["investigation_id"] == 2
