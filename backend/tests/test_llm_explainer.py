
import pytest
from unittest.mock import patch

from backend.app.graph.nodes import explanation_node
from backend.app.services.llm_explainer import generate_explanation


def test_generate_explanation_uses_fallback_without_api_key(monkeypatch):
    monkeypatch.setattr(
        "backend.app.services.llm_explainer.settings.LLM_API_KEY",
        None,
    )

    findings = {
        "detections": [
            {
                "status": "confirmed",
                "observation": "Malicious URL detected",
            }
        ]
    }

    result = generate_explanation(
        investigation_type="url",
        findings=findings,
        risk_score=55,
        risk_level="MEDIUM",
        confidence=75.0,
    )

    assert result["explanation_source"] == "fallback"
    assert result["risk_level"] == "MEDIUM"
    assert result["confidence"] == 75.0
    assert "Malicious URL detected" in result["reasons"]
    assert result["supporting_evidence"] == result["reasons"]


def test_generate_explanation_handles_no_confirmed_indicators(monkeypatch):
    monkeypatch.setattr(
        "backend.app.services.llm_explainer.settings.LLM_API_KEY",
        None,
    )

    result = generate_explanation(
        investigation_type="email",
        findings={"detections": []},
        risk_score=0,
        risk_level="LOW",
        confidence=100.0,
    )

    assert result["explanation_source"] == "fallback"
    assert result["risk_level"] == "LOW"
    assert result["reasons"] == [
        "No confirmed indicators were supplied by the analysis."
    ]


def test_explanation_node_uses_existing_analysis_metrics():
    state = {
        "investigation_type": "url",
        "findings": {"test": "evidence"},
        "risk_score": 55,
        "risk_level": "MEDIUM",
        "confidence": 75.0,
    }

    expected_explanation = {
        "summary": "The URL analysis identified suspicious indicators.",
        "risk_level": "MEDIUM",
        "reasons": ["Suspicious indicator detected"],
        "supporting_evidence": ["Existing analysis evidence"],
        "potential_impact": "Possible security risk.",
        "recommendations": ["Review the URL before opening it."],
        "explanation_source": "fallback",
        "confidence": 75.0,
    }

    with patch(
        "backend.app.graph.nodes.generate_explanation",
        return_value=expected_explanation,
    ) as mock_generator:
        result = explanation_node(state)

    mock_generator.assert_called_once_with(
        investigation_type="url",
        findings={"test": "evidence"},
        risk_score=55,
        risk_level="MEDIUM",
        confidence=75.0,
    )

    assert result["explanation"] == expected_explanation

    # The original deterministic analysis metrics remain unchanged.
    assert state["risk_score"] == 55
    assert state["risk_level"] == "MEDIUM"
    assert state["confidence"] == 75.0


def test_explanation_node_rejects_missing_analysis_metrics():
    state = {
        "investigation_type": "url",
        "findings": {},
    }

    with pytest.raises(
        ValueError,
        match="Analysis results are required for explanation.",
    ):
        explanation_node(state)
