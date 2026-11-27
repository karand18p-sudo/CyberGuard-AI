
from langgraph.graph import END, START, StateGraph

from backend.app.graph.nodes import (
    email_analysis_node,
    explanation_node,
    url_analysis_node,
)
from backend.app.graph.state import AgentState


def route_analysis(state: AgentState) -> str:
    """Choose the analysis node based on investigation type."""

    investigation_type = state.get("investigation_type")

    if investigation_type == "url":
        return "url_analysis"

    if investigation_type == "email":
        return "email_analysis"

    raise ValueError(
        f"Unsupported investigation type: {investigation_type}"
    )


def build_workflow():
    """Build and compile the CyberGuard AI analysis workflow."""

    graph = StateGraph(AgentState)

    graph.add_node("url_analysis", url_analysis_node)
    graph.add_node("email_analysis", email_analysis_node)
    graph.add_node("explanation", explanation_node)

    graph.add_conditional_edges(
        START,
        route_analysis,
        {
            "url_analysis": "url_analysis",
            "email_analysis": "email_analysis",
        },
    )

    graph.add_edge("url_analysis", "explanation")
    graph.add_edge("email_analysis", "explanation")
    graph.add_edge("explanation", END)

    return graph.compile()


workflow = build_workflow()
