"""Attack-path graph engine and privilege-escalation analyzer."""

from cloudsentinel.graph.builder import AttackGraphBuilder
from cloudsentinel.graph.models import AttackEdge, AttackGraphSummary, AttackNode, AttackPath
from cloudsentinel.graph.privesc import (
    DormantPrivilegeAssessment,
    PrivescVector,
    analyze_identity_privesc,
    analyze_unused_privileges,
)

__all__ = [
    "AttackEdge",
    "AttackGraphBuilder",
    "AttackGraphSummary",
    "AttackNode",
    "AttackPath",
    "DormantPrivilegeAssessment",
    "PrivescVector",
    "analyze_identity_privesc",
    "analyze_unused_privileges",
]
