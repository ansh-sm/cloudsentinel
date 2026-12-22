"""Attack-path graph engine and privilege-escalation analyzer."""

from cloudsentinel.graph.builder import AttackGraphBuilder
from cloudsentinel.graph.cross_layer import (
    HopLeverage,
    analyze_attack_path_leverage,
    evaluate_sa_role_trust,
)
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
    "HopLeverage",
    "PrivescVector",
    "analyze_attack_path_leverage",
    "analyze_identity_privesc",
    "analyze_unused_privileges",
    "evaluate_sa_role_trust",
]
