"""Built-in Kubernetes security checks."""

from cloudsentinel.checks.kubernetes.checks import (
    K8S_CHECKS,
    K8sDropAllCapabilitiesCheck,
    K8sHostNamespaceExposureCheck,
    K8sNetworkExposureCheck,
    K8sOverpermissiveRbacCheck,
    K8sPrivilegedContainerCheck,
    K8sResourceLimitsAndImageCheck,
    K8sRunAsRootCheck,
    K8sServiceAccountTokenCheck,
    load_all_kubernetes_checks,
)

__all__ = [
    "K8S_CHECKS",
    "K8sDropAllCapabilitiesCheck",
    "K8sHostNamespaceExposureCheck",
    "K8sNetworkExposureCheck",
    "K8sOverpermissiveRbacCheck",
    "K8sPrivilegedContainerCheck",
    "K8sResourceLimitsAndImageCheck",
    "K8sRunAsRootCheck",
    "K8sServiceAccountTokenCheck",
    "load_all_kubernetes_checks",
]
