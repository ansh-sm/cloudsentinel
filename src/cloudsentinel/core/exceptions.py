"""Provider-agnostic exceptions for CloudSentinel."""


class CloudSentinelError(Exception):
    """Base exception for all CloudSentinel errors."""


class ConfigurationError(CloudSentinelError):
    """Raised when configuration, baselines, or weights are invalid."""


class ProviderConnectionError(CloudSentinelError):
    """Raised when a cloud provider endpoint cannot be reached."""


class RemediationRenderError(CloudSentinelError):
    """Raised when a remediation template fails to render or validate safely."""
