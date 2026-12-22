"""Offline Terraform plan JSON (`terraform show -json`) shift-left collector."""

from cloudsentinel.providers.tfplan.collector import TerraformPlanCollector

__all__ = ["TerraformPlanCollector"]
