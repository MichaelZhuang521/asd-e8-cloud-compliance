"""Compliance rules, organised by cloud.

The :func:`build_registry` helper assembles every rule into a
:class:`~asde8.engine.registry.RuleRegistry` for use by the CLI and library.
"""

from __future__ import annotations

from typing import List, Type

from ..engine.base import Rule
from ..engine.registry import RuleRegistry

from .aws.security_groups import (
    AwsSecurityGroupOpenEgressRule,
    AwsSecurityGroupOpenIngressRule,
    AwsSecurityGroupRuleOpenIngressRule,
)
from .aws.network import AwsVpcFlowLogsRule
from .aws.storage import AwsS3EncryptionRule, AwsS3PublicAccessBlockRule, AwsS3VersioningRule
from .aws.iam import AwsIamRootRule, AwsIamUserMfaRule, AwsIamWildcardAdminRule
from .aws.monitoring import AwsCloudTrailRule
from .aws.database import AwsRdsEncryptionRule, AwsRdsPublicRule
from .aws.compute import AwsLbListenerTlsRule
from .aws.backup import AwsBackupPlanRule

from .azure.nsg import (
    AzureNsgAllowAllRule,
    AzureNsgFlowLogsRule,
    AzureNsgSensitivePortsRule,
    AzureSubnetNsgRule,
)
from .azure.standalone_nsg import AzureStandaloneNsgIngressRule, AzureStandaloneNsgEgressRule
from .azure.storage import AzureStorageBlobPublicRule, AzureStorageHttpsRule, AzureStorageTlsRule
from .azure.keyvault import AzureKeyVaultProtectionRule
from .azure.sql import AzureSqlPublicRule, AzureSqlTlsRule
from .azure.backup import AzureBackupVaultRule
from .azure.mfa import AzureMfaRule


ALL_RULE_CLASSES: List[Type[Rule]] = [
    # AWS
    AwsSecurityGroupOpenIngressRule,
    AwsSecurityGroupOpenEgressRule,
    AwsSecurityGroupRuleOpenIngressRule,
    AwsVpcFlowLogsRule,
    AwsS3EncryptionRule,
    AwsS3PublicAccessBlockRule,
    AwsS3VersioningRule,
    AwsIamWildcardAdminRule,
    AwsIamUserMfaRule,
    AwsIamRootRule,
    AwsCloudTrailRule,
    AwsRdsEncryptionRule,
    AwsRdsPublicRule,
    AwsLbListenerTlsRule,
    AwsBackupPlanRule,
    # Azure
    AzureNsgSensitivePortsRule,
    AzureNsgAllowAllRule,
    AzureSubnetNsgRule,
    AzureNsgFlowLogsRule,
    AzureStandaloneNsgIngressRule,
    AzureStandaloneNsgEgressRule,
    AzureStorageTlsRule,
    AzureStorageBlobPublicRule,
    AzureStorageHttpsRule,
    AzureKeyVaultProtectionRule,
    AzureSqlTlsRule,
    AzureSqlPublicRule,
    AzureBackupVaultRule,
    AzureMfaRule,
]


def build_registry() -> RuleRegistry:
    """Instantiate and register every built-in rule."""

    return RuleRegistry(cls() for cls in ALL_RULE_CLASSES)

