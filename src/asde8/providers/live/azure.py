"""Live Azure provider backed by the azure-mgmt-* SDKs.

Requires the ``live`` extra and ``DefaultAzureCredential`` (env vars,
managed identity, or ``az login``).  SDK model field names can vary slightly
between ``azure-mgmt-*`` versions; the mapping below is written defensively
and may need small adjustments for very old or very new SDK releases.
"""

from __future__ import annotations

from typing import List

from ...engine.scanner import ScanError
from ...models import Resource


def load_azure(subscription_id=None) -> List[Resource]:
    try:
        from azure.identity import DefaultAzureCredential
    except ImportError as exc:
        raise ScanError(
            "azure-identity is required for live Azure scanning; install with: "
            "pip install 'asd-e8-cloud-compliance[live]'"
        ) from exc

    credential = DefaultAzureCredential()
    resources: List[Resource] = []
    for sub_id in _subscriptions(credential, subscription_id):
        resources.extend(_nsgs(credential, sub_id))
        resources.extend(_storage(credential, sub_id))
        resources.extend(_keyvault(credential, sub_id))
        resources.extend(_sql(credential, sub_id))
    return resources


def _subscriptions(credential, subscription_id):
    if subscription_id:
        return [subscription_id]
    try:
        from azure.mgmt.resource import SubscriptionClient

        return [s.subscription_id for s in SubscriptionClient(credential).subscriptions.list()]
    except Exception:
        return []


def _nsgs(credential, sub_id) -> List[Resource]:
    try:
        from azure.mgmt.network import NetworkManagementClient

        client = NetworkManagementClient(credential, sub_id)
    except Exception:
        return []
    out: List[Resource] = []
    for nsg in client.network_security_groups.list_all():
        d = nsg.as_dict() if hasattr(nsg, "as_dict") else {}
        rules = []
        for r in d.get("security_rules", []) or []:
            rules.append(
                {
                    "name": r.get("name"),
                    "priority": r.get("priority"),
                    "direction": r.get("direction"),
                    "access": r.get("access"),
                    "protocol": r.get("protocol"),
                    "source_port_range": r.get("source_port_range"),
                    "destination_port_range": r.get("destination_port_range"),
                    "source_address_prefix": r.get("source_address_prefix"),
                    "destination_address_prefix": r.get("destination_address_prefix"),
                }
            )
        out.append(
            Resource(
                cloud="azure",
                type="azurerm_network_security_group",
                name=d.get("name", ""),
                address=d.get("id", ""),
                attributes={"security_rule": rules},
            )
        )
    return out


def _storage(credential, sub_id) -> List[Resource]:
    try:
        from azure.mgmt.storage import StorageManagementClient

        client = StorageManagementClient(credential, sub_id)
    except Exception:
        return []
    out: List[Resource] = []
    for sa in client.storage_accounts.list():
        d = sa.as_dict() if hasattr(sa, "as_dict") else {}
        props = d.get("properties", {}) or {}
        out.append(
            Resource(
                cloud="azure",
                type="azurerm_storage_account",
                name=d.get("name", ""),
                address=d.get("id", ""),
                attributes={
                    "min_tls_version": props.get("minimum_tls_version"),
                    "allow_blob_public_access": props.get("allow_blob_public_access", True),
                    "enable_https_traffic_only": props.get("supports_https_traffic_only", False),
                },
            )
        )
    return out


def _keyvault(credential, sub_id) -> List[Resource]:
    try:
        from azure.mgmt.keyvault import KeyVaultManagementClient

        client = KeyVaultManagementClient(credential, sub_id)
    except Exception:
        return []
    out: List[Resource] = []
    for kv in client.vaults.list_by_subscription():
        d = kv.as_dict() if hasattr(kv, "as_dict") else {}
        props = d.get("properties", {}) or {}
        out.append(
            Resource(
                cloud="azure",
                type="azurerm_key_vault",
                name=d.get("name", ""),
                address=d.get("id", ""),
                attributes={
                    "purge_protection_enabled": props.get("enable_purge_protection", False),
                    "soft_delete_retention_days": props.get("soft_delete_retention_in_days", 0),
                },
            )
        )
    return out


def _sql(credential, sub_id) -> List[Resource]:
    try:
        from azure.mgmt.sql import SqlManagementClient

        client = SqlManagementClient(credential, sub_id)
    except Exception:
        return []
    out: List[Resource] = []
    for srv in client.servers.list():
        d = srv.as_dict() if hasattr(srv, "as_dict") else {}
        out.append(
            Resource(
                cloud="azure",
                type="azurerm_mssql_server",
                name=d.get("name", ""),
                address=d.get("id", ""),
                attributes={
                    "minimal_tls_version": d.get("minimal_tls_version"),
                    "public_network_access_enabled": d.get("public_network_access"),
                },
            )
        )
    return out

