
import json
from collections import Counter
from datetime import datetime, timezone

from entra_tools import EntraTools


# Permissions that deserve particular scrutiny.
# These are risk indicators, not automatic proof of excessive access.
HIGH_RISK_PERMISSIONS = {
    "RoleManagement.ReadWrite.Directory",
    "Directory.ReadWrite.All",
    "AppRoleAssignment.ReadWrite.All",
    "Application.ReadWrite.All",
    "AppRoleAssignment.ReadWrite.OwnedBy",
    "PrivilegedAccess.ReadWrite.AzureAD",
    "EntitlementManagement.ReadWrite.All",
}

def main():
    entra = EntraTools()

    try:
        print("Retrieving service principals...")
        service_principals = entra.get_service_principals()

        print(f"Service principals retrieved: {len(service_principals)}")

        print("\nRetrieving application role assignments...")
        app_role_grants = []

        for sp in service_principals:
            sp_id = sp["id"]

            assignments = entra.get_service_principal_app_role_assignments(
                sp_id
            )

            for assignment in assignments:
                app_role_grants.append({
                    "servicePrincipalId": sp_id,
                    "servicePrincipalName": sp.get("displayName"),
                    "appId": sp.get("appId"),
                    "resourceId": assignment.get("resourceId"),
                    "appRoleId": assignment.get("appRoleId"),
                    "assignmentId": assignment.get("id"),
                })

        print(f"Application role assignments retrieved: {len(app_role_grants)}")

        print("\nRetrieving delegated OAuth permission grants...")
        oauth_grants = entra.get_oauth2_permission_grants()

        print(f"Delegated grants retrieved: {len(oauth_grants)}")

        # Build a lookup of resource service principals and their app roles.
        resource_ids = {
            grant["resourceId"]
            for grant in app_role_grants
            if grant.get("resourceId")
        }

        resource_sp_map = {
            sp["id"]: sp
            for sp in service_principals
            if sp["id"] in resource_ids
        }

        # Also retrieve resource service principals not in the initial list
        # only if they were not returned by the first query.
        for resource_id in resource_ids - set(resource_sp_map):
            try:
                resource_sp_map[resource_id] = entra.get(
                    f"servicePrincipals/{resource_id}",
                    params={"$select": "id,appId,displayName,appRoles"}
                )
            except Exception:
                pass

        # Resolve application role IDs to permission names.
        resolved_app_grants = []

        for grant in app_role_grants:
            resource = resource_sp_map.get(grant["resourceId"], {})
            app_roles = resource.get("appRoles", [])

            role = next(
                (
                    r for r in app_roles
                    if r.get("id") == grant["appRoleId"]
                ),
                None
            )

            permission_name = (
                role.get("value") if role else "UNRESOLVED"
            )

            grant["resourceName"] = resource.get("displayName")
            grant["permission"] = permission_name
            grant["riskIndicator"] = (
                permission_name in HIGH_RISK_PERMISSIONS
            )

            resolved_app_grants.append(grant)

        # Resolve delegated grants using the resource service principal.
        resolved_oauth_grants = []

        for grant in oauth_grants:
            resource_id = grant.get("resourceId")
            resource = resource_sp_map.get(resource_id, {})

            resolved_oauth_grants.append({
                "clientId": grant.get("clientId"),
                "consentType": grant.get("consentType"),
                "principalId": grant.get("principalId"),
                "resourceId": resource_id,
                "resourceName": resource.get("displayName"),
                "scope": grant.get("scope"),
                "startTime": grant.get("startTime"),
                "expiryTime": grant.get("expiryTime"),
            })

        # Risk indicators for high-privilege application permissions.
        risky_grants = [
            grant for grant in resolved_app_grants
            if grant["riskIndicator"]
        ]

        print("\n========== SERVICE PRINCIPAL AUDIT ==========")
        print(f"Service principals: {len(service_principals)}")
        print(f"Application permissions: {len(resolved_app_grants)}")
        print(f"Delegated permission grants: {len(resolved_oauth_grants)}")
        print(f"High-risk permission indicators: {len(risky_grants)}")

        print("\n========== HIGH-RISK APPLICATION PERMISSIONS ==========")

        if risky_grants:
            for grant in risky_grants:
                print(
                    f"[REVIEW] {grant['servicePrincipalName']} | "
                    f"{grant['resourceName']} | "
                    f"{grant['permission']}"
                )
        else:
            print("No permissions from the configured high-risk list found.")

        # Save evidence.
        report = {
            "generatedAt": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "servicePrincipals": len(service_principals),
                "applicationRoleAssignments": len(resolved_app_grants),
                "delegatedOAuthGrants": len(resolved_oauth_grants),
                "highRiskIndicators": len(risky_grants),
            },
            "highRiskPermissionCriteria": sorted(HIGH_RISK_PERMISSIONS),
            "servicePrincipals": service_principals,
            "applicationRoleAssignments": resolved_app_grants,
            "delegatedOAuthGrants": resolved_oauth_grants,
            "highRiskGrants": risky_grants,
        }

        with open(
            "service_principal_audit.json",
            "w",
            encoding="utf-8"
        ) as file:
            json.dump(report, file, indent=4)

        print("\nEvidence saved to service_principal_audit.json")
        print("\nAudit completed successfully.")

    except Exception as error:
        print(f"Audit failed: {error}")

    finally:
        entra.close()


if __name__ == "__main__":
    main()
