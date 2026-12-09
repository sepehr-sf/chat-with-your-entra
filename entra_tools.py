
import os
import requests

from dotenv import load_dotenv
from azure.identity import ClientSecretCredential
from datetime import datetime, timedelta, timezone

load_dotenv()

TENANT_ID = os.getenv("ENTRA_TENANT_ID")
CLIENT_ID = os.getenv("ENTRA_CLIENT_ID")
CLIENT_SECRET = os.getenv("ENTRA_CLIENT_SECRET")

GRAPH_BASE_URL = "https://graph.microsoft.com/v1.0"


class EntraTools:

    def __init__(self):
        if not all([TENANT_ID, CLIENT_ID, CLIENT_SECRET]):
            raise ValueError("Missing Pearson Entra credentials.")

        self.credential = ClientSecretCredential(
            tenant_id=TENANT_ID,
            client_id=CLIENT_ID,
            client_secret=CLIENT_SECRET
        )

    def get_headers(self):
        token = self.credential.get_token(
            "https://graph.microsoft.com/.default"
        )

        return {
            "Authorization": f"Bearer {token.token}",
            "Accept": "application/json"
        }

    def get_all(self, endpoint, params=None):
        url = f"{GRAPH_BASE_URL}/{endpoint.lstrip('/')}"
        results = []

        while url:
            response = requests.get(
                url,
                headers=self.get_headers(),
                params=params,
                timeout=30
            )

            response.raise_for_status()

            data = response.json()
            results.extend(data.get("value", []))

            url = data.get("@odata.nextLink")
            params = None

        return results

    # TOOL 1: Retrieve users
    def get_users(self):
        return self.get_all(
            "users",
            params={
                "$select": (
                    "id,displayName,userPrincipalName,"
                    "userType,accountEnabled,createdDateTime,"
                    "jobTitle,department"
                ),
                "$top": 100
            }
        )

    # TOOL 2: Retrieve directory role assignments
    def get_directory_roles(self):

        assignments = self.get_all(
            "roleManagement/directory/roleAssignments"
        )

        definitions = self.get_all(
            "roleManagement/directory/roleDefinitions"
        )

        roles_by_id = {
            role["id"]: role
            for role in definitions
        }

        results = []

        for assignment in assignments:
            principal_id = assignment.get("principalId")

            principal = {}

            if principal_id:
                response = requests.get(
                    f"{GRAPH_BASE_URL}/directoryObjects/{principal_id}",
                    headers=self.get_headers(),
                    timeout=30
                )

                if response.status_code == 200:
                    principal = response.json()
                else:
                    principal = {
                        "id": principal_id,
                        "resolutionStatus": response.status_code
                    }

            role = roles_by_id.get(
                assignment.get("roleDefinitionId"), {}
            )

            results.append({
                "assignmentId": assignment.get("id"),
                "roleName": role.get("displayName", "Unknown"),
                "roleDefinitionId": assignment.get("roleDefinitionId"),
                "principalId": principal_id,
                "principalName": principal.get("displayName", "Unknown"),
                "principalType": principal.get("@odata.type", "Unknown"),
                "directoryScopeId": assignment.get("directoryScopeId"),
                "principalResolutionStatus": principal.get(
                    "resolutionStatus", "Resolved"
                )
            })

        return results

    # TOOL 3: Retrieve Conditional Access policies
    def get_conditional_access_policies(self):
        return self.get_all(
            "identity/conditionalAccess/policies"
        )
    
    # TOOL 4: Retrieve MFA registration details

    # TOOL 4: Retrieve MFA registration details
    def get_mfa_registration_details(self):
        return self.get_all(
            "reports/authenticationMethods/userRegistrationDetails"
        )

    # TOOL 5: Retrieve recent sign-in logs
    def get_sign_ins(self, days=7):
        start_date = (
            datetime.now(timezone.utc) - timedelta(days=days)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")

        return self.get_all(
            "auditLogs/signIns",
            params={
                "$filter": f"createdDateTime ge {start_date}",
                "$top": 100
            }
        )
        # TOOL 6: Retrieve service principals
    def get_service_principals(self):
        return self.get_all(
            "servicePrincipals",
            params={
                "$select": "id,appId,displayName,servicePrincipalType,accountEnabled",
                "$top": 100
            }
        )

    # TOOL 7: Retrieve application permissions for a service principal
    def get_service_principal_app_role_assignments(self, service_principal_id):
        return self.get_all(
            f"servicePrincipals/{service_principal_id}/appRoleAssignments"
        )

    # TOOL 8: Retrieve delegated OAuth permission grants
    def get_oauth2_permission_grants(self):
        return self.get_all("oauth2PermissionGrants")


    # TOOL 9: Audit service principal ownership and privileged roles
    def get_service_principal_ownership_audit(self):

        # Retrieve service principals and directory role assignments
        service_principals = self.get_service_principals()

        assignments = self.get_all(
            "roleManagement/directory/roleAssignments"
        )

        definitions = self.get_all(
            "roleManagement/directory/roleDefinitions"
        )

        roles_by_id = {
            role["id"]: role.get("displayName", "Unknown")
            for role in definitions
        }

        sp_by_id = {
            sp["id"]: sp
            for sp in service_principals
        }

        results = []

        # Investigate service principals with directory role assignments
        for assignment in assignments:

            principal_id = assignment.get("principalId")

            if principal_id not in sp_by_id:
                continue

            sp = sp_by_id[principal_id]

            # Retrieve owners of this service principal
            owners = self.get_all(
                f"servicePrincipals/{principal_id}/owners"
            )

            role_name = roles_by_id.get(
                assignment.get("roleDefinitionId"),
                "Unknown"
            )

            for owner in owners:
                results.append({
                    "servicePrincipalName": sp.get("displayName"),
                    "servicePrincipalId": principal_id,
                    "appId": sp.get("appId"),
                    "roleName": role_name,
                    "roleDefinitionId": assignment.get(
                        "roleDefinitionId"
                    ),
                    "ownerId": owner.get("id"),
                    "ownerName": owner.get("displayName"),
                    "ownerUPN": owner.get("userPrincipalName"),
                    "ownerType": owner.get("@odata.type")
                })

        return {
            "servicePrincipalsChecked": len(service_principals),
            "directoryRoleAssignments": len(assignments),
            "ownershipRelationshipsFound": len(results),
            "relationships": results
        }


    
    # TOOL 10: Retrieve detailed information about a specific service principal
    def get_service_principal_details(self, service_principal_id):

        response = requests.get(
            f"{GRAPH_BASE_URL}/servicePrincipals/{service_principal_id}",
            headers=self.get_headers(),
            params={
                "$select": (
                    "id,appId,displayName,accountEnabled,"
                    "servicePrincipalType,passwordCredentials,keyCredentials"
                )
            },
            timeout=30
        )

        response.raise_for_status()
        sp = response.json()

        assignments = self.get_all(
            "roleManagement/directory/roleAssignments",
            params={
                "$filter": f"principalId eq '{service_principal_id}'"
            }
        )

        definitions = self.get_all(
            "roleManagement/directory/roleDefinitions"
        )

        roles_by_id = {
            role["id"]: role.get("displayName", "Unknown")
            for role in definitions
        }

        return {
            "servicePrincipal": {
                "id": sp.get("id"),
                "appId": sp.get("appId"),
                "displayName": sp.get("displayName"),
                "accountEnabled": sp.get("accountEnabled"),
                "servicePrincipalType": sp.get("servicePrincipalType"),
                "passwordCredentials": [
                    {
                        "displayName": c.get("displayName"),
                        "startDateTime": c.get("startDateTime"),
                        "endDateTime": c.get("endDateTime"),
                        "keyId": c.get("keyId")
                    }
                    for c in sp.get("passwordCredentials", [])
                ],
                "keyCredentials": [
                    {
                        "displayName": c.get("displayName"),
                        "type": c.get("type"),
                        "startDateTime": c.get("startDateTime"),
                        "endDateTime": c.get("endDateTime")
                    }
                    for c in sp.get("keyCredentials", [])
                ]
            },
            "directoryRoles": [
                {
                    "roleName": roles_by_id.get(
                        a.get("roleDefinitionId"), "Unknown"
                    ),
                    "roleDefinitionId": a.get("roleDefinitionId")
                }
                for a in assignments
            ]
        }

        # TOOL 11: Retrieve service principal credential audit events
    def get_service_principal_credential_audit(self, service_principal_id):

        events = self.get_all(
            "auditLogs/directoryAudits",
            params={
                "$filter": (
                    f"targetResources/any(t:t/id eq "
                    f"'{service_principal_id}')"
                ),
                "$top": 100
            }
        )

        relevant_events = []

        for event in events:
            relevant_events.append({
                "activityDateTime": event.get("activityDateTime"),
                "activityDisplayName": event.get("activityDisplayName"),
                "result": event.get("result"),
                "initiatedBy": event.get("initiatedBy"),
                "targetResources": event.get("targetResources"),
                "loggedByService": event.get("loggedByService")
            })

        return {
            "servicePrincipalId": service_principal_id,
            "eventsRetrieved": len(relevant_events),
            "events": relevant_events
        }

    def close(self):
        self.credential.close()
