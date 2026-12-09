
import os
import json
import requests

from dotenv import load_dotenv
from azure.identity import ClientSecretCredential

load_dotenv()

TENANT_ID = os.getenv("ENTRA_TENANT_ID")
CLIENT_ID = os.getenv("ENTRA_CLIENT_ID")
CLIENT_SECRET = os.getenv("ENTRA_CLIENT_SECRET")

if not all([TENANT_ID, CLIENT_ID, CLIENT_SECRET]):
    raise ValueError("Missing Pearson Entra credentials.")

credential = ClientSecretCredential(
    tenant_id=TENANT_ID,
    client_id=CLIENT_ID,
    client_secret=CLIENT_SECRET
)

BASE_URL = "https://graph.microsoft.com/v1.0"

try:
    token = credential.get_token(
        "https://graph.microsoft.com/.default"
    )

    headers = {
        "Authorization": f"Bearer {token.token}",
        "Accept": "application/json"
    }

    def get_all_pages(url, params=None):
        results = []

        while url:
            response = requests.get(
                url,
                headers=headers,
                params=params,
                timeout=30
            )
            response.raise_for_status()

            data = response.json()
            results.extend(data.get("value", []))

            url = data.get("@odata.nextLink")
            params = None

        return results

    print("Retrieving directory role assignments...")

    assignments = get_all_pages(
        f"{BASE_URL}/roleManagement/directory/roleAssignments",
        {"$top": 100}
    )

    print(f"Assignments retrieved: {len(assignments)}")

    print("Retrieving role definitions...")

    role_definitions = get_all_pages(
    f"{BASE_URL}/roleManagement/directory/roleDefinitions"
)

    roles_by_id = {
        role["id"]: role
        for role in role_definitions
    }

    print("Resolving principals...")

    for assignment in assignments:
        principal_id = assignment.get("principalId")
        role_id = assignment.get("roleDefinitionId")

        assignment["resolvedRole"] = roles_by_id.get(role_id)

        if principal_id:
            response = requests.get(
                f"{BASE_URL}/directoryObjects/{principal_id}",
                headers=headers,
                timeout=30
            )

            if response.status_code == 200:
                assignment["resolvedPrincipal"] = response.json()
            else:
                assignment["resolvedPrincipal"] = {
                    "id": principal_id,
                    "resolutionStatus": (
                        f"HTTP {response.status_code}"
                    )
                }

    with open(
        "role_assignments.json",
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(
            assignments,
            file,
            indent=4,
            ensure_ascii=False
        )

    print("\n========== DIRECTORY ROLE ASSIGNMENTS ==========")

    for assignment in assignments:
        role = assignment.get("resolvedRole") or {}
        principal = assignment.get("resolvedPrincipal") or {}

        print(
            f"Role: {role.get('displayName', 'Unknown')} | "
            f"Principal: {principal.get('displayName', 'Unknown')} | "
            f"Type: {principal.get('@odata.type', 'Unknown')} | "
            f"Principal ID: {assignment.get('principalId')}"
        )

    print(f"\nTotal assignments: {len(assignments)}")
    print("Results saved to role_assignments.json")

except requests.exceptions.HTTPError as error:
    print("Microsoft Graph HTTP error:")
    print(error.response.status_code)
    print(error.response.text)

except Exception as error:
    print(f"Error: {error}")

finally:
    credential.close()
