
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

try:
    token = credential.get_token(
        "https://graph.microsoft.com/.default"
    )

    headers = {
        "Authorization": f"Bearer {token.token}",
        "Accept": "application/json"
    }

    url = (
        "https://graph.microsoft.com/v1.0/"
        "identity/conditionalAccess/policies"
    )

    policies = []

    print("Retrieving Pearson Conditional Access policies...")

    while url:
        response = requests.get(
            url,
            headers=headers,
            timeout=30
        )
        response.raise_for_status()

        data = response.json()
        policies.extend(data.get("value", []))

        url = data.get("@odata.nextLink")

    with open(
        "conditional_access_policies.json",
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(
            policies,
            file,
            indent=4,
            ensure_ascii=False
        )

    print("\n========== CONDITIONAL ACCESS POLICIES ==========")
    print(f"Total policies retrieved: {len(policies)}")

    for policy in policies:
        conditions = policy.get("conditions") or {}
        grant_controls = policy.get("grantControls") or {}

        print(
            f"\nPolicy: {policy.get('displayName')}\n"
            f"State: {policy.get('state')}\n"
            f"User conditions: "
            f"{json.dumps(conditions.get('users', {}))}\n"
            f"Client app conditions: "
            f"{json.dumps(conditions.get('clientAppTypes', []))}\n"
            f"Grant controls: "
            f"{json.dumps(grant_controls.get('builtInControls', []))}"
        )

    print("\nResults saved to conditional_access_policies.json")

except requests.exceptions.HTTPError as error:
    print("Microsoft Graph HTTP error:")
    print(error.response.status_code)
    print(error.response.text)

except Exception as error:
    print(f"Error: {error}")

finally:
    credential.close()
