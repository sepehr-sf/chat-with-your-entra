
import os
import json
import requests

from dotenv import load_dotenv
from azure.identity import ClientSecretCredential

# Load Pearson credentials
load_dotenv()

TENANT_ID = os.getenv("ENTRA_TENANT_ID")
CLIENT_ID = os.getenv("ENTRA_CLIENT_ID")
CLIENT_SECRET = os.getenv("ENTRA_CLIENT_SECRET")

if not all([TENANT_ID, CLIENT_ID, CLIENT_SECRET]):
    raise ValueError("Missing Pearson Entra credentials.")

# Authenticate against Pearson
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

    # Retrieve user information
    url = "https://graph.microsoft.com/v1.0/users"

    params = {
        "$select": (
            "id,displayName,userPrincipalName,"
            "userType,accountEnabled,createdDateTime,"
            "jobTitle,department"
        ),
        "$top": 100
    }

    users = []

    print("Connecting to Pearson Microsoft Graph...")

    while url:
        response = requests.get(
            url,
            headers=headers,
            params=params,
            timeout=30
        )

        response.raise_for_status()

        data = response.json()

        users.extend(data.get("value", []))

        # Follow pagination
        url = data.get("@odata.nextLink")

        # Parameters are already included in nextLink
        params = None

    # Save the retrieved data locally
    with open("users.json", "w", encoding="utf-8") as file:
        json.dump(users, file, indent=4, ensure_ascii=False)

    print("\n========== USER INVENTORY ==========")
    print(f"Total users retrieved: {len(users)}")

    for user in users:
        print(
            f"Name: {user.get('displayName')} | "
            f"UPN: {user.get('userPrincipalName')} | "
            f"Type: {user.get('userType')} | "
            f"Enabled: {user.get('accountEnabled')}"
        )

    print("\nUser inventory saved to users.json")

except requests.exceptions.HTTPError as error:
    print("Microsoft Graph HTTP error:")
    print(error.response.status_code)
    print(error.response.text)

except Exception as error:
    print(f"Error: {error}")

finally:
    credential.close()
