
import os

from dotenv import load_dotenv
from azure.identity import ClientSecretCredential

# Load environment variables
load_dotenv()

TENANT_ID = os.getenv("ENTRA_TENANT_ID")
CLIENT_ID = os.getenv("ENTRA_CLIENT_ID")
CLIENT_SECRET = os.getenv("ENTRA_CLIENT_SECRET")

if not all([TENANT_ID, CLIENT_ID, CLIENT_SECRET]):
    raise ValueError(
        "Missing Pearson Entra credentials in .env"
    )

# Authenticate the application against Pearson Entra ID
credential = ClientSecretCredential(
    tenant_id=TENANT_ID,
    client_id=CLIENT_ID,
    client_secret=CLIENT_SECRET
)

try:
    # Request an app-only Microsoft Graph access token
    token = credential.get_token(
        "https://graph.microsoft.com/.default"
    )

    print("=" * 50)
    print("PEARSON ENTRA AUTHENTICATION TEST")
    print("=" * 50)

    print("[SUCCESS] Authentication completed.")
    print("[SUCCESS] Microsoft Graph access token acquired.")
    print(f"Token expires at: {token.expires_on}")

    # Never print the access token itself.

except Exception as error:
    print("[FAILED] Authentication unsuccessful.")
    print(f"Error: {error}")

finally:
    credential.close()
