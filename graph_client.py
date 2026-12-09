
import os
import requests

from dotenv import load_dotenv
from azure.identity import ClientSecretCredential

load_dotenv()

TENANT_ID = os.getenv("ENTRA_TENANT_ID")
CLIENT_ID = os.getenv("ENTRA_CLIENT_ID")
CLIENT_SECRET = os.getenv("ENTRA_CLIENT_SECRET")

GRAPH_BASE_URL = "https://graph.microsoft.com/v1.0"


class GraphClient:

    def __init__(self):
        if not all([TENANT_ID, CLIENT_ID, CLIENT_SECRET]):
            raise ValueError(
                "Missing Pearson Entra credentials."
            )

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

    def get(self, endpoint, params=None):
        url = f"{GRAPH_BASE_URL}/{endpoint.lstrip('/')}"

        response = requests.get(
            url,
            headers=self.get_headers(),
            params=params,
            timeout=30
        )

        response.raise_for_status()
        return response.json()

    def get_all(self, endpoint, params=None):
        url = f"{GRAPH_BASE_URL}/{endpoint.lstrip('/')}"
        results = []

        while url:
            response = requests.get(
                url,
                headers=self.get_headers(),
                params=params,
                timeout=120
            )

            response.raise_for_status()

            data = response.json()
            results.extend(data.get("value", []))

            url = data.get("@odata.nextLink")
            params = None

        return results

    def close(self):
        self.credential.close()
