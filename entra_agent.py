
import os
import json

from dotenv import load_dotenv
from openai import OpenAI

from pathlib import Path
from collections import Counter

from entra_tools import EntraTools

load_dotenv()

AZURE_ENDPOINT = os.getenv("AZURE_OPENAI_ENDPOINT")
API_KEY = os.getenv("AZURE_OPENAI_API_KEY")
DEPLOYMENT = os.getenv("AZURE_OPENAI_DEPLOYMENT")

if not all([AZURE_ENDPOINT, API_KEY, DEPLOYMENT]):
    raise ValueError("Missing Azure OpenAI configuration.")

# Cybersteps AI connection
client = OpenAI(
    api_key=API_KEY,
    base_url=f"{AZURE_ENDPOINT.rstrip('/')}/openai/v1/"
)

# Pearson Graph connection
entra = EntraTools()


LEGACY_CLIENTS = {
    "Exchange ActiveSync",
    "IMAP",
    "MAPI",
    "SMTP",
    "POP",
    "Other clients"
}

HIGH_RISK_PERMISSIONS = {
    "RoleManagement.ReadWrite.Directory",
    "Directory.ReadWrite.All",
    "AppRoleAssignment.ReadWrite.All",
    "Application.ReadWrite.All",
    "AppRoleAssignment.ReadWrite.OwnedBy",
    "PrivilegedAccess.ReadWrite.AzureAD",
    "EntitlementManagement.ReadWrite.All",
}


def get_admin_mfa_audit():
    records = entra.get_mfa_registration_details()

    admins = [r for r in records if r.get("isAdmin") is True]
    registered = [r for r in admins if r.get("isMfaRegistered") is True]
    not_registered = [r for r in admins if r.get("isMfaRegistered") is False]
    not_capable = [r for r in admins if r.get("isMfaCapable") is False]

    return {
        "recordsRetrieved": len(records),
        "privilegedAccounts": len(admins),
        "mfaRegistered": len(registered),
        "mfaNotRegistered": len(not_registered),
        "notMfaCapable": len(not_capable),
        "findings": [
            {
                "severity": "HIGH",
                "description": (
                    f"{len(not_registered)} privileged accounts "
                    "have not registered MFA."
                )
            }
        ] if not_registered else []
    }


def get_legacy_auth_audit():
    sign_ins = entra.get_sign_ins(days=7)

    client_counts = Counter()
    legacy_sign_ins = []
    successful = 0
    failed = 0

    for sign_in in sign_ins:
        client = sign_in.get("clientAppUsed", "Unknown")
        client_counts[client] += 1

        if client in LEGACY_CLIENTS:
            legacy_sign_ins.append(sign_in)

            status = sign_in.get("status") or {}

            if status.get("errorCode") == 0:
                successful += 1
            else:
                failed += 1

    return {
        "period": "Last 7 days",
        "totalSignIns": len(sign_ins),
        "legacyAttempts": len(legacy_sign_ins),
        "successfulLegacySignIns": successful,
        "failedLegacySignIns": failed,
        "clientApplicationBreakdown": dict(client_counts),
        "finding": (
            "Legacy authentication attempts detected."
            if legacy_sign_ins
            else "No legacy authentication attempts identified "
                 "in the retrieved records."
        )
    }


def get_service_principal_audit():
    report_path = Path("service_principal_audit.json")

    if not report_path.exists():
        return {
            "error": (
                "service_principal_audit.json not found. "
                "Run audit_service_principals.py first."
            )
        }

    with report_path.open("r", encoding="utf-8") as file:
        report = json.load(file)

    summary = report.get("summary", {})
    risky_grants = report.get("highRiskGrants", [])

    return {
        "generatedAt": report.get("generatedAt"),
        "summary": summary,
        "highRiskPermissionCriteria": report.get(
            "highRiskPermissionCriteria", []
        ),
        "highRiskGrants": [
            {
                "application": grant.get("servicePrincipalName"),
                "resource": grant.get("resourceName"),
                "permission": grant.get("permission")
            }
            for grant in risky_grants
        ],
        "unresolvedPermissions": sum(
            1 for grant in report.get("applicationRoleAssignments", [])
            if grant.get("permission") == "UNRESOLVED"
        ),
        "finding": (
            "High-risk permission indicators require review."
            if risky_grants
            else "No permissions from the configured high-risk "
                 "list were identified."
        )
    }



SYSTEM_PROMPT = """
You are Chat with Your Entra, an AI-powered
Microsoft Entra ID security assistant.

You audit the Pearson Microsoft Entra tenant using
read-only Microsoft Graph tools.

Available capabilities:

1. User inventory
2. Directory role assignments
3. Conditional Access policies
4. Administrator MFA registration audit
5. Legacy authentication audit
6. Service principal permission audit
7. Service principal ownership and privileged role correlation
8. Detailed service principal investigation, including
   credential metadata and directory role assignments

Security analysis instructions:

- Use the relevant tools when the user asks about live
  tenant information or audit results.
- Base findings on actual retrieved evidence.
- Never invent users, roles, permissions, policies or findings.
- Distinguish observed facts from security interpretations.
- Assign risk levels: Critical, High, Medium, Low or Informational.
- Explain the security impact of each finding.
- Provide practical, specific remediation recommendations.
- Include verification steps after each recommendation.
- Identify missing evidence and limitations.
- Do not interpret zero findings as proof that a tenant
  is completely secure.
- Do not describe a potential risk as a confirmed compromise.
- Remember that you are auditing the Pearson lab tenant.
- Azure OpenAI GPT-4o operates in the Cybersteps tenant.
- The local Python application connects the two environments.
- You have read-only access. Never attempt modifications.
- Never execute remediation actions.
- Protect personal and organizational information.
- Investigate service principal ownership and directory role assignments
  when assessing privilege escalation risks.
- Correlate service principal owners with the roles assigned to those
  service principals.
- Treat ownership of a privileged service principal as a potential
  privilege escalation path, not proof of successful compromise.
- Identify the exact owner, service principal and assigned role from
  retrieved evidence.
- Use get_service_principal_details when investigating a
  specific service principal.
- Inspect credential metadata and directory role assignments
  separately from application permissions.
- Never assume that the absence of application permissions
  means the service principal has no directory privileges.
- Credential metadata does not reveal secret values or prove
  that a credential has been used.

Response formatting rules:

- Be concise and avoid repeating information.
- Prefer summaries and compact tables.
- Maximum 500 words for a comprehensive security assessment.
- Maximum 200 words for individual audit questions.
- Do not repeat findings across multiple sections.
- Present each finding only once.
- Use this structure:
  1. Observed evidence
  2. Severity
  3. Security impact
  4. Recommended remediation
  5. Limitations
- Do not add unnecessary introductions or closing questions.
- Never invent missing evidence.
- A failed or empty data retrieval does not prove a
  security control is absent.
"""


# Tool definitions exposed to GPT-4o

tools = [
    {
        "type": "function",
        "function": {
            "name": "get_users",
            "description": (
                "Retrieve users from the Pearson Entra tenant. "
                "Use when asked about users, guests, enabled "
                "accounts or the user inventory."
            ),
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": False
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "get_directory_roles",
            "description": (
                "Retrieve directory role assignments, including "
                "Global Administrators and other privileged roles. "
                "Use when asked who has administrative roles."
            ),
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": False
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "get_conditional_access_policies",
            "description": (
                "Retrieve Conditional Access policies, their "
                "states, conditions and grant controls."
            ),
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": False
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "get_admin_mfa_audit",
            "description": (
                "Retrieve the latest administrator MFA registration "
                "audit from Microsoft Graph. Use for questions about "
                "privileged accounts, MFA registration and MFA readiness."
            ),
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": False
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "get_legacy_auth_audit",
            "description": (
                "Audit the last seven days of interactive sign-in "
                "logs for legacy authentication attempts. Use when "
                "asked about legacy authentication or sign-in security."
            ),
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": False
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "get_service_principal_audit",
            "description": (
                "Read the saved service principal permissions audit. "
                "Retrieve application permission assignments, delegated "
                "permission grant summary, high-risk permission indicators "
                "and unresolved permissions."
            ),
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": False
            }
        }
    },
        {
        "type": "function",
        "function": {
            "name": "get_service_principal_ownership_audit",
            "description": (
                "Investigate service principal ownership and correlate "
                "owners with directory role assignments. Use this tool "
                "when investigating privilege escalation, dangerous "
                "application ownership, or privileged service principals. "
                "Returns evidence including owner identity, application "
                "identity and assigned directory roles."
            ),
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": False
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "get_service_principal_details",
        "description": (
    "Retrieve detailed information about a service principal. "
    "IMPORTANT: service_principal_id MUST be the GUID object ID, "
    "not the display name or application ID. First call "
    "get_service_principal_ownership_audit to discover the exact "
    "servicePrincipalId. For Finance Analytics Dashboard, the "
    "known object ID is "
    "4b2991ab-97e6-4e1d-9ec5-805ed1682611. "
    "Returns credential metadata and directory role assignments."
),
            "parameters": {
                "type": "object",
                "properties": {
                    "service_principal_id": {
                        "type": "string",
                        "description": (
                            "The object ID of the service principal "
                            "to investigate."
                        )
                    }
                },
                "required": ["service_principal_id"],
                "additionalProperties": False
            }
        }
    }

]


# Execute only predefined read-only tools


# Execute only predefined read-only tools
def execute_tool(name, arguments=None):

    arguments = arguments or {}

    if name == "get_users":
        return entra.get_users()

    elif name == "get_directory_roles":
        return entra.get_directory_roles()

    elif name == "get_conditional_access_policies":
        return entra.get_conditional_access_policies()

    elif name == "get_admin_mfa_audit":
        return get_admin_mfa_audit()

    elif name == "get_legacy_auth_audit":
        return get_legacy_auth_audit()

    elif name == "get_service_principal_audit":
        return get_service_principal_audit()

    elif name == "get_service_principal_ownership_audit":
        return entra.get_service_principal_ownership_audit()

    elif name == "get_service_principal_details":
        service_principal_id = arguments.get("service_principal_id")

        if not service_principal_id:
            raise ValueError("Missing service_principal_id argument.")

        return entra.get_service_principal_details(
            service_principal_id
        )

    else:
        raise ValueError(f"Unknown tool: {name}")




messages = [
    {
        "role": "system",
        "content": SYSTEM_PROMPT
    }
]

print("=" * 60)
print("             CHAT WITH YOUR ENTRA")
print("             AI SECURITY ASSISTANT")
print("=" * 60)
print("AI: Azure OpenAI GPT-4o (Cybersteps)")
print("Target: Microsoft Entra ID (Pearson)")
print(
    "Available tools: Users | Roles | Conditional Access | "
    "Admin MFA | Legacy Auth | Service Principal Permissions | "
    "Ownership & Privilege Escalation | "
    "Service Principal Details"
)
print("Type 'exit' to end the session.\n")


try:
    while True:

        user_input = input("You: ").strip()

        if user_input.lower() == "exit":
            print("Agent session ended.")
            break

        if not user_input:
            continue

        messages.append({
            "role": "user",
            "content": user_input
        })

        try:
            # Ask GPT-4o whether it needs a tool
            response = client.chat.completions.create(
                model=DEPLOYMENT,
                messages=messages,
                tools=tools,
                tool_choice="auto",
                temperature=0.2
            )

            assistant_message = response.choices[0].message

            # Process tool calls
            if assistant_message.tool_calls:

                messages.append(
                    assistant_message.model_dump(exclude_none=True)
                )

                for tool_call in assistant_message.tool_calls:

                    tool_name = tool_call.function.name

                    tool_arguments = json.loads(
                        tool_call.function.arguments or "{}"
                    )

                    print(f"\n[Agent] Calling tool: {tool_name}")
                    print(f"[Agent] Arguments: {tool_arguments}")

                    result = execute_tool(tool_name, tool_arguments)

                    print(
                        f"[Agent] Retrieved {len(result)} records."
                    )

                    messages.append({
                        "role": "tool",
                        "tool_call_id": tool_call.id,
                        "content": json.dumps(
                            result,
                            ensure_ascii=False
                        )
                    })

                # Send retrieved data back to GPT-4o
                response = client.chat.completions.create(
                    model=DEPLOYMENT,
                    messages=messages,
                    tools=tools,
                    tool_choice="auto",
                    temperature=0.2
                )

                assistant_message = response.choices[0].message

            answer = assistant_message.content or ""

            messages.append({
                "role": "assistant",
                "content": answer
            })

            print(f"\nAI: {answer}\n")

        except Exception as error:
            print(f"\n[ERROR] {error}\n")

finally:
    entra.close()
