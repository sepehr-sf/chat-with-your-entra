# Chat with Your Entra

**AI-Powered Microsoft Entra ID Security Auditing Assistant**

An AI-assisted identity security auditing project built with Python, Azure OpenAI GPT-4o, and Microsoft Graph. The application allows security analysts to interact with Microsoft Entra ID audit capabilities through a natural-language interface.

[![Python](https://img.shields.io/badge/Python-3.12-blue?logo=python)](https://www.python.org/)
[![Azure OpenAI](https://img.shields.io/badge/Azure-OpenAI-0078D4?logo=microsoftazure)](https://azure.microsoft.com/)
[![Microsoft Entra ID](https://img.shields.io/badge/Microsoft-Entra_ID-5E5E5E?logo=microsoft)](https://www.microsoft.com/security/business/identity-access/microsoft-entra-id)
[![Status](https://img.shields.io/badge/Project-Educational%20Prototype-orange)]()

**Repository:** https://github.com/sepehr-sf/chat-with-your-entra

---

## 1. Project Overview

Microsoft Entra ID environments contain users, applications, service principals, privileged roles, authentication methods, and access policies. Reviewing these components manually can be time-consuming, especially when investigating relationships between identities and privileged resources.

Chat with Your Entra explores how an AI assistant can support identity security assessments by connecting natural-language requests to Microsoft Graph operations.

The project combines:

- Azure OpenAI GPT-4o for natural-language interaction and reasoning.
- Python for application logic and tool orchestration.
- Microsoft Graph for retrieving identity and directory information.
- Microsoft Entra ID as the target environment.

The objective is to help identify potentially dangerous identity configurations, correlate security-relevant information, and explain findings with supporting evidence.

## 2. Architecture

The project uses a three-part architecture with two separate Microsoft tenants.

```mermaid
flowchart TB
    A["Security Analyst"] --> B["Local Python Application"]

    subgraph Brain["Cybersteps Tenant — AI Brain"]
        C["Azure OpenAI"]
        D["GPT-4o"]
    end

    subgraph Local["Local Environment"]
        B
        E["Entra Agent"]
        F["Tool Definitions"]
        G["Microsoft Graph Client"]
    end

    subgraph Target["Pearson Tenant — Target"]
        H["Microsoft Entra ID"]
        I["Users and Groups"]
        J["Directory Roles"]
        K["Service Principals"]
        L["Authentication and Sign-in Data"]
    end

    B --> E
    E <--> C
    C --> D
    E --> F
    F --> G
    G <--> H
    H --- I
    H --- J
    H --- K
    H --- L
```

### Architecture components

| Component | Responsibility |
|---|---|
| Azure OpenAI (GPT-4o) | AI reasoning and natural-language interaction |
| Local Python application | Connects the AI agent with identity audit tools |
| Entra Agent | Orchestrates tool calls and interprets results |
| EntraTools | Implements Microsoft Graph audit operations |
| Microsoft Graph | Provides access to target directory information |
| Pearson tenant | Target environment for identity security assessments |

**Important architecture detail:** The Cybersteps tenant provides the AI service, while the Pearson tenant provides the target identity environment. The two tenants do not communicate directly. The local Python application connects the two components.

## 3. Technology Stack

- **Language:** Python 3.12
- **AI:** Azure OpenAI GPT-4o
- **Identity platform:** Microsoft Entra ID
- **API:** Microsoft Graph REST API
- **Authentication:** Azure Identity – ClientSecretCredential
- **Libraries:**
  - `openai`
  - `azure-identity`
  - `python-dotenv`
  - `requests`

## 4. Implemented Capabilities

The application includes identity auditing tools for retrieving and examining directory information.

| Capability | Description |
|---|---|
| User inventory | Retrieve and review directory users |
| Directory roles | Retrieve privileged directory role assignments |
| Conditional Access | Retrieve Conditional Access policy information |
| MFA registration | Review authentication and MFA registration status |
| Sign-in auditing | Examine sign-in activity and identify legacy authentication attempts |
| Service principal auditing | Inventory applications and service principals |
| Application permissions | Retrieve application role assignments |
| OAuth permissions | Retrieve delegated OAuth permission grants |
| Ownership auditing | Examine service principal ownership and relevant audit events |
| Credential auditing | Inspect service principal credentials and related audit information |

The AI agent can use these tools to correlate identity information and help identify security-relevant relationships.

## 5. EntraGoat – Security Assessment

### Stage 4: The Final Test

The project was tested against EntraGoat, a vulnerable-by-design Microsoft Entra ID environment.

The assessment focused on Scenario 1:

**Misowned and Dangerous – Owner's Manual to Global Admin**

The agent investigated the relationship between service principal ownership and privileged directory role assignments.

### Key finding

The investigation identified the following configuration:

- A service principal named `Finance Analytics Dashboard` was enabled.
- A regular user, David Martinez, was listed as an owner.
- The service principal held the `Privileged Authentication Administrator` directory role.
- The owner did not have a directory role assignment in the retrieved results.
- No current password or key credentials were found in the detailed service principal inspection.

### Security implications

Combining regular-user ownership of a privileged service principal with a highly privileged directory role creates a potentially dangerous trust relationship.

An owner may be able to manage credentials for an application or service principal, depending on its configuration and permissions. If an attacker can obtain control of the service principal's authentication, the assigned directory role could provide a path to privileged identity operations.

This configuration therefore requires careful review of ownership, credential management, and privileged role assignments.

### Assessment scope and limitations

The agent identified the central misconfiguration and correlated the relevant identity information.

The investigation did not execute the complete attack path, take over a Global Administrator account, or retrieve the EntraGoat challenge flag. Only Scenario 1 was examined in this project run.

## 6. Project Structure

```text
chat-with-your-entra/
│
├── .gitignore
│
├── chat.py
├── entra_agent.py
├── entra_tools.py
├── graph_client.py
│
├── audit_admin_mfa.py
├── audit_legacy_auth.py
├── audit_service_principals.py
│
├── get_ca_policies.py
├── get_roles.py
├── get_users.py
│
└── test_auth.py
```

### Main components

- `entra_agent.py` – AI agent and tool orchestration.
- `entra_tools.py` – Microsoft Graph identity auditing operations.
- `graph_client.py` – Graph API authentication and communication.
- `chat.py` – Azure OpenAI chat application.
- `audit_admin_mfa.py` – Privileged account MFA auditing.
- `audit_legacy_auth.py` – Legacy authentication auditing.
- `audit_service_principals.py` – Service principal auditing.
- `get_users.py` – User retrieval.
- `get_roles.py` – Directory role retrieval.
- `get_ca_policies.py` – Conditional Access policy retrieval.
- `test_auth.py` – Authentication testing.

## 7. Installation and Configuration

### Prerequisites

- Python 3.12 or later
- An Azure OpenAI deployment
- A Microsoft Entra ID target tenant
- A Microsoft Entra application registration with appropriate Microsoft Graph permissions
- Access to the relevant Azure OpenAI and Microsoft Graph services

### Clone the repository

```bash
git clone https://github.com/sepehr-sf/chat-with-your-entra.git
cd chat-with-your-entra
```

### Create a virtual environment

Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

### Install dependencies

```powershell
python -m pip install openai azure-identity python-dotenv requests
```

### Configure environment variables

Create a `.env` file in the project root:

```env
# Azure OpenAI - AI Brain
AZURE_OPENAI_ENDPOINT=https://YOUR-AZURE-OPENAI-ENDPOINT/
AZURE_OPENAI_API_KEY=YOUR_AZURE_OPENAI_API_KEY
AZURE_OPENAI_DEPLOYMENT=YOUR_MODEL_DEPLOYMENT_NAME

# Microsoft Entra ID - Target
ENTRA_TENANT_ID=YOUR_TARGET_TENANT_ID
ENTRA_CLIENT_ID=YOUR_APPLICATION_CLIENT_ID
ENTRA_CLIENT_SECRET=YOUR_APPLICATION_CLIENT_SECRET
```

Replace the placeholder values with your own configuration.

**Never commit `.env` or other credential files to GitHub.**

### Authentication and permissions

The Microsoft Graph integration uses `ClientSecretCredential` through Azure Identity.

The application registration in the target tenant must have the appropriate Microsoft Graph permissions and administrative consent for the audit operations being performed.

Use the principle of least privilege and grant only the permissions required for the intended assessment.

## 8. Running the Application

The repository includes separate scripts for the AI agent, chat interface, and individual audit operations.

Examples of the available Python entry-point scripts:

```powershell
python entra_agent.py
```

```powershell
python chat.py
```

Individual audit scripts include:

```powershell
python audit_admin_mfa.py
python audit_legacy_auth.py
python audit_service_principals.py
```

The scripts may require valid environment configuration and Microsoft Graph permissions.

## 9. Security Considerations

This project interacts with privileged identity information. It should be used responsibly and only in environments where the operator has explicit authorization.

Security considerations:

- Never commit API keys, client secrets, passwords, or access tokens.
- Do not publish raw tenant audit data or personal information.
- Use dedicated lab tenants for security experiments.
- Apply least-privilege permissions to application registrations.
- Review AI-generated findings against the underlying evidence.
- Distinguish confirmed configurations from potential attack paths.
- Do not treat an AI-generated conclusion as proof of exploitation.

The current implementation is primarily designed for identity information retrieval and auditing. It should not be considered a production-ready security monitoring or automated remediation platform.

## 10. Limitations and Future Improvements

Potential areas for further development include:

- Improved error handling and Microsoft Graph API pagination.
- More comprehensive Conditional Access auditing.
- Additional identity attack-path detection.
- Improved evidence references and structured audit reports.
- Automated severity classification with transparent reasoning.
- Better separation of AI-generated interpretations and verified findings.
- Unit and integration testing.
- Additional EntraGoat scenario coverage.
- Secure authentication improvements and production deployment considerations.

## 11. Learning Outcomes

This project provided practical experience in:

- Integrating Azure OpenAI with Python applications.
- Implementing AI function calling and tool orchestration.
- Working with Microsoft Graph APIs.
- Understanding Microsoft Entra ID identities and privileged roles.
- Auditing service principals and application permissions.
- Investigating identity security misconfigurations.
- Evaluating AI-generated security findings and their limitations.
- Building an AI-assisted identity security assessment workflow.

## 12. References

- [Microsoft Entra ID documentation](https://learn.microsoft.com/en-us/entra/identity/)
- [Microsoft Graph documentation](https://learn.microsoft.com/en-us/graph/)
- [Azure OpenAI documentation](https://learn.microsoft.com/en-us/azure/ai-services/openai/)
- [Azure Identity for Python](https://learn.microsoft.com/en-us/python/api/overview/azure/identity-readme)
- [EntraGoat](https://github.com/EntraGoat/EntraGoat)

---

## Author

**Seyedsepehr Fatemi**

Cybersecurity | Security Operations | Microsoft Security | Identity and Access Management

GitHub: [@sepehr-sf](https://github.com/sepehr-sf)

---

*Developed as part of a practical cybersecurity learning project focused on Microsoft Entra ID auditing and AI-assisted security analysis.*