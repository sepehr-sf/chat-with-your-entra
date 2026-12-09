
from collections import Counter
from entra_tools import EntraTools

# Microsoft Entra legacy authentication client types
LEGACY_CLIENTS = {
    "Exchange ActiveSync",
    "IMAP",
    "MAPI",
    "SMTP",
    "POP",
    "Other clients"
}


def main():

    entra = EntraTools()

    try:
        print("Retrieving sign-in logs (last 30 days)...")

        sign_ins = entra.get_sign_ins(days=30)

        client_counts = Counter()
        legacy_sign_ins = []

        successful_legacy = 0
        failed_legacy = 0

        for sign_in in sign_ins:

            client = sign_in.get(
                "clientAppUsed", "Unknown"
            )

            client_counts[client] += 1

            if client in LEGACY_CLIENTS:

                legacy_sign_ins.append(sign_in)

                status = (
                    sign_in.get("status") or {}
                )

                if status.get("errorCode") == 0:
                    successful_legacy += 1
                else:
                    failed_legacy += 1

        print("\n========== LEGACY AUTHENTICATION AUDIT ==========")

        print(f"Sign-in records retrieved: {len(sign_ins)}")
        print(f"Legacy authentication attempts: {len(legacy_sign_ins)}")
        print(f"Successful legacy sign-ins: {successful_legacy}")
        print(f"Failed legacy sign-ins: {failed_legacy}")

        print("\n========== CLIENT APPLICATION BREAKDOWN ==========")

        for client, count in client_counts.most_common():
            category = (
                "LEGACY"
                if client in LEGACY_CLIENTS
                else "MODERN/OTHER"
            )

            print(f"{client}: {count} [{category}]")

        print("\n========== SECURITY FINDINGS ==========")

        if successful_legacy > 0:
            print(
                "[HIGH] Successful legacy authentication "
                "activity detected."
            )

        elif failed_legacy > 0:
            print(
                "[MEDIUM] Failed legacy authentication "
                "attempts detected. No successful legacy "
                "sign-ins were identified."
            )

        else:
            print(
                "[INFO] No legacy authentication attempts "
                "identified in the retrieved sign-in records."
            )

        print("\nAudit completed successfully.")

    except Exception as error:
        print(f"Audit failed: {error}")

    finally:
        entra.close()


if __name__ == "__main__":
    main()
