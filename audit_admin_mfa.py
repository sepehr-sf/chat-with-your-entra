
from entra_tools import EntraTools


def main():
    entra = EntraTools()

    try:
        print("Retrieving MFA registration details...")

        records = entra.get_mfa_registration_details()

        admins = [
            record for record in records
            if record.get("isAdmin") is True
        ]

        registered = [
            user for user in admins
            if user.get("isMfaRegistered") is True
        ]

        not_registered = [
            user for user in admins
            if user.get("isMfaRegistered") is False
        ]

        not_capable = [
            user for user in admins
            if user.get("isMfaCapable") is False
        ]

        print("\n========== ADMIN MFA AUDIT ==========")
        print(f"Registration records retrieved: {len(records)}")
        print(f"Privileged accounts identified: {len(admins)}")
        print(f"MFA registered: {len(registered)}")
        print(f"MFA not registered: {len(not_registered)}")
        print(f"Not MFA-capable: {len(not_capable)}")

        print("\n========== SECURITY FINDINGS ==========")

        if not_registered:
            print(
                f"[HIGH] {len(not_registered)} privileged "
                "accounts have not registered MFA."
            )

        if not_capable:
            print(
                f"[HIGH] {len(not_capable)} privileged "
                "accounts are not MFA-capable."
            )

        if not not_registered and not not_capable:
            print(
                "[INFO] No privileged accounts with the "
                "reported MFA deficiencies were identified."
            )

        print("\nAudit completed successfully.")

    except Exception as error:
        print(f"Audit failed: {error}")

    finally:
        entra.close()


if __name__ == "__main__":
    main()
