
import os
import json
import platform
import subprocess
from datetime import datetime


# NIST SP 800-53 AC-2 Account Management Audit


def run_command(command):
    """Run a system command and return its output."""
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=20
        )

        if result.returncode == 0:
            return result.stdout.strip()

        return "Unable to collect information: " + result.stderr.strip()

    except Exception as error:
        return "Error: " + str(error)


def check_windows_accounts():

    print("\nChecking Windows User Accounts...")

    users = run_command([
        "powershell",
        "-NoProfile",
        "-Command",
        "Get-LocalUser | Select-Object Name,Enabled,"
        "LastLogon,PasswordRequired | ConvertTo-Json"
    ])

    print("\nChecking Administrator Accounts...")

    administrators = run_command([
        "powershell",
        "-NoProfile",
        "-Command",
        "Get-LocalGroupMember -Group Administrators "
        "| Select-Object Name,ObjectClass | ConvertTo-Json"
    ])

    print("\nChecking Password Policy...")

    password_policy = run_command(["net", "accounts"])

    return {
        "users": users,
        "administrators": administrators,
        "password_policy": password_policy
    }


def check_linux_accounts():

    print("\nChecking Linux User Accounts...")

    users = run_command(["cat", "/etc/passwd"])

    print("\nChecking Administrator Group...")

    administrators = run_command(["getent", "group", "sudo"])

    if administrators.startswith("Unable"):
        administrators = run_command(
            ["getent", "group", "wheel"]
        )

    print("\nChecking Password Policy...")

    password_policy = run_command([
        "grep",
        "-E",
        "^PASS_(MAX|MIN)_DAYS|^PASS_WARN_AGE",
        "/etc/login.defs"
    ])

    return {
        "users": users,
        "administrators": administrators,
        "password_policy": password_policy
    }


def main():

    print("=" * 55)
    print("NIST SP 800-53 AC-2 COMPLIANCE CHECK")
    print("ACCOUNT MANAGEMENT SECURITY AUDIT")
    print("=" * 55)

    system = platform.system()

    print("\nComputer Name:", platform.node())
    print("Operating System:", platform.platform())
    print("Audit Date:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    if system == "Windows":
        results = check_windows_accounts()

    elif system == "Linux":
        results = check_linux_accounts()

    else:
        results = {
            "error": "Operating system is not supported."
        }

    report = {
        "Control": "NIST SP 800-53 AC-2",
        "Control Name": "Account Management",
        "Computer": platform.node(),
        "Operating System": platform.platform(),
        "Audit Date": datetime.now().isoformat(),
        "Results": results,
        "Assessment": (
            "Manual review required. This script collects "
            "technical evidence but cannot certify full compliance."
        )
    }

    with open("AC2_Audit_Report.json", "w") as file:
        json.dump(report, file, indent=4)

    print("\n" + "=" * 55)
    print("AUDIT COMPLETED")
    print("=" * 55)

    print("\nReport saved as AC2_Audit_Report.json")

    print("\nIMPORTANT:")
    print("Review all accounts and administrator privileges.")
    print("Compare the results with your organization's security policy.")
    print("This tool does not automatically certify NIST compliance.")


if __name__ == "__main__":
    main()
