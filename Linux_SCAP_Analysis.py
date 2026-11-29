
import json
import platform
import shutil
import subprocess
from pathlib import Path
from datetime import datetime


# SCAP Security Analysis using OpenSCAP


def find_scap_content():
    """Find available SCAP security content."""

    folders = [
        Path("/usr/share/xml/scap/ssg/content"),
        Path("/usr/share/openscap"),
        Path("scap-content")
    ]

    content_files = []

    for folder in folders:
        if folder.exists():
            content_files.extend(folder.rglob("*.xml"))

    return sorted(set(content_files))


def get_profiles(content_file):
    """Get available security profiles from SCAP content."""

    result = subprocess.run(
        ["oscap", "info", str(content_file)],
        capture_output=True,
        text=True
    )

    profiles = []

    for line in result.stdout.splitlines():
        line = line.strip()

        if line.startswith("Id:"):
            profile_id = line.replace("Id:", "", 1).strip()

            if profile_id:
                profiles.append(profile_id)

    return profiles


def main():

    print("=" * 55)
    print("SCAP SECURITY ANALYSIS")
    print("=" * 55)

    print("Computer:", platform.node())
    print("Operating System:", platform.platform())
    print("Analysis Date:", datetime.now())

    # Check whether OpenSCAP is installed

    scanner = shutil.which("oscap")

    if scanner is None:
        print("\nERROR: OpenSCAP is not installed.")
        print("Install it using: sudo apt install openscap-scanner")
        return

    print("\nOpenSCAP Scanner:", scanner)

    # Find SCAP security content

    content_files = find_scap_content()

    if not content_files:
        print("\nERROR: No SCAP security content found.")
        print("Install the SCAP Security Guide package.")
        return

    print("\nAvailable SCAP Security Content:")

    for index, content in enumerate(content_files, 1):
        print(f"{index}. {content.name}")

    choice = input("\nSelect content number: ").strip()

    if not choice.isdigit() or not (
        1 <= int(choice) <= len(content_files)
    ):
        print("Invalid selection.")
        return

    selected_content = content_files[int(choice) - 1]

    # Get available security profiles

    profiles = get_profiles(selected_content)

    if not profiles:
        print("\nNo XCCDF profiles found in this content.")
        return

    print("\nAvailable Security Profiles:")

    for index, profile in enumerate(profiles, 1):
        print(f"{index}. {profile}")

    profile_choice = input("\nSelect profile number: ").strip()

    if not profile_choice.isdigit() or not (
        1 <= int(profile_choice) <= len(profiles)
    ):
        print("Invalid profile selection.")
        return

    selected_profile = profiles[int(profile_choice) - 1]

    # Create report filenames

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    results_file = f"SCAP_Results_{timestamp}.arf.xml"
    report_file = f"SCAP_Report_{timestamp}.html"
    json_file = f"SCAP_Summary_{timestamp}.json"

    print("\nStarting SCAP Analysis...")
    print("Selected Profile:", selected_profile)

    # Run the actual SCAP evaluation

    command = [
        scanner,
        "xccdf",
        "eval",
        "--profile",
        selected_profile,
        "--results-arf",
        results_file,
        "--report",
        report_file,
        str(selected_content)
    ]

    start_time = datetime.now()

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=900
        )

        end_time = datetime.now()

        print("\nScanner Output:")
        print(result.stdout)

        if result.stderr:
            print("\nScanner Messages:")
            print(result.stderr)

        # Save scan information

        report = {
            "Analysis": "SCAP Security Analysis",
            "Computer": platform.node(),
            "Operating System": platform.platform(),
            "Scanner": "OpenSCAP",
            "SCAP Content": str(selected_content),
            "Security Profile": selected_profile,
            "Start Time": start_time.isoformat(),
            "End Time": end_time.isoformat(),
            "Exit Code": result.returncode,
            "HTML Report": report_file,
            "ARF Results": results_file,
            "Assessment": (
                "Scanner completed. Review the HTML report "
                "for security findings."
                if result.returncode == 0
                else "Scanner returned an error or findings. "
                     "Review the scanner output and reports."
            )
        }

        with open(json_file, "w") as file:
            json.dump(report, file, indent=4)

        print("\n" + "=" * 55)
        print("SCAP ANALYSIS COMPLETED")
        print("=" * 55)

        print("HTML Report:", report_file)
        print("ARF Results:", results_file)
        print("JSON Summary:", json_file)

    except subprocess.TimeoutExpired:
        print("\nERROR: SCAP analysis timed out.")

    except Exception as error:
        print("\nERROR:", error)


if __name__ == "__main__":
    main()
