
from pathlib import Path
import pandas as pd

# Security Control Gap and Compliance Status Analyzer

BASE = Path(__file__).resolve().parent

REQUIRED_CONTROLS = [
    "Control_ID",
    "Requirement",
    "Severity",
    "Owner"
]

REQUIRED_EVIDENCE = [
    "Control_ID",
    "Assessment_Status",
    "Evidence_Reference",
    "Assessment_Date"
]

VALID_STATUS = [
    "Passed",
    "Failed",
    "Untested",
    "Not Applicable"
]

SEVERITY_ORDER = [
    "Critical",
    "High",
    "Medium",
    "Low"
]


def validate(controls, evidence):

    # Validate required columns

    if not set(REQUIRED_CONTROLS).issubset(
        controls.columns
    ):
        raise ValueError("Required control columns missing.")

    if not set(REQUIRED_EVIDENCE).issubset(
        evidence.columns
    ):
        raise ValueError("Required evidence columns missing.")

    if controls.empty:
        raise ValueError("Control requirements are empty.")

    # Check missing control information

    if controls[REQUIRED_CONTROLS].isna().any().any():
        raise ValueError("Missing control information.")

    if controls[REQUIRED_CONTROLS].astype(str).apply(
        lambda c: c.str.strip().eq("")
    ).any().any():
        raise ValueError("Blank control information.")

    if evidence["Control_ID"].isna().any():
        raise ValueError("Missing evidence control ID.")

    # Check duplicate control IDs

    if controls["Control_ID"].duplicated().any():
        raise ValueError("Duplicate control ID in requirements.")

    if evidence["Control_ID"].duplicated().any():
        raise ValueError("Duplicate control ID in evidence.")

    # Check unknown control IDs

    if not evidence["Control_ID"].isin(
        controls["Control_ID"]
    ).all():
        raise ValueError("Unknown control ID in evidence.")

    # Validate assessment status

    if not evidence["Assessment_Status"].isin(
        VALID_STATUS
    ).all():
        raise ValueError("Invalid assessment status.")

    # Validate severity levels

    if not controls["Severity"].isin(
        SEVERITY_ORDER
    ).all():
        raise ValueError("Invalid severity level.")

    # Check Not Applicable justification

    na_controls = evidence[
        evidence["Assessment_Status"] == "Not Applicable"
    ]

    if na_controls["Evidence_Reference"].fillna(
        ""
    ).str.strip().eq("").any():
        raise ValueError(
            "Not Applicable requires documented justification."
        )


def analyze(controls, evidence):

    validate(controls, evidence)

    # Merge requirements with assessment evidence

    result = pd.merge(
        controls,
        evidence,
        on="Control_ID",
        how="left",
        validate="one_to_one"
    )

    # Identify controls without assessment evidence

    result["Assessment_Status"] = (
        result["Assessment_Status"]
        .fillna("Missing Evidence")
    )

    # Identify unresolved controls

    remediation = result[
        result["Assessment_Status"].isin([
            "Failed",
            "Untested",
            "Missing Evidence"
        ])
    ].copy()

    # Prioritize controls by severity

    remediation["Severity"] = pd.Categorical(
        remediation["Severity"],
        categories=SEVERITY_ORDER,
        ordered=True
    )

    remediation = remediation.sort_values(
        ["Severity", "Control_ID"]
    )

    return result, remediation


def main():

    try:

        # Read input files

        controls = pd.read_csv(
            BASE / "control_requirements.csv"
        )

        evidence = pd.read_csv(
            BASE / "assessment_evidence.csv"
        )

        # Inspect input data

        print("CONTROL REQUIREMENTS")
        print(controls.head())

        print("\nASSESSMENT EVIDENCE")
        print(evidence.head())

        # Analyze security controls

        result, remediation = analyze(
            controls, evidence
        )

        counts = result["Assessment_Status"].value_counts()

        total = len(result)

        passed = int(counts.get("Passed", 0))
        failed = int(counts.get("Failed", 0))
        untested = int(counts.get("Untested", 0))
        missing = int(counts.get("Missing Evidence", 0))
        not_applicable = int(
            counts.get("Not Applicable", 0)
        )

        applicable = total - not_applicable
        assessed = passed + failed

        coverage = (
            f"{assessed / applicable * 100:.1f}%"
            if applicable else "N/A"
        )

        pass_rate = (
            f"{passed / assessed * 100:.1f}%"
            if assessed else "N/A"
        )

        print("\n" + "=" * 60)
        print("SECURITY CONTROL COMPLIANCE ANALYSIS")
        print("=" * 60)

        print(result[[
            "Control_ID",
            "Severity",
            "Assessment_Status"
        ]].to_string(index=False))

        # Display compliance statistics

        print("\nTotal controls:", total)
        print("Applicable controls:", applicable)
        print("Assessed controls:", assessed)
        print("Passed controls:", passed)
        print("Failed controls:", failed)
        print("Untested controls:", untested)
        print("Missing evidence:", missing)
        print("Not Applicable:", not_applicable)

        print(
            f"\nAssessment Coverage: "
            f"{assessed}/{applicable} = {coverage}"
        )

        print(
            f"Assessed Pass Rate: "
            f"{passed}/{assessed} = {pass_rate}"
        )

        # Display prioritized remediation queue

        print("\nPRIORITIZED REMEDIATION QUEUE")

        print(remediation[[
            "Control_ID",
            "Severity",
            "Assessment_Status",
            "Owner"
        ]].to_string(index=False))

        print("\nTotal unresolved controls:", len(remediation))

        # Export reports

        result.to_csv(
            BASE / "control_compliance_status.csv",
            index=False
        )

        remediation.to_csv(
            BASE / "prioritized_remediation_queue.csv",
            index=False
        )

        print("\nSaved: control_compliance_status.csv")
        print("Saved: prioritized_remediation_queue.csv")

        print("\n" + "=" * 60)
        print("COMPLIANCE ANALYSIS COMPLETED")
        print("=" * 60)

    except (ValueError, OSError) as error:

        print("ERROR:", error)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
