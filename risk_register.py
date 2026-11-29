
from pathlib import Path
import pandas as pd


# Cybersecurity Risk Register and Risk Scoring Tool

BASE = Path(__file__).resolve().parent

ASSESSMENT_DATE = pd.Timestamp("2026-11-22")

SCORES = [
    "Inherent_Likelihood",
    "Inherent_Impact",
    "Residual_Likelihood",
    "Residual_Impact"
]

REQUIRED = [
    "Risk_ID",
    "Risk_Description",
    *SCORES,
    "Treatment_Strategy",
    "Due_Date",
    "Treatment_Status",
    "Owner"
]


def analyze(df):

    df = df.copy()

    # Validate the input data

    if df.empty:
        raise ValueError("Input is empty.")

    if not set(REQUIRED).issubset(df.columns):
        raise ValueError("Required columns are missing.")

    if df[REQUIRED].isna().any().any():
        raise ValueError("Required values are missing.")

    if df[REQUIRED].astype(str).apply(
        lambda c: c.str.strip().eq("")
    ).any().any():
        raise ValueError("Blank values are not allowed.")

    if df["Risk_ID"].duplicated().any():
        raise ValueError("Duplicate Risk_ID.")

    # Validate risk factors

    for col in SCORES:

        values = pd.to_numeric(
            df[col], errors="raise"
        )

        if not values.isin([1, 2, 3, 4, 5]).all():
            raise ValueError(
                f"{col}: scores must be integers 1-5."
            )

        df[col] = values.astype(int)

    # Validate treatment dates

    if not df["Due_Date"].astype(str).str.fullmatch(
        r"\d{4}-\d{2}-\d{2}"
    ).all():
        raise ValueError("Dates must use YYYY-MM-DD.")

    df["Due_Date"] = pd.to_datetime(
        df["Due_Date"],
        format="%Y-%m-%d",
        errors="raise"
    )

    # Validate treatment status

    if not df["Treatment_Status"].isin(
        ["Open", "In Progress", "Closed"]
    ).all():
        raise ValueError("Invalid treatment status.")

    # Calculate inherent risk

    df["Inherent_Risk"] = (
        df["Inherent_Likelihood"]
        * df["Inherent_Impact"]
    )

    # Calculate residual risk

    df["Residual_Risk"] = (
        df["Residual_Likelihood"]
        * df["Residual_Impact"]
    )

    # Assign risk levels

    df["Risk_Level"] = pd.cut(
        df["Residual_Risk"],
        bins=[0, 5, 11, 19, 25],
        labels=["Low", "Medium", "High", "Critical"]
    )

    # Identify overdue treatments

    df["Overdue"] = (
        (df["Due_Date"] < ASSESSMENT_DATE)
        & (df["Treatment_Status"] != "Closed")
    )

    # Flag unusual risk scores

    df["Review_Required"] = (
        df["Residual_Risk"] > df["Inherent_Risk"]
    )

    # Sort risks by priority

    return df.sort_values(
        ["Residual_Risk", "Risk_ID"],
        ascending=[False, True]
    )


def main():

    try:

        # Read the original CSV file

        df = pd.read_csv(
            BASE / "risk_register_input.csv"
        )

        # Inspect the input data

        print(df.head())
        df.info()
        print(df.columns)
        print(df.isna().sum())

        # Analyze the risks

        result = analyze(df)

        print("\n" + "=" * 55)
        print("CYBERSECURITY RISK REGISTER")
        print("=" * 55)

        print("Assessment Date: 2026-11-22")

        print(result[[
            "Risk_ID",
            "Inherent_Risk",
            "Residual_Risk",
            "Risk_Level",
            "Overdue",
            "Review_Required"
        ]].to_string(index=False))

        # Display summary statistics

        print("\nTotal risks:", len(result))

        print(
            "Overdue treatments:",
            int(result["Overdue"].sum())
        )

        print(
            "Review flags:",
            int(result["Review_Required"].sum())
        )

        print("\nRisk Level Distribution:")

        print(
            result["Risk_Level"]
            .value_counts(sort=False)
            .to_string()
        )

        # Export the management risk register

        result.to_csv(
            BASE / "management_risk_register.csv",
            index=False,
            date_format="%Y-%m-%d"
        )

        print("\nSaved: management_risk_register.csv")

        print("\n" + "=" * 55)
        print("RISK ANALYSIS COMPLETED")
        print("=" * 55)

    except (ValueError, OSError) as error:

        print("ERROR:", error)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
