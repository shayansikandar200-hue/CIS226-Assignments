
import requests
import json
from datetime import datetime, timezone

# Authorized local web application
URL = "http://localhost:3000"

SECURITY_HEADERS = {
    "Content-Security-Policy":
        "Helps prevent cross-site scripting attacks.",
    "Strict-Transport-Security":
        "Enforces HTTPS connections.",
    "X-Content-Type-Options":
        "Prevents MIME-type sniffing.",
    "X-Frame-Options":
        "Helps prevent clickjacking.",
    "Referrer-Policy":
        "Controls referrer information.",
    "Permissions-Policy":
        "Restricts browser features."
}


def analyze_website(url):
    report = {
        "target": url,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "status_code": None,
        "https_enabled": url.startswith("https://"),
        "security_headers": [],
        "cookies": [],
        "findings": []
    }

    try:
        response = requests.get(
            url,
            timeout=10,
            allow_redirects=False
        )

        report["status_code"] = response.status_code

        # Check security headers
        for header, description in SECURITY_HEADERS.items():
            value = response.headers.get(header)

            report["security_headers"].append({
                "header": header,
                "status": "Present" if value else "Missing",
                "value": value,
                "description": description
            })

            if not value:
                report["findings"].append(
                    f"Missing security header: {header}"
                )

        # Check HTTPS
        if not report["https_enabled"]:
            report["findings"].append(
                "Website is not using HTTPS."
            )

        # Analyze cookies without storing sensitive values
        for cookie in response.cookies:
            attributes = {
                str(key).lower(): value
                for key, value in cookie._rest.items()
            }

            cookie_info = {
                "name": cookie.name,
                "secure": cookie.secure,
                "httponly": "httponly" in attributes,
                "samesite": attributes.get("samesite")
            }

            report["cookies"].append(cookie_info)

            if not cookie_info["secure"]:
                report["findings"].append(
                    f"Cookie {cookie.name} lacks Secure."
                )

            if not cookie_info["httponly"]:
                report["findings"].append(
                    f"Cookie {cookie.name} lacks HttpOnly."
                )

            if not cookie_info["samesite"]:
                report["findings"].append(
                    f"Cookie {cookie.name} lacks SameSite."
                )

        report["summary"] = {
            "headers_checked": len(SECURITY_HEADERS),
            "headers_present": sum(
                h["status"] == "Present"
                for h in report["security_headers"]
            ),
            "headers_missing": sum(
                h["status"] == "Missing"
                for h in report["security_headers"]
            ),
            "cookies_checked": len(report["cookies"]),
            "total_findings": len(report["findings"])
        }

    except requests.exceptions.RequestException as error:
        report["error"] = str(error)

    return report


def main():
    report = analyze_website(URL)

    print(json.dumps(report, indent=4))

    with open("security_report.json", "w") as file:
        json.dump(report, file, indent=4)

    print("\nReport saved as security_report.json")


if __name__ == "__main__":
    main()
