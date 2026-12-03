
import ast
import json
from pathlib import Path

FILES = [
    "review_me.py",
    "safe_examples.py",
    "syntax_error.py"
]


def analyze_file(filename):
    result = {
        "file": filename,
        "status": "Analyzed",
        "findings": []
    }

    try:
        source = Path(filename).read_text(encoding="utf-8")
        tree = ast.parse(source)

    except SyntaxError as error:
        result["status"] = "Syntax Error"
        result["error"] = str(error)
        return result

    except OSError as error:
        result["status"] = "Read Error"
        result["error"] = str(error)
        return result

    def add_finding(node, issue, recommendation):
        result["findings"].append({
            "line": node.lineno,
            "issue": issue,
            "recommendation": recommendation
        })

    for node in ast.walk(tree):

        # Detect hardcoded credentials
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    if target.id.lower() in [
                        "password", "secret", "api_key"
                    ]:
                        if isinstance(node.value, ast.Constant):
                            if isinstance(node.value.value, str):
                                add_finding(
                                    node,
                                    "Hardcoded credential",
                                    "Use environment variables."
                                )

        if isinstance(node, ast.Call):

            # Detect insecure hashing algorithms
            if isinstance(node.func, ast.Attribute):
                if node.func.attr in ["md5", "sha1"]:
                    add_finding(
                        node,
                        "Insecure hashing algorithm",
                        "Use SHA-256 for integrity checks."
                    )

            for keyword in node.keywords:

                # Detect unsafe shell execution
                if keyword.arg == "shell":
                    if isinstance(keyword.value, ast.Constant):
                        if keyword.value.value is True:
                            add_finding(
                                node,
                                "Unsafe shell execution",
                                "Use shell=False."
                            )

                # Detect disabled TLS verification
                if keyword.arg == "verify":
                    if isinstance(keyword.value, ast.Constant):
                        if keyword.value.value is False:
                            add_finding(
                                node,
                                "Disabled TLS verification",
                                "Enable certificate verification."
                            )

    return result


def main():
    results = [analyze_file(file) for file in FILES]

    report = {
        "results": results,
        "summary": {
            "files_checked": len(results),
            "files_analyzed": sum(
                r["status"] == "Analyzed" for r in results
            ),
            "syntax_errors": sum(
                r["status"] == "Syntax Error" for r in results
            ),
            "read_errors": sum(
                r["status"] == "Read Error" for r in results
            ),
            "total_findings": sum(
                len(r["findings"]) for r in results
            )
        }
    }

    print(json.dumps(report, indent=4))

    with open("secure_code_report.json", "w") as file:
        json.dump(report, file, indent=4)

    print("\nReport saved as secure_code_report.json")


if __name__ == "__main__":
    main()
