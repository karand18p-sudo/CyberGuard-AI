
import argparse
import json
from pathlib import Path

from backend.app.tools.email_parser import parse_email


DEFAULT_EMAIL = (
    Path(__file__).parent.parent
    / "tests"
    / "fixtures"
    / "phishing_auth_fail.eml"
)


def main():
    parser = argparse.ArgumentParser(
        description="Run CyberGuard AI email phishing analysis."
    )

    parser.add_argument(
        "email_file",
        nargs="?",
        default=str(DEFAULT_EMAIL),
        help="Path to an .eml file (defaults to a phishing test fixture).",
    )

    args = parser.parse_args()
    email_path = Path(args.email_file)

    if not email_path.is_file():
        parser.error(f"Email file not found: {email_path}")

    raw_email = email_path.read_text(encoding="utf-8")

    try:
        result = parse_email(raw_email)
    except ValueError as error:
        parser.error(str(error))

    print("\n========== CYBERGUARD AI EMAIL ANALYSIS ==========")
    print(f"File: {email_path}")
    print(f"Subject: {result['subject']}")
    print(f"From: {result['from']}")

    print("\n---------- EXTRACTED LINKS ----------")
    if result["links"]:
        for link in result["links"]:
            print(f"- {link}")
    else:
        print("No links found.")

    print("\n---------- PHISHING DETECTIONS ----------")
    if result["detections"]:
        for detection in result["detections"]:
            print(f"\nCode: {detection['code']}")
            print(f"Observation: {detection['observation']}")
            print(f"Status: {detection['status']}")
    else:
        print("No phishing indicators detected.")

    print("\n---------- SUMMARY ----------")
    print(f"Detection count: {result['detection_count']}")

    print("\n---------- FULL PARSER RESULT ----------")
    print(json.dumps(result, indent=4, ensure_ascii=False))


if __name__ == "__main__":
    main()
