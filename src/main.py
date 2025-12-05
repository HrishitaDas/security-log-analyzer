import argparse

from analyzers import analyze_logs
from report import print_report, save_json_report


def get_args():
    parser = argparse.ArgumentParser(
        description="Simple Security Log Analyzer"
    )
    parser.add_argument(
        "--log-file",
        required=True,
        help="Path to the log file you want to analyze."
    )
    parser.add_argument(
        "--json-output",
        help="Optional: path to save the report as a JSON file."
    )
    return parser.parse_args()


def main():
    args = get_args()

    # Run the analysis
    result = analyze_logs(args.log_file)

    # Show report in terminal
    print_report(result)

    # Optionally save JSON
    if args.json_output:
        save_json_report(result, args.json_output)


if __name__ == "__main__":
    main()
