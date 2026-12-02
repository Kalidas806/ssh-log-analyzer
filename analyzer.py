import re
import sys
from collections import Counter

# An IP with this many failed logins or more gets flagged
THRESHOLD = 5

# Matches lines like:
# "Failed password for invalid user admin from 203.0.113.5 port 4025 ssh2"
FAILED_LOGIN = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
)


def read_log(path):
    """Go through the log and count failures per IP and per username."""
    ip_counts = Counter()
    user_counts = Counter()

    with open(path) as log:
        for line in log:
            match = FAILED_LOGIN.search(line)
            if match:
                username, ip = match.groups()
                user_counts[username] += 1
                ip_counts[ip] += 1

    return ip_counts, user_counts


def show_report(ip_counts, user_counts):
    print("Failed logins per IP:")
    for ip, count in ip_counts.most_common():
        note = "  <-- SUSPICIOUS" if count >= THRESHOLD else ""
        print(f"{ip:15} {count}{note}")

    print("\nTotal failed attempts:", sum(ip_counts.values()))
    print("Most targeted usernames:", user_counts.most_common(3))


def main():
    if len(sys.argv) != 2:
        print("Usage: python analyzer.py <logfile>")
        sys.exit(1)

    try:
        ip_counts, user_counts = read_log(sys.argv[1])
    except FileNotFoundError:
        print(f"Couldn't find the file: {sys.argv[1]}")
        sys.exit(1)

    if not ip_counts:
        print("No failed logins found in this log.")
        return

    show_report(ip_counts, user_counts)


if __name__ == "__main__":
    main()
