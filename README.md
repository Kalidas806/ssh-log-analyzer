
# SSH Log Analyzer 🔐

A Python tool that reads SSH authentication logs, counts failed logins per IP address, and flags IPs that look like brute-force attacks.

## How it works
1. Reads the log file line by line
2. Uses a regex to match `Failed password` entries
3. Extracts the username and source IP
4. Counts failures per IP with `collections.Counter`
5. Flags any IP at or above the threshold (default: 5)

## Usage
```bash
python analyzer.py sample_auth.log
```

## Sample output


![output](output.png)



## Limitations
- Only parses OpenSSH-style log lines
- Static threshold, no time window
- Tested on sample data, not live server logs

## Future work
- [ ] Detect N failures within 60 seconds
- [ ] GeoIP lookup for flagged IPs
- [ ] Export results to CSV/JSON

## Built with
Python 3 (standard library only)

## Author
Kalidas R · [LinkedIn](https://linkedin.com/in/kalidas-r-3793bb2a1)
