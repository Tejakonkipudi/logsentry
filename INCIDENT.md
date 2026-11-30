# LogSentry – Security Incident Summary

## 1. Incident Overview

LogSentry analyzed a sample Linux authentication log and detected suspicious login activity from IP address `192.168.1.50`.

The activity indicates a possible brute-force attack and password-spraying attempt.

## 2. Incident Timeline

- 10:15 – Multiple failed SSH login attempts were recorded.
- 10:16 – Repeated authentication failures reached the configured detection threshold.
- 10:16 – LogSentry generated brute-force and password-spraying alerts.

## 3. Detection Results

- Total login records: 7
- Failed logins: 6
- Successful logins: 1
- Security alerts: 2
- Flagged IP: 192.168.1.50

## 4. Security Recommendations

1. **Account Lockout:** Temporarily lock accounts after repeated failed login attempts.
2. **Rate Limiting:** Restrict repeated SSH authentication attempts from suspicious sources.
3. **Multi-Factor Authentication:** Enable MFA wherever supported.
4. **Continuous Monitoring:** Monitor authentication logs and investigate repeated failures.
5. **SSH Hardening:** Disable direct root login and use secure key-based authentication where appropriate.

## 5. Conclusion

LogSentry successfully identified suspicious authentication patterns in the sample Linux log. The alerts demonstrate how automated log monitoring can help security analysts identify potential brute-force and password-spraying activity.

*Note: This report is based on synthetic sample log data and does not represent a confirmed real-world security incident.*
