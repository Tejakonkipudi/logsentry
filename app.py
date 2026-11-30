
import streamlit as st
import pandas as pd
import tempfile
import io
from pathlib import Path
from contextlib import redirect_stdout

from logsentry import (
    parse_log_file,
    detect_brute_force,
    detect_user_failures,
    detect_password_spraying,
    prepare_alert_reports,
)

# ==============================
# Page Configuration
# ==============================
st.set_page_config(
    page_title="LogSentry SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ LogSentry SOC Dashboard")
st.caption("Authentication Monitoring | Brute-Force Detection | Password Spraying")

# ==============================
# Sidebar
# ==============================
st.sidebar.header("Log Analysis Settings")

log_format = st.sidebar.selectbox(
    "Select log format",
    ["standard", "linux"],
)

uploaded_file = st.sidebar.file_uploader(
    "Upload authentication log",
    type=["log", "txt"],
)

threshold = st.sidebar.number_input(
    "Failed login threshold",
    min_value=1,
    max_value=100,
    value=5,
)

window = st.sidebar.number_input(
    "Detection window (minutes)",
    min_value=1,
    max_value=60,
    value=2,
)

spray_threshold = st.sidebar.number_input(
    "Password spraying threshold",
    min_value=1,
    max_value=100,
    value=5,
)

# ==============================
# Main Dashboard
# ==============================
if uploaded_file is None:
    st.info("Upload a standard or Linux authentication log using the sidebar.")

    st.subheader("Dashboard Features")

    col1, col2, col3 = st.columns(3)

    col1.metric("Log Analysis", "Ready")
    col2.metric("Threat Detection", "Ready")
    col3.metric("Alert Reports", "Ready")

    st.markdown(
        """
        ### How to use LogSentry

        1. Select your authentication log format.
        2. Upload a `.log` or `.txt` file.
        3. Configure detection thresholds.
        4. Review login activity and security alerts.
        5. Download the generated alert report.
        """
    )

else:
    try:
        # Save uploaded content temporarily because the existing
        # LogSentry parser accepts a file path.
        log_content = uploaded_file.getvalue()

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_file = Path(temp_dir) / uploaded_file.name
            temp_file.write_bytes(log_content)

            # Suppress command-line print statements in the dashboard.
            with redirect_stdout(io.StringIO()):
                entries, total_lines, malformed_count = parse_log_file(
                    temp_file,
                    log_format,
                )

                brute_alerts = detect_brute_force(
                    entries,
                    int(threshold),
                    int(window),
                )

                user_alerts = detect_user_failures(
                    entries,
                    int(threshold),
                    int(window),
                )

                spray_alerts = detect_password_spraying(
                    entries,
                    int(spray_threshold),
                )

                alert_reports = prepare_alert_reports(
                    brute_alerts,
                    user_alerts,
                    spray_alerts,
                )

        # ==============================
        # Parsing Summary
        # ==============================
        failed_entries = [
            entry for entry in entries
            if entry["status"] == "FAILED"
        ]

        success_entries = [
            entry for entry in entries
            if entry["status"] == "SUCCESS"
        ]

        total_logins = len(entries)
        failed_count = len(failed_entries)
        success_count = len(success_entries)
        total_alerts = len(alert_reports)

        st.success(f"Successfully analyzed: {uploaded_file.name}")

        st.subheader("Security Overview")

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Logins", total_logins)
        col2.metric("Failed Logins", failed_count)
        col3.metric("Successful Logins", success_count)
        col4.metric("Security Alerts", total_alerts)

        st.caption(
            f"Non-empty lines: {total_lines} | "
            f"Malformed lines skipped: {malformed_count}"
        )

        # ==============================
        # Failed Login Chart
        # ==============================
        st.divider()
        st.subheader("📊 Failed Logins Over Time")

        if failed_entries:
            failed_df = pd.DataFrame(failed_entries)

            failed_df["datetime"] = pd.to_datetime(
                failed_df["datetime"]
            )

            timeline = (
                failed_df
                .set_index("datetime")
                .resample("1min")
                .size()
                .reset_index(name="Failed Logins")
            )

            timeline = timeline.rename(
                columns={"datetime": "Time"}
            )

            st.bar_chart(
                timeline,
                x="Time",
                y="Failed Logins",
            )
        else:
            st.info("No failed login activity found.")

        # ==============================
        # Flagged IP Addresses
        # ==============================
        st.divider()
        st.subheader("🚨 Flagged IP Addresses")

        flagged_ips = [
            alert for alert in alert_reports
            if alert["ip"] != "Multiple/Unknown"
        ]

        if flagged_ips:
            flagged_df = pd.DataFrame(flagged_ips)

            flagged_table = (
                flagged_df
                .groupby("ip")
                .agg(
                    Alert_Count=("rule_name", "count"),
                    Detection_Rules=(
                        "rule_name",
                        lambda values: ", ".join(sorted(set(values))),
                    ),
                )
                .reset_index()
                .rename(columns={"ip": "IP Address"})
            )

            st.dataframe(
                flagged_table,
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No flagged IP addresses found.")

        # ==============================
        # Security Alert Table
        # ==============================
        st.divider()
        st.subheader("🔍 Security Alert Details")

        if alert_reports:
            alerts_df = pd.DataFrame(alert_reports)

            st.dataframe(
                alerts_df,
                use_container_width=True,
                hide_index=True,
            )

            # Download CSV report
            csv_data = alerts_df.to_csv(index=False).encode("utf-8")

            st.download_button(
                label="Download Alerts CSV",
                data=csv_data,
                file_name="logsentry_alerts.csv",
                mime="text/csv",
            )

            # Download JSON report
            json_data = alerts_df.to_json(
                orient="records",
                indent=4,
                date_format="iso",
            )

            st.download_button(
                label="Download Alerts JSON",
                data=json_data,
                file_name="logsentry_alerts.json",
                mime="application/json",
            )

        else:
            st.success("No security alerts detected.")

        # ==============================
        # Parsing Details
        # ==============================
        with st.expander("View Parsing Details"):
            st.write("Total non-empty lines:", total_lines)
            st.write("Valid parsed entries:", total_logins)
            st.write("Successful logins:", success_count)
            st.write("Failed logins:", failed_count)
            st.write("Malformed lines skipped:", malformed_count)

    except (UnicodeDecodeError, OSError) as error:
        st.error(f"Unable to read uploaded log file: {error}")

    except SystemExit:
        st.error("LogSentry could not process the uploaded log file.")

    except Exception as error:
        st.error(f"Dashboard error: {error}")
