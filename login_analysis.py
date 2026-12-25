import pandas as pd

df = pd.read_csv("login_logs.csv")

print(df)
print(df.shape)
print(df.columns)
df.info()
print(df.isnull().sum())
# Data Preprocessing

df["Timestamp"] = pd.to_datetime(df["Timestamp"])

print(df.dtypes)

print("Duplicate rows:", df.duplicated().sum())
# Login Attempts Analysis

total = len(df)

successful = len(df[df["Status"] == "Success"])

failed = len(df[df["Status"] == "Failed"])

print("Total Login Attempts:", total)
print("Successful Logins:", successful)
print("Failed Logins:", failed)
# Failed Login Analysis by IP

failed_logs = df[df["Status"] == "Failed"]

failed_by_ip = failed_logs["IP_Address"].value_counts()

print("Failed Login Attempts by IP:")
print(failed_by_ip)
# Suspicious Activity Detection

threshold = 5
time_window = pd.Timedelta(minutes=10)

suspicious_ips = {}

for ip, group in failed_logs.groupby("IP_Address"):
    times = group["Timestamp"].sort_values()

    for start in times:
        count = ((times >= start) &
                 (times <= start + time_window)).sum()

        if count >= threshold:
            suspicious_ips[ip] = count
            break

print("Security Alerts:")

for ip, count in suspicious_ips.items():
    print(f"WARNING: Suspicious IP {ip} - {count} failed attempts within 10 minutes")
    # Data Visualization

import matplotlib.pyplot as plt

df["Status"].value_counts().plot(
    kind="bar",
    color=["red", "green"]
)

plt.title("Login Attempts Analysis")
plt.xlabel("Login Status")
plt.ylabel("Number of Attempts")
plt.xticks(rotation=0)
plt.tight_layout()
plt.savefig("login_status.png", dpi=300)
plt.show()
# Failed Login Attempts by IP

failed_by_ip = df[df["Status"] == "Failed"]["IP_Address"].value_counts()

plt.figure(figsize=(8, 5))

failed_by_ip.plot(kind="bar", color="orange")

plt.title("Failed Login Attempts by IP")
plt.xlabel("IP Address")
plt.ylabel("Failed Attempts")
plt.xticks(rotation=45)
plt.tight_layout()
plt.savefig("failed_attempts.png", dpi=300)
plt.show()
# Generate Security Report

with open("security_report.txt", "w") as report:

    report.write("LOGIN SECURITY REPORT\n")
    report.write("=====================\n\n")

    report.write(f"Total Login Attempts: {len(df)}\n")

    report.write(f"Successful Logins: {len(df[df['Status'] == 'Success'])}\n")

    report.write(f"Failed Logins: {len(df[df['Status'] == 'Failed'])}\n")

    report.write("\nSecurity Alerts:\n")

    for ip, count in suspicious_ips.items():
        report.write(f"Suspicious IP: {ip} - {count} failed attempts within 10 minutes\n")

print("Security report generated successfully!")