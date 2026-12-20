# SIEM Log Analysis Using Splunk

## 1. Project Overview

This project demonstrates practical Security Operations Center (SOC) skills through the deployment of a Security Information and Event Management (SIEM) solution using Splunk Enterprise in a virtualized home lab.

The project focuses on centralized Windows log collection, security event analysis, suspicious authentication detection, automated alerting, incident investigation, and security monitoring.

## 2. Project Objectives

- Deploy and configure Splunk Enterprise on Ubuntu Server.
- Collect Windows event logs using Splunk Universal Forwarder.
- Analyze security events using Search Processing Language (SPL).
- Detect repeated failed authentication attempts.
- Configure and validate automated security alerts.
- Investigate and correlate authentication events.
- Develop a centralized security monitoring dashboard.

## 3. Tools and Technologies

| Tool | Purpose |
|---|---|
| Splunk Enterprise | SIEM and security monitoring |
| Splunk Universal Forwarder | Windows event log forwarding |
| Ubuntu Server 26.04 LTS | Centralized SIEM server |
| Windows 11 | Monitored endpoint |
| VMware Workstation | Virtual lab environment |
| SPL | Security event analysis and detection |
| PowerShell | Connectivity and service verification |
| Linux systemd | Splunk service management |

## 4. Lab Architecture

The lab was developed using VMware Workstation with NAT networking. Ubuntu Server hosted Splunk Enterprise, while Windows 11 operated as the monitored endpoint.

```mermaid
flowchart TD
    A[Windows 11 Endpoint] --> B[Windows Event Logs]
    B --> C[Splunk Universal Forwarder]
    C -->|TCP 9997| D[Splunk Enterprise - Ubuntu Server]
    D --> E[Log Analysis]
    D --> F[Automated Alerts]
    D --> G[Security Dashboard]
```

### Network Configuration

| Component | Configuration |
|---|---|
| Virtualization | VMware Workstation |
| Network Mode | NAT |
| Splunk Web | TCP 8000 |
| Log Receiving Port | TCP 9997 |
| SIEM Operating System | Ubuntu Server |
| Monitored Operating System | Windows 11 |

## 5. SIEM Deployment and Configuration

Splunk Enterprise was installed and configured on Ubuntu Server to provide centralized security monitoring.

The deployment process included:

- Virtual machine resource allocation.
- Linux storage expansion using LVM.
- Operating system updates.
- Network connectivity verification.
- Splunk Enterprise installation.
- Configuration of a dedicated non-root service account.
- Troubleshooting Linux file ownership and permission issues.
- Automatic Splunk startup using systemd.
- Configuration of the receiving port.

## 6. Windows Log Collection

Splunk Universal Forwarder was installed on Windows 11 to collect and forward event logs to the centralized Splunk server.

The following Windows event logs were collected:

- Windows Security
- Windows Application
- Windows System

### Log Ingestion Verification

```spl
index=*
| stats count by host, sourcetype
```

This query verified that Windows event logs were successfully received and indexed by Splunk.

## 7. Security Event Analysis

Windows security events were analyzed to understand authentication activity, system behavior, and potential security indicators.

### Windows Event IDs Investigated

| Event ID | Description |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4648 | Logon attempted using explicit credentials |
| 4672 | Special privileges assigned to a new logon |
| 4688 | New process created |
| 4735 | Local security group changed |
| 4798 | User's local group membership enumerated |
| 4799 | Local security group membership enumerated |
| 4907 | Object auditing settings changed |
| 5379 | Credential Manager credentials read |

### Security Event Distribution

```spl
index=* sourcetype="WinEventLog:Security"
| stats count by EventCode
| sort - count
```

This query identified the most frequently occurring Windows security events and supported the initial analysis of endpoint activity.

### Authentication Baseline

```spl
index=* sourcetype="WinEventLog:Security" (EventCode=4624 OR EventCode=4625)
| stats count by EventCode
```

The initial authentication baseline identified 769 successful logon events and 5 failed logon events.

## 8. Detection Engineering

A threshold-based detection rule was developed to identify repeated failed Windows authentication events occurring on the same endpoint within a five-minute interval.

### Detection Rule

```spl
index=* sourcetype="WinEventLog:Security" EventCode=4625
| bin _time span=5m
| stats count AS Failed_Logons by _time, host
| where Failed_Logons >= 3
```

### Detection Logic

| Parameter | Configuration |
|---|---|
| Event ID | 4625 |
| Detection Threshold | 3 or more failed logons |
| Time Window | 5 minutes |
| Grouping | Per endpoint |
| Detection Method | Threshold-based detection |

The threshold was selected for demonstration purposes within the lab environment. Production deployments would require additional tuning to reduce false positives.

## 9. Automated Alert Configuration

An automated scheduled alert was configured to identify repeated authentication failures without requiring continuous manual searches.

| Setting | Configuration |
|---|---|
| Alert Name | Multiple Failed Windows Logons |
| Alert Type | Scheduled |
| Execution Frequency | Every 5 minutes |
| Cron Expression | */5 * * * * |
| Search Window | Previous 5 minutes |
| Trigger Condition | Number of results greater than 0 |
| Trigger Mode | Once |
| Alert Severity | Medium |
| Alert Action | Add to Triggered Alerts |

## 10. Alert Validation and Investigation

A controlled authentication test was conducted within the authorized virtual lab environment to validate the detection rule and automated alert.

Splunk successfully detected four failed interactive logon events and generated an automated alert.

### Investigation Query

```spl
index=* sourcetype="WinEventLog:Security" EventCode=4625
| table _time, host, Account_Name, Source_Network_Address, Logon_Type, Failure_Reason, Caller_Process_Name
| sort - _time
```

### Investigation Findings

| Investigation Field | Finding |
|---|---|
| Event ID | 4625 |
| Failed Logon Events | 4 |
| Affected Endpoints | 1 |
| Source Address | 127.0.0.1 (Localhost) |
| Logon Type | 2 (Interactive) |
| Caller Process | svchost.exe |
| Failure Reason | Unknown username or bad password |
| Activity Duration | Approximately 17 seconds |

### Incident Timeline

| Time (UTC) | Activity |
|---|---|
| 00:48:42 | First failed logon |
| 00:48:43 | Second failed logon |
| 00:48:45 | Third failed logon and detection threshold reached |
| 00:48:59 | Fourth failed logon |
| 00:49:02 | Successful authentication records observed |
| 00:50:00 | Automated Splunk alert triggered |

## 11. Authentication Event Correlation

Further investigation was conducted to determine whether successful authentication events occurred after the repeated failures.

```spl
index=* sourcetype="WinEventLog:Security" (EventCode=4624 OR EventCode=4625) Logon_Type=2
| eval Result=if(EventCode=4624,"Success","Failure")
| table _time, EventCode, Result, host, Account_Name, Source_Network_Address, Logon_Type
| sort _time
```

### Correlation Results

| Metric | Result |
|---|---:|
| Total Interactive Authentication Events | 6 |
| Failed Logon Events | 4 |
| Successful Logon Records | 2 |
| Time Between Last Failure and Success | Approximately 3 seconds |

The investigation identified successful authentication records shortly after the repeated failures.

The observed activity was consistent with the controlled local authentication test. No evidence of unauthorized access was identified within the reviewed events.

### Incident Assessment

| Category | Assessment |
|---|---|
| Detection Classification | True positive for repeated failed logons |
| Configured Alert Severity | Medium |
| Assessed Incident Severity | Low |
| Activity Type | Controlled authentication testing |
| Evidence of Compromise | None identified in reviewed events |

## 12. Security Monitoring Dashboard

A centralized security monitoring dashboard was developed using Splunk Dashboard Studio to provide visibility into Windows security and authentication activity.

The dashboard contains three monitoring panels:

- Total Security Events
- Successful Logons
- Failed Logons

### Final Dashboard Results

| Metric | Recorded Events |
|---|---:|
| Total Windows Security Events | 28,470 |
| Successful Logon Events | 1,161 |
| Failed Logon Events | 10 |
| Failed Logon Event Rate | 0.85% |

These figures represent event records collected at the time of the final dashboard screenshot. They do not represent unique user sessions.

## 13. Key Findings

- Windows security logs were successfully centralized in Splunk Enterprise.
- Authentication activity was analyzed using Windows Event IDs.
- Repeated failed authentication events were successfully detected.
- Automated alert generation was successfully validated.
- Failed and successful authentication events were correlated.
- A functional security monitoring dashboard was implemented.
- Linux service permissions and startup configuration issues were resolved.

## 14. Detection Limitations

- The detection uses fixed five-minute intervals, which may miss failures occurring across interval boundaries.
- The detection groups failures by endpoint and does not distinguish between individual target accounts.
- Delayed log ingestion may affect scheduled alert accuracy.
- The detection threshold requires tuning before production deployment.
- Monitoring was limited to a single Windows endpoint.

## 15. Security Recommendations

- Monitor repeated authentication failures.
- Investigate unexpected successful logons following multiple failures.
- Establish authentication baselines for monitored endpoints.
- Implement appropriate account lockout policies.
- Enable encrypted communication between monitoring components.
- Expand monitoring to additional endpoints and servers.
- Regularly review and tune detection rules.
- Apply the principle of least privilege to service accounts.

## 16. Skills Demonstrated

- SIEM deployment and configuration
- Splunk Enterprise administration
- Windows event log analysis
- Search Processing Language (SPL)
- Detection engineering
- Automated security alert configuration
- Alert investigation and triage
- Authentication event correlation
- Security dashboard development
- Linux system administration
- Network connectivity troubleshooting
- Cybersecurity lab management

## 17. Conclusion

This project provided practical experience in deploying and operating a centralized security monitoring environment.

The implementation demonstrated the complete monitoring workflow, from endpoint log generation and centralized collection to detection engineering, automated alerting, investigation, and visualization.

The project strengthened my practical understanding of SOC operations and defensive cybersecurity techniques.

---

## Disclaimer

This project was conducted entirely within a controlled and authorized virtual lab environment for educational and professional development purposes. No production systems or third-party infrastructure were involved.
