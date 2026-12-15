# ubuntu-snort-ids-threat-detection

End-to-end network security lab: Snort 3 deployment, custom rule writing, Kali Linux attack simulation, and alert triage.

## Project Overview
I built this lab to get hands-on experience running a real IDS, not just reading about one. The setup uses Snort 3 on Ubuntu Server as the sensor, with a Kali Linux VM acting as the attacker, both sitting on an isolated 192.168.10.0/24 network. I wrote custom detection rules, ran a couple of reconnaissance attacks against the sensor, then went through the alerts to confirm what was a real hit versus normal background traffic.

## Lab Architecture

| Role | OS | IP Address | Interface | Purpose |
|---|---|---|---|---|
| IDS Sensor | Ubuntu Server 22.04.5 LTS | 192.168.10.131/24 | ens33 | Runs Snort 3 in passive mode (`-A alert_fast`), watching traffic to `$HOME_NET` |
| Attacker | Kali Linux | 192.168.10.132/24 | eth0 | Runs the ICMP and Nmap scans against the sensor |

Before testing, I confirmed both IPs directly on their interfaces (`ip a` on the sensor, `ip -br addr` on Kali) to make sure the lab network was set up correctly.

## Snort 3 Configuration

I set `HOME_NET = '192.168.10.0/24'` in `/usr/local/etc/snort/snort.lua` and pointed it to my rule file at `/usr/local/etc/rules/local.rules`. Before running anything live, I validated the config with:

snort -T -c /usr/local/etc/snort/snort.lua

Once that came back clean, I started the sensor in passive monitoring mode:

sudo snort -c /usr/local/etc/snort/snort.lua -i ens33 -A alert_fast

## Custom Detection Rules

alert icmp any any -> $HOME_NET any (msg:"ICMP Traffic Detected"; sid:1000001; rev:1;)
alert tcp any any -> $HOME_NET any (msg:"TCP Traffic Detected"; sid:1000002; rev:1;)
alert udp any any -> $HOME_NET any (msg:"UDP Traffic Detected"; sid:1000003; rev:1;)
alert udp any any -> $HOME_NET 53 (msg:"DNS Query Traffic Detected"; sid:1000006; rev:1;)
alert tcp any any -> $HOME_NET 22 (msg:"SSH Connection Detected"; sid:1000007; rev:1;)
alert tcp any any -> $HOME_NET 21 (msg:"FTP Connection Detected"; sid:1000008; rev:1;)
```

## Attack Simulation and Alert Investigation

**Test Case 1: ICMP Echo Request Sweep**

From Kali, I ran `ping 192.168.10.131` and sent 15 continuous ICMP echo packets to the sensor. Snort picked it up immediately and logged `[1:1000001:1] "ICMP Traffic Detected"` at 15:31:05.

**Test Case 2: Nmap TCP Connect Scan**

Next, I ran `nmap -sT -Pn 192.168.10.131` from Kali, which scanned all 1,000 TCP ports in 0.63 seconds. Snort flagged the rapid sequential probing across ports like 8080, 1720, 587, 1025, 993, 21 (FTP), 113, and 22 (SSH). Going through the alert log, I could see the same source IP (192.168.10.132) hitting ports 21, 1723, 995, 256, 139, 445, and 113 within milliseconds of each other, which is a clear sign of a scan rather than normal traffic. I compared that against baseline HTTPS (443) and DNS (53) activity to make sure I wasn't flagging anything legitimate.

**Investigation Conclusion**

Matching up the timestamps (15:31:05 for the ICMP sweep, 15:31:58 for the Nmap scan) with the sequential port enumeration from 192.168.10.132 confirmed these were true positive reconnaissance attempts, not false alarms. All of this was done inside an isolated lab network, so nothing ever touched a live or production system.

## Skills Demonstrated

- Deploying and tuning an IDS/IPS in passive mode
- Writing custom Snort 3 rules
- Building an isolated VM lab for safe attack simulation
- Reading and correlating alert logs to confirm true positives
- General Linux administration on both Ubuntu Server and Kali

## Author

**P. Manoj**
Cybersecurity Analyst | SOC Monitoring & IDS/IPS
