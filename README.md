Overview

A lightweight Python tool that uses the Scapy library to craft, send, and analyze custom network packets (TCP/UDP/ICMP/ARP etc.). Useful for learning low-level networking, performing controlled reconnaissance, testing firewall rules, and validating IDS/IPS responses.

Key Features

Craft custom TCP / UDP / ICMP / ARP packets

Build custom headers (IP, TCP, UDP, ICMP, Ether) and set flags/options

Send single packets or packet streams (flood/test) with custom intervals

Capture and analyze responses (packet sniffing)

Simple CLI for quick tests and example scripts for common tasks

Designed for learning and lab environments

Why this is useful in cybersecurity

Network Reconnaissance: Test which ports/services respond under different packet flags and payloads.

Firewall/ACL Validation: Verify filtering rules and how network devices handle malformed or unusual packets.

IDS/IPS Testing: Observe detection/alerting behavior when specific packet patterns or anomalies are sent.

Protocol Learning: Hands-on way to understand TCP/IP headers, flags, fragmentation, and replies.

Pen-testing Labs: Safe, controlled packet manipulation for red-team exercises in authorized environments.
