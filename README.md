# Recon-Script-
Bash recon automation for authorized security testing: subdomain discovery, live host probing, takeover checks, Nmap scanning, Wayback data collection and Gobuster directory brute-forcing.

Bash script that automates reconnaissance: subdomain discovery, live host probing, takeover checks, port scanning, Wayback data collection and directory brute-forcing.

Based on a script from The Cyber Mentor's Practical Ethical Hacking course.

Requirements

assetfinder, httprobe, subjack, nmap, waybackurls, gobuster, and the dirb wordlists.

Usage
chmod +x recon.sh
./recon.sh example.com

Results are saved in example.com/recon/. Set WORDLIST or FINGERPRINTS to override default paths.

Legal

Only run this against systems you have written permission to test.
