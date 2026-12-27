#!/bin/bash
# Automated recon script
# Based on a script from The Cyber Mentor's Practical Ethical Hacking course
# Use only on targets you are authorized to test.

domain="$1"
if [[ ! "$domain" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}$ ]]; then
    echo "Usage: $0 example.com"
    exit 1
fi

for tool in assetfinder httprobe subjack nmap waybackurls gobuster; do
    command -v "$tool" >/dev/null || { echo "[-] Missing tool: $tool"; exit 1; }
done

recon="$domain/recon"
wayback="$recon/wayback"
alive="$recon/httprobe/alive.txt"
wordlist="${WORDLIST:-/usr/share/dirb/wordlists/common.txt}"
fingerprints="${FINGERPRINTS:-$HOME/go/src/github.com/haccer/subjack/fingerprints.json}"

mkdir -p "$recon"/{scans,httprobe,potential_takeovers,directories} \
         "$wayback"/{params,extensions}

echo "[+] Harvesting subdomains with assetfinder..."
scope="(^|\.)${domain//./\\.}$"
assetfinder "$domain" | grep -iE "$scope" | sort -u > "$recon/final.txt"

echo "[+] Probing for alive domains..."
httprobe -s -p https:443 < "$recon/final.txt" \
    | sed -E 's#^https?://##; s#:443$##' | sort -u > "$alive"

echo "[+] Checking for possible subdomain takeover..."
subjack -w "$recon/final.txt" -t 100 -timeout 30 -ssl -c "$fingerprints" -v 3 \
    -o "$recon/potential_takeovers/potential_takeovers.txt"

echo "[+] Scanning for open ports..."
nmap -iL "$alive" -T4 -oA "$recon/scans/scanned"

echo "[+] Scraping wayback data..."
waybackurls < "$recon/final.txt" | sort -u > "$wayback/wayback_output.txt"

echo "[+] Extracting parameter names..."
grep -oE '[?&][^=&?#]+=' "$wayback/wayback_output.txt" \
    | sed 's/^[?&]//' | sort -u > "$wayback/params/wayback_params.txt"

echo "[+] Sorting js/jsp/json/php/aspx files..."
for ext in js jsp json php aspx; do
    grep -iE "\.${ext}(\?|#|$)" "$wayback/wayback_output.txt" \
        > "$wayback/extensions/$ext.txt"
done

echo "[+] Scanning for hidden directories and files..."
while read -r host; do
    echo "[+] Gobuster: $host"
    gobuster dir -u "https://$host" -w "$wordlist" -t 20 --timeout 60s -q \
        -o "$recon/directories/$host.txt" < /dev/null
done < "$alive"

echo "Done!"
