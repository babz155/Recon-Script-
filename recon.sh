#!/bin/bash
# Automated recon script
# Based on a script from The Cyber Mentor's Practical Ethical Hacking course
# Use only on targets you are authorized to test.

domain="$1"
if [[ ! "$domain" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}$ ]]; then
    echo "Usage: $0 example.com"
    exit 1
fi

httpx_bin="${HTTPX:-httpx-toolkit}"
for tool in assetfinder subfinder dnsx "$httpx_bin" subjack nmap waybackurls gau gobuster; do
    command -v "$tool" >/dev/null || { echo "[-] Missing tool: $tool"; exit 1; }
done

recon="$domain/recon"
wayback="$recon/wayback"
alive="$recon/live/alive.txt"
exclude="${EXCLUDE:-out_of_scope.txt}"
wordlist="${WORDLIST:-/usr/share/dirb/wordlists/common.txt}"
fingerprints="${FINGERPRINTS:-/usr/share/subjack/fingerprints.json}"

mkdir -p "$recon"/{scans,live,potential_takeovers,directories} \
         "$wayback"/{params,extensions}

# Keep only hosts or URLs inside the domain, minus anything listed in $exclude
# (one hostname per line; its subdomains are excluded too)
in_scope() {
    awk -v d="${domain,,}" -v f="$exclude" '
        function under(h, p) { return h == p || substr(h, length(h) - length(p)) == "." p }
        BEGIN { while ((getline l < f) > 0) { l = tolower(l); gsub(/[ \t\r]/, "", l); sub(/^\*\./, "", l); if (l != "") x[l] = 1 } }
        { h = tolower($0); sub(/^[a-z]+:\/\//, "", h); sub(/[\/?#].*/, "", h); sub(/^.*@/, "", h); sub(/:[0-9]*$/, "", h); sub(/\.$/, "", h)
          if (!under(h, d)) next
          for (p in x) if (under(h, p)) next
          print }'
}

echo "[+] Harvesting subdomains with assetfinder and subfinder..."
{ assetfinder "$domain"; subfinder -d "$domain" -silent; } \
    | tr 'A-Z' 'a-z' | in_scope | sort -u > "$recon/final.txt"

echo "[+] Resolving with dnsx..."
dnsx -l "$recon/final.txt" -silent | sort -u > "$recon/live/resolved.txt"

echo "[+] Probing web servers with httpx..."
"$httpx_bin" -l "$recon/live/resolved.txt" -silent -nc -sc -title -td -rl 50 \
    > "$recon/live/httpx.txt"
awk '{print $1}' "$recon/live/httpx.txt" | sort -u > "$recon/live/urls.txt"
sed -E 's#^https?://##; s#[:/].*##' "$recon/live/urls.txt" | sort -u > "$alive"

echo "[+] Checking for possible subdomain takeover..."
subjack -w "$recon/final.txt" -t 100 -timeout 30 -ssl -c "$fingerprints" -v 3 \
    -o "$recon/potential_takeovers/potential_takeovers.txt"

echo "[+] Scanning for open ports..."
nmap -iL "$alive" -T4 -oA "$recon/scans/scanned"

echo "[+] Collecting old URLs with waybackurls and gau..."
{ waybackurls < "$recon/final.txt"; gau < "$recon/final.txt"; } \
    | in_scope | sort -u > "$wayback/wayback_output.txt"

echo "[+] Extracting parameter names..."
grep -oE '[?&][^=&?#]+=' "$wayback/wayback_output.txt" \
    | sed 's/^[?&]//' | sort -u > "$wayback/params/wayback_params.txt"

echo "[+] Sorting js/jsp/json/php/aspx files..."
for ext in js jsp json php aspx; do
    grep -iE "\.${ext}(\?|#|$)" "$wayback/wayback_output.txt" \
        > "$wayback/extensions/$ext.txt"
done

echo "[+] Scanning for hidden directories and files..."
while read -r url; do
    echo "[+] Gobuster: $url"
    name=$(echo "$url" | sed -E 's#^https?://##; s#[^A-Za-z0-9.-]#_#g')
    gobuster dir -u "$url" -w "$wordlist" -t 20 --timeout 60s -q \
        -o "$recon/directories/$name.txt" < /dev/null
done < "$recon/live/urls.txt"

{
    echo "Recon summary for $domain ($(date))"
    echo "Subdomains in scope: $(wc -l < "$recon/final.txt")"
    echo "Resolving:           $(wc -l < "$recon/live/resolved.txt")"
    echo "Live web hosts:      $(wc -l < "$alive")"
    echo "Old URLs:            $(wc -l < "$wayback/wayback_output.txt")"
    echo "Parameters:          $(wc -l < "$wayback/params/wayback_params.txt")"
    echo
    echo "Live hosts:"
    cat "$recon/live/httpx.txt"
} > "$recon/summary.txt"

echo "Done! See $recon/summary.txt"
