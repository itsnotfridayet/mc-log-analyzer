#!/usr/bin/env python3
"""
threat_analyzer.py
==================

A command-line threat-analysis tool that ingests logs from:
  1. A Minecraft (PaperMC) server log
  2. An nginx reverse-proxy error log (filter denials)
  3. A journalctl log for the ssh service (brute-force / scanner activity)

It extracts source IPs from each log, shows the most common 'top hit' threat IPs, correlates IPs that appear in multiple log sources, and looks up the geolocation of IPs using the 'ip-api.com' online API.

Usage:
    python3 threat_analyzer.py [log1 log2 log3]

If no files are given, the default log files in the current directory are used:
    minecraft.log   (minecraft)
    error.log          (nginx)
    journalctl_ssh.log (ssh)

Example:
    python3 threat_analyzer.py
"""

import ipaddress
import json
import re
import sys
import time
import urllib.request
from collections import Counter

# Specify default log file names and paths
DEFAULT_LOGS = {
    "minecraft": "minecraft.log",
    "nginx":     "error.log",
    "ssh":       "journalctl_ssh.log",
}

# URL for the geolocation api. leaves a field for an ip address to be specified later
GEO_API = "http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,lat,lon"

# Cache results from geolocation api as to not get rate-limited if an ip needs to be re looked up
_geo_cache = {}


# --- Log parsing functions -----
def valid_ip(token):
    """Return an IP address as a string only if `token` is a real IPv4 address. Uses the ipaddress library"""
    try:
        ip = ipaddress.ip_address(token) # Will throw an exception if anything other than a valid ip address is tested
    except (ValueError, ipaddress.AddressValueError):
        return None
    # Discard if anything other than ipv4
    if ip.version != 4:
        return None
    return str(ip)


def parse_minecraft_ips(path):
    """
    Extract IPv4 addresses from a PaperMC log.

    PaperMC logs source addresses in three common forms: 
        Username (/IP:Port)
        /IP:Port
        Username[/IP:Port]
    The IP is always immediately followed by ':<port>', so we search for
    'IP:port' tokens and validate them. This also filters out false positives
    like the Java version string, which has a similar format.

    Returns:
        A list of ip addresses parsed from the log file
    """
    found = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                for match in re.finditer(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):\d+", line):
                    ip = valid_ip(match.group(1))
                    if ip:
                        found.append(ip)
    except OSError as e:
        print(f"[ERROR] Could not read minecraft log '{path}': {e}")
    return found


def parse_nginx_ips(path):
    """
    Extract IPv4 addresses from an nginx error log.

    NGINX filter-denial / timeout entries record the offending client as:
        *, client: xxx.xxx.xxx.xxx, server: *
    Captures the ip address following 'client: '.

    Returns:
        A list of ip addresses parsed from the log file
    """
    found = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                for match in re.finditer(r"client:\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line):
                    ip = valid_ip(match.group(1))
                    if ip:
                        found.append(ip)
    except OSError as e:
        print(f"[ERROR] Could not read nginx log '{path}': {e}")
    return found


def parse_ssh_ips(path):
    """
    Extract IPv4 addresses from a journalctl log for the sshd service.

    Common brute-force / scanner lines:
        Invalid user admin from <ip> port <port>
        Connection closed by authenticating user root <ip> port <port>
        Connection reset by <ip> port <port>
    In every case the source IP is followed by ' port <number>'.

    Returns:
        A list of ip addresses parsed from the log file
    """
    found = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                for match in re.finditer(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+port\s+\d+", line):
                    ip = valid_ip(match.group(1))
                    if ip:
                        found.append(ip)
    except OSError as exc:
        print(f"[ERROR] Could not read ssh log '{path}': {exc}")
    return found

# ----- Aggrigation and correlation -----
def build_index(source_map):
    """
    source_map: dict {source_name: [ip, ip, ...]}

    Returns:
        counters: dict {source_name: Counter(ip -> hits)}
        all_ips:  Counter(ip -> total hits across all sources)
        owners:   dict {ip -> set(source names where the ip appeared)}
    """

    # Uses the Counter class from the collections module to neatly keep track of ip counts.
    counters = {}
    all_ips = Counter()
    owners = {}

    for source, ip_list in source_map.items():
        counter = Counter(ip_list)
        counters[source] = counter
        for ip, count in counter.items():
            all_ips[ip] += count
            owners.setdefault(ip, set()).add(source)
    return counters, all_ips, owners


def top_hits(counter, limit=10):
    """Return the top `limit` (ip, hits) pairs from a Counter."""
    return counter.most_common(limit)


def correlated_ips(owners, min_sources=2):
    """Return IPs that appear in at least `min_sources` different logs."""
    return [(ip, len(srcs), srcs)
            for ip, srcs in sorted(owners.items())
            if len(srcs) >= min_sources]


# ----- Geolocation stuff -----
def geolocate(ip):
    """
    Look up the geolocation of an IP using the free ip-api.com API.

    Results are cached in memory. A short delay between uncached requests is used to not reach the rate limit. 

    Returns:
        a dict of fields, or an error dict on failure.
    """
    if ip in _geo_cache:
        # If the ip is already in cache, return that value instead of looking it up.
        return _geo_cache[ip]

    url = GEO_API.format(ip=ip) #use .format to insert the ip address into the api url string.
    result = {"ip": ip, "country": "?", "regionName": "?", "city": "?", "isp": "?", "lat": "?", "lon": "?", "status": "error"}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "threat-analyzer/1.0"}) # Make a request to the API with a custom user agent string.
        with urllib.request.urlopen(req, timeout=10) as resp: # open a connection
            data = json.loads(resp.read().decode("utf-8")) # Gather data
        if data.get("status") == "success": # If success, populate information
            result.update({
                "country": data.get("country", "?"),
                "regionName": data.get("regionName", "?"),
                "city": data.get("city", "?"),
                "isp": data.get("isp", "?"),
                "lat": data.get("lat", "?"),
                "lon": data.get("lon", "?"),
                "status": "success",
            })
        else:
            result["status"] = "fail" # Return the dict with "status" set to fail if there is an error.
    except Exception as e:
        result["status"] = "error"
        result["error"] = str(e)

    _geo_cache[ip] = result # Cache result in memory incase we need to look it up multiple times
    time.sleep(1.0)  # respect the free API rate limit (~45 req/min)
    return result


# ---- Data display functions -----
def fmt_geo(info):
    """Pretty-print one geolocation result dict."""
    if info.get("status") == "success":
        loc = f"{info['city']}, {info['regionName']}, {info['country']}"
        return f"    {info['ip']:<18} {loc:<40} {info['isp']}"
    reason = info.get("error", info.get("status", "unknown"))
    return f"    {info['ip']:<18} geolocation unavailable ({reason})"


def show_top(counters, source, limit):
    """Display the top hits for one source (or all sources)."""
    if source == "all":
        combined = Counter()
        for counter in counters.values():
            combined.update(counter)
        print(f"\n=== Top {limit} threat IPs (all sources combined) ===")
        for ip, hits in top_hits(combined, limit):
            print(f"  {ip:<18} {hits} hits")
        return

    if source not in counters:
        print(f"[ERROR] Unknown source '{source}'. Choose from: {', '.join(counters)}")
        return
    print(f"\n=== Top {limit} threat IPs in '{source}' ===")
    for ip, hits in top_hits(counters[source], limit):
        print(f"  {ip:<18} {hits} hits")


def show_correlations(owners):
    """Display IPs that appear in multiple log sources."""
    corr = correlated_ips(owners, min_sources=2)
    print("\n=== Correlated IPs (appearing in 2+ logs) ===")
    if not corr:
        print("  No IPs were found in more than one log source.")
        return
    for ip, nsrc, srcs in corr: # ip address, # of sources, source name in correlated_ips list of ips
        print(f"  {ip:<18} seen in {nsrc} logs: {', '.join(sorted(srcs))}")


def show_geo(ips, limit):
    """Look up and print geolocation for up to `limit` IPs."""
    print(f"\n=== Geolocation of up to {limit} threat IPs ===")
    for ip in ips[:limit]: #from index 0 to limit
        info = geolocate(ip)
        print(fmt_geo(info))


# ----- Menu logic -----
def menu(counters, all_ips, owners, source_map):
    """Iteractive menu loop with input validation."""
    while True:
        print("\n" + "-" * 60)
        print("Threat Analysis Tool")
        print("-" * 60)
        print("  1. Top hits (choose source: minecraft / nginx / ssh / all)")
        print("  2. Correlated IPs across logs")
        print("  3. Geolocate top threat IPs")
        print("  4. Geolocate a specific IP")
        print("  5. Quit")
        try:
            choice = input("Select an option (1-5): ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            break

        if choice == "5" or choice.lower() in ("q", "quit", "exit"):
            print("Exiting.")
            break

        if choice == "1":
            try:
                src = input("Source (minecraft/nginx/ssh/all): ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                print("\nExiting.")
                break
            if src not in ("minecraft", "nginx", "ssh", "all"):
                print(f"[ERROR] Invalid source '{src}'. Please choose one of: minecraft, nginx, ssh, all.")
                continue
            limit = read_positive_int("How many top hits? ")
            if limit is None:
                break
            show_top(counters, src, limit)

        elif choice == "2":
            show_correlations(owners)

        elif choice == "3":
            limit = read_positive_int("How many IPs to geolocate? ")
            if limit is None:
                break
            # Most common IPs first, limited to what the free API can handle.
            show_geo([ip for ip, _ in all_ips.most_common()], min(limit, 20))

        elif choice == "4":
            try:
                ip = input("Enter an IPv4 address: ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nExiting. (User interrupt)")
                break
            valid = valid_ip(ip)
            if valid is None:
                print(f"[ERROR] '{ip}' is not a valid IPv4 address.")
                continue
            info = geolocate(valid)
            print(fmt_geo(info))

        else:
            print(f"[ERROR] '{choice}' is not a valid option. Please enter 1-5.")


def read_positive_int(prompt):
    """Read a positive integer from the user, retrying until valid."""
    while True:
        try:
            raw = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            return None
        try:
            n = int(raw)
            if n <= 0:
                print(f"[ERROR] Expected a positive number, got '{raw}'.")
                continue
            return n
        except ValueError:
            print(f"[ERROR] '{raw}' is not a valid number.")



#----- Main program flow -----
def main(argv):
    # Allow the user to override the log file paths on the command line.
    logs = {}
    if argv:
        # Map CLI args positionally: minecraft, nginx, ssh
        labels = list(DEFAULT_LOGS.keys()) # Create a list of only the keys contained in DEFAULT_LOGS. Should only contain minecraft, nginx, and ssh
        for i, path in enumerate(argv[:len(labels)]): # Enumerate the argument list from position 0 to the length of the arugument list. 
            logs[labels[i]] = path # Add a key with a name relative to it's position in th argument list. Set the value to the path specified in the argument.
    else:
        logs = dict(DEFAULT_LOGS) # If no arguments are manually specified, use the default paths defined in DEFAULT_LOGS.

    # Gather results of all the log parsing functions into a dictionary
    source_map = {
        "minecraft": parse_minecraft_ips(logs["minecraft"]),
        "nginx":     parse_nginx_ips(logs["nginx"]),
        "ssh":       parse_ssh_ips(logs["ssh"]),
    }

    # Iterate through results and display how many entries were parsed from each
    for src, ips in source_map.items():
        print(f"  {src:<10} parsed {len(ips)} IP events")

    counters, all_ips, owners = build_index(source_map)

    # Display default summary before entering the interactive menu.
    print("\n--- Default summary ---")
    show_top(counters, "all", 5) # Show top 5 threat ip's from all sources
    show_correlations(owners) # Show any correlations discovered between logs
    print("\nUse the interactive menu for more detail, top hits, and geolocation.")

    menu(counters, all_ips, owners, source_map) # Display menu 


if __name__ == "__main__":
    main(sys.argv[1:]) # pass all arguments to main starting from position 1
