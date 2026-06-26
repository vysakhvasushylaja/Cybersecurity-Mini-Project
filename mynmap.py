import nmap
import sys
import requests
from datetime import datetime
import threading

# Function to inspect web services when an HTTP port is open
def inspect_web_service(target_ip, port):
    protocol = "https" if port == 443 else "http"
    url = f"{protocol}://{target_ip}:{port}"
    web_report = f"\n  [+] Automated Web Inspection for {url}:\n"
    
    try:
        # Sending a basic GET request to fetch headers (Timeout set to 3 seconds)
        response = requests.get(url, timeout=3, verify=False)
        web_report += f"    - HTTP Status Code: {response.status_code}\n"
        
        # Checking for Server banners in the HTTP header
        server_header = response.headers.get('Server', 'Not Disclosed')
        web_report += f"    - Web Server Software: {server_header}\n"
        
        # Security Headers Analysis
        web_report += "    - Security Headers Check:\n"
        security_headers = ['X-Frame-Options', 'X-Content-Type-Options', 'Content-Security-Policy', 'Strict-Transport-Security']
        for header in security_headers:
            if header in response.headers:
                web_report += f"      [✓] {header}: Present ({response.headers[header]})\n"
            else:
                web_report += f"      [X] {header}: MISSING (Potential Security Risk)\n"
                
    except requests.exceptions.RequestException as e:
        web_report += f"    [-] Could not connect or retrieve web data: {e}\n"
        
    return web_report

def advanced_scan(target_ip, ports, report_file):
    print(f"[*] Starting scan on {target_ip}... Please wait...")
    log_and_write(report_file, f"[*] Starting scan on {target_ip}...\n")
    
    try:
        nm = nmap.PortScanner()
        arguments = '-sV -sC -T4'
        nm.scan(hosts=target_ip, ports=ports, arguments=arguments)
        
        web_ports = [80, 443, 4444, 8080] # Targets for automated website analysis
        
        for host in nm.all_hosts():
            host_header = "\n" + "="*60 + f"\nTarget Host: {host} ({nm[host].hostname()})\nState: {nm[host].state()}\n" + "="*60 + "\n"
            print(host_header)
            log_and_write(report_file, host_header)
            
            for proto in nm[host].all_protocols():
                proto_header = f"\nProtocol: {proto.upper()}\n" + "-"*40 + f"\n{'PORT':<8}{'STATE':<10}{'SERVICE':<15}{'VERSION'}\n" + "-"*40 + "\n"
                print(proto_header)
                log_and_write(report_file, proto_header)
                
                lport = nm[host][proto].keys()
                for port in sorted(lport):
                    port_info = nm[host][proto][port]
                    state = port_info['state']
                    service = port_info['name']
                    
                    product = port_info.get('product', '')
                    version = port_info.get('version', '')
                    extrainfo = port_info.get('extrainfo', '')
                    full_version = f"{product} {version} {extrainfo}".strip()
                    
                    row = f"{port:<8}{state:<10}{service:<15}{full_version if full_version else 'Unknown'}\n"
                    print(row, end="")
                    log_and_write(report_file, row)
                    
                    # Nmap Scripting Engine (NSE) Output handling
                    if 'script' in port_info:
                        print("  [+] Script Output:")
                        log_and_write(report_file, "  [+] Script Output:\n")
                        for script_id, script_output in port_info['script'].items():
                            script_row = f"    - {script_id}: {script_output.strip()}\n"
                            print(script_row, end="")
                            log_and_write(report_file, script_row)
                    
                    # PIVOT: If the port is open and matches our web list, trigger the web scanner module
                    if state == 'open' and port in web_ports:
                        web_data = inspect_web_service(target_ip, port)
                        print(web_data)
                        log_and_write(report_file, web_data)
                            
    except Exception as e:
        print(f"[!] An error occurred during execution: {e}")

def log_and_write(file_path, text):
    with open(file_path, "a") as f:
        f.write(text)

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 mynmap.py <IP_Address> [Ports]")
        print("Example: python3 mynmap.py 192.168.200.5 22,4444")
        sys.exit()
        
    target = sys.argv[1]
    
    # Notice that 4444 is now included in the default common ports list!
    ports = sys.argv[2] if len(sys.argv) == 3 else "21,22,23,25,53,80,110,139,443,445,3306,3389,4444,8080"
    
    # Generate a clean text file name using the target IP address
    report_file = f"scan_report_{target}.txt"
    
    # Initializing an empty fresh file
    with open(report_file, "w") as f:
        f.write("-" * 60 + "\n")
        f.write(f"PROFESSIONAL SCAN REPORT GENERATED ON: {str(datetime.now())}\n")
        f.write(f"Target Destination: {target}\n")
        f.write(f"Active Flags: -sV -sC -T4 + Automated Web Assessment Module\n")
        f.write("-" * 60 + "\n\n")

    print("-" * 60)
    print(f"MY ADVANCED NMAP TOOL STARTED AT: {str(datetime.now())}")
    print(f"Target: {target}")
    print(f"Output Report File: {report_file}")
    print("-" * 60)
    
    scan_thread = threading.Thread(target=advanced_scan, args=(target, ports, report_file))
    scan_thread.start()
    scan_thread.join()
    
    end_msg = f"\n" + "-"*60 + f"\nScan completed successfully. Full log exported to: {report_file}\n" + "-"*60 + "\n"
    print(end_msg)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Script execution halted by user intervention (Ctrl+C).")
        sys.exit()
