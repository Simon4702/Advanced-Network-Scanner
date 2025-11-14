import socket
import sys
from datetime import datetime
import time
import threading
from queue import Queue
import argparse
import subprocess
import os
import random
import ipaddress

# --- Configuration ---
socket.setdefaulttimeout(0.5)
DEFAULT_THREADS = 50 
print_lock = threading.Lock()
open_tcp_ports = []
open_udp_ports = []
ports_to_scan = []
udp_ports_to_scan = []
total_ports_tcp = 0
total_ports_udp = 0
scan_count_tcp = 0
scan_count_udp = 0
os_info = None

# ----------------------------------------------------------------------
# PROTOCOL-SPECIFIC SCANNING FUNCTIONS
# ----------------------------------------------------------------------

def grab_banner_smart(s, port, target_ip):
    """
    Sends specific probes based on the port number to get better banner information.
    """
    try:
        # Service-specific probes
        if port == 21:  # FTP
            banner = s.recv(1024).decode(errors='ignore').strip()
        elif port == 22:  # SSH
            # SSH servers send a handshake string immediately upon connection
            banner = s.recv(1024).decode(errors='ignore').strip()
        elif port in [25, 110, 143]: # SMTP, POP3, IMAP
            # Email protocols usually respond with a welcome banner
            banner = s.recv(1024).decode(errors='ignore').strip()
        elif port in [80, 443, 8080]:  # HTTP/HTTPS
            s.send(b'GET / HTTP/1.1\r\nHost: ' + target_ip.encode() + b'\r\n\r\n')
            banner = s.recv(1024).decode(errors='ignore').strip()
        else:
            # General services, just try to grab whatever is sent first
            banner = s.recv(1024).decode(errors='ignore').strip()
        
        if not banner:
            return "No banner received"
        
        return banner.replace('\n', ' | ')

    except socket.timeout:
        return "Connection timed out during banner grab."
    except Exception:
        return "Service responded, but banner grab failed."


def scan_tcp_port(target_ip, port, spoof_ip, proxy_ip_port):
    """
    Attempts to establish a TCP connection, with optional proxy/spoofing logic.
    """
    s = None
    try:
        # Check for PySocks installation before attempting proxy connection
        if proxy_ip_port and 'socks' in sys.modules:
            import socks
            s = socks.socksocket(socket.AF_INET, socket.SOCK_STREAM)
            proxy_ip, proxy_port = proxy_ip_port.split(':')
            s.set_proxy(socks.SOCKS5, proxy_ip, int(proxy_port))
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        
        s.settimeout(0.5)
        
        # Spoofing logic (Placeholder for scapy/true spoofing)
        if spoof_ip:
            # Note: Standard Python sockets cannot spoof source IP. This is placeholder logic.
            pass
        
        result = s.connect_ex((target_ip, port))
        
        if result == 0:
            # Port is open, proceed to intelligent banner grab
            banner = grab_banner_smart(s, port, target_ip)
            return (True, banner)
        else:
            return (False, None)
            
    except socket.error as e:
        if proxy_ip_port and 'socks' not in sys.modules:
             return (False, f"Proxy error: PySocks not installed ({e})")
        return (False, None)
    except Exception as e:
        return (False, f"Connection failed: {e}")
    finally:
        if s:
            s.close()

def scan_udp_port(target_ip, port):
    """
    Sends a small packet and waits for an ICMP Port Unreachable response.
    No response after timeout implies the port is open/filtered.
    """
    s = None
    try:
        # Use standard UDP socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        
        # Send a small payload (e.g., DNS request payload for port 53)
        if port == 53:
             s.sendto(b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x06google\x03com\x00\x00\x01\x00\x01', (target_ip, port))
        else:
             s.sendto(b'UDP_PROBE', (target_ip, port))
        
        # If the port is closed, we expect an error (ICMP Unreachable)
        s.recvfrom(1024) 
        # If we successfully receive a response, the service is likely running and active
        return (True, "Active Service Response")

    except socket.timeout:
        # No ICMP Unreachable received and no service response received within timeout.
        # This is the heuristic: open or filtered.
        return (True, "Open/Filtered (No Unreachable)")
        
    except socket.error:
        # If socket.error occurs, it often means the port is definitely closed (ICMP Unreachable received)
        return (False, None)
    
    finally:
        if s:
            s.close()

# ----------------------------------------------------------------------
# THREADING WORKER FUNCTIONS
# ----------------------------------------------------------------------

def tcp_worker(target_ip, q, spoof_ip, proxy_ip_port):
    """ Worker for TCP ports. """
    global scan_count_tcp

    while True:
        try:
            port = q.get(timeout=1)
        except Exception:
            break
        
        is_open, banner = scan_tcp_port(target_ip, port, spoof_ip, proxy_ip_port)

        if is_open:
            try:
                service = socket.getservbyport(port, 'tcp')
            except OSError:
                service = "unknown"
            
            with print_lock:
                open_tcp_ports.append((port, service, banner))
                # Enhanced print to show proxy/spoof status if applicable
                proxy_status = f" | Proxy: {proxy_ip_port}" if proxy_ip_port else ""
                spoof_status = f" | Spoof: {spoof_ip}" if spoof_ip else ""
                print(f"[+] TCP Port {port:<5} OPEN - Service: {service:<10}{proxy_status}{spoof_status} | Banner: {banner[:50]}...")

        with print_lock:
            scan_count_tcp += 1
            sys.stdout.write(f"\rScanning TCP... Ports completed: {scan_count_tcp}/{total_ports_tcp}")
            sys.stdout.flush()

        q.task_done()

def udp_worker(target_ip, q):
    """ Worker for UDP ports. """
    global scan_count_udp
    
    while True:
        try:
            port = q.get(timeout=1)
        except Exception:
            break

        is_open, banner = scan_udp_port(target_ip, port)

        if is_open:
            try:
                service = socket.getservbyport(port, 'udp')
            except OSError:
                service = "unknown"
            
            with print_lock:
                open_udp_ports.append((port, service, banner))
                print(f"[+] UDP Port {port:<5} OPEN - Service: {service:<10} | Result: {banner}")

        with print_lock:
            scan_count_udp += 1
            sys.stdout.write(f"\rScanning UDP... Ports completed: {scan_count_udp}/{total_ports_udp}")
            sys.stdout.flush()

        q.task_done()

# ----------------------------------------------------------------------
# UTILITY FUNCTIONS (OS GUESSING & FILE WRITING)
# ----------------------------------------------------------------------

def get_os_guess_from_ttl(target_ip):
    """ Heuristic OS detection using ICMP TTL. """
    global os_info
    
    if sys.platform.startswith('win'):
        command = ['ping', '-n', '1', target_ip]
        ttl_keyword = 'TTL='
    else:
        command = ['ping', '-c', '1', target_ip]
        ttl_keyword = 'ttl='

    try:
        # Set a slightly longer timeout for ping, as it's outside the port scan loop
        result = subprocess.run(command, capture_output=True, text=True, timeout=5, check=True)
        output = result.stdout
        
        for line in output.splitlines():
            if ttl_keyword in line:
                ttl_str = line.split(ttl_keyword)[1].split()[0].strip().replace('=', '')
                actual_ttl = int(ttl_str)

                # Heuristics based on common default TTLs
                if actual_ttl <= 64:
                    os_guess = "Linux/Unix/macOS"
                elif actual_ttl <= 128:
                    os_guess = "Windows"
                elif actual_ttl <= 255:
                    os_guess = "Older Unix/Solaris"
                else:
                    os_guess = "Unknown"
                
                os_info = f"Guessed OS: {os_guess} (Received TTL {actual_ttl})"
                return os_info
                
        os_info = "OS Guess: Could not find TTL in ping response."
        return os_info

    except Exception as e:
        os_info = f"OS Guess Error: Ping failed ({e})"
        return os_info

def write_results_to_file(filename, target_host, target_ip, start_time, end_time, os_info, num_threads, port_range_str, udp_ports_str, proxy_info, spoof_ip):
    """ Writes the final scan results to the specified file. """
    try:
        with open(filename, 'w') as f:
            # Write Scan Header
            f.write("=" * 70 + "\n")
            f.write(f"ADVANCED NETWORK SCANNER RESULTS\n")
            f.write(f"Scan Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("-" * 70 + "\n")
            f.write(f"Target Host: {target_host} ({target_ip})\n")
            f.write(f"Source IP: {spoof_ip if spoof_ip else 'REAL IP'}\n")
            f.write(f"Proxy Used: {proxy_info}\n")
            f.write(f"TCP Ports Scanned: {total_ports_tcp if port_range_str else 'N/A'}\n")
            f.write(f"UDP Ports Scanned: {total_ports_udp if udp_ports_str else 'N/A'}\n")
            f.write(f"Threads Used (Stealth Level): {num_threads}\n") 
            f.write(f"Time Elapsed: {end_time - start_time:.2f} seconds\n")
            if os_info:
                f.write(f"OS Heuristic: {os_info}\n")
            f.write("=" * 70 + "\n\n")

            # Write TCP Results
            f.write("--- TCP SCAN RESULTS ---\n")
            if open_tcp_ports:
                open_tcp_ports.sort(key=lambda x: x[0]) 
                f.write(f"Found {len(open_tcp_ports)} OPEN TCP PORT(S):\n")
                f.write("-" * 70 + "\n")
                for port, service, banner in open_tcp_ports:
                    f.write(f"PORT: {port:<5} | SERVICE: {service:<10}\n")
                    f.write(f"BANNER: {banner}\n\n")
            else:
                f.write("No open TCP ports found in the specified range.\n\n")

            # Write UDP Results
            f.write("--- UDP SCAN RESULTS ---\n")
            if open_udp_ports:
                open_udp_ports.sort(key=lambda x: x[0]) 
                f.write(f"Found {len(open_udp_ports)} OPEN/FILTERED UDP PORT(S):\n")
                f.write("-" * 70 + "\n")
                for port, service, banner in open_udp_ports:
                    f.write(f"PORT: {port:<5} | SERVICE: {service:<10} | STATUS: {banner}\n\n")
            else:
                f.write("No UDP ports were scanned or found open.\n")

        print(f"\n[INFO] Results successfully written to file: {os.path.abspath(filename)}")
    except IOError as e:
        print(f"\n[ERROR] Could not write results to file {filename}: {e}")
        
    print("-" * 70)


def parse_ports(port_input, protocol_type):
    """ Parses X-Y or comma-separated port lists. """
    ports = []
    if not port_input:
        return []
    
    if '-' in port_input:
        try:
            start_port, end_port = map(int, port_input.split('-'))
            ports = list(range(start_port, end_port + 1))
        except ValueError:
            print(f"[ERROR] Invalid {protocol_type} port range format. Use X-Y.")
            return []
    elif ',' in port_input:
        try:
            ports = [int(p.strip()) for p in port_input.split(',')]
        except ValueError:
            print(f"[ERROR] Invalid {protocol_type} port list format. Use comma-separated numbers.")
            return []
    else:
        try:
            ports = [int(port_input)]
        except ValueError:
            print(f"[ERROR] Invalid single {protocol_type} port number.")
            return []

    # Filter out invalid port numbers (outside 1-65535)
    return [p for p in ports if 1 <= p <= 65535]


def scan_target(target_host, target_ip, tcp_ports_str, udp_ports_str, os_guess_enabled, output_file, num_threads, proxy_ip_port, spoof_ip):
    """
    Coordinates the entire multithreaded TCP and UDP scan process.
    """
    global ports_to_scan, udp_ports_to_scan, total_ports_tcp, total_ports_udp, open_tcp_ports, open_udp_ports
    global scan_count_tcp, scan_count_udp, os_info
    
    # 1. Initialization
    open_tcp_ports = []
    open_udp_ports = []
    scan_count_tcp = 0
    scan_count_udp = 0
    ports_to_scan = parse_ports(tcp_ports_str, "TCP")
    udp_ports_to_scan = parse_ports(udp_ports_str, "UDP")
    total_ports_tcp = len(ports_to_scan)
    total_ports_udp = len(udp_ports_to_scan)
    
    proxy_info = "None"
    
    print("-" * 70)
    print(f"ADVANCED SCAN: Target {target_host} ({target_ip})")
    
    # Configure Proxy if specified
    if proxy_ip_port:
        proxy_info = proxy_ip_port
        if 'socks' in sys.modules:
            print(f"[INFO] Using Proxy: SOCKS5 via {proxy_ip_port}")
        else:
            proxy_info = f"Requested {proxy_ip_port} (PySocks not installed, direct connection)."
            print(f"[WARNING] PySocks library not found. Running direct scan instead.")
    
    print(f"Source: {'SPOOFED (NOT REAL)' if spoof_ip else 'REAL IP'}")
    print(f"Threads: {num_threads} | TCP Ports: {total_ports_tcp} | UDP Ports: {total_ports_udp}")
    
    # Run OS Heuristic
    if os_guess_enabled:
        get_os_guess_from_ttl(target_ip)
        print(f"OS Heuristic: {os_info}")
    
    print("-" * 70)

    start_time = time.time()
    
    # --- TCP Scan Execution ---
    if total_ports_tcp > 0:
        random.shuffle(ports_to_scan) # Evasion technique: randomize order
        tcp_q = Queue()
        for port in ports_to_scan:
            tcp_q.put(port)

        for i in range(num_threads):
            if num_threads < 20: 
                 time.sleep(random.uniform(0, 0.1)) # Evasion technique: Drip-feed threads
            t = threading.Thread(target=tcp_worker, args=(target_ip, tcp_q, spoof_ip, proxy_ip_port)) 
            t.daemon = True 
            t.start()
        
        tcp_q.join() 
        sys.stdout.write(f"\rScanning TCP... Ports completed: {total_ports_tcp}/{total_ports_tcp}\n")
        sys.stdout.flush()

    # --- UDP Scan Execution ---
    if total_ports_udp > 0:
        random.shuffle(udp_ports_to_scan) # Evasion technique: randomize order
        udp_q = Queue()
        for port in udp_ports_to_scan:
            udp_q.put(port)
            
        # Re-use the same thread count for UDP workers
        for i in range(num_threads):
            t = threading.Thread(target=udp_worker, args=(target_ip, udp_q)) 
            t.daemon = True 
            t.start()
            
        udp_q.join()
        sys.stdout.write(f"\rScanning UDP... Ports completed: {total_ports_udp}/{total_ports_udp}\n")
        sys.stdout.flush()


    end_time = time.time()
    
    # 5. Results Summary (Print to console)
    print("=" * 70)
    print(f"Scan completed. Time elapsed: {end_time - start_time:.2f} seconds.")
    print(f"TCP Open Ports: {len(open_tcp_ports)} | UDP Open/Filtered Ports: {len(open_udp_ports)}")
    print("=" * 70)
    
    # 6. Write to file
    if output_file:
        write_results_to_file(output_file, target_host, target_ip, start_time, end_time, os_info, num_threads, tcp_ports_str, udp_ports_str, proxy_info, spoof_ip)

    return start_time, end_time 


# --- Main execution block with CLI Arguments ---
def main():
    parser = argparse.ArgumentParser(
        description="An advanced multi-protocol (TCP/UDP) network scanner with evasion, banner grabbing, and proxy support.",
        epilog="USAGE EXAMPLE: python network_scanner.py -t 127.0.0.1 -p 21,80,443 -u 53,161 -T 10 -o -oF report.txt"
    )

    parser.add_argument('-t', '--target', required=True, help='The target IP address or hostname.')
    parser.add_argument('-p', '--ports', default=None, help='TCP port(s) to scan (e.g., 80,443 or 1-1024).')
    parser.add_argument('-u', '--udp-ports', default=None, help='UDP port(s) to scan (e.g., 53,161 or 1-100).')
    
    parser.add_argument(
        '-T', '--threads', type=int, default=DEFAULT_THREADS,
        help=f'Number of threads to use (Lower = Stealtier, Higher = Faster). Default: {DEFAULT_THREADS}'
    )

    parser.add_argument(
        '-o', '--os-guess', action='store_true', 
        help='Attempt to guess the target OS based on TTL of the ping response.'
    )
    
    parser.add_argument(
        '-oF', '--output-file', type=str, default=None,
        help='Specify a file to write the results to (e.g., report.txt)'
    )
    
    parser.add_argument(
        '-P', '--proxy', type=str, default=None,
        help='Route scan traffic through a SOCKS proxy (IP:PORT, requires PySocks).'
    )

    parser.add_argument(
        '-S', '--spoof-ip', type=str, default=None,
        help='**ADVANCED:** IP address to report as source (requires SCAPY and root/admin for real effect).'
    )


    args = parser.parse_args()

    # Check if at least one port type is specified
    if not args.ports and not args.udp_ports:
        print("\n[ERROR] You must specify at least one TCP port (-p) or one UDP port (-u) to scan.")
        parser.print_help()
        sys.exit()

    # Argument fetching
    target_host = args.target
    tcp_ports_input = args.ports
    udp_ports_input = args.udp_ports
    os_guess_enabled = args.os_guess
    output_file = args.output_file
    num_threads = args.threads
    proxy_ip_port = args.proxy
    spoof_ip = args.spoof_ip

    try:
        target_ip = socket.gethostbyname(target_host)
    except socket.gaierror:
        print(f"\n[ERROR] Hostname '{target_host}' could not be resolved. Check the target name.")
        sys.exit()

    # Start the scanning process
    scan_start_time, scan_end_time = scan_target(target_host, target_ip, tcp_ports_input, udp_ports_input, os_guess_enabled, output_file, num_threads, proxy_ip_port, spoof_ip)
    
    print(f"\nTotal script execution time: {scan_end_time - scan_start_time:.2f} seconds.")


if __name__ == "__main__":
    main()