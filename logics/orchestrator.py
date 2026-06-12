import asyncio
import shlex
import signal
import os
import re

async def run_nslookup(target_host: str) -> dict:
    """
    Asynchronously fires an nslookup payload sequence against the target host.
    Handles fallbacks and captures execution patterns cleanly.
    """
    # Defensive strategy: Use list structure to bypass potential shell escape triggers
    cmd = ["nslookup", target_host]
    
    try:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await process.communicate()
        
        output_str = stdout.decode('utf-8', errors='ignore')
        error_str = stderr.decode('utf-8', errors='ignore')

        # Check for typical resolver failure indicators
        if process.returncode != 0 or "can't find" in output_str or "NXDOMAIN" in output_str:
            return {"status": "fail", "message": f"Target host '{target_host}' could not be resolved by system DNS."}

        # Parse out IPs using a generic IPv4 tracking regex
        ips = re.findall(r'Address:\s*([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})', output_str)
        
        # Sometimes standard output places host addresses deeper down the response stream
        if not ips:
            # Fallback regex look strictly for any extracted IPv4 address lines inside stdout
            ips = re.findall(r'([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})', output_str)
            # Remove local server configuration addresses if grabbed inadvertently
            if ips and len(ips) > 1:
                ips = ips[1:] 

        if ips:
            return {"status": "success", "ip": ips[-1], "raw": output_str}
        else:
            return {"status": "fail", "message": f"Nslookup ran but failed parsing valid IP records for {target_host}."}

    except Exception as e:
        return {"status": "fail", "message": f"Internal execution failure tracking process: {str(e)}"}
    
async def run_nmap_robust(target_ip: str, scan_mode: str) -> dict:
    """
    Executes an Nmap operation tailored to user speed preferences using a shell wrapper.
    """
    try:
        # Securely escape the input target to prevent command injection flaws
        safe_target = shlex.quote(target_ip)
        
        if scan_mode == "stealth":
            # We explicitly include sudo here to guarantee raw socket binding for -sS
            cmd = f"sudo nmap -sS -sV -Pn -p- {safe_target}"
            header = "=== COMPILING DEEP STEALTH PORT & SERVICE VERSION DETECTION ===\n"
        else:
            cmd = f"nmap -F -Pn {safe_target}"
            header = "=== COMPILING BASIC SURFACE PORT DISCOVERY ===\n"
            
        p = await asyncio.create_subprocess_shell(
            cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await p.communicate()
        
        output_data = stdout.decode('utf-8', errors='ignore')
        error_data = stderr.decode('utf-8', errors='ignore')
        
        if p.returncode != 0 and not output_data:
            return {"status": "fail", "message": f"Nmap process error: {error_data}"}
            
        combined_output = f"{header}{output_data}"
        
        if error_data:
            combined_output += f"\n\n[!] System Alert/Stderr Logs:\n{error_data}"
            
        return {"status": "success", "raw": combined_output}

    except Exception as e:
        return {"status": "fail", "message": f"Nmap scanning runtime fault: {str(e)}"}

async def run_ping_probe(target: str) -> dict:
    """Sends 3 ICMP echo request packets to verify network-level reachability."""
    try:
        # -c 3 limits to 3 packets on Linux environments
        cmd = f"ping -c 3 {shlex.quote(target)}"
        proc = await asyncio.create_subprocess_shell(
            cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await proc.communicate()
        
        if proc.returncode == 0:
            return {"status": "success", "raw": stdout.decode(errors='ignore')}
        return {"status": "error", "message": stderr.decode(errors='ignore') or "Host unreachable."}
    except Exception as e:
        return {"status": "error", "message": str(e)}


async def run_curl_headers(target: str) -> dict:
    """Grabs raw HTTP response headers using an absolute silent connect timeout."""
    try:
        # Ensures clean formatting even if protocol headers are missing from the raw target string
        url = target if target.startswith(("http://", "https://")) else f"http://{target}"
        
        # -I fetches headers only, -s silent mode, -L follows redirects, --max-time caps connection window
        cmd = f"curl -I -s -L --max-time 10 {shlex.quote(url)}"
        proc = await asyncio.create_subprocess_shell(
            cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await proc.communicate()
        
        if stdout:
            return {"status": "success", "raw": stdout.decode(errors='ignore')}
        return {"status": "error", "message": stderr.decode(errors='ignore') or "Failed to grab HTTP headers."}
    except Exception as e:
        return {"status": "error", "message": str(e)}


async def run_whatweb_stack(target: str) -> dict:
    """Triggers WhatWeb to identify content management systems, plugins, and libraries."""
    try:
        url = target if target.startswith(("http://", "https://")) else f"http://{target}"
        # Running in standard aggregation mode to keep terminal output clean and readable
        cmd = f"whatweb --color=never {shlex.quote(url)}"
        proc = await asyncio.create_subprocess_shell(
            cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await proc.communicate()
        
        if proc.returncode == 0 or stdout:
            return {"status": "success", "raw": stdout.decode(errors='ignore')}
        return {"status": "error", "message": stderr.decode(errors='ignore') or "WhatWeb execution failed."}
    except Exception as e:
        return {"status": "error", "message": str(e)}


async def run_nmap_os_detection(target: str) -> dict:
    """Runs a targeted Nmap OS footprinting scan."""
    try:
        # NOTE: Nmap OS detection (-O) requires root/sudo privileges to inject raw packets.
        # If your dev server isn't running as root, swap "-O" to "-A" or ensure sudo privileges are configured.
        cmd = f"sudo nmap -O -Pn --max-rtt-timeout 100ms --host-timeout 30s {shlex.quote(target)}"
        proc = await asyncio.create_subprocess_shell(
            cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await proc.communicate()
        
        if proc.returncode == 0:
            return {"status": "success", "raw": stdout.decode(errors='ignore')}
        return {"status": "error", "message": stderr.decode(errors='ignore') or "OS detection failed. Verify root permissions."}
    except Exception as e:
        return {"status": "error", "message": str(e)}
    

async def run_ffuf_fuzzer(url: str, wordlist_path: str) -> dict:
    """
    Executes ffuf and uses regex tracking to filter line arrays based on 
    mathematical HTTP status code integers.
    """
    try:
        # -s runs silently to avoid banners
        cmd = f"ffuf -u {shlex.quote(url)} -w {shlex.quote(wordlist_path)} -s"
        
        proc = await asyncio.create_subprocess_shell(
            cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await proc.communicate()
        
        raw_output = stdout.decode(errors='ignore').strip()
        error_data = stderr.decode(errors='ignore').strip()
        
        if error_data and not raw_output:
            return {"status": "error", "message": error_data}
            
        lines = raw_output.split("\n")
        filtered_hits = []
        
        # Regex pattern to safely isolate the integer directly following 'Status:'
        # Matches formats like: [Status: 200, Size: ... or [Status: 302]
        status_regex = re.compile(r'\[Status:\s*(\d+)')
        
        for line in lines:
            clean_line = line.strip()
            if not clean_line:
                continue
                
            match = status_regex.search(clean_line)
            if match:
                # Extract the status string and turn it into a solid integer
                status_code = int(match.group(1))
                
                # ========================================================
                # 🛠️ STATUS CODE FILTER RULES
                # ========================================================
                # Skip 404s (Missing endpoints) completely to save space
                if status_code == 404:
                    continue
                    
                # Capture everything else that indicates a valid anomaly:
                # - 200: Successful read (e.g., /etc/passwd contents leaked)
                # - 301/302/307: Redirect paths
                # - 500: Server error (Often happens when PHP crashes loading an unexpected file path)
                if status_code in [200, 301, 302, 307, 500] or (500 <= status_code < 600):
                    filtered_hits.append(clean_line)
        
        # Format the screen delivery output
        if filtered_hits:
            output_display = "\n".join(filtered_hits)
            return {
                "status": "success", 
                "raw": f"[+] TARGET INJECTION HITS IDENTIFIED:\n\n{output_display}"
            }
        else:
            return {
                "status": "success", 
                "raw": "[*] Fuzzing iteration completed. No anomalous or valid status codes returned."
            }
            
    except Exception as e:
        return {"status": "error", "message": str(e)}
    

ACTIVE_VULN_PROCESS = {
    "proc_handle": None,
    "stdout_accumulator": "",
    "status": "idle"
}

async def run_sqlmap_orchestration(url: str, mode: str, parameters: str) -> dict:
    """
    Spins up sqlmap asynchronously, streams line inputs, and catches 
    warnings to intercept execution before unneeded noise builds up.
    """
    global ACTIVE_VULN_PROCESS
    
    # --batch avoids other basic interactive questions, using defaults
    if mode == "sqlmap_post":
        cmd = f"sqlmap -u {shlex.quote(url)} --data={shlex.quote(parameters)} --batch"
    else:
        cmd = f"sqlmap -u {shlex.quote(url)} --batch"

    try:
        proc = await asyncio.create_subprocess_exec(
            *shlex.split(cmd),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        
        ACTIVE_VULN_PROCESS["proc_handle"] = proc
        ACTIVE_VULN_PROCESS["stdout_accumulator"] = ""
        ACTIVE_VULN_PROCESS["status"] = "running"

        # Read line loops checking for our targeted intervention warnings
        while True:
            line_bytes = await proc.stdout.readline()
            if not line_bytes:
                break
                
            line = line_bytes.decode(errors='ignore')
            ACTIVE_VULN_PROCESS["stdout_accumulator"] += line

            # Interception rule matching phrase signature strings
            if "might not be vulnerable" in line or "all tested parameters do not appear to be vulnerable" in line:
                # 🛑 HALT! Send OS intercept signal to freeze the binary process instance
                os.kill(proc.pid, signal.SIGSTOP)
                ACTIVE_VULN_PROCESS["status"] = "paused"
                return {
                    "status": "paused",
                    "message": line.strip(),
                    "accumulated_log": ACTIVE_VULN_PROCESS["stdout_accumulator"]
                }

        # Process reached normal conclusion without trigger warning events
        await proc.wait()
        ACTIVE_VULN_PROCESS["status"] = "completed"
        return {"status": "success", "raw": ACTIVE_VULN_PROCESS["stdout_accumulator"]}

    except Exception as e:
        ACTIVE_VULN_PROCESS["status"] = "error"
        return {"status": "error", "message": str(e)}

async def run_xsstrike_orchestration(url: str, parameters: str) -> dict:
    """Wrapper function to integrate XSStrike into your engine workflows."""
    try:
        # Simplistic wrapper context; customize args based on target layout requirements
        cmd = f"python3 XSStrike/xsstrike.py -u {shlex.quote(url)} --batch"
        proc = await asyncio.create_subprocess_shell(cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        stdout, stderr = await proc.communicate()
        return {"status": "success", "raw": stdout.decode(errors='ignore')}
    except Exception as e:
        return {"status": "error", "message": str(e)}