#!/usr/bin/env python3
"""
DEEP RECONNAISSANCE PIPELINE
Author: Ebrahim yosree zain elbdean
Purpose: Maximum asset discovery with zero exploitation
"""

import subprocess
import sys
import json
import os
import re
from pathlib import Path
from datetime import datetime
from typing import Set, List, Dict, Optional
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import time
import hashlib


class ReconPipeline:
    """
    Main reconnaissance orchestrator.
    Coordinates all recon tools and manages data flow between stages.
    """
    
    def __init__(self, target_domain: str, output_dir: str = "recon_output"):
        self.target = target_domain.strip()
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        
        # Output file paths
        self.files = {
            'subdomains_all': self.output_dir / 'subdomains_all.txt',
            'subdomains_resolved': self.output_dir / 'subdomains_resolved.txt',
            'live_hosts': self.output_dir / 'live_hosts.txt',
            'urls_all': self.output_dir / 'urls_all.txt',
            'urls_deduplicated': self.output_dir / 'urls_deduplicated.txt',
            'params': self.output_dir / 'params.txt',
            'forbidden_403': self.output_dir / 'forbidden_403.txt',
            'unauthorized_401': self.output_dir / 'unauthorized_401.txt',
            'errors_4xx_5xx': self.output_dir / 'errors_4xx_5xx.txt',
            'recon_summary': self.output_dir / 'recon_summary.json',
        }
        
        # Tracking sets for in-memory deduplication
        self.subdomains: Set[str] = set()
        self.resolved_subdomains: Set[str] = set()
        self.live_hosts: Set[str] = set()
        self.urls: Set[str] = set()
        self.params: Set[str] = set()
        
        # Statistics for summary
        self.stats = {
            'start_time': datetime.now().isoformat(),
            'target': self.target,
            'stages_completed': [],
            'total_subdomains': 0,
            'total_resolved': 0,
            'total_live_hosts': 0,
            'total_urls': 0,
            'total_params': 0,
            'status_codes': {},
        }
        
        self.log(f"Initialized reconnaissance pipeline for: {self.target}")
        self.log(f"Output directory: {self.output_dir.absolute()}")
    
    def log(self, message: str, level: str = "INFO"):
        """Structured logging with timestamps"""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"[{timestamp}] [{level}] {message}")
    
    def run_command(self, cmd: List[str], description: str) -> Optional[str]:
        """
        Execute external command safely with error handling.
        Returns stdout or None on failure.
        """
        self.log(f"Running: {description}")
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=3600  # 1 hour timeout for slow operations
            )
            if result.returncode != 0:
                self.log(f"Command failed: {' '.join(cmd)}", "WARNING")
                self.log(f"Error: {result.stderr}", "WARNING")
                return None
            return result.stdout
        except subprocess.TimeoutExpired:
            self.log(f"Command timed out: {description}", "ERROR")
            return None
        except Exception as e:
            self.log(f"Command error: {str(e)}", "ERROR")
            return None
    
    def normalize_subdomain(self, subdomain: str) -> Optional[str]:
        """
        Clean and validate subdomain format.
        Removes wildcards, protocols, ports, paths.
        """
        subdomain = subdomain.strip().lower()
        
        # Remove wildcards
        subdomain = subdomain.replace('*.', '')
        
        # Remove protocol
        subdomain = re.sub(r'^https?://', '', subdomain)
        
        # Remove port and path
        subdomain = subdomain.split(':')[0].split('/')[0]
        
        # Basic validation: must contain domain and valid characters
        if not subdomain or self.target not in subdomain:
            return None
        
        # Only alphanumeric, dots, and hyphens
        if not re.match(r'^[a-z0-9.-]+$', subdomain):
            return None
        
        return subdomain
    
    def intelligent_url_deduplicate(self, urls: Set[str]) -> Set[str]:
        """
        Intelligent URL deduplication based on parameter patterns.
        Similar to urldedupe/uro logic: preserves unique parameter combinations.
        """
        self.log("Running intelligent URL deduplication...")
        
        url_patterns = {}
        deduplicated = set()
        
        for url in urls:
            try:
                parsed = urlparse(url)
                
                # Create pattern signature: scheme + netloc + path + sorted param names
                query_params = parse_qs(parsed.query, keep_blank_values=True)
                param_names = tuple(sorted(query_params.keys()))
                
                # Pattern key: everything except parameter values
                pattern_key = (
                    parsed.scheme,
                    parsed.netloc,
                    parsed.path,
                    param_names
                )
                
                # Create hash for this pattern
                pattern_hash = hashlib.md5(
                    str(pattern_key).encode()
                ).hexdigest()
                
                # Keep first URL of each unique pattern
                if pattern_hash not in url_patterns:
                    url_patterns[pattern_hash] = url
                    deduplicated.add(url)
                
            except Exception as e:
                # If parsing fails, keep the URL to be safe
                deduplicated.add(url)
                continue
        
        reduction_percent = ((len(urls) - len(deduplicated)) / len(urls) * 100) if urls else 0
        self.log(f"Deduplication: {len(urls)} → {len(deduplicated)} ({reduction_percent:.1f}% reduction)")
        
        return deduplicated
    
    def stage_1_subdomain_enumeration(self):
        """
        STAGE 1: Comprehensive subdomain discovery from all sources
        """
        self.log("=" * 60)
        self.log("STAGE 1: SUBDOMAIN ENUMERATION")
        self.log("=" * 60)
        
        # 1.1: Certificate Transparency via crt.sh
        self.log("Running crt.sh enumeration...")
        crtsh_file = self.output_dir / 'crtsh_raw.txt'
        crtsh_cmd = f'curl -s "https://crt.sh/?q=%25.{self.target}&output=json"'
        
        try:
            result = subprocess.run(
                crtsh_cmd,
                shell=True,
                capture_output=True,
                text=True,
                timeout=300
            )
            if result.stdout:
                # Parse JSON and extract name_value field
                try:
                    data = json.loads(result.stdout)
                    for entry in data:
                        if 'name_value' in entry:
                            # name_value can contain multiple domains separated by newlines
                            domains = entry['name_value'].split('\n')
                            for domain in domains:
                                normalized = self.normalize_subdomain(domain)
                                if normalized:
                                    self.subdomains.add(normalized)
                    self.log(f"crt.sh found {len(self.subdomains)} subdomains")
                except json.JSONDecodeError:
                    self.log("crt.sh returned invalid JSON", "WARNING")
        except Exception as e:
            self.log(f"crt.sh error: {str(e)}", "WARNING")
        
        # 1.2: Subfinder - Fast passive enumeration
        self.log("Running subfinder...")
        subfinder_out = self.run_command(
            ['subfinder', '-d', self.target, '-all', '-silent'],
            "Subfinder passive enumeration"
        )
        if subfinder_out:
            for line in subfinder_out.splitlines():
                normalized = self.normalize_subdomain(line)
                if normalized:
                    self.subdomains.add(normalized)
        
        # 1.3: Amass - Comprehensive OSINT + intel sources
        self.log("Running amass (passive mode)...")
        amass_out = self.run_command(
            ['amass', 'enum', '-passive', '-d', self.target],
            "Amass passive + intel enumeration"
        )
        if amass_out:
            for line in amass_out.splitlines():
                normalized = self.normalize_subdomain(line)
                if normalized:
                    self.subdomains.add(normalized)
        
        # Save all discovered subdomains
        self.save_set_to_file(self.subdomains, self.files['subdomains_all'])
        self.stats['total_subdomains'] = len(self.subdomains)
        self.stats['stages_completed'].append('subdomain_enumeration')
        
        self.log(f"Total unique subdomains discovered: {len(self.subdomains)}")
    
    def stage_2_dns_resolution(self):
        """
        STAGE 2: DNS resolution to filter live subdomains
        """
        self.log("=" * 60)
        self.log("STAGE 2: DNS RESOLUTION")
        self.log("=" * 60)
        
        if not self.subdomains:
            self.log("No subdomains to resolve", "WARNING")
            return
        
        # Create temporary file for dnsx input
        temp_subs = self.output_dir / 'temp_subdomains.txt'
        self.save_set_to_file(self.subdomains, temp_subs)
        
        # Run dnsx for bulk DNS resolution
        self.log("Resolving DNS records with dnsx...")
        dnsx_out = self.run_command(
            ['dnsx', '-l', str(temp_subs), '-silent', '-resp'],
            "DNS resolution"
        )
        
        if dnsx_out:
            for line in dnsx_out.splitlines():
                # dnsx output: domain [IP]
                domain = line.split()[0].strip()
                normalized = self.normalize_subdomain(domain)
                if normalized:
                    self.resolved_subdomains.add(normalized)
        
        # Clean up temp file
        temp_subs.unlink(missing_ok=True)
        
        self.save_set_to_file(self.resolved_subdomains, self.files['subdomains_resolved'])
        self.stats['total_resolved'] = len(self.resolved_subdomains)
        self.stats['stages_completed'].append('dns_resolution')
        
        self.log(f"Resolved subdomains: {len(self.resolved_subdomains)}/{len(self.subdomains)}")
    
    def stage_3_http_probing(self):
        """
        STAGE 3: HTTP/HTTPS probing and service fingerprinting
        """
        self.log("=" * 60)
        self.log("STAGE 3: HTTP PROBING")
        self.log("=" * 60)
        
        if not self.resolved_subdomains:
            self.log("No resolved subdomains to probe", "WARNING")
            return
        
        # Create input file for httpx
        temp_resolved = self.output_dir / 'temp_resolved.txt'
        self.save_set_to_file(self.resolved_subdomains, temp_resolved)
        
        # Run httpx with comprehensive options
        self.log("Probing HTTP services with httpx...")
        httpx_json_file = self.output_dir / 'httpx_output.json'
        
        httpx_out = self.run_command([
            'httpx',
            '-l', str(temp_resolved),
            '-silent',
            '-status-code',
            '-title',
            '-tech-detect',
            '-json',
            '-o', str(httpx_json_file)
        ], "HTTP probing and fingerprinting")
        
        # Parse httpx JSON output
        status_code_map = {
            '401': set(),
            '403': set(),
            '4xx_5xx': set(),
        }
        
        if httpx_json_file.exists():
            with open(httpx_json_file, 'r') as f:
                for line in f:
                    try:
                        data = json.loads(line.strip())
                        url = data.get('url', '')
                        status_code = data.get('status_code', 0)
                        
                        if url:
                            self.live_hosts.add(url)
                            
                            # Categorize by status code
                            if status_code == 401:
                                status_code_map['401'].add(url)
                            elif status_code == 403:
                                status_code_map['403'].add(url)
                            elif 400 <= status_code < 600:
                                status_code_map['4xx_5xx'].add(url)
                            
                            # Track status code distribution
                            status_key = str(status_code)
                            self.stats['status_codes'][status_key] = \
                                self.stats['status_codes'].get(status_key, 0) + 1
                    
                    except json.JSONDecodeError:
                        continue
        
        # Save categorized outputs
        self.save_set_to_file(self.live_hosts, self.files['live_hosts'])
        self.save_set_to_file(status_code_map['401'], self.files['unauthorized_401'])
        self.save_set_to_file(status_code_map['403'], self.files['forbidden_403'])
        self.save_set_to_file(status_code_map['4xx_5xx'], self.files['errors_4xx_5xx'])
        
        # Cleanup
        temp_resolved.unlink(missing_ok=True)
        
        self.stats['total_live_hosts'] = len(self.live_hosts)
        self.stats['stages_completed'].append('http_probing')
        
        self.log(f"Live HTTP hosts: {len(self.live_hosts)}")
        self.log(f"401 Unauthorized: {len(status_code_map['401'])}")
        self.log(f"403 Forbidden: {len(status_code_map['403'])}")
    
    def stage_4_url_collection(self):
        """
        STAGE 4: Collect URLs from multiple historical and current sources
        """
        self.log("=" * 60)
        self.log("STAGE 4: URL COLLECTION")
        self.log("=" * 60)
        
        # 4.1: GAU - GetAllUrls (Wayback, Common Crawl, OTX, URLScan)
        self.log("Collecting URLs with gau...")
        gau_out = self.run_command(
            ['gau', '--subs', self.target],
            "GAU multi-source URL collection"
        )
        if gau_out:
            for url in gau_out.splitlines():
                url = url.strip()
                if url and url.startswith('http'):
                    self.urls.add(url)
        
        # 4.2: Waybackurls - Dedicated Wayback Machine
        self.log("Collecting URLs from Wayback Machine...")
        wayback_out = self.run_command(
            ['waybackurls', self.target],
            "Wayback Machine URL collection"
        )
        if wayback_out:
            for url in wayback_out.splitlines():
                url = url.strip()
                if url and url.startswith('http'):
                    self.urls.add(url)
        
        # 4.3: Waymore - Advanced Wayback with filtering
        self.log("Running waymore for enhanced Wayback collection...")
        waymore_out_file = self.output_dir / 'waymore_output.txt'
        waymore_cmd = self.run_command(
            ['waymore', '-i', self.target, '-mode', 'U', '-oU', str(waymore_out_file)],
            "Waymore advanced Wayback collection"
        )
        
        if waymore_out_file.exists():
            with open(waymore_out_file, 'r') as f:
                for url in f:
                    url = url.strip()
                    if url and url.startswith('http'):
                        self.urls.add(url)
        
        # 4.4: Katana - Active crawling of live hosts
        self.log("Crawling live hosts with katana...")
        if self.live_hosts:
            # Create temporary file with live hosts for katana
            temp_hosts = self.output_dir / 'temp_live_hosts.txt'
            # Crawl top 20 live hosts to balance thoroughness and time
            sample_hosts = list(self.live_hosts)[:20]
            with open(temp_hosts, 'w') as f:
                for host in sample_hosts:
                    f.write(f"{host}\n")
            
            # Run katana
            katana_out = self.run_command([
                'katana',
                '-list', str(temp_hosts),
                '-d', '3',              # depth 3
                '-jc',                  # JavaScript crawling
                '-kf', 'all',           # known files
                '-silent'
            ], "Katana web crawling")
            
            if katana_out:
                for url in katana_out.splitlines():
                    url = url.strip()
                    if url and url.startswith('http'):
                        self.urls.add(url)
            
            # Cleanup
            temp_hosts.unlink(missing_ok=True)
        
        # Save all collected URLs
        self.save_set_to_file(self.urls, self.files['urls_all'])
        self.stats['total_urls'] = len(self.urls)
        self.stats['stages_completed'].append('url_collection')
        
        self.log(f"Total URLs collected: {len(self.urls)}")
    
    def stage_5_url_deduplication(self):
        """
        STAGE 5: Intelligent URL deduplication
        """
        self.log("=" * 60)
        self.log("STAGE 5: URL DEDUPLICATION")
        self.log("=" * 60)
        
        if not self.urls:
            self.log("No URLs to deduplicate", "WARNING")
            return
        
        # Use intelligent deduplication function
        deduplicated_urls = self.intelligent_url_deduplicate(self.urls)
        
        self.save_set_to_file(deduplicated_urls, self.files['urls_deduplicated'])
        self.stats['stages_completed'].append('url_deduplication')
        
        self.log(f"Deduplicated URLs: {len(self.urls)} -> {len(deduplicated_urls)}")
        
        # Update URLs to deduplicated set for parameter discovery
        self.urls = deduplicated_urls
    
    def stage_6_parameter_discovery(self):
        """
        STAGE 6: Parameter discovery and extraction
        """
        self.log("=" * 60)
        self.log("STAGE 6: PARAMETER DISCOVERY")
        self.log("=" * 60)
        
        # 6.1: Extract parameters from existing URLs
        self.log("Extracting parameters from collected URLs...")
        for url in self.urls:
            parsed = urlparse(url)
            query_params = parse_qs(parsed.query)
            for param in query_params.keys():
                self.params.add(param)
        
        self.log(f"Extracted {len(self.params)} unique parameters from URLs")
        
        # 6.2: Arjun - Hidden parameter discovery
        # Run arjun on a sample of live hosts (resource intensive)
        self.log("Discovering hidden parameters with arjun...")
        
        if self.live_hosts:
            sample_hosts = list(self.live_hosts)[:10]  # Top 10 hosts
            
            for host in sample_hosts:
                arjun_out_file = self.output_dir / f'arjun_{hash(host)}.json'
                arjun_cmd = self.run_command([
                    'arjun',
                    '-u', host,
                    '-oJ', str(arjun_out_file),
                    '-t', '10',  # threads
                    '--stable'
                ], f"Arjun parameter discovery on {host}")
                
                # Parse arjun JSON output
                if arjun_out_file.exists():
                    try:
                        with open(arjun_out_file, 'r') as f:
                            arjun_data = json.load(f)
                            for result in arjun_data:
                                if 'params' in result:
                                    for param in result['params']:
                                        self.params.add(param)
                    except (json.JSONDecodeError, KeyError):
                        continue
                    
                    # Cleanup
                    arjun_out_file.unlink(missing_ok=True)
        
        # Save all discovered parameters
        self.save_set_to_file(self.params, self.files['params'])
        self.stats['total_params'] = len(self.params)
        self.stats['stages_completed'].append('parameter_discovery')
        
        self.log(f"Total unique parameters discovered: {len(self.params)}")
    
    def stage_7_generate_summary(self):
        """
        STAGE 7: Generate comprehensive JSON summary
        """
        self.log("=" * 60)
        self.log("STAGE 7: GENERATING SUMMARY")
        self.log("=" * 60)
        
        self.stats['end_time'] = datetime.now().isoformat()
        
        # Calculate duration
        start = datetime.fromisoformat(self.stats['start_time'])
        end = datetime.fromisoformat(self.stats['end_time'])
        duration = (end - start).total_seconds()
        self.stats['duration_seconds'] = duration
        
        # Add file paths to summary
        self.stats['output_files'] = {
            key: str(path) for key, path in self.files.items()
        }
        
        # Write summary
        with open(self.files['recon_summary'], 'w') as f:
            json.dump(self.stats, f, indent=2)
        
        self.log("Summary saved to recon_summary.json")
        self.log(f"Total reconnaissance time: {duration:.2f} seconds")
    
    def save_set_to_file(self, data_set: Set[str], filepath: Path):
        """Helper: Save a set to file, one item per line, sorted"""
        with open(filepath, 'w') as f:
            for item in sorted(data_set):
                f.write(f"{item}\n")
    
    def run(self):
        """
        Execute the complete reconnaissance pipeline.
        """
        self.log("Starting DEEP RECONNAISSANCE PIPELINE")
        self.log(f"Target: {self.target}")
        
        try:
            self.stage_1_subdomain_enumeration()
            self.stage_2_dns_resolution()
            self.stage_3_http_probing()
            self.stage_4_url_collection()
            self.stage_5_url_deduplication()
            self.stage_6_parameter_discovery()
            self.stage_7_generate_summary()
            
            self.log("=" * 60)
            self.log("RECONNAISSANCE COMPLETE")
            self.log("=" * 60)
            self.log(f"Results saved to: {self.output_dir.absolute()}")
            
        except KeyboardInterrupt:
            self.log("Pipeline interrupted by user", "WARNING")
            sys.exit(1)
        except Exception as e:
            self.log(f"Pipeline failed: {str(e)}", "ERROR")
            raise


def main():
    """Entry point with argument parsing"""
    if len(sys.argv) < 2:
        print("Usage: python3 recon_pipeline.py <target_domain> [output_directory]")
        print("Example: python3 recon_pipeline.py example.com")
        sys.exit(1)
    
    target_domain = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else f"recon_{target_domain}_{int(time.time())}"
    
    pipeline = ReconPipeline(target_domain, output_dir)
    pipeline.run()


if __name__ == "__main__":
    main()
