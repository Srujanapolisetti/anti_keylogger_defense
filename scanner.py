#!/usr/bin/env python3
"""Simple safe scanner that looks for suspicious processes and startup entries.

This script is intentionally defensive-only and contains **no** keystroke-capturing code.
Use it in an isolated environment to inspect heuristics. Requires `psutil`.
"""

import argparse, json, os, sys
from pathlib import Path

try:
    import psutil
except Exception as e:
    print("psutil is required. Install with: pip install psutil", file=sys.stderr)
    raise

SUSPICIOUS_NAMES = [
    'keylogger', 'klg', 'hook', 'logkeys', 'spy', 'stealer', 'capture', 'kblogger',
    'inputlogger', 'keyboardlogger'
]

STARTUP_PATHS = []
if os.name == 'nt':
    # Windows common startup folders
    STARTUP_PATHS = [
        os.path.expandvars(r'%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup'),
        os.path.expandvars(r'%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup')
    ]
else:
    # macOS/Linux: user crontab, ~/.config/autostart
    STARTUP_PATHS = [
        str(Path.home() / '.config' / 'autostart'),
    ]

def scan_processes():
    results = []
    for p in psutil.process_iter(['pid','name','exe','username','cmdline']):
        try:
            info = p.info
            name = (info.get('name') or '').lower()
            exe = (info.get('exe') or '')
            cmd = ' '.join(info.get('cmdline') or [])
            matched = [s for s in SUSPICIOUS_NAMES if s in name or s in cmd.lower()]
            if matched:
                results.append({
                    'type':'process', 'pid':info.get('pid'), 'name':name, 'exe':exe, 'cmdline':cmd, 'reason':'matches_suspicious_name', 'matches': matched
                })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return results

def scan_startup():
    results = []
    for path in STARTUP_PATHS:
        try:
            if not os.path.isdir(path):
                continue
            for fn in os.listdir(path):
                fn_lower = fn.lower()
                if any(s in fn_lower for s in SUSPICIOUS_NAMES) or fn_lower.endswith('.exe'):
                    results.append({'type':'startup_entry','path':os.path.join(path,fn),'name':fn,'reason':'unusual_startup_location_or_name'})
        except Exception:
            continue
    return results

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--output','-o',default='report.json')
    args = ap.parse_args()

    report = {'scanned':0,'suspicious':[]}
    procs = scan_processes()
    starts = scan_startup()
    report['suspicious'].extend(procs)
    report['suspicious'].extend(starts)
    report['scanned'] = len(list(psutil.process_iter()))

    with open(args.output,'w',encoding='utf-8') as f:
        json.dump(report,f,indent=2)

    print(f"Scan complete. {len(report['suspicious'])} suspicious items. Report: {args.output}")

if __name__ == '__main__':
    main()
