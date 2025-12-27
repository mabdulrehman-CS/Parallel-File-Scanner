# cli_scanner.py - Command-Line Interface for Parallel File Scanner
"""
Command-line interface for the Parallel File Scanner.
Use this script to run the scanner from the terminal.

Usage:
    python cli_scanner.py                    # Scan test_files directory
    python cli_scanner.py <path>             # Scan specific directory/file
    python cli_scanner.py <path> <workers>   # Scan with custom worker count
"""

import time
import sys
import os
from scanner import scan_directory, load_signatures, get_files_in_folder

def print_header():
    """Print application header."""
    print("=" * 70)
    print("  Parallel File Scanner - Command Line Interface")
    print("=" * 70)
    print()

def print_progress_bar(current, total, prefix='', suffix='', length=40):
    """Displays a progress bar in the terminal."""
    if total == 0:
        percent = 100
    else:
        percent = (current / total) * 100
    filled = int(length * current // total) if total > 0 else 0
    bar = '█' * filled + '-' * (length - filled)
    print(f'\r{prefix} |{bar}| {percent:.1f}% {suffix}', end='')

def main(path="test_files", num_workers=4):
    """Run the CLI scanner."""
    print_header()
    
    # Validate path
    if not os.path.exists(path):
        print(f"[ERROR] Path '{path}' does not exist.")
        return False
    
    print(f"[INFO] Scanning: {path}")
    print(f"[INFO] Workers: {num_workers}")
    print()
    
    # Load signatures
    print(f"[INFO] Loading virus signatures...")
    signatures = load_signatures()
    
    # Get all files
    all_files = get_files_in_folder(path)
    
    if not all_files:
        print(f"[WARNING] No files found in {path}")
        return False
    
    total_files = len(all_files)
    print(f"[INFO] Found {total_files} files to scan")
    print("-" * 70)
    print()
    
    # Perform scan
    print("[INFO] Starting scan...")
    start = time.time()
    results = scan_directory(path, num_workers=num_workers)
    end = time.time()
    
    # Process and display results
    infected_count = 0
    clean_count = 0
    error_count = 0
    
    print("\n[SCAN RESULTS]")
    print("-" * 70)
    print()
    
    for file_path, infected, info in results:
        if infected:
            infected_count += 1
            print(f"[⚠️  INFECTED] {os.path.basename(file_path)}")
            print(f"  ├─ Path: {file_path}")
            print(f"  └─ Details: {info}")
            print()
        elif isinstance(info, str) and "ERROR" in info:
            error_count += 1
            print(f"[❌ ERROR] {os.path.basename(file_path)}")
            print(f"  └─ {info}")
            print()
        else:
            clean_count += 1
            print(f"[✓ CLEAN] {os.path.basename(file_path)}")
    
    # Display summary
    print("-" * 70)
    print(f"\n[SUMMARY REPORT]")
    print(f"  Total Files Scanned: {total_files}")
    print(f"  Infected Files:      {infected_count}")
    print(f"  Clean Files:         {clean_count}")
    print(f"  Errors:              {error_count}")
    print(f"  Scan Duration:       {end - start:.2f} seconds")
    print(f"  Average Speed:       {total_files / (end - start):.1f} files/second")
    print()
    
    # Final verdict
    if infected_count > 0:
        print(f"[⚠️  WARNING] {infected_count} potentially infected file(s) detected!")
        print("[INFO] Consider moving these files to the quarantine directory.")
        return False
    else:
        print(f"[✓ SUCCESS] No threats detected. System is clean!")
        return True

if __name__ == "__main__":
    path = "test_files"
    num_workers = 4
    
    # Parse command-line arguments
    if len(sys.argv) > 1:
        path = sys.argv[1]
    
    if len(sys.argv) > 2:
        try:
            num_workers = int(sys.argv[2])
        except ValueError:
            print("[ERROR] Worker count must be an integer")
            sys.exit(1)
    
    # Run the scanner
    success = main(path, num_workers)
    
    # Exit with appropriate code
    sys.exit(0 if success else 1)
