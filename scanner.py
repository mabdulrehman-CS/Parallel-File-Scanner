# scanner.py
import os
import hashlib
import re
from concurrent.futures import ThreadPoolExecutor
from PIL import Image
from PIL.ExifTags import TAGS

# Define the path to your signatures file
SIGNATURE_FILE = 'virus_signatures.txt'

def load_signatures():
    """
    Loads virus signatures from the SIGNATURE_FILE.
    Each line in the file is considered a unique signature.
    """
    signatures = []
    if os.path.exists(SIGNATURE_FILE):
        try:
            with open(SIGNATURE_FILE, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    # Remove leading/trailing whitespace and add to list
                    sig = line.strip()
                    if sig and not sig.startswith('#'): # Only add non-empty lines and skip comments
                        signatures.append(sig)
            print(f"[INFO] Loaded {len(signatures)} signatures from {SIGNATURE_FILE}")
        except Exception as e:
            print(f"[ERROR] Could not load signatures from {SIGNATURE_FILE}: {e}")
            print("[WARNING] Proceeding with no signatures. Scan results may be unreliable.")
    else:
        print(f"[WARNING] Signature file '{SIGNATURE_FILE}' not found.")
        print("[WARNING] Proceeding with no signatures. Scan results may be unreliable.")
    return signatures


def scan_file(file_path, signatures):
    """
    Scans a file for known signatures using both string and pattern matching.
    Returns tuple: (is_infected, match_type, matched_signature)
    """
    if not signatures:
        return False, None, None

    try:
        with open(file_path, "r", errors="ignore") as f:
            content = f.read()
            
        for sig in signatures:
            try:
                # Check if it's a regex pattern (contains regex metacharacters)
                if any(char in sig for char in ['\\', '*', '+', '?', '{', '}', '(', ')', '[', ']', '|', '^', '$', '.']):
                    # Treat as regex pattern
                    if re.search(sig, content, re.IGNORECASE):
                        return True, "pattern", sig
                else:
                    # Treat as plain string signature
                    if sig.lower() in content.lower():
                        return True, "string", sig
            except re.error:
                # Invalid regex, skip it
                continue
                
        return False, None, None
    except Exception as e:
        print(f"Error scanning file {file_path}: {e}")
        return False, None, None

def get_files_in_folder(folder_path):
    """Recursively gets all file paths within a given folder."""
    all_files = []
    for root, _, files in os.walk(folder_path):
        for file in files:
            all_files.append(os.path.join(root, file))
    return all_files

def get_metadata(file_path):
    """Extracts various metadata from a file."""
    try:
        stat = os.stat(file_path)
        metadata = {
            "file": file_path,
            "size": stat.st_size,
            "created": stat.st_ctime,
            "modified": stat.st_mtime,
            "owner": stat.st_uid,
            "sha256": sha256sum(file_path),
            "type": file_path.split(".")[-1] if "." in file_path else "unknown",
        }
        if file_path.lower().endswith((".jpg", ".jpeg")):
            metadata.update(get_exif_data(file_path))
        return metadata
    except Exception as e:
        print(f"Error getting metadata for {file_path}: {e}")
        return {}

def sha256sum(filename):
    """Calculates the SHA256 hash of a file."""
    h = hashlib.sha256()
    try:
        with open(filename, 'rb') as f:
            while chunk := f.read(8192):
                h.update(chunk)
        return h.hexdigest()
    except Exception as e:
        print(f"Error calculating SHA256 for {filename}: {e}")
        return "N/A"

def get_exif_data(image_path):
    """Extracts EXIF data from JPEG images."""
    data = {}
    try:
        image = Image.open(image_path)
        # Using getexif() for newer Pillow versions is preferred, but _getexif() might be used in older contexts
        exifdata = image.getexif() # Using getexif() instead of _getexif()
        if exifdata:
            for tag_id, value in exifdata.items():
                tag = TAGS.get(tag_id, tag_id)
                data[tag] = value
    except Exception as e:
        print(f"Error getting EXIF data for {image_path}: {e}")
    return {"EXIF": data}


def scan_directory(folder_path, num_workers=4):
    """
    Scans a directory using parallel workers.
    Returns list of tuples: (file_path, is_infected, match_info)
    """
    signatures = load_signatures()
    all_files = get_files_in_folder(folder_path)
    
    if not all_files:
        print(f"[WARNING] No files found in {folder_path}")
        return []
    
    results = []
    
    # Use ThreadPoolExecutor for parallel scanning
    with ThreadPoolExecutor(max_workers=num_workers) as executor:
        # Create a list of futures
        futures = {
            executor.submit(scan_file, file_path, signatures): file_path 
            for file_path in all_files
        }
        
        # Collect results as they complete
        for future in futures:
            file_path = futures[future]
            try:
                is_infected, match_type, matched_sig = future.result()
                if is_infected:
                    info = f"{match_type}: {matched_sig}"
                    results.append((file_path, True, info))
                else:
                    results.append((file_path, False, None))
            except Exception as e:
                results.append((file_path, False, str(e)))
    
    return results