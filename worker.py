import socket
import pickle
from scanner import scan_file, load_signatures, get_metadata

HOST = 'localhost'
PORT = 9999

def main():
    """Worker process that connects to master distributor and processes tasks."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    
    try:
        s.connect((HOST, PORT))
        print("[WORKER] Connected to master distributor.")

        signatures = load_signatures()
        
        while True:
            data = s.recv(4096)
            if not data:
                print("[WORKER] No data received. Closing connection.")
                break

            try:
                task = pickle.loads(data)
                file_path = task['file_path']
                mode = task['mode']

                if mode == 'scan':
                    # Enhanced scan with pattern matching support
                    is_infected, match_type, matched_sig = scan_file(file_path, signatures)
                    result = {
                        "worker_id": task['worker_id'], 
                        "file": file_path, 
                        "status": is_infected,
                        "match_type": match_type,
                        "matched_signature": matched_sig
                    }
                    print(f"[WORKER] Scanned {file_path} => {'Infected' if is_infected else 'Clean'}")
                else:
                    # Forensics/metadata mode
                    metadata = get_metadata(file_path)
                    result = {"worker_id": task['worker_id'], "file": file_path, "metadata": metadata}
                    print(f"[WORKER] Extracted metadata for {file_path}")

                s.sendall(pickle.dumps(result))
                print(f"[WORKER] Sent result for {file_path}")
                
            except Exception as e:
                print(f"[ERROR] Failed to process task: {e}")
                # Send error result
                error_result = {
                    "worker_id": "unknown",
                    "file": "unknown",
                    "status": False,
                    "error": str(e)
                }
                s.sendall(pickle.dumps(error_result))
    
    except ConnectionRefusedError:
        print("[ERROR] Could not connect to master distributor. Is it running?")
    except Exception as e:
        print(f"[ERROR] Worker encountered an error: {e}")
    finally:
        s.close()
        print("[WORKER] Disconnected from master.")

if __name__ == "__main__":
    main()
