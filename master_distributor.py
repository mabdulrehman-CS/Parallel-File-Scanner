import socket
import threading
import pickle
import os
from pathlib import Path
from collections import defaultdict
import time

# Assuming 'scanner.py' exists and has these functions
from scanner import load_signatures, scan_file, get_files_in_folder, get_metadata

# Import the new functions from login_system.py
from login_system import register_user, authenticate_user

HOST = 'localhost'
PORT = 9999

class LoadBalancer:
    """Manages load distribution across workers."""
    
    def __init__(self, num_workers):
        self.num_workers = num_workers
        self.worker_loads = defaultdict(int)
        self.assigned_tasks = defaultdict(list)
        self.lock = threading.Lock()
    
    def assign_task(self, worker_id, file_path):
        """Assigns a task to a worker and tracks load."""
        with self.lock:
            self.worker_loads[worker_id] += 1
            self.assigned_tasks[worker_id].append(file_path)
    
    def get_lightest_worker(self):
        """Returns the worker with the least load."""
        with self.lock:
            if not self.worker_loads:
                return 0
            return min(self.worker_loads, key=self.worker_loads.get)
    
    def get_load_status(self):
        """Returns current load status of all workers."""
        with self.lock:
            return dict(self.worker_loads)

def distribute_files_evenly(files, num_workers):
    """
    Distributes files evenly among workers.
    Returns a dict: {worker_id: [list of files]}
    """
    distribution = defaultdict(list)
    for i, file_path in enumerate(files):
        worker_id = i % num_workers
        distribution[worker_id].append(file_path)
    return distribution

def handle_worker(conn, worker_id, files, mode, load_balancer):
    """Handles sending tasks to a worker and receiving results."""
    try:
        for file_path in files:
            task = {"worker_id": worker_id, "file_path": file_path, "mode": mode}
            conn.sendall(pickle.dumps(task))
            load_balancer.assign_task(worker_id, file_path)

            data = b''
            while True:
                packet = conn.recv(4096)
                if not packet:
                    print(f"[{worker_id}] Connection closed unexpectedly.")
                    return
                data += packet
                try:
                    result = pickle.loads(data)
                    break
                except EOFError:
                    # Data incomplete, keep receiving
                    continue

            if mode == 'scan':
                status = "Infected" if result['status'] else "Clean"
                print(f"[PROGRESS] {worker_id} scanned {result['file']} => {status}")
            else:
                print(f"[PROGRESS] {worker_id} metadata for {result['file']}:\n{result['metadata']}")
    except Exception as e:
        print(f"[ERROR] Worker {worker_id} encountered error: {e}")
    finally:
        conn.close()

def main():
    """Main function to run the CLI application with improved load balancing."""
    print("Welcome! Choose:")
    print("1. Register\n2. Login")
    user_email = None

    while not user_email:
        choice = input("Enter choice (1/2): ")
        if choice == '1':
            email = input("Enter new email (must be @gmail.com): ")
            password = input("Enter password: ")
            if register_user(email, password):
                user_email = email
                print("Registration successful!")
            else:
                print("Email already exists. Try logging in.")
        elif choice == '2':
            user_email = authenticate_user()
        else:
            print("Invalid choice. Please enter 1 or 2.")

    print(f"Logged in as: {user_email}")

    while True:
        print("\nChoose an action:")
        print("1. Virus Scan")
        print("2. Forensics Analyzer")
        print("3. Exit")
        action = input("Enter choice: ")

        if action == '3':
            print("Exiting...")
            break

        path_input = input("Enter file or folder path: ").strip('"')
        normalized_path_input = path_input.replace("\\", "/")
        target_path = Path(normalized_path_input)

        if not target_path.exists():
            print(f"[ERROR] Path does not exist: {target_path}")
            continue

        files_to_process = []
        if target_path.is_file():
            files_to_process.append(str(target_path))
            print(f"[INFO] Processing single file: {target_path}")
        elif target_path.is_dir():
            files_to_process = get_files_in_folder(str(target_path))
            if not files_to_process:
                print(f"[INFO] No files found in directory '{target_path}' or its subfolders.")
                continue
            print(f"[INFO] Found {len(files_to_process)} files in directory: {target_path}")
        else:
            print(f"[ERROR] The provided path is neither a file nor a directory: {target_path}")
            continue

        if not files_to_process:
            print("[INFO] No files to process. Please enter a valid path with accessible files.")
            continue

        max_workers = 4
        num_workers = min(max_workers, len(files_to_process))
        
        if len(files_to_process) > 0 and num_workers == 0:
            num_workers = 1 
        
        if num_workers == 0:
            print("[INFO] No tasks to distribute as no files were found.")
            continue

        mode = 'scan' if action == '1' else 'forensics'
        
        # Use improved load balancing
        load_balancer = LoadBalancer(num_workers)
        file_distribution = distribute_files_evenly(files_to_process, num_workers)

        distributor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            distributor.bind((HOST, PORT))
            distributor.listen()
            print(f"[WAITING] for {num_workers} worker(s) to connect...")

            workers_connections = []
            worker_threads = []

            while len(workers_connections) < num_workers:
                try:
                    conn, addr = distributor.accept()
                    print(f"[CONNECTED] Worker from {addr}")
                    workers_connections.append(conn)
                except socket.timeout:
                    print("[WAITING] Still waiting for workers...")
                    continue
                except Exception as e:
                    print(f"[ERROR] Error accepting worker connection: {e}")
                    break

            # Distribute tasks using load-balanced distribution
            for i, conn in enumerate(workers_connections):
                worker_id = f"Worker-{i+1}"
                assigned_files = file_distribution.get(i, [])
                
                if not assigned_files:
                    print(f"[INFO] Worker-{i+1} has no files to process. Closing connection.")
                    conn.close()
                    continue 

                t = threading.Thread(
                    target=handle_worker,
                    args=(conn, worker_id, assigned_files, mode, load_balancer)
                )
                worker_threads.append(t)
                t.start()
            
            # Wait for all worker threads to complete
            for t in worker_threads:
                t.join()
            
            # Display final load status
            print("\n[LOAD BALANCER] Final Status:")
            load_status = load_balancer.get_load_status()
            for worker_id, load in load_status.items():
                print(f"  {worker_id}: {load} tasks processed")
        
        except OSError as e:
            if "Address already in use" in str(e):
                print(f"[ERROR] Port {PORT} is already in use. Please close any other running instances or choose a different port.")
            else:
                print(f"[ERROR] Socket error: {e}")
        except Exception as e:
            print(f"[ERROR] An unexpected error occurred in distributor setup: {e}")
        finally:
            distributor.close()
            print("[INFO] Distributor socket closed.")

if __name__ == "__main__":
    main()
