import os
import re
import tkinter as tk
from tkinter import filedialog, messagebox
from PIL import Image, ImageTk
from concurrent.futures import ThreadPoolExecutor
import datetime
import mimetypes
import hashlib
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from login_system import authenticate_user, register_user, is_valid_email

try:
    import pefile
except ImportError:
    pefile = None

def get_gui_asset_path(filename):
    gui_dir = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(gui_dir, filename)

def get_files(path):
    """Recursively gets all file paths from a given directory or just the file path if it's a file."""
    if os.path.isfile(path):
        return [path]
    elif os.path.isdir(path):
        found_files = []
        for root, _, files in os.walk(path):
            for f in files:
                found_files.append(os.path.join(root, f))
        return found_files
    return []

def calculate_file_hash(filepath, hash_algo='sha256'):
    """Calculates the SHA256 (or other) hash of a file."""
    hasher = hashlib.new(hash_algo)
    try:
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b''): # Read in chunks
                hasher.update(chunk)
        return hasher.hexdigest()
    except Exception as e:
        return f"ERROR_HASH_CALCULATION: {e}"

def calculate_entropy(data):
    """Calculates the Shannon entropy of a byte string."""
    if not data:
        return 0.0
    entropy = 0
    # Use a bytearray to count occurrences of each byte value (0-255)
    byte_counts = [0] * 256
    for byte in data:
        byte_counts[byte] += 1

    total_bytes = len(data)
    for count in byte_counts:
        if count > 0:
            p_x = float(count) / total_bytes
    return entropy

def scan_file_advanced(filepath, signature_file="virus_signatures.txt"):
    """
    Performs an advanced scan of a file using string matching, hashing,
    and (for PE files) API import and entropy analysis.
    Returns a string summarizing the findings.
    """
    results_list = []
    file_display_name = os.path.basename(filepath)
    file_abs_path = os.path.abspath(filepath)
    is_malicious = False

    results_list.append(f"--- Scanning: {file_display_name} ---")
    results_list.append(f"Full Path: {file_abs_path}")

    
    try:
        # Load signatures from the file
        current_dir = os.path.dirname(os.path.abspath(__file__))
        full_signature_path = os.path.join(current_dir, signature_file)

        signatures = []
        try:
            with open(full_signature_path, 'r', encoding='utf-8', errors='ignore') as f:
                signatures = [line.strip() for line in f if line.strip() and not line.startswith('#')]
        except FileNotFoundError:
            results_list.append(f"WARNING: Signature file '{signature_file}' not found at {full_signature_path}. Skipping string/pattern matching.")

        # Read file content 
        file_content_str = ""
        try:
            with open(filepath, 'r', errors='ignore') as target_file:
                file_content_str = target_file.read()
        except Exception as e:
            results_list.append(f"ERROR: Could not read file content for string matching: {e}")

        for signature in signatures:
            try:
                # Decide if it's a simple keyword or a regex pattern
                if not any(char in signature for char in ['\\', '*', '+', '?', '{', '}', '(', ')', '[', ']', '|', '^', '$', '.']):
                    # Simple keyword matching
                    if signature.lower() in file_content_str.lower():
                        results_list.append(f"   [Threat] Keyword Match: '{signature}'")
                        is_malicious = True
                else:
                    # Regular expression matching
                    if re.search(signature, file_content_str, re.IGNORECASE):
                        results_list.append(f"   [Threat] Pattern Match: '{signature}'")
                        is_malicious = True
            except re.error as e:
                results_list.append(f"   [Warning] Invalid regex signature in config: '{signature}' ({e})")

    except Exception as e:
        results_list.append(f"   [Error] During content scanning: {e}")


    # --- 2. Hashing ---
    file_hash = calculate_file_hash(filepath)
    results_list.append(f"   SHA-256: {file_hash}")

    # Example: Known bad hashes (replace with a real database if available)
    known_bad_hashes = {
        "a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8": "ExampleMalwareA",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": "ExampleMalwareB"
    }
    if file_hash in known_bad_hashes:
        results_list.append(f"   [Threat] Known Malicious Hash ({known_bad_hashes[file_hash]})")
        is_malicious = True


    # --- 3. PE File Analysis (for Windows Executables/DLLs) ---
    if pefile and filepath.lower().endswith(('.exe', '.dll', '.sys')):
        try:
            pe = pefile.PE(filepath)
            results_list.append("   -- PE File Analysis --")

            # Check for suspicious API imports
            suspicious_apis = {
                "CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx", # Process Injection
                "LoadLibrary", "GetProcAddress", # Dynamic loading
                "RegSetValueEx", "RegCreateKeyEx", # Registry modification
                "CryptEncrypt", "CryptDecrypt", # Encryption/Decryption
                "DeleteFileA", "RemoveDirectoryA", # File system manipulation
                "URLDownloadToFile", "InternetOpenA", # Network activity
                "NtCreateThreadEx", "RtlCreateUserThread" # Thread manipulation
            }
            found_api = []
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        api_name = imp.name.decode('utf-8', errors='ignore')
                        if api_name in suspicious_apis:
                            found_api.append(api_name)
            if found_api:
                results_list.append(f"     [Threat] Suspicious API Imports: {', '.join(found_api)}")
                is_malicious = True
            else:
                results_list.append("     No obvious suspicious API imports found.")

            # Check section entropy
            for section in pe.sections:
                try:
                    section_data = section.get_data()
                    entropy_val = calculate_entropy(section_data)
                    section_name = section.Name.decode('utf-8', errors='ignore').strip('\x00') # Clean name
                    results_list.append(f"     Section '{section_name}' Entropy: {entropy_val:.2f}")
                    if entropy_val > 7.0 and len(section_data) > 1024: # High entropy (packed/encrypted) for sizable sections
                        results_list.append(f"       [Threat] High entropy suggests packed/encrypted code.")
                        is_malicious = True
                except Exception as e:
                    results_list.append(f"     Error processing section {section.Name.decode('utf-8', errors='ignore')}: {e}")

            pe.close()
        except pefile.PEFormatError:
            results_list.append("   Not a valid PE (Portable Executable) file. Skipping PE analysis.")
        except Exception as e:
            results_list.append(f"   [Error] During PE analysis: {e}")
    else:
        results_list.append("   Not a PE file (or pefile not installed). Skipping PE analysis.")


    # --- Final Verdict ---
    if is_malicious:
        results_list.append("\n!!! SCAN RESULT: POTENTIAL THREAT DETECTED !!!")
    else:
        results_list.append("\nSCAN RESULT: No obvious threats detected.")

    results_list.append("-" * 60) # Separator for next file
    return "\n".join(results_list)

# === Base GUI Class for common full-screen and background logic ===
class BaseGUIWindow:
    def __init__(self, root, bg_image_path):
        self.root = root
        self.root.title("Application")
        self.root.geometry("1000x700")
        self.root.protocol("WM_DELETE_WINDOW", self.on_closing)
        
        self.canvas = tk.Canvas(self.root, highlightthickness=0, bg="lightgray")
        self.canvas.pack(fill="both", expand=True)
        self.bg_loaded = False
        self.canvas.bind("<Configure>", self.on_canvas_resize)
        
        self.bg_image_path = bg_image_path
        self.bg_photo = None
        self.load_background_image()

    def load_background_image(self):
        try:
            canvas_width = self.canvas.winfo_width()
            canvas_height = self.canvas.winfo_height()
            
            if canvas_width < 1 or canvas_height < 1:
                canvas_width = 1000
                canvas_height = 700
            
            original_image = Image.open(self.bg_image_path)
            self.bg_image_raw = original_image.resize((canvas_width, canvas_height), Image.LANCZOS)
            self.bg_photo = ImageTk.PhotoImage(self.bg_image_raw)
            
            self.canvas.delete("bg_image")
            self.canvas.create_image(0, 0, anchor="nw", image=self.bg_photo, tags="bg_image")
            self.canvas.tag_lower("bg_image")
            self.bg_loaded = True
            
        except FileNotFoundError:
            messagebox.showerror("Error", f"Background image not found: {self.bg_image_path}")
        except Exception as e:
            messagebox.showerror("Error", f"Could not load background image: {e}")

    def on_canvas_resize(self, event):
        if self.bg_loaded and event.width > 100 and event.height > 100:
            self.root.after(100, self.load_background_image)

    def get_centered_position(self, item_width, item_height):
        canvas_width = self.canvas.winfo_width()
        canvas_height = self.canvas.winfo_height()
        if canvas_width < 1 or canvas_height < 1:
            canvas_width = 1000
            canvas_height = 700
        x = canvas_width / 2
        y = canvas_height / 2
        return x, y

    def on_closing(self):
        self.root.destroy()

# === GUI Windows ===
class WelcomeScreen(BaseGUIWindow):
    def __init__(self, root):
        super().__init__(root, get_gui_asset_path("welcome image.jpg"))
        self.root.title("Welcome") # Override title after super()
        # Load arrow image
        self.arrow = ImageTk.PhotoImage(Image.open(get_gui_asset_path("arrow.png")).resize((90, 90)))

        # Create arrow button at bottom-right corner (dynamic positioning)
        self.arrow_btn = tk.Button(self.root, image=self.arrow, command=self.open_login, bg="#1a1a1a", bd=2, 
                                   activebackground="#333333", highlightthickness=2, highlightcolor="#0099ff")
        self.arrow_btn.place(relx=0.95, rely=0.85, anchor="center")
        
        # Create "Get Started" text button below arrow
        self.start_btn = tk.Button(self.root, text="GET STARTED", font=("Arial", 13, "bold"), 
                                   command=self.open_login, bg="#0099ff", fg="white", bd=0,
                                   activebackground="#0077cc", relief="raised", padx=20, pady=8)
        self.start_btn.place(relx=0.95, rely=0.95, anchor="center")

    def open_login(self, event=None):
        self.root.destroy()
        root = tk.Tk()
        LoginWindow(root)
        root.mainloop()

class LoginWindow(BaseGUIWindow):
    def __init__(self, root):
        super().__init__(root, get_gui_asset_path("scan.jpg"))
        self.root.title("Login")
        self.root.after(50, self.setup_ui)

    def setup_ui(self):
        x, y = self.get_centered_position(420, 290)
        self.frame = tk.Frame(self.canvas, bg="#ffffff", bd=0, relief="flat")
        self.canvas.create_window(x, y, window=self.frame, width=420, height=290)

        tk.Label(self.frame, text="User Login", font=("Arial", 20, "bold"), bg="#ffffff", fg="#0099ff").pack(pady=(15, 20))
        tk.Label(self.frame, text="Email Address", font=("Arial", 10, "bold"), bg="#ffffff", fg="#333333").pack(anchor="w", padx=40, pady=(5, 0))
        self.email = tk.Entry(self.frame, font=("Arial", 11), bd=1, width=32, relief="solid", bg="#f5f5f5")
        self.email.pack(pady=(0, 12), padx=40)
        tk.Label(self.frame, text="Password", font=("Arial", 10, "bold"), bg="#ffffff", fg="#333333").pack(anchor="w", padx=40, pady=(5, 0))
        self.password = tk.Entry(self.frame, show="•", font=("Arial", 11), bd=1, width=32, relief="solid", bg="#f5f5f5")
        self.password.pack(pady=(0, 15), padx=40)
        tk.Button(self.frame, text="LOGIN", font=("Arial", 11, "bold"), bd=0, bg="#0099ff", fg="white", 
                 command=self.login, padx=25, pady=9, relief="raised").pack(pady=10)

        x_btn, y_btn = self.get_centered_position(420, 70)
        y_btn = y_btn + 150
        bottom_frame = tk.Frame(self.canvas, bg="#f0f0f0")
        self.canvas.create_window(x_btn, y_btn, window=bottom_frame, width=420, height=70)
        
        btn_inner_frame = tk.Frame(bottom_frame, bg="#f0f0f0")
        btn_inner_frame.pack(expand=True, fill="both")
        
        tk.Button(btn_inner_frame, text="Create Account", font=("Arial", 10, "bold"), command=self.go_to_signup, 
                 bg="#0099ff", fg="white", padx=18, pady=9, relief="raised", bd=2).pack(side="left", padx=4, expand=True)
        tk.Button(btn_inner_frame, text="← Back", font=("Arial", 10, "bold"), command=self.go_back, 
                 bg="#4CAF50", fg="white", padx=18, pady=9, relief="raised", bd=2).pack(side="left", padx=4, expand=True)
        tk.Button(btn_inner_frame, text="✕ Close", font=("Arial", 10, "bold"), command=self.root.destroy, 
                 bg="#FF4444", fg="white", padx=18, pady=9, relief="raised", bd=2).pack(side="left", padx=4, expand=True)

    def go_back(self):
        self.root.destroy()
        root = tk.Tk()
        WelcomeScreen(root)
        root.mainloop()

    def go_to_signup(self):
        self.root.destroy()
        root = tk.Tk()
        SignupWindow(root)
        root.mainloop()

    def login(self):
        email = self.email.get().strip()
        password = self.password.get().strip()

        if not email or not password:
            messagebox.showerror("Error", "Please enter both email and password.")
            return

        if not is_valid_email(email):
            messagebox.showerror("Error", "Please enter a valid @gmail.com email.")
            return

        if authenticate_user(email, password):
            messagebox.showinfo("Success", "Login successful!")
            self.root.destroy()
            root = tk.Tk()
            MainMenuWindow(root)
            root.mainloop()
        else:
            messagebox.showerror("Error", "Invalid credentials or user not found.")

    def open_signup(self):
        self.root.destroy()
        root = tk.Tk()
        SignupWindow(root)
        root.mainloop()

class SignupWindow(BaseGUIWindow):
    def __init__(self, root):
        super().__init__(root, get_gui_asset_path("scan.jpg"))
        self.root.title("Sign Up")
        self.root.after(50, self.setup_ui)

    def setup_ui(self):
        x, y = self.get_centered_position(420, 290)
        self.frame = tk.Frame(self.canvas, bg="#ffffff", bd=0, relief="flat")
        self.canvas.create_window(x, y, window=self.frame, width=420, height=290)

        tk.Label(self.frame, text="Create Account", font=("Arial", 20, "bold"), bg="#ffffff", fg="#0099ff").pack(pady=(15, 15))
        tk.Label(self.frame, text="Full Name", font=("Arial", 10, "bold"), bg="#ffffff", fg="#333333").pack(anchor="w", padx=40, pady=(5, 0))
        self.name = tk.Entry(self.frame, font=("Arial", 11), bd=1, width=32, relief="solid", bg="#f5f5f5")
        self.name.pack(pady=(0, 8), padx=40)
        tk.Label(self.frame, text="Email Address", font=("Arial", 10, "bold"), bg="#ffffff", fg="#333333").pack(anchor="w", padx=40, pady=(5, 0))
        self.email = tk.Entry(self.frame, font=("Arial", 11), bd=1, width=32, relief="solid", bg="#f5f5f5")
        self.email.pack(pady=(0, 8), padx=40)
        tk.Label(self.frame, text="Password", font=("Arial", 10, "bold"), bg="#ffffff", fg="#333333").pack(anchor="w", padx=40, pady=(5, 0))
        self.password = tk.Entry(self.frame, show="•", font=("Arial", 11), bd=1, width=32, relief="solid", bg="#f5f5f5")
        self.password.pack(pady=(0, 12), padx=40)
        tk.Button(self.frame, text="CREATE ACCOUNT", font=("Arial", 11, "bold"), bd=0, bg="#0099ff", fg="white", 
                 command=self.signup, padx=20, pady=9, relief="raised").pack(pady=8)

        button_height = 70
        x_btn, y_btn = self.get_centered_position(420, button_height)
        y_btn = y_btn + 200
        self.bottom_frame = tk.Frame(self.canvas, bg="#f0f0f0")
        self.bottom_window = self.canvas.create_window(x_btn, y_btn, window=self.bottom_frame, width=420, height=button_height)
        
        btn_inner_frame = tk.Frame(self.bottom_frame, bg="#f0f0f0")
        btn_inner_frame.pack(expand=True, fill="both")
        
        tk.Button(btn_inner_frame, text="← Back to Login", font=("Arial", 10, "bold"), command=self.back_to_login, 
                 bg="#4CAF50", fg="white", padx=18, pady=9, relief="raised", bd=2).pack(side="left", padx=4, expand=True)
        tk.Button(btn_inner_frame, text="✕ Close", font=("Arial", 10, "bold"), command=self.root.destroy, 
                 bg="#FF4444", fg="white", padx=18, pady=9, relief="raised", bd=2).pack(side="left", padx=4, expand=True)

    def signup(self):
        email = self.email.get().strip()
        password = self.password.get().strip()

        if not self.name.get().strip() or not email or not password:
            messagebox.showerror("Error", "All fields are required.")
            return

        if not is_valid_email(email):
            messagebox.showerror("Error", "Only valid @gmail.com email addresses are allowed.")
            return

        if register_user(email, password):
            messagebox.showinfo("Success", "Account created successfully!")
            self.root.destroy()
            root = tk.Tk()
            MainMenuWindow(root)
            root.mainloop()
        else:
            messagebox.showerror("Error", "User already exists.")

    def back_to_login(self):
        self.root.destroy()
        root = tk.Tk()
        LoginWindow(root)
        root.mainloop()

class MainMenuWindow(BaseGUIWindow):
    def __init__(self, root):
        super().__init__(root, get_gui_asset_path("scan.jpg"))
        self.root.title("Main Menu")
        self.root.after(50, self.setup_ui)

    def setup_ui(self):
        x, y = self.get_centered_position(480, 350)
        frame = tk.Frame(self.canvas, bg="#ffffff", bd=0, relief="flat")
        self.canvas.create_window(x, y, window=frame, width=480, height=350)

        tk.Label(frame, text="Security Tools", font=("Arial", 22, "bold"), bg="#ffffff", fg="#0099ff").pack(pady=(20, 25))
        tk.Button(frame, text="🛡️  Virus Scanner", font=("Arial", 12, "bold"), width=28, bd=0, 
                 bg="#0099ff", fg="white", command=self.open_virus_scanner, padx=12, pady=11, relief="raised").pack(pady=8)
        tk.Button(frame, text="🔍 Forensic Analyzer", font=("Arial", 12, "bold"), width=28, bd=0, 
                 bg="#00CC88", fg="white", command=self.open_forensic_analyzer, padx=12, pady=11, relief="raised").pack(pady=8)
        tk.Button(frame, text="⏹️  Exit Application", font=("Arial", 12, "bold"), width=28, bd=0, 
                 bg="#FF6644", fg="white", command=self.root.quit, padx=12, pady=11, relief="raised").pack(pady=8)
        
        x_btn, y_btn = self.get_centered_position(480, 70)
        y_btn = y_btn + 200
        btn_frame = tk.Frame(self.canvas, bg="#f0f0f0")
        self.canvas.create_window(x_btn, y_btn, window=btn_frame, width=480, height=70)
        
        btn_inner_frame = tk.Frame(btn_frame, bg="#f0f0f0")
        btn_inner_frame.pack(expand=True, fill="both")
        
        tk.Button(btn_inner_frame, text="← Logout", font=("Arial", 10, "bold"), command=self.logout, bg="#4CAF50", fg="white", 
                 padx=18, pady=9, relief="raised", bd=2).pack(side="left", padx=4, expand=True)
        tk.Button(btn_inner_frame, text="✕ Close", font=("Arial", 10, "bold"), command=self.root.destroy, bg="#FF4444", fg="white", 
                 padx=18, pady=9, relief="raised", bd=2).pack(side="left", padx=4, expand=True)

    def logout(self):
        self.root.destroy()
        root = tk.Tk()
        LoginWindow(root)
        root.mainloop()

    def open_forensic_analyzer(self):
        self.root.destroy()
        root = tk.Tk()
        ForensicAnalyzerGUI(root)
        root.mainloop()

    def open_virus_scanner(self):
        self.root.destroy()
        root = tk.Tk()
        VirusScannerGUI(root)
        root.mainloop()

class VirusScannerGUI(BaseGUIWindow):
    def __init__(self, root):
        super().__init__(root, get_gui_asset_path("scan.jpg"))
        self.root.title("Virus Scanner")
        self.root.after(50, self.setup_ui)

    def setup_ui(self):
        canvas_width = self.canvas.winfo_width() if self.canvas.winfo_width() > 100 else 1000
        canvas_height = self.canvas.winfo_height() if self.canvas.winfo_height() > 100 else 700
        margin = 30
        main_width = canvas_width - (margin * 2)
        main_height = canvas_height - (margin * 2)
        x = margin
        y = margin

        self.path = tk.StringVar()
        self.scan_type = tk.StringVar(value="file")

        main_frame = tk.Frame(self.canvas, bd=1, bg="white", relief="flat")
        main_frame.place(x=x, y=y, width=main_width, height=main_height)

        # Title
        tk.Label(main_frame, text="🛡️  Virus Scanner", font=("Arial", 18, "bold"), bg="white", fg="#0099ff").pack(pady=(10, 15))

        # Scan Type Selection
        top_frame = tk.Frame(main_frame, bd=0, bg="white")
        top_frame.pack(pady=5, padx=15, fill="x")

        tk.Label(top_frame, text="Select Scan Type:", font=("Arial", 10, "bold"), bg="white", fg="#333333").pack(side=tk.LEFT, padx=5)
        tk.Radiobutton(top_frame, text="Single File", font=("Arial", 9), variable=self.scan_type, value="file", 
                      bg="white", fg="#333333", selectcolor="#0099ff").pack(side=tk.LEFT, padx=10)
        tk.Radiobutton(top_frame, text="Folder", font=("Arial", 9), variable=self.scan_type, value="folder",
                      bg="white", fg="#333333", selectcolor="#0099ff").pack(side=tk.LEFT, padx=10)

        # File path selection
        path_frame = tk.Frame(main_frame, bd=0, bg="white")
        path_frame.pack(pady=8, padx=15, fill="x")

        tk.Label(path_frame, text="File/Folder Path:", font=("Arial", 10, "bold"), bg="white", fg="#333333").pack(anchor="w", pady=(0, 3))
        
        input_frame = tk.Frame(path_frame, bd=0, bg="white")
        input_frame.pack(fill="x")
        tk.Entry(input_frame, textvariable=self.path, font=("Arial", 10), bd=1, bg="#f5f5f5", relief="solid").pack(side=tk.LEFT, fill="x", expand=True, padx=(0, 5))
        tk.Button(input_frame, text="Browse", font=("Arial", 9, "bold"), bd=0, bg="#0099ff", fg="white", command=self.browse, 
                 padx=12, pady=6, relief="raised").pack(side=tk.LEFT)

        # Scan Button
        tk.Button(main_frame, text="▶ START SCAN", font=("Arial", 11, "bold"), bd=0, bg="#0099ff", fg="white", 
                 command=self.scan, padx=25, pady=9, relief="raised").pack(pady=10)

        # Results display with increased height for better visibility
        tk.Label(main_frame, text="Scan Results:", font=("Arial", 10, "bold"), bg="white", fg="#333333").pack(anchor="w", padx=15, pady=(5, 2))
        self.results = tk.Text(main_frame, bd=1, bg="#f9f9f9", font=("Courier", 9), relief="solid", height=15, width=100)
        self.results.pack(pady=(0, 15), padx=15, fill="both", expand=True)

        # Bottom Buttons - Consistent sizing
        bottom_frame = tk.Frame(main_frame, bd=0, bg="white")
        bottom_frame.pack(pady=(0, 15), padx=15, fill="x", side=tk.BOTTOM)

        tk.Button(bottom_frame, text="📄 Export PDF", font=("Arial", 10, "bold"), bd=0, bg="#00CC88", fg="white", 
                 command=self.export_pdf, padx=16, pady=9, relief="raised").pack(side=tk.LEFT, padx=6)
        tk.Button(bottom_frame, text="← Back", font=("Arial", 10, "bold"), bd=0, command=self.go_back, bg="#4CAF50", 
                 fg="white", padx=16, pady=9, relief="raised").pack(side=tk.LEFT, padx=6)
        tk.Button(bottom_frame, text="✕ Close", font=("Arial", 10, "bold"), bd=0, command=self.root.destroy, 
                 bg="#FF4444", fg="white", padx=16, pady=9, relief="raised").pack(side=tk.LEFT, padx=6)

    def browse(self):
        if self.scan_type.get() == "file":
            path = filedialog.askopenfilename()
        else:
            path = filedialog.askdirectory()
        if path:
            self.path.set(path)

    def scan(self):
        selected_path = self.path.get()
        if not selected_path:
            messagebox.showwarning("Warning", "Please select a file or folder to scan.")
            return

        self.results.delete("1.0", tk.END) # Clear previous results
        self.results.insert(tk.END, f"Initiating scan for: {selected_path}\n")
        self.results.insert(tk.END, "This might take a moment...\n")
        self.results.insert(tk.END, "="*60 + "\n\n")

        files_to_scan = get_files(selected_path)
        if not files_to_scan:
            self.results.insert(tk.END, "No files found to scan in the selected path.\n")
            self.results.see(tk.END)
            return

        # Using ThreadPoolExecutor for parallel scanning
        # You can adjust max_workers based on your CPU cores
        with ThreadPoolExecutor(max_workers=os.cpu_count() or 1) as executor:
            # Map scan_file_advanced to each file and collect results
            # The results are retrieved in the order the tasks were submitted
            for scan_report_string in executor.map(scan_file_advanced, files_to_scan):
                self.results.insert(tk.END, scan_report_string + "\n") # Append the string report
                self.results.see(tk.END) # Auto-scroll to end

        self.results.insert(tk.END, "\nScan Complete!\n")
        self.results.see(tk.END)

    def export_pdf(self):
        report = self.results.get('1.0', tk.END).strip()
        if not report:
            messagebox.showwarning("Warning", "No analysis results to export.")
            return

        save_path = filedialog.asksaveasfilename(defaultextension=".pdf",
                                                 filetypes=[("PDF files", "*.pdf")],
                                                 title="Save Report As")
        if not save_path:
            return

        try:
            c = canvas.Canvas(save_path, pagesize=letter)
            width, height = letter
            margin = 40
            y_position = height - margin
            font_size = 9
            line_height = font_size + 2

            c.setFont("Courier", font_size)

            lines = report.split('\n')
            for line in lines:
                text_object = c.beginText(margin, y_position)
                text_object.setFont("Courier", font_size)
                max_text_width = width - (2 * margin)
                wrapped_lines = []
                current_line = ""
                for word in line.split(' '):
                    if c.stringWidth(current_line + word + ' ', "Courier", font_size) < max_text_width:
                        current_line += word + ' '
                    else:
                        wrapped_lines.append(current_line.strip())
                        current_line = word + ' '
                if current_line.strip():
                    wrapped_lines.append(current_line.strip())

                for sub_line in wrapped_lines:
                    if y_position < margin:
                        c.showPage()
                        c.setFont("Courier", font_size)
                        y_position = height - margin
                    text_object.setTextOrigin(margin, y_position)
                    text_object.textLine(sub_line)
                    y_position -= line_height
                c.drawText(text_object)

            c.save()
            messagebox.showinfo("Success", f"Report exported successfully:\n{save_path}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save PDF:\n{str(e)}\n\n"
                                          f"Ensure 'reportlab' is installed (`pip install reportlab`).")

    def go_back(self):
        self.root.destroy()
        root = tk.Tk()
        MainMenuWindow(root)


class ForensicAnalyzerGUI(BaseGUIWindow):
    def __init__(self, root):
        super().__init__(root, get_gui_asset_path("scan.jpg"))
        self.root.title("Forensic Analyzer")
        self.root.after(50, self.setup_ui)

    def setup_ui(self):
        canvas_width = self.canvas.winfo_width() if self.canvas.winfo_width() > 100 else 1000
        canvas_height = self.canvas.winfo_height() if self.canvas.winfo_height() > 100 else 700
        margin = 30
        main_width = canvas_width - (margin * 2)
        main_height = canvas_height - (margin * 2)
        x = margin
        y = margin

        self.path = tk.StringVar()
        self.analysis_type = tk.StringVar(value="file")

        main_frame = tk.Frame(self.canvas, bd=1, bg="white", relief="flat")
        main_frame.place(x=x, y=y, width=main_width, height=main_height)

        tk.Label(main_frame, text="🔍 Forensic Analyzer", font=("Arial", 18, "bold"), bg="white", fg="#00CC88").pack(pady=(10, 15))

        top_frame = tk.Frame(main_frame, bd=0, bg="white")
        top_frame.pack(pady=5, padx=15, fill="x")

        tk.Label(top_frame, text="Select Analysis Type:", font=("Arial", 10, "bold"), bg="white", fg="#333333").pack(side=tk.LEFT, padx=5)
        tk.Radiobutton(top_frame, text="Single File", font=("Arial", 9), variable=self.analysis_type, value="file", 
                      bg="white", fg="#333333", selectcolor="#00CC88").pack(side=tk.LEFT, padx=10)
        tk.Radiobutton(top_frame, text="Folder", font=("Arial", 9), variable=self.analysis_type, value="folder",
                      bg="white", fg="#333333", selectcolor="#00CC88").pack(side=tk.LEFT, padx=10)

        # File path selection
        path_frame = tk.Frame(main_frame, bd=0, bg="white")
        path_frame.pack(pady=8, padx=15, fill="x")

        tk.Label(path_frame, text="File/Folder Path:", font=("Arial", 10, "bold"), bg="white", fg="#333333").pack(anchor="w", pady=(0, 3))
        
        input_frame = tk.Frame(path_frame, bd=0, bg="white")
        input_frame.pack(fill="x")
        tk.Entry(input_frame, textvariable=self.path, font=("Arial", 10), bd=1, bg="#f5f5f5", relief="solid").pack(side=tk.LEFT, fill="x", expand=True, padx=(0, 5))
        tk.Button(input_frame, text="Browse", font=("Arial", 9, "bold"), bd=0, bg="#00CC88", fg="white", command=self.browse, 
                 padx=12, pady=6, relief="raised").pack(side=tk.LEFT)

        # Analyze Button
        tk.Button(main_frame, text="▶ START ANALYSIS", font=("Arial", 11, "bold"), bd=0, bg="#00CC88", fg="white", 
                 command=self.analyze, padx=25, pady=9, relief="raised").pack(pady=10)

        # Results display with increased height for better visibility
        tk.Label(main_frame, text="Analysis Results:", font=("Arial", 10, "bold"), bg="white", fg="#333333").pack(anchor="w", padx=15, pady=(5, 2))
        self.results = tk.Text(main_frame, bd=1, bg="#f9f9f9", font=("Courier", 9), relief="solid", height=15, width=100)
        self.results.pack(pady=(0, 15), padx=15, fill="both", expand=True)

        # Bottom Buttons - Consistent sizing
        bottom_frame = tk.Frame(main_frame, bd=0, bg="white")
        bottom_frame.pack(pady=(0, 15), padx=15, fill="x", side=tk.BOTTOM)

        tk.Button(bottom_frame, text="📄 Export PDF", font=("Arial", 10, "bold"), bd=0, bg="#0099ff", fg="white", 
                 command=self.export_pdf, padx=16, pady=9, relief="raised").pack(side=tk.LEFT, padx=6)
        tk.Button(bottom_frame, text="← Back", font=("Arial", 10, "bold"), bd=0, command=self.go_back, bg="#4CAF50", 
                 fg="white", padx=16, pady=9, relief="raised").pack(side=tk.LEFT, padx=6)
        tk.Button(bottom_frame, text="✕ Close", font=("Arial", 10, "bold"), bd=0, command=self.root.destroy, 
                 bg="#FF4444", fg="white", padx=16, pady=9, relief="raised").pack(side=tk.LEFT, padx=6)

    def browse(self):
        if self.analysis_type.get() == "file":
            path = filedialog.askopenfilename()
        else:
            path = filedialog.askdirectory()
        if path:
            self.path.set(path)

    def analyze(self):
        self.results.delete("1.0", tk.END)
        files = get_files(self.path.get())
        if not files:
            self.results.insert(tk.END, "No files found to analyze in the selected path.\n")
            return

        for file in files:
            try:
                # --- Basic File Metadata ---
                file_stat = os.stat(file)
                size = file_stat.st_size
                file_type, _ = mimetypes.guess_type(file)
                if file_type is None:
                    file_type = "Unknown"

                # Human-readable timestamps
                created_timestamp = file_stat.st_ctime
                modified_timestamp = file_stat.st_mtime
                accessed_timestamp = file_stat.st_atime

                created_date = datetime.datetime.fromtimestamp(created_timestamp).strftime('%Y-%m-%d %H:%M:%S')
                modified_date = datetime.datetime.fromtimestamp(modified_timestamp).strftime('%Y-%m-%d %H:%M:%S')
                accessed_date = datetime.datetime.fromtimestamp(accessed_timestamp).strftime('%Y-%m-%d %H:%M:%S')

                sha256 = calculate_file_hash(file)

                # Permissions (octal representation)
                # In Windows, this might show different values compared to Unix
                permissions = oct(file_stat.st_mode & 0o777) # Last 3 digits for user, group, others

                # Owner (platform dependent, typically requires `pwd` for Unix or `win32security` for Windows)
                # For simplicity, we'll just indicate if it's available.
                file_owner = "N/A"
                if sys.platform.startswith('linux') or sys.platform == 'darwin': # Unix-like systems
                    try:
                        import pwd
                        file_owner = pwd.getpwuid(file_stat.st_uid).pw_name
                    except (ImportError, KeyError):
                        file_owner = "N/A (user ID: " + str(file_stat.st_uid) + ")"
                elif sys.platform == 'win32':
                    # Getting owner name on Windows requires win32security, which is not standard.
                    # For this example, we'll keep it as "N/A" unless win32security is added.
                    pass


                # --- PE File Analysis (for Windows Executables/DLLs) ---
                pe_info = ""
                if pefile and file.lower().endswith(('.exe', '.dll', '.sys')):
                    pe_info += "\n   --- PE File Specific Analysis ---\n"
                    try:
                        pe = pefile.PE(file)
                        pe_info += f"   Entry Point: 0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:X}\n"
                        pe_info += f"   Image Base: 0x{pe.OPTIONAL_HEADER.ImageBase:X}\n"
                        pe_info += f"   Subsystem: {pefile.SUBSYSTEM_TYPE[pe.OPTIONAL_HEADER.Subsystem]}\n"
                        pe_info += f"   Number of Sections: {pe.FILE_HEADER.NumberOfSections}\n"

                        # List imported DLLs and a few APIs from each
                        pe_info += "   Imported DLLs & APIs:\n"
                        for entry in pe.DIRECTORY_ENTRY_IMPORT:
                            pe_info += f"     - {entry.dll.decode('utf-8', errors='ignore')}:\n"
                            api_count = 0
                            for imp in entry.imports:
                                if imp.name:
                                    pe_info += f"       * {imp.name.decode('utf-8', errors='ignore')}\n"
                                    api_count += 1
                                    if api_count >= 5: # Limit to 5 APIs per DLL for brevity in report
                                        pe_info += "       ... (more APIs)\n"
                                        break
                        if not pe.DIRECTORY_ENTRY_IMPORT:
                             pe_info += "     (No import directory found)\n"

                        # Section Information (Name, Virtual Address, Size, Raw Size, Entropy)
                        pe_info += "   Sections Information:\n"
                        for section in pe.sections:
                            section_name = section.Name.decode('utf-8', errors='ignore').strip('\x00')
                            section_data = section.get_data()
                            entropy_val = calculate_entropy(section_data)
                            pe_info += f"     Name: {section_name}\n"
                            pe_info += f"       Virtual Address: 0x{section.VirtualAddress:X}\n"
                            pe_info += f"       Virtual Size: {section.Misc_VirtualSize} bytes\n"
                            pe_info += f"       Raw Size: {section.SizeOfRawData} bytes\n"
                            pe_info += f"       Entropy: {entropy_val:.2f}\n"
                            if entropy_val > 7.0 and len(section_data) > 1024:
                                pe_info += "       (High entropy suggests packed/encrypted code)\n"

                        # Exported Functions (if any)
                        if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT') and pe.DIRECTORY_ENTRY_EXPORT:
                            pe_info += "   Exported Functions:\n"
                            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                                if exp.name:
                                    pe_info += f"     - {exp.name.decode('utf-8', errors='ignore')}\n"
                        else:
                            pe_info += "   (No exported functions found)\n"


                        pe.close()
                    except pefile.PEFormatError:
                        pe_info += "   File is not a valid PE file format for detailed analysis.\n"
                    except Exception as e:
                        pe_info += f"   Error during PE analysis: {e}\n"
                else:
                    pe_info += "   (Not a PE file or 'pefile' not installed. Skipping PE analysis.)\n"


                result = (f"--- Analysis of: {os.path.basename(file)} ---\n"
                          f"Full Path: {file}\n"
                          f"File Type: {file_type}\n"
                          f"Size: {size} bytes\n"
                          f"SHA-256 Hash: {sha256}\n"
                          f"Creation Time: {created_date}\n"
                          f"Last Modified: {modified_date}\n"
                          f"Last Accessed: {accessed_date}\n"
                          f"Permissions (octal): {permissions}\n"
                          f"Owner: {file_owner}\n"
                          f"{pe_info}" # Insert the PE information
                          f"{'-'*60}\n\n")
                self.results.insert(tk.END, result)
                self.results.see(tk.END) # Auto-scroll
            except Exception as e:
                self.results.insert(tk.END, f"Error analyzing {os.path.basename(file)}: {e}\n{'-'*60}\n\n")
                self.results.see(tk.END)

        self.results.insert(tk.END, "Analysis Complete!\n")
        self.results.see(tk.END)


    def export_pdf(self):
        report = self.results.get('1.0', tk.END).strip()
        if not report:
            messagebox.showwarning("Warning", "No analysis results to export.")
            return

        save_path = filedialog.asksaveasfilename(defaultextension=".pdf",
                                                 filetypes=[("PDF files", "*.pdf")],
                                                 title="Save Report As")
        if not save_path:
            return

        try:
            c = canvas.Canvas(save_path, pagesize=letter)
            width, height = letter
            margin = 40
            y_position = height - margin
            font_size = 9
            line_height = font_size + 2

            c.setFont("Courier", font_size)

            lines = report.split('\n')
            for line in lines:
                text_object = c.beginText(margin, y_position)
                text_object.setFont("Courier", font_size)
                max_text_width = width - (2 * margin)
                wrapped_lines = []
                current_line = ""
                for word in line.split(' '):
                    if c.stringWidth(current_line + word + ' ', "Courier", font_size) < max_text_width:
                        current_line += word + ' '
                    else:
                        wrapped_lines.append(current_line.strip())
                        current_line = word + ' '
                if current_line.strip():
                    wrapped_lines.append(current_line.strip())

                for sub_line in wrapped_lines:
                    if y_position < margin:
                        c.showPage()
                        c.setFont("Courier", font_size)
                        y_position = height - margin
                    text_object.setTextOrigin(margin, y_position)
                    text_object.textLine(sub_line)
                    y_position -= line_height
                c.drawText(text_object)

            c.save()
            messagebox.showinfo("Success", f"Report exported successfully:\n{save_path}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save PDF:\n{str(e)}\n\n"
                                          f"Ensure 'reportlab' is installed (`pip install reportlab`).")

    def go_back(self):
        self.root.destroy()
        root = tk.Tk()
        MainMenuWindow(root)


# === Main Application Entry Point ===
if __name__ == "__main__":
    app_root = tk.Tk()
    WelcomeScreen(app_root)
    app_root.mainloop()