import sys
import os
import tkinter as tk

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from gui.gui import WelcomeScreen

def main():
    try:
        root = tk.Tk()
        WelcomeScreen(root)
        root.mainloop()
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
