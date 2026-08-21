import tkinter as tk
from tkinter import ttk, scrolledtext
import os
from crypto_utils import generate_keys, KEYS_DIR

class KeyManagerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("RSA Key Manager")
        self.root.geometry("800x600")
        
        # Configure style
        style = ttk.Style()
        style.configure("Generate.TButton", padding=10, font=("Arial", 12))
        
        # Create main frame
        main_frame = ttk.Frame(root, padding="20")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Generate button
        self.generate_btn = ttk.Button(
            main_frame, 
            text="Generate New Keys", 
            command=self.generate_and_display_keys,
            style="Generate.TButton"
        )
        self.generate_btn.grid(row=0, column=0, columnspan=2, pady=20)
        
        # Public key display
        ttk.Label(main_frame, text="Public Key:", font=("Arial", 12)).grid(row=1, column=0, sticky=tk.W, pady=(0, 5))
        self.public_key_text = scrolledtext.ScrolledText(main_frame, width=60, height=10)
        self.public_key_text.grid(row=2, column=0, columnspan=2, pady=(0, 20))
        
        # Private key display
        ttk.Label(main_frame, text="Private Key:", font=("Arial", 12)).grid(row=3, column=0, sticky=tk.W, pady=(0, 5))
        self.private_key_text = scrolledtext.ScrolledText(main_frame, width=60, height=10)
        self.private_key_text.grid(row=4, column=0, columnspan=2, pady=(0, 20))
        
        # Status label
        self.status_label = ttk.Label(main_frame, text="", font=("Arial", 10))
        self.status_label.grid(row=5, column=0, columnspan=2)
        
        # Configure grid weights
        root.columnconfigure(0, weight=1)
        root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=1)
        
        # Load existing keys if they exist
        self.load_existing_keys()
    
    def load_existing_keys(self):
        try:
            # Load public key
            if os.path.exists(os.path.join(KEYS_DIR, "public_key.pem")):
                with open(os.path.join(KEYS_DIR, "public_key.pem"), "r") as f:
                    self.public_key_text.delete(1.0, tk.END)
                    self.public_key_text.insert(tk.END, f.read())
            
            # Load private key
            if os.path.exists(os.path.join(KEYS_DIR, "private_key.pem")):
                with open(os.path.join(KEYS_DIR, "private_key.pem"), "r") as f:
                    self.private_key_text.delete(1.0, tk.END)
                    self.private_key_text.insert(tk.END, f.read())
            
            self.status_label.config(text="Existing keys loaded successfully", foreground="green")
        except Exception as e:
            self.status_label.config(text=f"Error loading keys: {str(e)}", foreground="red")
    
    def generate_and_display_keys(self):
        try:
            # Generate new keys
            generate_keys()
            
            # Load and display the newly generated keys
            self.load_existing_keys()
            
            self.status_label.config(text="New keys generated successfully!", foreground="green")
        except Exception as e:
            self.status_label.config(text=f"Error generating keys: {str(e)}", foreground="red")

def main():
    root = tk.Tk()
    app = KeyManagerGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()