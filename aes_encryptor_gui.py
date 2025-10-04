import tkinter as tk
from tkinter import filedialog, messagebox
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
import os

class AESFileEncryptor:
    def __init__(self, master):
        self.master = master
        master.title("AES File Encryptor/Decryptor")

        # File Path Widgets
        self.label_file = tk.Label(master, text="Select file:")
        self.label_file.grid(row=0, column=0, pady=5, padx=5)
        
        self.entry_file = tk.Entry(master, width=40)
        self.entry_file.grid(row=0, column=1, pady=5, padx=5)
        
        self.button_browse = tk.Button(master, text="Browse", command=self.browse_file)
        self.button_browse.grid(row=0, column=2, pady=5, padx=5)

        # Password Widgets
        self.label_password = tk.Label(master, text="Password:")
        self.label_password.grid(row=1, column=0, pady=5, padx=5)

        self.entry_password = tk.Entry(master, show="*", width=40)
        self.entry_password.grid(row=1, column=1, pady=5, padx=5)

        # Encrypt/Decrypt Buttons
        self.button_encrypt = tk.Button(master, text="Encrypt", command=self.encrypt_file)
        self.button_encrypt.grid(row=2, column=1, pady=10, sticky='w', padx=5)

        self.button_decrypt = tk.Button(master, text="Decrypt", command=self.decrypt_file)
        self.button_decrypt.grid(row=2, column=1, pady=10, sticky='e', padx=5)

    def browse_file(self):
        filename = filedialog.askopenfilename()
        if filename:
            self.entry_file.delete(0, tk.END)
            self.entry_file.insert(0, filename)

    def encrypt_file(self):
        filepath = self.entry_file.get()
        password = self.entry_password.get()
        if not filepath or not password:
            messagebox.showwarning("Input Error", "Please select a file and enter a password.")
            return
        
        try:
            # Read file data
            with open(filepath, 'rb') as f:
                plaintext = f.read()

            salt = get_random_bytes(16)
            key = PBKDF2(password, salt, dkLen=32, count=1000000)
            iv = get_random_bytes(16)
            cipher = AES.new(key, AES.MODE_CBC, iv)

            # Pad plaintext to multiple of 16 bytes
            padding_length = 16 - (len(plaintext) % 16)
            padded_plaintext = plaintext + bytes([padding_length]) * padding_length

            ciphertext = cipher.encrypt(padded_plaintext)

            # Save encrypted data: salt + iv + ciphertext
            encrypted_file_path = filedialog.asksaveasfilename(defaultextension=".enc",
                                                               filetypes=[("Encrypted files", "*.enc")])
            if not encrypted_file_path:
                return

            with open(encrypted_file_path, 'wb') as ef:
                ef.write(salt + iv + ciphertext)

            messagebox.showinfo("Success", "File encrypted successfully!")
        except Exception as e:
            messagebox.showerror("Error", f"Encryption failed: {e}")

    def decrypt_file(self):
        filepath = self.entry_file.get()
        password = self.entry_password.get()
        if not filepath or not password:
            messagebox.showwarning("Input Error", "Please select a file and enter a password.")
            return
        try:
            with open(filepath, 'rb') as f:
                file_content = f.read()
            
            salt = file_content[:16]
            iv = file_content[16:32]
            ciphertext = file_content[32:]

            key = PBKDF2(password, salt, dkLen=32, count=1000000)
            cipher = AES.new(key, AES.MODE_CBC, iv)

            padded_plaintext = cipher.decrypt(ciphertext)
            
            # Remove padding
            padding_length = padded_plaintext[-1]
            if padding_length < 1 or padding_length > 16:
                raise ValueError("Invalid padding encountered.")
            plaintext = padded_plaintext[:-padding_length]

            decrypted_file_path = filedialog.asksaveasfilename(defaultextension=".txt",
                                                               filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
            if not decrypted_file_path:
                return

            with open(decrypted_file_path, 'wb') as df:
                df.write(plaintext)

            messagebox.showinfo("Success", "File decrypted successfully!")
        except Exception as e:
            messagebox.showerror("Error", f"Decryption failed: {e}")

if __name__ == "__main__":
    root = tk.Tk()
    app = AESFileEncryptor(root)
    root.mainloop()
