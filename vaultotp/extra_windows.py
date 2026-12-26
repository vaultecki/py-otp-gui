# Copyright 2025 ecki
# SPDX-License-Identifier: Apache-2.0

"""
Extra Windows Module - Additional dialog windows for OTP Manager.

Contains dialogs for unlocking the vault, adding OTP entries, changing passwords,
and displaying QR codes.
"""

import contextlib
import logging
import time
import tkinter
from tkinter import filedialog, messagebox

from vaultotp import exceptions, qr_generator, service
from vaultotp.otp_class import MIN_PASSWORD_LENGTH

logger = logging.getLogger(__name__)


class ModalDialog(tkinter.Toplevel):
    """Base class for dialogs that block the main window while they are open."""

    def __init__(self, master):
        super().__init__(master)
        self.transient(master)

        # The main window's mousewheel binding reaches every window, so it is
        # suspended while this dialog is open
        master.unbind_mousewheel()
        self.bind("<Destroy>", self._on_destroy)
        # Only a visible window can reliably grab the input
        self.bind("<Map>", self._on_map)
        self.bind("<Escape>", lambda e: self.destroy())

    def _on_map(self, event):
        if event.widget is self:
            self.grab_set()

    def _on_destroy(self, event):
        # Also called for every widget inside the dialog
        if event.widget is self:
            # The main window may be closing as well
            with contextlib.suppress(tkinter.TclError):
                self.master.bind_mousewheel()


class PasswordWindow(ModalDialog):
    """Password input window for unlocking the vault."""

    def __init__(self, master, on_success):
        super().__init__(master)
        logger.info("Opening password input window")
        self.title("Unlock Vault")
        self.on_success = on_success

        tkinter.Label(self, text="Enter the password of your vault").pack(padx=60, pady=(25, 10))

        self.password_entry = tkinter.Entry(self, show="*", width=30)
        self.password_entry.pack(padx=30)
        self.password_entry.bind('<Return>', lambda e: self.send_password())
        self.password_entry.focus()

        tkinter.Button(self, text="Unlock", command=self.send_password).pack(pady=20)

    def send_password(self):
        """Attempt to unlock vault with entered password."""
        try:
            self.master.otp.unlock_with_password(self.password_entry.get())
        except exceptions.OTPException as e:
            messagebox.showerror("Could Not Unlock", str(e), parent=self)
            self.password_entry.delete(0, tkinter.END)
            return
        except Exception as e:
            logger.exception("Unlocking failed")
            messagebox.showerror("Error", f"Unexpected error: {e}", parent=self)
            return
        self.destroy()
        self.on_success()


class AddOtp(ModalDialog):
    """Dialog window for adding new OTP entries."""

    def __init__(self, master):
        super().__init__(master)
        logger.info("Opening add OTP entry window")
        self.title("Add OTP Entry")

        # Instructions
        tkinter.Label(self, text="Add a new OTP entry", font=("Arial", 12, "bold")).grid(
            row=0, column=0, columnspan=3, padx=5, pady=10
        )

        # Filename input
        self.label_filename = tkinter.Label(self, text="QR Code Image:")
        self.label_filename.grid(row=1, column=0, padx=5, pady=5, sticky=tkinter.E)
        self.entry_filename = tkinter.Entry(self, width=35)
        self.entry_filename.grid(row=1, column=1, padx=5, pady=5, sticky="ew")
        self.button_filemanager = tkinter.Button(self, text="Browse...",
                                                 command=self.click_button_filemanager)
        self.button_filemanager.grid(row=1, column=2, padx=5, pady=5)

        # Read QR button
        self.button_read = tkinter.Button(self, text="Read QR Code",
                                          command=self.on_click_read_qr)
        self.button_read.grid(row=2, column=1, pady=5)

        # Separator
        tkinter.Label(self, text="— OR —").grid(row=3, column=0, columnspan=3, pady=5)

        # Manual URI input
        self.label_text = tkinter.Label(self, text="OTP URL:")
        self.label_text.grid(row=4, column=0, padx=5, pady=5, sticky=tkinter.E)
        self.entry_text = tkinter.Entry(self, width=35)
        self.entry_text.grid(row=4, column=1, padx=5, pady=5, sticky="ew")

        # Add button
        self.button_add = tkinter.Button(self, text="Add OTP Entry",
                                         command=self.on_click_add,
                                         bg="green", fg="white")
        self.button_add.grid(row=5, column=1, pady=15)

        # Configure column weights for resizing
        self.grid_columnconfigure(1, weight=1)

    def click_button_filemanager(self):
        """Open file dialog to select QR code image."""
        logger.debug("Opening file manager to choose file")
        files = [
            ("Image files", "*.png *.jpg *.jpeg *.bmp *.gif *.webp"),
            ("PNG files", "*.png"),
            ("All files", "*.*")
        ]
        file_path = filedialog.askopenfilename(filetypes=files, parent=self)
        if file_path:
            self.entry_filename.delete(0, tkinter.END)
            self.entry_filename.insert(0, str(file_path))

    def on_click_read_qr(self):
        """Read OTP URI from QR code image."""
        logger.debug("Reading QR code from image")

        filename = self.entry_filename.get().strip()
        if not filename:
            messagebox.showwarning("No File", "Please select a QR code image first.", parent=self)
            return

        try:
            text = service.read_uri_from_qr_image(filename)
            self.entry_text.delete(0, tkinter.END)
            self.entry_text.insert(0, str(text))
        except FileNotFoundError as e:
            messagebox.showerror("File Error", str(e), parent=self)
        except exceptions.QRCodeNotFoundError as e:
            messagebox.showerror("QR Code Error", str(e), parent=self)
        except Exception as e:
            messagebox.showerror("Error", f"Unexpected error: {e}", parent=self)

    def on_click_add(self):
        """Add OTP entry to vault."""
        logger.debug("Attempting to add OTP entry")
        uri_text = self.entry_text.get().strip()

        if not uri_text:
            messagebox.showwarning("Empty Input", "Please enter an OTP URL.", parent=self)
            return

        try:
            with self.master.saved_changes():
                self.master.otp.add_uri(uri_text, time.time())
            self.master.update_rows()
            self.master.show_status("Entry added")
            self.destroy()
        except exceptions.UriError as err:
            messagebox.showerror("Invalid URI", f"Could not add URI: {err}", parent=self)
        except Exception as err:
            messagebox.showerror("Error", f"Unexpected error: {err}", parent=self)


class ChangePw(ModalDialog):
    """Dialog window for setting the first or changing the current vault password."""

    def __init__(self, master):
        super().__init__(master)
        logger.info("Opening change password window")
        self.is_first = master.otp.needs_password
        title = "Set Password" if self.is_first else "Change Password"
        self.title(title)

        # Title
        heading = "Choose a password for your new vault" if self.is_first else "Set New Password"
        tkinter.Label(self, text=heading, font=("Arial", 12, "bold")).grid(
            row=0, column=0, columnspan=2, padx=30, pady=(15, 5)
        )
        tkinter.Label(self, text="It can't be recovered. Without it, your entries are lost.").grid(
            row=1, column=0, columnspan=2, padx=30, pady=(0, 10)
        )

        # Password 1
        self.label_password_1 = tkinter.Label(self, text="New Password:")
        self.label_password_1.grid(row=2, column=0, padx=5, pady=10, sticky=tkinter.E)
        self.entry_password_1 = tkinter.Entry(self, width=25, show='*')
        self.entry_password_1.grid(row=2, column=1, padx=5, pady=10, sticky="w")
        self.entry_password_1.focus()

        # Password 2
        self.label_password_2 = tkinter.Label(self, text="Confirm Password:")
        self.label_password_2.grid(row=3, column=0, padx=5, pady=10, sticky=tkinter.E)
        self.entry_password_2 = tkinter.Entry(self, width=25, show='*')
        self.entry_password_2.grid(row=3, column=1, padx=5, pady=10, sticky="w")
        self.entry_password_2.bind('<Return>', lambda e: self.on_click_set())

        # Password strength hint
        hint = f"Minimum {MIN_PASSWORD_LENGTH} characters"
        tkinter.Label(self, text=hint, fg="gray", font=("Arial", 8)).grid(
            row=4, column=1, sticky="w", padx=5
        )

        # Set button
        tkinter.Button(self, text=title, command=self.on_click_set,
                       bg="blue", fg="white").grid(row=5, column=0, columnspan=2, pady=20)

    def on_click_set(self):
        """Set new password after validation."""
        logger.info("Attempting to set new password")

        password1 = self.entry_password_1.get()
        password2 = self.entry_password_2.get()

        if password1 != password2:
            messagebox.showwarning("Password Mismatch", "Passwords do not match!", parent=self)
            return

        if len(password1) < MIN_PASSWORD_LENGTH:
            messagebox.showwarning("Password Too Short",
                                   f"Password must be at least {MIN_PASSWORD_LENGTH} characters long!",
                                   parent=self)
            return

        previous_key = self.master.otp.key
        try:
            self.master.otp.set_new_password(password1)
            self.master.otp.save()
        except Exception as e:
            self.master.otp.key = previous_key
            messagebox.showerror("Error", f"Could not set the password: {e}", parent=self)
            return
        self.master.show_status("Password set" if self.is_first else "Password changed")
        self.destroy()


class QRCodeWindow(ModalDialog):
    """Dialog window for displaying OTP QR code."""

    def __init__(self, master, uri: str, name: str = "OTP Entry"):
        super().__init__(master)
        logger.info("Opening QR code window")
        self.title(f"QR Code - {name}")
        self.uri = uri
        self.name = name

        # Title
        title_label = tkinter.Label(self, text=name, font=("Arial", 14, "bold"))
        title_label.pack(pady=10)

        # Subtitle
        subtitle_label = tkinter.Label(self, text="Scan this QR code with your authenticator app",
                                       fg="gray")
        subtitle_label.pack(pady=5)

        # QR Code container frame
        qr_frame = tkinter.Frame(self, bg="white", relief=tkinter.SUNKEN, borderwidth=2)
        qr_frame.pack(pady=15, padx=20)

        # Generate and display QR code
        self.qr_label = tkinter.Label(qr_frame, bg="white")
        self.qr_label.pack(padx=10, pady=10)

        # Generate QR code
        self._generate_qr_code()

        # Buttons frame
        button_frame = tkinter.Frame(self)
        button_frame.pack(pady=15)

        # Save button
        save_btn = tkinter.Button(button_frame, text="Save as PNG",
                                  command=self.on_save_qr,
                                  width=15)
        save_btn.pack(side=tkinter.LEFT, padx=5)

        # Copy URI button
        copy_btn = tkinter.Button(button_frame, text="Copy URI",
                                  command=self.on_copy_uri,
                                  width=15)
        copy_btn.pack(side=tkinter.LEFT, padx=5)

        # Close button
        close_btn = tkinter.Button(button_frame, text="Close",
                                   command=self.destroy,
                                   width=15)
        close_btn.pack(side=tkinter.LEFT, padx=5)

        # Info text
        info_text = ("Note: Anyone with this QR code can generate your OTP codes.\n"
                     "Keep this QR code secure!")
        info_label = tkinter.Label(self, text=info_text, fg="red",
                                   font=("Arial", 9), justify=tkinter.CENTER)
        info_label.pack(pady=10)

    def _generate_qr_code(self):
        """Generate and display QR code."""
        try:
            # Generate QR code (350x350 pixels)
            qr_photo = qr_generator.QRGenerator.generate_qr_photoimage(self.uri, size=350)

            if qr_photo:
                # Keep reference to prevent garbage collection
                self.qr_photo = qr_photo
                self.qr_label.config(image=qr_photo)
                logger.info("QR code displayed successfully")
            else:
                self.qr_label.config(text="Failed to generate QR code",
                                     font=("Arial", 12), fg="red")
                logger.error("QR code generation failed")

        except Exception as e:
            logger.error(f"Error displaying QR code: {e}")
            self.qr_label.config(text=f"Error: {e}", font=("Arial", 10), fg="red")

    def on_save_qr(self):
        """Save QR code to file."""
        logger.debug("Saving QR code to file")

        # Suggest filename based on entry name
        safe_name = "".join(c for c in self.name if c.isalnum() or c in (' ', '-', '_'))
        default_filename = f"QR_{safe_name}.png"

        filepath = filedialog.asksaveasfilename(
            defaultextension=".png",
            initialfile=default_filename,
            filetypes=[("PNG files", "*.png"), ("All files", "*.*")],
            title="Save QR Code",
            parent=self
        )

        if filepath:
            try:
                success = qr_generator.QRGenerator.save_qr_to_file(self.uri, filepath, size=500)
                if success:
                    messagebox.showinfo("Success", f"QR code saved to:\n{filepath}", parent=self)
                else:
                    messagebox.showerror("Error", "Failed to save QR code", parent=self)
            except Exception as e:
                messagebox.showerror("Error", f"Could not save QR code: {e}", parent=self)

    def on_copy_uri(self):
        """Copy OTP URI to clipboard."""
        logger.debug("Copying URI to clipboard")
        self.master.copy_text(self.uri, "URI copied! Clipboard clears in 30s")
