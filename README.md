# File Protection Utility

A simple web app that turns a file into a password-protected format and restores it
when you need it again. It shows the idea of safeguarding data with controlled access:
only someone who knows the password can read the file.

## What it does
- **Protect:** choose any file, make a password, and download a `.protected` file.
- **Restore:** choose the `.protected` file, type the password, and get the original
  file back with its original name.
- Wrong password, a damaged file, or a file that was not made by this program is
  refused with a clear message.
- It shows a SHA-256 checksum of the file when it is protected and again when it is
  restored, so you can confirm the content is identical.

## How it works
1. A random 16-byte **salt** is created for every file.
2. Your password and the salt are turned into a 32-byte key with **PBKDF2-SHA256**
   (600,000 rounds, which makes password guessing slow).
3. The file name and content are encrypted with **Fernet** (AES encryption plus a
   tamper check), using the `cryptography` library.
4. The protected file is stored as: `FPU1` marker + salt + encrypted data.
5. To restore, the same steps run in reverse. If the password is wrong or the file
   was changed, decryption fails and nothing is returned.

## How to run
1. Install Python from python.org (tick "Add Python to PATH").
2. In a terminal in this folder:

```
pip install -r requirements.txt
python file_protection_app.py
```

3. Open http://localhost:8080 if the browser does not open by itself.

On Windows you can also double-click `start_app.bat`.

## Try it
1. Choose **Protect a file**, pick a text file, and use a password like `my secret 123`.
2. A file ending in `.protected` is downloaded. Open it in Notepad: it is unreadable.
3. Choose **Restore a file**, pick the `.protected` file, and enter the password.
4. The original file downloads again. Try a wrong password to see it refused.

## Limits
- Files up to 25 MB (the whole file is handled in memory).
- If you forget the password, the file cannot be recovered. There is no reset.
- The strength of the protection depends on the password. Use a long one.
- Files are handled on your own computer only. Nothing is uploaded or saved by the app.
- This is a learning project, not a replacement for audited encryption software.

## Built with
Python, NiceGUI and the `cryptography` package. Built with help from an AI assistant.