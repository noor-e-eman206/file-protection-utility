import asyncio
import base64
import hashlib
import inspect
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from nicegui import ui

# ---------- Settings ----------

MAGIC = b"FPU1"          # first bytes of every protected file ("File Protection Utility v1")
SALT_LEN = 16            # random bytes mixed into the password so keys are never reused
ITERATIONS = 600_000     # how many times the password is scrambled (slows down guessing)
MAX_MB = 25              # the app keeps the whole file in memory, so we limit the size
MIN_PASSWORD = 8


class ProtectError(Exception):
    """Raised with a message that is safe to show to the user."""


# ---------- The protection logic ----------

def derive_key(password: str, salt: bytes) -> bytes:
    """Turn a password into a strong 32-byte key (PBKDF2 with SHA-256)."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def protect(data: bytes, filename: str, password: str) -> bytes:
    """Encrypt a file. The result is MAGIC + salt + encrypted data."""
    salt = os.urandom(SALT_LEN)
    name = os.path.basename(filename).encode("utf-8")[:255]
    # The original file name travels inside the encrypted part, so it stays private too
    payload = len(name).to_bytes(2, "big") + name + data
    token = Fernet(derive_key(password, salt)).encrypt(payload)
    return MAGIC + salt + token


def restore(blob: bytes, password: str) -> tuple[str, bytes]:
    """Decrypt a protected file. Returns (original file name, original content)."""
    header = len(MAGIC) + SALT_LEN
    if not blob.startswith(MAGIC) or len(blob) <= header:
        raise ProtectError("This is not a file made by this program.")
    salt = blob[len(MAGIC):header]
    try:
        payload = Fernet(derive_key(password, salt)).decrypt(blob[header:])
    except InvalidToken:
        raise ProtectError("Wrong password, or the file was changed or damaged. "
                           "I can't open it.") from None
    name_len = int.from_bytes(payload[:2], "big")
    name = os.path.basename(payload[2:2 + name_len].decode("utf-8", errors="replace"))
    return name or "restored_file", payload[2 + name_len:]


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pretty_size(n: int) -> str:
    for unit in ("bytes", "KB", "MB"):
        if n < 1024 or unit == "MB":
            return f"{n} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1024


async def read_upload(e):
    """Return (file name, bytes) from an upload event (works across NiceGUI versions)."""
    if hasattr(e, "file"):
        data = e.file.read()
        return e.file.name, (await data if inspect.isawaitable(data) else data)
    return e.name, e.content.read()


# ---------- Look ----------

CSS = """
body {
    background-color: #070b1f;
    background-image:
        radial-gradient(circle at 15% 0%, rgba(0,229,255,.28), transparent 45%),
        radial-gradient(circle at 90% 8%, rgba(255,43,214,.24), transparent 40%),
        linear-gradient(rgba(0,229,255,.05) 1px, transparent 1px),
        linear-gradient(90deg, rgba(0,229,255,.05) 1px, transparent 1px);
    background-size: 100% 100%, 100% 100%, 36px 36px, 36px 36px;
    background-attachment: fixed;
    color: #fff;
    font-family: "Segoe UI", system-ui, sans-serif;
}
.lock { font-size: 4rem; animation: glow 2.5s ease-in-out infinite; }
@keyframes glow {
    0%, 100% { filter: drop-shadow(0 0 8px #00e5ff); }
    50% { filter: drop-shadow(0 0 22px #ff2bd6); }
}
.title {
    font-size: clamp(1.9rem, 7vw, 3.1rem); font-weight: 800; text-align: center;
    background: linear-gradient(90deg, #00e5ff, #7cffcb, #ff2bd6);
    -webkit-background-clip: text; background-clip: text; color: transparent;
}
.tagline { font-size: clamp(1rem, 3.6vw, 1.3rem); color: #bfefff; text-align: center; }
.panel {
    background: rgba(10, 16, 48, .88) !important;
    border: 1px solid rgba(0, 229, 255, .45) !important;
    border-radius: 20px !important;
    box-shadow: 0 0 24px rgba(0, 229, 255, .18) !important;
    color: #fff !important;
}
.step-num {
    width: 2.3rem; height: 2.3rem; border-radius: 50%;
    display: flex; align-items: center; justify-content: center;
    font-weight: 800; color: #070b1f; flex-shrink: 0;
    background: linear-gradient(135deg, #00e5ff, #7cffcb);
}
.step-title { font-size: 1.3rem; font-weight: 700; }
.hint { color: #a9c7ff; font-size: .95rem; }
.warn {
    background: rgba(255, 230, 0, .1); border: 2px solid #ffe600; color: #fff6a8;
    border-radius: 14px; padding: .7rem 1rem; width: 100%;
}
.big-btn {
    font-size: 1.25rem !important; font-weight: 800 !important;
    padding: .7rem 1.8rem !important; border-radius: 14px !important;
    background: linear-gradient(135deg, #00e5ff, #2979ff) !important;
    color: #fff !important; box-shadow: 0 0 22px rgba(0, 229, 255, .55) !important;
}
.pink-btn {
    font-size: 1.25rem !important; font-weight: 800 !important;
    padding: .7rem 1.8rem !important; border-radius: 14px !important;
    background: linear-gradient(135deg, #ff2bd6, #7c4dff) !important;
    color: #fff !important; box-shadow: 0 0 22px rgba(255, 43, 214, .55) !important;
}
.alt-btn {
    font-size: 1rem !important; font-weight: 700 !important;
    border-radius: 14px !important; border: 2px solid #00e5ff !important; color: #7cf3ff !important;
}
.result {
    border: 3px solid var(--c); box-shadow: 0 0 32px var(--glow);
    border-radius: 22px; padding: 1.2rem; background: rgba(10, 16, 48, .92); width: 100%;
}
.result-emoji { font-size: 3.6rem; line-height: 1; }
.result-title { font-size: clamp(1.7rem, 7vw, 2.5rem); font-weight: 900; color: var(--c); }
.chosen {
    border: 2px dashed #00e5ff; border-radius: 14px; padding: .6rem 1rem;
    width: 100%; color: #bff8ff;
}
"""

GOOD = "--c: #00ff9c; --glow: rgba(0,255,156,.45)"
BAD = "--c: #ff3b5c; --glow: rgba(255,59,92,.5)"


def render_result(good, emoji, title, message, rows=()):
    with ui.column().classes("result gap-2").style(GOOD if good else BAD):
        with ui.row().classes("items-center gap-4 no-wrap"):
            ui.label(emoji).classes("result-emoji")
            ui.label(title).classes("result-title")
        ui.label(message).classes("text-lg")
        if rows:
            with ui.expansion("Technical details (for experts)", icon="code") \
                    .classes("w-full text-white").props("dark"):
                for label, value in rows:
                    ui.label(f"{label}: {value}").classes("text-sm break-all")


# ---------- Page ----------

@ui.page("/")
def index():
    ui.add_css(CSS)
    state = {"protect": None, "restore": None, "last": None}  # chosen files, last output

    with ui.column().classes("w-full max-w-3xl mx-auto gap-5 px-4 py-6 items-stretch"):
        with ui.column().classes("items-center gap-1 w-full"):
            ui.label("🔐").classes("lock")
            ui.label("File Protection Utility").classes("title")
            ui.label("Lock a file with a password. Unlock it again whenever you need it.") \
                .classes("tagline")

        mode = ui.toggle({"protect": "🔒 Protect a file", "restore": "🔓 Restore a file"},
                         value="protect") \
            .props("no-caps unelevated spread size=lg color=dark text-color=white "
                   "toggle-color=cyan-13 toggle-text-color=black").classes("w-full")

        # =============== Protect ===============
        with ui.column().classes("w-full gap-5") as protect_panel:
            with ui.card().classes("panel w-full gap-3 p-5"):
                with ui.row().classes("items-center gap-3 no-wrap"):
                    ui.label("1").classes("step-num")
                    ui.label("Choose the file to lock").classes("step-title")
                p_chosen = ui.label("No file chosen yet.").classes("chosen")

                async def on_protect_upload(e):
                    name, data = await read_upload(e)
                    p_upload.reset()
                    state["protect"] = (name, data)
                    p_chosen.set_text(f"✅ {name}  ({pretty_size(len(data))})")

                p_upload = ui.upload(label="📎 Tap here and choose any file",
                                     auto_upload=True, max_files=1,
                                     max_file_size=MAX_MB * 1024 * 1024,
                                     on_upload=on_protect_upload,
                                     on_rejected=lambda: ui.notify(
                                         f"That file is too big. The limit is {MAX_MB} MB.",
                                         type="warning")) \
                    .props("flat bordered dark color=cyan-13").classes("w-full")

            with ui.card().classes("panel w-full gap-3 p-5"):
                with ui.row().classes("items-center gap-3 no-wrap"):
                    ui.label("2").classes("step-num")
                    ui.label("Make a secret password").classes("step-title")
                p_pass = ui.input("Password (at least 8 characters)", password=True,
                                  password_toggle_button=True) \
                    .props("outlined dark color=cyan-13").classes("w-full")
                p_pass2 = ui.input("Type the password again", password=True,
                                   password_toggle_button=True) \
                    .props("outlined dark color=cyan-13").classes("w-full")
                ui.label("⚠️ Don't forget this password! If you lose it, nobody can open "
                         "the file again, not even me.").classes("warn")

            with ui.card().classes("panel w-full gap-3 p-5"):
                with ui.row().classes("items-center gap-3 no-wrap"):
                    ui.label("3").classes("step-num")
                    ui.label("Lock it").classes("step-title")
                with ui.row().classes("gap-3 items-center"):
                    protect_btn = ui.button("🔒  PROTECT IT").props("no-caps unelevated") \
                        .classes("big-btn")
                    again_btn = ui.button("Download again").props("no-caps outline") \
                        .classes("alt-btn")
                    again_btn.visible = False

            p_result = ui.column().classes("w-full gap-3")

            async def do_protect():
                if not state["protect"]:
                    ui.notify("Choose a file first.", type="warning")
                    return
                if len(p_pass.value or "") < MIN_PASSWORD:
                    ui.notify(f"The password needs at least {MIN_PASSWORD} characters.",
                              type="warning")
                    return
                if p_pass.value != p_pass2.value:
                    ui.notify("The two passwords are not the same.", type="warning")
                    return

                name, data = state["protect"]
                protect_btn.props(add="loading")
                try:
                    blob = await asyncio.to_thread(protect, data, name, p_pass.value)
                except Exception as err:
                    p_result.clear()
                    with p_result:
                        render_result(False, "❌", "Something went wrong", str(err))
                else:
                    out_name = os.path.basename(name) + ".protected"
                    state["last"] = (out_name, blob)
                    ui.download.content(blob, out_name, "application/octet-stream")
                    again_btn.visible = True
                    p_result.clear()
                    with p_result:
                        render_result(
                            True, "🔒", "File locked!",
                            f"Your file is now scrambled and saved as \"{out_name}\". "
                            "Keep the password safe. You need it to unlock the file.",
                            [("Original file", f"{name} ({pretty_size(len(data))})"),
                             ("Protected file", f"{out_name} ({pretty_size(len(blob))})"),
                             ("Original SHA-256", sha256_of(data)),
                             ("Method", f"AES encryption (Fernet), key made from your "
                                        f"password with PBKDF2-SHA256, {ITERATIONS:,} rounds, "
                                        "random salt")])
                finally:
                    protect_btn.props(remove="loading")

            def download_again():
                if state["last"]:
                    ui.download.content(state["last"][1], state["last"][0],
                                        "application/octet-stream")

            protect_btn.on_click(do_protect)
            again_btn.on_click(download_again)

        # =============== Restore ===============
        with ui.column().classes("w-full gap-5") as restore_panel:
            with ui.card().classes("panel w-full gap-3 p-5"):
                with ui.row().classes("items-center gap-3 no-wrap"):
                    ui.label("1").classes("step-num")
                    ui.label("Choose the locked file").classes("step-title")
                ui.label("It ends with .protected").classes("hint")
                r_chosen = ui.label("No file chosen yet.").classes("chosen")

                async def on_restore_upload(e):
                    name, data = await read_upload(e)
                    r_upload.reset()
                    state["restore"] = (name, data)
                    r_chosen.set_text(f"✅ {name}  ({pretty_size(len(data))})")

                r_upload = ui.upload(label="📎 Tap here and choose the .protected file",
                                     auto_upload=True, max_files=1,
                                     max_file_size=(MAX_MB + 1) * 1024 * 1024,
                                     on_upload=on_restore_upload,
                                     on_rejected=lambda: ui.notify(
                                         "That file is too big.", type="warning")) \
                    .props("flat bordered dark color=cyan-13").classes("w-full")

            with ui.card().classes("panel w-full gap-3 p-5"):
                with ui.row().classes("items-center gap-3 no-wrap"):
                    ui.label("2").classes("step-num")
                    ui.label("Type the password").classes("step-title")
                r_pass = ui.input("Password", password=True, password_toggle_button=True) \
                    .props("outlined dark color=cyan-13").classes("w-full")

            with ui.card().classes("panel w-full gap-3 p-5"):
                with ui.row().classes("items-center gap-3 no-wrap"):
                    ui.label("3").classes("step-num")
                    ui.label("Unlock it").classes("step-title")
                restore_btn = ui.button("🔓  RESTORE IT").props("no-caps unelevated") \
                    .classes("pink-btn")

            r_result = ui.column().classes("w-full gap-3")

            async def do_restore():
                if not state["restore"]:
                    ui.notify("Choose the locked file first.", type="warning")
                    return
                if not r_pass.value:
                    ui.notify("Type the password first.", type="warning")
                    return

                restore_btn.props(add="loading")
                try:
                    name, data = await asyncio.to_thread(
                        restore, state["restore"][1], r_pass.value)
                except ProtectError as err:
                    r_result.clear()
                    with r_result:
                        render_result(False, "🚫", "Could not unlock", str(err))
                except Exception as err:
                    r_result.clear()
                    with r_result:
                        render_result(False, "❌", "Something went wrong", str(err))
                else:
                    ui.download.content(data, name, "application/octet-stream")
                    r_result.clear()
                    with r_result:
                        render_result(
                            True, "🔓", "File unlocked!",
                            f"Your original file \"{name}\" is back and is being downloaded.",
                            [("Restored file", f"{name} ({pretty_size(len(data))})"),
                             ("Restored SHA-256", sha256_of(data))])
                finally:
                    restore_btn.props(remove="loading")

            restore_btn.on_click(do_restore)

        protect_panel.bind_visibility_from(mode, "value", backward=lambda v: v == "protect")
        restore_panel.bind_visibility_from(mode, "value", backward=lambda v: v == "restore")

        ui.label("Your file stays on your own computer. It is never uploaded to the internet "
                 "and nothing is saved by the app.").classes("hint text-center")


if __name__ in {"__main__", "__mp_main__"}:
    ui.run(title="File Protection Utility", favicon="🔐", dark=True)