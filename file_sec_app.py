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


# ---------- Look (bright cartoon style) ----------

FONT_LINK = ('<link rel="preconnect" href="https://fonts.googleapis.com">'
             '<link href="https://fonts.googleapis.com/css2?family=Fredoka:wght@400;500;600;700'
             '&display=swap" rel="stylesheet">')

CSS = """
:root { --navy: #1b3a5c; --soft: #5b7a99; }
body {
    font-family: "Fredoka", "Baloo 2", "Trebuchet MS", "Comic Sans MS", system-ui, sans-serif;
    background: linear-gradient(180deg, #6fd3ff 0%, #b8ebff 55%, #e9fbff 100%);
    background-attachment: fixed;
    color: var(--navy);
}
/* soft white clouds and a green hill */
body::before {
    content: ""; position: fixed; inset: 0; z-index: 0; pointer-events: none;
    background:
        radial-gradient(ellipse 110px 42px at 10% 12%, #fff 98%, transparent 100%),
        radial-gradient(ellipse 80px 38px at 15% 10%, #fff 98%, transparent 100%),
        radial-gradient(ellipse 120px 44px at 82% 20%, #fff 98%, transparent 100%),
        radial-gradient(ellipse 80px 36px at 88% 17%, #fff 98%, transparent 100%),
        radial-gradient(ellipse 100px 38px at 70% 6%, rgba(255,255,255,.9) 98%, transparent 100%);
}
body::after {
    content: ""; position: fixed; left: 0; right: 0; bottom: 0; height: 90px;
    z-index: 0; pointer-events: none;
    background:
        radial-gradient(ellipse 55% 100% at 25% 100%, #7be07f 98%, transparent 100%),
        radial-gradient(ellipse 60% 90% at 78% 100%, #5ed36b 98%, transparent 100%);
}
.decor {
    position: fixed; font-size: 2.2rem; opacity: .9; z-index: 0; pointer-events: none;
    animation: floaty 4s ease-in-out infinite;
}
@keyframes floaty { 0%, 100% { transform: translateY(0) rotate(-6deg); }
                    50% { transform: translateY(-14px) rotate(6deg); } }
@media (max-width: 700px) { .decor { display: none; } }

.mascot { font-size: 3.4rem; animation: bounce 2s ease-in-out infinite; }
@keyframes bounce { 0%, 100% { transform: translateY(0); } 50% { transform: translateY(-10px); } }
.title {
    font-size: clamp(2rem, 8vw, 3.4rem); font-weight: 700; text-align: center; line-height: 1.1;
    color: #ffd60a; -webkit-text-stroke: 3px #1b4b8f; paint-order: stroke fill;
    text-shadow: 0 5px 0 #1b4b8f;
}
.tagline {
    font-size: clamp(1rem, 3.8vw, 1.3rem); font-weight: 600; text-align: center; color: #12457f;
}
.badge-kid {
    background: #fff; border: 3px solid var(--bc); color: var(--navy); font-weight: 600;
    border-radius: 999px; padding: .2rem .85rem; font-size: .95rem;
}
.q-btn-group {
    border: 4px solid #1b4b8f; border-radius: 999px; overflow: hidden;
    box-shadow: 0 6px 0 rgba(27, 75, 143, .35);
}

.panel {
    background: #fff !important; color: var(--navy) !important;
    border: 4px solid var(--b, #3a86ff) !important; border-radius: 28px !important;
    box-shadow: 0 8px 0 rgba(27, 75, 143, .22) !important;
    position: relative; z-index: 1;
}
.panel-blue { --b: #3a86ff; }
.panel-pink { --b: #ff5da2; }
.panel-green { --b: #2ecc71; }
.panel-orange { --b: #ff9f1c; }
.step-num {
    width: 2.6rem; height: 2.6rem; border-radius: 50%; flex-shrink: 0;
    display: flex; align-items: center; justify-content: center;
    font-size: 1.3rem; font-weight: 700; color: #fff; background: var(--b);
    border: 3px solid #fff; box-shadow: 0 3px 0 rgba(0, 0, 0, .2);
}
.step-title { font-size: 1.45rem; font-weight: 700; color: var(--navy); }
.hint { color: var(--soft); font-size: 1rem; font-weight: 500; }

.chosen {
    background: #f3f8ff; border: 3px dashed #9ec5ff; border-radius: 16px;
    padding: .6rem 1rem; width: 100%; color: var(--navy); font-weight: 600; word-break: break-all;
}
.chosen.ok { background: #eafff0; border-color: #2ecc71; color: #14532d; }
.kid-upload.q-uploader {
    width: 100%; max-width: 100%; border: 4px dashed #3a86ff; border-radius: 22px;
    box-shadow: none; background: #eaf4ff;
}
.kid-upload .q-uploader__header { background: #3a86ff; border-radius: 16px; }
.kid-upload .q-uploader__title { font-size: 1.15rem; font-weight: 600; }
.kid-upload .q-uploader__list { display: none !important; min-height: 0 !important; padding: 0 !important; }

.warn {
    background: #fff8c5; border: 3px dashed #ffb703; border-radius: 18px; color: #7a4b00;
    padding: .7rem 1rem; width: 100%; font-weight: 600; transform: rotate(-.4deg);
}
.candy {
    font-size: 1.4rem !important; font-weight: 700 !important; color: #fff !important;
    border-radius: 999px !important; padding: .55rem 2.1rem !important; border: 4px solid #fff !important;
    transition: transform .08s;
}
.candy:active { transform: translateY(4px); }
.q-btn.candy.candy-green { background: #2ecc71 !important; box-shadow: 0 7px 0 #1a9c52 !important; }
.q-btn.candy.candy-orange { background: #ff9f1c !important; box-shadow: 0 7px 0 #c97800 !important; }
.q-btn.candy-outline {
    font-size: 1.1rem !important; font-weight: 700 !important; background: #fff !important;
    color: #1d5fd1 !important; border: 4px solid #3a86ff !important; border-radius: 999px !important;
}
.result {
    background: #fff; border: 5px solid var(--c); border-radius: 28px; padding: 1.2rem; width: 100%;
    box-shadow: 0 8px 0 var(--shadow); animation: pop .45s ease-out; position: relative; z-index: 1;
}
@keyframes pop { 0% { transform: scale(.85); opacity: 0; } 70% { transform: scale(1.04); }
                 100% { transform: scale(1); opacity: 1; } }
.result-emoji { font-size: 3.8rem; line-height: 1; }
.result-title { font-size: clamp(1.8rem, 7vw, 2.6rem); font-weight: 700; color: var(--t); }
.result-text { font-size: 1.15rem; color: var(--navy); font-weight: 500; }
.footer-pill {
    background: rgba(255, 255, 255, .85); border-radius: 999px; padding: .5rem 1.2rem;
    color: var(--navy); font-weight: 600; text-align: center;
}
"""

GOOD = "--c: #2ecc71; --t: #16a34a; --shadow: rgba(46,204,113,.35)"
BAD = "--c: #ff6b6b; --t: #dc2626; --shadow: rgba(255,107,107,.35)"
INPUT_PROPS = "outlined rounded bg-color=white color=orange-7"


def render_result(good, emoji, title, message, rows=()):
    with ui.column().classes("result gap-2").style(GOOD if good else BAD):
        with ui.row().classes("items-center gap-4 no-wrap"):
            ui.label(emoji).classes("result-emoji")
            ui.label(title).classes("result-title")
        ui.label(message).classes("result-text")
        if rows:
            with ui.expansion("Technical details (for experts)", icon="code") \
                    .classes("w-full").style("color: #1b3a5c"):
                for label, value in rows:
                    ui.label(f"{label}: {value}").classes("text-sm break-all")


# ---------- Page ----------

@ui.page("/")
def index():
    ui.add_head_html(FONT_LINK)
    ui.add_css(CSS)
    state = {"protect": None, "restore": None, "last": None}  # chosen files, last output

    for emoji, left, top, delay in (("⭐", "6%", "20%", 0), ("✨", "92%", "34%", 1.2),
                                    ("🔑", "4%", "58%", .6), ("🛡️", "93%", "64%", 1.8)):
        ui.label(emoji).classes("decor").style(f"left: {left}; top: {top}; "
                                               f"animation-delay: {delay}s")

    with ui.column().classes("w-full max-w-3xl mx-auto gap-5 px-4 py-6 items-stretch") \
            .style("position: relative; z-index: 1; padding-bottom: 7rem"):
        with ui.column().classes("items-center gap-2 w-full"):
            ui.label("🛡️🔑🔒").classes("mascot")
            ui.label("File Protection Utility").classes("title")
            ui.label("Turn your file into a secret code with a password. Only the right "
                     "password can turn it back!").classes("tagline")
            with ui.row().classes("gap-2 justify-center flex-wrap"):
                for text, color in (("🔑 Password", "#ff5da2"), ("🛡️ Encrypted", "#3a86ff"),
                                    ("🏠 Stays on your computer", "#2ecc71")):
                    ui.label(text).classes("badge-kid").style(f"--bc: {color}")

        mode = ui.toggle({"protect": "🔒 Protect a file", "restore": "🔓 Restore a file"},
                         value="protect") \
            .props("no-caps unelevated spread size=lg rounded color=white text-color=blue-9 "
                   "toggle-color=orange-6 toggle-text-color=white").classes("w-full")

        # =============== Protect ===============
        with ui.column().classes("w-full gap-5") as protect_panel:
            with ui.card().classes("panel panel-blue w-full gap-3 p-5"):
                with ui.row().classes("items-center gap-3 no-wrap"):
                    ui.label("1").classes("step-num")
                    ui.label("Pick your file 📁").classes("step-title")
                p_chosen = ui.label("📂 No file chosen yet.").classes("chosen")

                async def on_protect_upload(e):
                    name, data = await read_upload(e)
                    p_upload.reset()
                    state["protect"] = (name, data)
                    p_chosen.set_text(f"✅ {name}  ({pretty_size(len(data))})")
                    p_chosen.classes(add="ok")

                p_upload = ui.upload(label="📎 Tap here and choose any file",
                                     auto_upload=True, max_files=1,
                                     max_file_size=MAX_MB * 1024 * 1024,
                                     on_upload=on_protect_upload,
                                     on_rejected=lambda: ui.notify(
                                         f"That file is too big. The limit is {MAX_MB} MB.",
                                         type="warning")) \
                    .props("flat color=blue-6 text-color=white").classes("kid-upload")

            with ui.card().classes("panel panel-pink w-full gap-3 p-5"):
                with ui.row().classes("items-center gap-3 no-wrap"):
                    ui.label("2").classes("step-num")
                    ui.label("Make a secret password 🔑").classes("step-title")
                p_pass = ui.input("Password (8+ characters)", password=True,
                                  password_toggle_button=True) \
                    .props(INPUT_PROPS).classes("w-full")
                p_pass2 = ui.input("Type the password again", password=True,
                                   password_toggle_button=True) \
                    .props(INPUT_PROPS).classes("w-full")
                ui.label("⚠️ Don't forget this password! If you lose it, nobody can open "
                         "the file again, not even me.").classes("warn")

            with ui.card().classes("panel panel-green w-full gap-3 p-5"):
                with ui.row().classes("items-center gap-3 no-wrap"):
                    ui.label("3").classes("step-num")
                    ui.label("Lock it up! 🔒").classes("step-title")
                with ui.row().classes("gap-3 items-center"):
                    protect_btn = ui.button("🔒  PROTECT IT").props("no-caps unelevated") \
                        .classes("candy candy-green").style("background: #2ecc71 !important")
                    again_btn = ui.button("Download again").props("no-caps unelevated") \
                        .classes("candy-outline").style("background: #fff !important; color: #1d5fd1 !important")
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
                        render_result(False, "😟", "Oops, something went wrong", str(err))
                else:
                    out_name = os.path.basename(name) + ".protected"
                    state["last"] = (out_name, blob)
                    ui.download.content(blob, out_name, "application/octet-stream")
                    again_btn.visible = True
                    p_result.clear()
                    with p_result:
                        render_result(
                            True, "🔒", "Locked up tight!",
                            f"Your file is now a secret code, saved as \"{out_name}\". "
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
            with ui.card().classes("panel panel-blue w-full gap-3 p-5"):
                with ui.row().classes("items-center gap-3 no-wrap"):
                    ui.label("1").classes("step-num")
                    ui.label("Pick the locked file 🔒").classes("step-title")
                ui.label("It ends with .protected").classes("hint")
                r_chosen = ui.label("📂 No file chosen yet.").classes("chosen")

                async def on_restore_upload(e):
                    name, data = await read_upload(e)
                    r_upload.reset()
                    state["restore"] = (name, data)
                    r_chosen.set_text(f"✅ {name}  ({pretty_size(len(data))})")
                    r_chosen.classes(add="ok")

                r_upload = ui.upload(label="📎 Tap here and choose the .protected file",
                                     auto_upload=True, max_files=1,
                                     max_file_size=(MAX_MB + 1) * 1024 * 1024,
                                     on_upload=on_restore_upload,
                                     on_rejected=lambda: ui.notify(
                                         "That file is too big.", type="warning")) \
                    .props("flat color=blue-6 text-color=white").classes("kid-upload")

            with ui.card().classes("panel panel-pink w-full gap-3 p-5"):
                with ui.row().classes("items-center gap-3 no-wrap"):
                    ui.label("2").classes("step-num")
                    ui.label("Say the magic password 🗝️").classes("step-title")
                r_pass = ui.input("Password", password=True, password_toggle_button=True) \
                    .props(INPUT_PROPS).classes("w-full")

            with ui.card().classes("panel panel-orange w-full gap-3 p-5"):
                with ui.row().classes("items-center gap-3 no-wrap"):
                    ui.label("3").classes("step-num")
                    ui.label("Open it! 🔓").classes("step-title")
                restore_btn = ui.button("🔓  RESTORE IT").props("no-caps unelevated") \
                    .classes("candy candy-orange").style("background: #ff9f1c !important")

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
                        render_result(False, "🚫", "Can't open it", str(err))
                except Exception as err:
                    r_result.clear()
                    with r_result:
                        render_result(False, "😟", "Oops, something went wrong", str(err))
                else:
                    ui.download.content(data, name, "application/octet-stream")
                    r_result.clear()
                    with r_result:
                        render_result(
                            True, "🔓", "Unlocked! Welcome back!",
                            f"Your original file \"{name}\" is back and is being downloaded.",
                            [("Restored file", f"{name} ({pretty_size(len(data))})"),
                             ("Restored SHA-256", sha256_of(data))])
                finally:
                    restore_btn.props(remove="loading")

            restore_btn.on_click(do_restore)

        protect_panel.bind_visibility_from(mode, "value", backward=lambda v: v == "protect")
        restore_panel.bind_visibility_from(mode, "value", backward=lambda v: v == "restore")

        ui.label("🏠 Your file stays on your own computer. It is never uploaded to the "
                 "internet and nothing is saved by the app.").classes("footer-pill")


if __name__ in {"__main__", "__mp_main__"}:
    ui.run(title="File Protection Utility", favicon="🔐", dark=False)