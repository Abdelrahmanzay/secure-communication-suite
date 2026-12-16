"""Desktop window for the suite (Tkinter and ttk).  Owner: Jana Wael

Uses scs.net.client.SuiteClient, through scs.gui.logic.SuiteController, for
everything that touches the network. This file only builds widgets and shows
results; the controller's results are read with after(), so widgets change
only on the main thread.
"""
import time
import tkinter as tk
from tkinter import filedialog, ttk
from tkinter import font as tkfont

from scs.gui.logic import BLOCKED, LoginForm, SuiteController

APP_NAME = "Secure Communication Suite"

# Colours: one accent, white panels, light grey background, red only for errors.
ACCENT = "#2f5d8a"
ACCENT_DARK = "#24496d"
BACKGROUND = "#eef1f4"
PANEL = "#ffffff"
TEXT = "#1f2933"
MUTED = "#6b7785"
ERROR = "#c62828"
OK = "#2e7d32"

# Fonts: Tk's default family at these sizes (made in apply_theme).
SIZE = 10
TITLE_SIZE = 16
PAD = 12

RESULTS_MS = 100  # how often finished jobs are read
CHECK_MS = 2000  # how often new messages and users are fetched
MAIN_SIZE = (1000, 660)


def apply_theme(root):
    """Set the clam theme and all styles once. The fonts are returned because
    Tk forgets a font when its Python object is deleted."""
    family = tkfont.nametofont("TkDefaultFont").actual("family")
    for name in ("TkDefaultFont", "TkTextFont", "TkHeadingFont", "TkMenuFont"):
        tkfont.nametofont(name).configure(family=family, size=SIZE)
    fonts = {
        "normal": tkfont.Font(root, family=family, size=SIZE),
        "bold": tkfont.Font(root, family=family, size=SIZE, weight="bold"),
        "small": tkfont.Font(root, family=family, size=SIZE - 1),
        "title": tkfont.Font(root, family=family, size=TITLE_SIZE, weight="bold"),
    }
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(".", background=PANEL, foreground=TEXT, font=fonts["normal"])
    style.configure("Outer.TFrame", background=BACKGROUND)
    style.configure("Status.TLabel", background=BACKGROUND, foreground=MUTED)
    style.configure("Header.TFrame", background=ACCENT)
    style.configure("Header.TLabel", background=ACCENT, foreground=PANEL, font=fonts["bold"])
    style.configure("Title.TLabel", foreground=ACCENT, font=fonts["title"])
    style.configure("Muted.TLabel", foreground=MUTED, font=fonts["small"])
    style.configure("Bold.TLabel", font=fonts["bold"])
    style.configure("TButton", padding=(10, 3))
    style.configure("TEntry", padding=4)
    style.configure("Accent.TButton", background=ACCENT, foreground=PANEL, font=fonts["bold"],
                    bordercolor=ACCENT, lightcolor=ACCENT, darkcolor=ACCENT)
    pressed = [("disabled", MUTED), ("active", ACCENT_DARK)]
    style.map("Accent.TButton", background=pressed, bordercolor=pressed, lightcolor=pressed,
              darkcolor=pressed)
    style.configure("Link.TButton", foreground=ACCENT, borderwidth=0, padding=(0, 4))
    style.map("Link.TButton", background=[("active", PANEL)])
    style.configure("TLabelframe.Label", foreground=ACCENT, font=fonts["bold"])
    style.configure("TNotebook", background=BACKGROUND)
    style.configure("TNotebook.Tab", padding=(18, 6), background=BACKGROUND, foreground=MUTED)
    style.map("TNotebook.Tab", background=[("selected", PANEL)], foreground=[("selected", ACCENT)])
    style.configure("Plain.TEntry", foreground=MUTED, fieldbackground=PANEL, bordercolor=PANEL,
                    lightcolor=PANEL, darkcolor=PANEL, padding=(0, 4))
    style.map("Plain.TEntry", fieldbackground=[("readonly", PANEL)])
    style.configure("Ok.Plain.TEntry", foreground=OK)
    style.configure("Bad.Plain.TEntry", foreground=ERROR)
    return fonts


def labeled_entry(parent, label, variable, show="", browse=None):
    """A label above an entry. browse is 'open', 'save' or 'folder' to add a Browse button."""
    frame = ttk.Frame(parent)
    ttk.Label(frame, text=label).pack(anchor="w")
    row = ttk.Frame(frame)
    row.pack(fill="x", pady=(2, 0))
    ttk.Entry(row, textvariable=variable, show=show, width=34).pack(side="left", fill="x", expand=True,
                                                                     anchor="n")
    if browse:
        button = ttk.Button(row, text="Browse", command=lambda: choose_path(variable, browse))
        button.pack(side="left", padx=(6, 0))
    return frame


def choose_path(variable, kind):
    if kind == "folder":
        path = filedialog.askdirectory()
    elif kind == "save":
        path = filedialog.asksaveasfilename()
    else:
        path = filedialog.askopenfilename()
    if path:  # empty when the dialog was cancelled
        variable.set(path)


class StatusBar(ttk.Frame):
    """A coloured dot and one line of text at the bottom of the window."""

    COLOURS = {"off": MUTED, "ok": OK, "error": ERROR}

    def __init__(self, parent):
        super().__init__(parent, style="Outer.TFrame", padding=(PAD, 6))
        self.dot = tk.Canvas(self, width=10, height=10, background=BACKGROUND, highlightthickness=0)
        self.dot.pack(side="left")
        self.circle = self.dot.create_oval(1, 1, 9, 9, outline="")
        self.text = ttk.Label(self, style="Status.TLabel")
        self.text.pack(side="left", padx=(6, 0))
        self.show("Not connected", "off")

    def show(self, text, state):
        self.dot.itemconfigure(self.circle, fill=self.COLOURS[state])
        self.text.configure(text=text, foreground=ERROR if state == "error" else MUTED)


class LoginScreen(ttk.Frame):
    """Centred card: username, password, certificate box, Log in and Register."""

    def __init__(self, parent, app):
        super().__init__(parent, style="Outer.TFrame", padding=24)
        self.server = tk.StringVar(value="127.0.0.1:9461")
        self.ca_path = tk.StringVar(value="server_data/ca.pem")
        self.home = tk.StringVar(value="client_data")
        self.username = tk.StringVar()
        self.password = tk.StringVar()
        self.use_certificate = tk.BooleanVar()
        self.settings_open = False

        card = ttk.Frame(self, padding=24)
        card.pack()
        ttk.Label(card, text=APP_NAME, style="Title.TLabel").pack()
        ttk.Label(card, text="Encrypted messages and files", style="Muted.TLabel").pack(pady=(0, PAD))
        labeled_entry(card, "Username", self.username).pack(fill="x", pady=(0, PAD))
        labeled_entry(card, "Password", self.password, show="•").pack(fill="x", pady=(0, PAD))
        ttk.Checkbutton(card, text="Log in with my certificate (password is not sent)",
                        variable=self.use_certificate).pack(anchor="w")
        self.log_in_button = ttk.Button(card, text="Log in", style="Accent.TButton",
                                        command=lambda: app.log_in(register=False))
        self.log_in_button.pack(fill="x", pady=(PAD, 4))
        self.register_button = ttk.Button(card, text="Register", style="Link.TButton",
                                          command=lambda: app.log_in(register=True))
        self.register_button.pack()
        self.settings_button = ttk.Button(card, text="▸ Connection settings", style="Link.TButton",
                                          command=self.toggle_settings)
        self.settings_button.pack(anchor="w", pady=(PAD, 0))

        # Collapsed by default: most users never change these.
        self.settings = ttk.Frame(card)
        labeled_entry(self.settings, "Server address", self.server).pack(fill="x", pady=(0, PAD))
        labeled_entry(self.settings, "CA certificate (ca.pem)", self.ca_path, browse="open").pack(
            fill="x", pady=(0, PAD))
        labeled_entry(self.settings, "Data folder", self.home, browse="folder").pack(fill="x")

    def toggle_settings(self):
        self.settings_open = not self.settings_open
        if self.settings_open:
            self.settings.pack(fill="x", pady=(PAD, 0))
            self.settings_button.configure(text="▾ Connection settings")
        else:
            self.settings.pack_forget()
            self.settings_button.configure(text="▸ Connection settings")

    def form(self):
        return LoginForm(self.server.get(), self.ca_path.get(), self.home.get(),
                         self.username.get(), self.password.get(), self.use_certificate.get())

    def set_busy(self, busy):
        state = ["disabled"] if busy else ["!disabled"]
        self.log_in_button.state(state)
        self.register_button.state(state)


class ChatTab(ttk.Frame):
    """Users on the left; fingerprint, conversation and message box on the right."""

    def __init__(self, parent, app):
        super().__init__(parent, padding=PAD)
        self.app = app
        self.names = []  # same order as the list box
        self.fingerprint = tk.StringVar()
        self.message = tk.StringVar()
        self.columnconfigure(1, weight=1)
        self.rowconfigure(2, weight=1)

        ttk.Label(self, text="Users", style="Bold.TLabel").grid(row=0, column=0, sticky="w")
        self.user_list = tk.Listbox(self, width=22, exportselection=False, relief="flat",
                                    background=BACKGROUND, selectbackground=ACCENT,
                                    foreground=TEXT, selectforeground=PANEL,
                                    highlightthickness=0, font=app.fonts["normal"])
        self.user_list.grid(row=1, column=0, rowspan=3, sticky="ns", padx=(0, PAD))
        self.user_list.bind("<<ListboxSelect>>", self.user_clicked)

        self.contact = ttk.Label(self, style="Bold.TLabel")
        self.contact.grid(row=0, column=1, sticky="w")
        # Read-only entry, so the fingerprint can be selected and copied.
        # The small font keeps all 16 groups visible, because people compare the whole text.
        ttk.Entry(self, textvariable=self.fingerprint, state="readonly", style="Plain.TEntry",
                  font=app.fonts["small"]).grid(
            row=1, column=1, sticky="we", pady=(0, 6))

        self.conversation = tk.Text(self, wrap="word", state="disabled", relief="flat", padx=PAD,
                                    pady=PAD, background=BACKGROUND, font=app.fonts["normal"],
                                    height=10)
        self.conversation.grid(row=2, column=1, sticky="nsew")
        # Mine on the right in the accent colour, theirs on the left, blocked in red.
        self.conversation.tag_configure("mine", justify="right", foreground=ACCENT,
                                        lmargin1=120, lmargin2=120)
        self.conversation.tag_configure("theirs", rmargin=120)
        self.conversation.tag_configure("blocked", foreground=ERROR, rmargin=120)
        self.conversation.tag_configure("meta", foreground=MUTED, font=app.fonts["small"], spacing1=8)

        bottom = ttk.Frame(self)
        bottom.grid(row=3, column=1, sticky="we", pady=(8, 0))
        entry = ttk.Entry(bottom, textvariable=self.message)
        entry.pack(side="left", fill="x", expand=True)
        entry.bind("<Return>", self.send_text)
        ttk.Button(bottom, text="Send", style="Accent.TButton", command=self.send_text).pack(
            side="left", padx=(6, 0))
        ttk.Button(bottom, text="Send file", command=self.send_file).pack(side="left", padx=(6, 0))

    def show_users(self, names, selected):
        self.names = names
        self.user_list.delete(0, "end")
        for name in names:
            self.user_list.insert("end", name)
        if BLOCKED in names:
            self.user_list.itemconfigure(names.index(BLOCKED), foreground=ERROR)
        if selected in names:
            self.user_list.selection_set(names.index(selected))

    def user_clicked(self, _event):
        chosen = self.user_list.curselection()
        if chosen:
            self.app.select_user(self.names[chosen[0]])

    def show_conversation(self, name, lines):
        self.contact.configure(text=name)
        self.conversation.configure(state="normal")
        self.conversation.delete("1.0", "end")
        for line in lines:
            stamp = time.strftime("%H:%M", time.localtime(line.when))
            self.conversation.insert("end", f"{line.who}  {stamp}\n", (line.kind, "meta"))
            self.conversation.insert("end", f"{line.text}\n", line.kind)
        self.conversation.configure(state="disabled")
        self.conversation.see("end")

    def send_text(self, _event=None):
        problem = self.app.controller.send_text(self.app.selected, self.message.get())
        if self.app.start(problem, "Sending..."):
            self.message.set("")

    def send_file(self):
        path = filedialog.askopenfilename(title="File to send")
        if path:
            self.app.start(self.app.controller.send_file(self.app.selected, path), "Sending the file...")


class FilesTab(ttk.Frame):
    """Encrypt or decrypt a file with a stored key, and check a file's SHA-256."""

    def __init__(self, parent, app):
        super().__init__(parent, padding=(PAD, 6))
        self.app = app
        self.store = tk.StringVar(value="my.keystore")
        self.passphrase = tk.StringVar()
        self.key_name = tk.StringVar()
        self.source = tk.StringVar()
        self.destination = tk.StringVar()
        self.hash_path = tk.StringVar()
        self.expected = tk.StringVar()
        self.digest = tk.StringVar()

        crypt = ttk.LabelFrame(self, text="Encrypt / decrypt a file", padding=(PAD, 6))
        crypt.pack(fill="x")
        crypt.columnconfigure((0, 1), weight=1, uniform="half")
        ttk.Label(crypt, text="Protects a file on disk with an AES key from your key store.",
                  style="Muted.TLabel").grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
        put_field(labeled_entry(crypt, "Key store", self.store, browse="open"), 1, 0)
        put_field(labeled_entry(crypt, "Passphrase", self.passphrase, show="•"), 1, 1)
        put_field(labeled_entry(crypt, "Key name", self.key_name), 2, 0)
        put_field(labeled_entry(crypt, "Input file", self.source, browse="open"), 3, 0)
        put_field(labeled_entry(crypt, "Output file", self.destination, browse="save"), 3, 1)
        buttons = ttk.Frame(crypt)
        buttons.grid(row=4, column=1, sticky="e")
        ttk.Button(buttons, text="Decrypt", command=lambda: self.crypt(False)).pack(side="right")
        ttk.Button(buttons, text="Encrypt", style="Accent.TButton",
                   command=lambda: self.crypt(True)).pack(side="right", padx=(0, 6))

        check = ttk.LabelFrame(self, text="Check a file's SHA-256", padding=(PAD, 6))
        check.pack(fill="x", pady=(6, 0))
        check.columnconfigure((0, 1), weight=1, uniform="half")
        ttk.Label(check, text="Shows whether a file is exactly the one that was published.",
                  style="Muted.TLabel").grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
        put_field(labeled_entry(check, "File", self.hash_path, browse="open"), 1, 0)
        put_field(labeled_entry(check, "Expected SHA-256 (optional)", self.expected), 1, 1)
        ttk.Label(check, text="Result").grid(row=2, column=0, sticky="w")
        row = ttk.Frame(check)
        row.grid(row=3, column=0, columnspan=2, sticky="we")
        # read-only, so the hash can be selected and copied; green or red after a comparison
        self.result = ttk.Entry(row, textvariable=self.digest, state="readonly", style="Plain.TEntry")
        self.result.pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Check", style="Accent.TButton", command=self.check).pack(side="left")

    def crypt(self, encrypt):
        problem = self.app.controller.crypt_file(encrypt, self.store.get(), self.passphrase.get(),
                                                 self.key_name.get(), self.source.get(),
                                                 self.destination.get())
        self.app.start(problem, "Encrypting..." if encrypt else "Decrypting...")

    def check(self):
        problem = self.app.controller.check_file(self.hash_path.get(), self.expected.get())
        self.app.start(problem, "Computing the SHA-256...")

    def show_hash(self, digest, matches):
        self.digest.set(digest)
        styles = {None: "Plain.TEntry", True: "Ok.Plain.TEntry", False: "Bad.Plain.TEntry"}
        self.result.configure(style=styles[matches])


class KeysTab(ttk.Frame):
    """Create a key store, manage its AES keys, and share them with other users."""

    COLUMNS = (("name", "Key", 300), ("kind", "Type", 90), ("version", "Version", 90),
               ("created", "Created", 260))

    def __init__(self, parent, app):
        super().__init__(parent, padding=(PAD, 6))
        self.app = app
        self.store = tk.StringVar(value="my.keystore")
        self.passphrase = tk.StringVar()
        self.name = tk.StringVar()
        self.person = tk.StringVar()
        self.received = tk.StringVar()

        top = ttk.LabelFrame(self, text="Key store", padding=(PAD, 6))
        top.pack(fill="x")
        top.columnconfigure((0, 1), weight=1, uniform="half")
        put_field(labeled_entry(top, "Key store file", self.store, browse="open"), 0, 0)
        put_field(labeled_entry(top, "Passphrase", self.passphrase, show="•"), 0, 1)
        buttons = ttk.Frame(top)
        buttons.grid(row=1, column=1, sticky="e")
        ttk.Button(buttons, text="Create new", command=self.create).pack(side="right")
        ttk.Button(buttons, text="Open", style="Accent.TButton",
                   command=lambda: self.run("list", "Opening the key store...")).pack(
            side="right", padx=(0, 6))

        # packed before the list, so a small window shrinks the list and not the buttons
        share = ttk.LabelFrame(self, text="Share with another user", padding=(PAD, 6))
        share.pack(side="bottom", fill="x", pady=(6, 0))
        share.columnconfigure((0, 1), weight=1, uniform="half")
        to = ttk.Frame(share)
        ttk.Label(to, text="Send the selected key to").pack(anchor="w")
        row = ttk.Frame(to)
        row.pack(fill="x", pady=(2, 0))
        self.people = ttk.Combobox(row, textvariable=self.person, state="readonly")
        self.people.pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Send key", style="Accent.TButton", command=self.share).pack(
            side="left", padx=(6, 0))
        put_field(to, 0, 0)
        put_field(labeled_entry(share, "Received key file (.sealedkey)", self.received, browse="open"), 0, 1)
        ttk.Button(share, text="Save under the name above", command=self.receive).grid(
            row=1, column=1, sticky="e")

        actions = ttk.Frame(self)
        actions.pack(side="bottom", fill="x", pady=(6, 0))
        ttk.Label(actions, text="Key name").pack(side="left")
        ttk.Entry(actions, textvariable=self.name, width=24).pack(side="left", padx=6)
        for text, action, working in (("New key", "new", "Creating the key..."),
                                      ("Rotate", "rotate", "Rotating the key..."),
                                      ("Delete", "delete", "Deleting the key...")):
            ttk.Button(actions, text=text,
                       command=lambda a=action, w=working: self.run(a, w)).pack(side="left", padx=(0, 6))

        self.table = ttk.Treeview(self, columns=[c[0] for c in self.COLUMNS], show="headings", height=4)
        for column, title, width in self.COLUMNS:
            self.table.heading(column, text=title, anchor="w")
            self.table.column(column, width=width, anchor="w")
        self.table.pack(fill="both", expand=True, pady=(6, 0))
        self.table.bind("<<TreeviewSelect>>", self.row_clicked)

    def run(self, action, working, extra=""):
        problem = self.app.controller.manage_keys(action, self.store.get(), self.passphrase.get(),
                                                  self.name.get().strip(), extra)
        self.app.start(problem, working)

    def create(self):
        problem = self.app.controller.create_store(self.store.get(), self.passphrase.get())
        self.app.start(problem, "Creating the key store...")

    def share(self):
        self.run("share", "Sending the key...", self.person.get())

    def receive(self):
        self.run("import", "Saving the key...", self.received.get())

    def row_clicked(self, _event):
        chosen = self.table.selection()
        if chosen:
            self.name.set(self.table.item(chosen[0], "values")[0])

    def show_people(self, names):
        self.people.configure(values=[name for name in names if name != BLOCKED])

    def show_keys(self, keys):
        self.table.delete(*self.table.get_children())
        for key in keys:
            created = key["created"][:16].replace("T", " ") + " UTC"
            self.table.insert("", "end", values=(key["name"], key["kind"], key["version"], created))


def put_field(widget, row, column):
    """Same spacing for every field in a two-column grid."""
    widget.grid(row=row, column=column, sticky="nwe", padx=(0, PAD) if column == 0 else 0, pady=(0, 8))


class MainScreen(ttk.Frame):
    """Header bar with name, user and Log out, then the Chat, Keys and Files tabs."""

    def __init__(self, parent, app):
        super().__init__(parent, style="Outer.TFrame")
        header = ttk.Frame(self, style="Header.TFrame", padding=(PAD, 8))
        header.pack(fill="x")
        ttk.Label(header, text=APP_NAME, style="Header.TLabel").pack(side="left")
        ttk.Button(header, text="Log out", command=app.log_out).pack(side="right")
        self.user = ttk.Label(header, style="Header.TLabel")
        self.user.pack(side="right", padx=PAD)
        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=PAD, pady=(PAD, 0))
        self.chat = ChatTab(notebook, app)
        self.keys = KeysTab(notebook, app)
        self.files = FilesTab(notebook, app)
        notebook.add(self.chat, text="Chat")
        notebook.add(self.keys, text="Keys")
        notebook.add(self.files, text="Files")


class SuiteApp:
    """Owns the window and the controller, switches screens and shows results."""

    def __init__(self, root, controller=None):
        self.root = root
        root.title(APP_NAME)
        root.configure(background=BACKGROUND)
        self.fonts = apply_theme(root)
        self.controller = controller or SuiteController()
        self.selected = None  # person whose conversation is open
        self.status = StatusBar(root)
        self.status.pack(side="bottom", fill="x")  # packed first so it is never squeezed out
        self.login = LoginScreen(root, self)
        self.main = MainScreen(root, self)
        self.handlers = {
            "logged_in": self.on_logged_in, "logged_out": self.on_logged_out,
            "checked": self.on_checked, "sent": self.on_sent, "fingerprint": self.on_fingerprint,
            "file_done": self.on_file_done, "hash": self.on_hash, "keys": self.on_keys,
            "error": self.on_error,
        }
        self.show_screen(self.login, None)
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(RESULTS_MS, self.read_results)
        root.after(CHECK_MS, self.check_messages)

    def show_screen(self, screen, size):
        """Show one screen and centre the window; size None lets Tk fit the window to it."""
        for other in (self.login, self.main):
            other.pack_forget()
        screen.pack(fill="both", expand=True)
        self.root.geometry(f"{size[0]}x{size[1]}" if size else "")
        self.root.update_idletasks()  # let Tk work out the window's size first
        width = size[0] if size else self.root.winfo_reqwidth()
        height = size[1] if size else self.root.winfo_reqheight()
        x = (self.root.winfo_screenwidth() - width) // 2
        # the screen height includes the taskbar; keep 80 px for it and the title bar
        y = max(0, (self.root.winfo_screenheight() - height - 80) // 2)
        self.root.geometry(f"+{x}+{y}")

    def connection_state(self):
        return "ok" if self.controller.username else "off"

    def start(self, problem, working_text):
        """Show a mistake in the input at once, or say that the job has started."""
        if problem:
            self.status.show(problem, "error")
            return False
        self.status.show(working_text, self.connection_state())
        return True

    # ------------------------------------------------------------ actions

    def log_in(self, register):
        text = "Creating your keys and account..." if register else "Connecting..."
        if self.start(self.controller.log_in(self.login.form(), register), text):
            self.login.set_busy(True)

    def log_out(self):
        self.controller.log_out()

    def select_user(self, name):
        self.selected = name
        self.main.chat.show_conversation(name, self.controller.conversations.get(name, []))
        if name == BLOCKED:
            self.main.chat.fingerprint.set("Messages that failed a check. Their sender is unknown.")
        else:
            self.main.chat.fingerprint.set("Fingerprint: checking the certificate...")
            self.controller.select_user(name)

    def check_messages(self):
        self.controller.check_messages()
        self.root.after(CHECK_MS, self.check_messages)

    def read_results(self):
        for event, value in self.controller.poll():
            self.handlers[event](value)
        self.root.after(RESULTS_MS, self.read_results)

    def close(self):
        self.controller.stop()
        self.root.destroy()

    # ------------------------------------------------------------ results

    def on_logged_in(self, username):
        self.login.set_busy(False)
        self.login.password.set("")  # do not keep the password in the window
        self.main.user.configure(text=username)
        self.selected = None
        self.main.chat.show_users([], None)
        self.main.chat.show_conversation("Choose a user on the left", [])
        self.main.chat.fingerprint.set("")
        self.show_screen(self.main, MAIN_SIZE)
        self.status.show(f"Connected as {username}", "ok")
        self.controller.check_messages()  # fill the user list now, not in 2 seconds

    def on_logged_out(self, _value):
        self.show_screen(self.login, None)
        self.status.show("Logged out", "off")

    def on_checked(self, contacts):
        self.main.chat.show_users(self.controller.users, self.selected)
        self.main.keys.show_people(self.controller.users)
        if self.selected in contacts:
            lines = self.controller.conversations[self.selected]
            self.main.chat.show_conversation(self.selected, lines)
        if BLOCKED in contacts:
            reason = self.controller.conversations[BLOCKED][-1].text
            self.status.show(f"A message was blocked: {reason}", "error")

    def on_sent(self, contact):
        if contact == self.selected:
            self.main.chat.show_conversation(contact, self.controller.conversations[contact])
        self.status.show(f"Sent to {contact}", "ok")

    def on_fingerprint(self, value):
        name, fingerprint = value
        if name == self.selected:
            self.main.chat.fingerprint.set(f"Fingerprint: {fingerprint}")

    def on_file_done(self, text):
        self.status.show(text, self.connection_state())

    def on_keys(self, value):
        text, keys = value
        self.main.keys.show_keys(keys)
        self.status.show(text, self.connection_state())

    def on_hash(self, value):
        digest, matches = value
        self.main.files.show_hash(digest, matches)
        if matches is False:
            self.status.show("The file does NOT match the expected SHA-256. Do not trust it.", "error")
        elif matches:
            self.on_file_done("The file matches the expected SHA-256.")
        else:
            self.on_file_done("SHA-256 computed")

    def on_error(self, text):
        self.login.set_busy(False)
        self.status.show(text, "error")


def main() -> None:
    """Open the main window and run until it is closed."""
    root = tk.Tk()
    SuiteApp(root)
    root.mainloop()
