from __future__ import annotations
import qnum
from search import Index
from ui import ListNav, Menu, Message, Prompt, Screen, TextView, wrap

class Pick(Screen):
    """A list of (label, payload); Enter calls on_pick(payload); extra single keys call keys[k](payload)."""

    def __init__(self, title, rows, on_pick, keys=None, help='up/down   Enter open   Esc back'):
        self.title, self.rows, self.on_pick, self.keys, self.help = (title, rows, on_pick, keys or {}, help)
        self.nav = ListNav(len(rows))

    def render(self, w, h):
        if not self.rows:
            return ['', '  (nothing here)']
        top, end = self.nav.window(h)
        return [('> ' if i == self.nav.sel else '  ') + self.rows[i][0][:max(10, w - 4)] for i in range(top, end)]

    def key(self, k):
        if self.nav.key(k):
            return None
        if k == 'escape':
            return ('pop', None)
        if not self.rows:
            return None
        pay = self.rows[self.nav.sel][1]
        if k == 'enter':
            return self.on_pick(pay)
        if k in self.keys:
            return self.keys[k](pay)
        return None

def show(title, text, w=76):
    return ('push', TextView(title, wrap(text, w)))
GUIDE = [('Getting help', '`kos help` lists the commands and `kos help COMMAND` explains one. This app has the user guide, tutorials and troubleshooting for the same commands.'), ('What KOS is', 'KOS is a password-first, security-focused Linux OS written in Python. Nothing runs in the background and nothing starts by itself. Every action asks for your password. Apps are sealed .kapp files run in a Landlock and namespace sandbox. Every line typed in the shell is a command: see `kos line`.'), ('Passwords', '`kos setup` chooses your password and `kos passwd` changes it. Each action (running an app, viewing a file, writing a file) asks for the password again, typed for that action. `kos audit` lists every decision and `kos audit --verify` checks the log for tampering.'), ('Installing and running apps', '`kos pack DIR -o APP.kapp` builds an app. `kos install APP.kapp` scans it, then seals and installs it. `kos permit NAME` allows it to run at all; the password is still asked on every launch. `kos run NAME` runs it as a text page, `kos run graphical NAME` draws pixels, `kos run cmd NAME` shows the raw command stream. `kos open NAME` opens one and returns your shell; `kos ps` lists them, `kos attach ID` connects, `kos close ID` stops. `kos list` shows installed apps, `kos remove NAME` removes one, `kos update APP.kapp` installs a newer version (downgrades are refused).'), ('Files', '`kos ls PATH` and `kos cat PATH` browse real folders and zip files without extracting. `kos explore` does the same interactively. `kos view FILE` views a file after the password. `kos write PATH --text T` writes a file; it needs the administrator keyboard and owes a security scan and a disk optimize afterwards (`kos owed`, `kos settle`).'), ('App data and shared folders', 'Each app keeps private data in its own vault; `kos dirs NAME` shows its folders. Apps share only through owned folders: `kos spaces` lists them, `kos grant APP space:NAME --level read` lets an app in (password), `kos grant --list` shows who has access.'), ('Safety checks', '`kos security` checks everything KOS can verify about itself, read-only, no password. `kos doctor` reports kernel protections; without Landlock apps do not start. `kos scan file PATH` scans a file or zip. `kos firmware` reports management processors (Intel ME, AMD PSP, BMC) and whether the OS would boot.'), ('Suite apps and keys', 'The productivity suite apps are .kapp files: `bin/suite list` lists them and `bin/suite build DIR` packs one .kapp per app. Inside an app: Ctrl-Q quits, Esc goes back, Ctrl-N opens the built-in assistant, arrows move, Enter selects, Ctrl-S saves in editors.'), ('Backups', '`kos backup add PATH...` stores files once per content after scanning. `kos backup list` shows them, `kos backup restore ID DIR` puts one back (never overwrites), `kos backup remove ID` forgets one.'), ('Human language and code', '`kos do WORDS...` runs one line of human language as one command; add `--explain` to see how it was understood. `kos exec --code LINE` runs one line of code in the sandbox. `kos line` is the shell.'), ('Extensions, desktop, addresses', '`kos extend NAME` switches an extension or mod on (password); `--list` shows what is on and `--revoke` switches one off. `kos desktop install` installs the taskbar and App Library; `kos boot desktop` starts them (`--graphical` for pixels). `kos go kos://NAME/path` opens an app by address.'), ('Cells, USB, conversion', '`kos cell start NAME --kernel K --initrd I --cpus 2,3` starts a parallel kernel cell; `kos cell list` and `kos cell stop NAME` manage them. `kos usb list` shows disks it would write and `kos usb check IMG` verifies an image. `kos convert PKG.deb -o OUT.kapp` converts a statically linked Debian package. `kos skills --out DIR` makes agent skills.')]
TUTORIALS = [('Run your first app', ['`kos setup`: choose your password.', '`kos pack examples/hello -o hello.kapp`', '`kos install hello.kapp`: it is scanned, then sealed after your password.', '`kos permit hello`: allow it to run.', '`kos run hello`: type the password. The app opens.', 'Answer y to Boot mouse? or Boot keyboard? (with the password) to use them. Ctrl-C copies, Ctrl-V pastes, Ctrl-Q always quits.']), ('Install a suite app', ['`bin/suite build DIR`: packs every app into DIR.', '`kos install DIR/document-editor.kapp`', '`kos permit document-editor`', '`kos run document-editor`. Ctrl-Q quits, Ctrl-N opens the assistant.']), ('Share contacts with another app', ['Install and permit both apps (contact-manager owns the contacts folder).', '`kos grant email-client space:contacts --level read`: type the password.', '`kos spaces`: see who owns it and who has access.', '`kos grant email-client space:contacts --revoke` takes access away.']), ('Back up and restore', ['`kos backup add PATH`: files are scanned, then stored once per content.', '`kos backup list`', '`kos backup restore ID DIR`: a guarded write that never overwrites.', '`kos backup remove ID`']), ("Check the system's health", ['`kos doctor`: which kernel protections this machine has.', '`kos security`: read-only check, no password.', '`kos audit --verify`: is the log intact?', '`kos owed`: does an earlier write still owe a scan or optimize? `kos settle` does it.']), ('Write a file', ['`kos admin status`: is the administrator keyboard booted? (`kos admin boot` boots it)', '`kos write notes.txt --text hello`', '`kos owed`: shows the scan and optimize it owes.', '`kos settle`: does them now.'])]
NODES = {'start': ('What is wrong?', [('An app will not start', 'app'), ('A password, update or scan was refused', 'deny'), ('Writing a file is blocked', 'write'), ('Mouse or keyboard does nothing in an app', 'input'), ('An app cannot reach the network or a shared folder', 'net'), ('The computer will not boot or unlock', 'boot'), ('I am unsure something is safe', 'safe')]), 'app': ('What does it say?', [('SECURITY or tampered', 'tamper'), ('Not permitted', 'permit'), ('Nothing starts at all', 'doctor'), ('The app is not listed', 'install')]), 'deny': ('Which refusal?', [('Wrong password or denied', 'pw'), ('An update was refused', 'update'), ('A scan flagged my file', 'scan')]), 'write': ('Which message?', [('It says writes are owed', 'owed'), ('The administrator keyboard is missing', 'admin')]), 'net': ('Which?', [('An app has no network', 'network'), ('An app cannot see a shared folder', 'grant')])}
LEAVES = {'tamper': ("The app's seal no longer matches: it was modified or damaged.", 'Check it is listed. Remove it and install it again from the original file.', 'kos list'), 'permit': ('The app has not been given permission to run at all.', 'Check the list of permitted apps, then permit it.', 'kos permit NAME'), 'doctor': ('KOS will not start apps if the kernel cannot enforce Landlock.', 'Read which protections are missing.', 'kos doctor'), 'install': ('The app is not installed.', 'Install it, then permit it.', 'kos install APP.kapp'), 'pw': ('The password was refused.', 'Use the password chosen with setup. See what was decided and when. Change it with the current one.', 'kos audit'), 'update': ('Updates must be newer; downgrades are refused. An update that asks for more permissions needs approval again.', 'Check the version, then permit again.', 'kos permit NAME'), 'scan': ('A flagged file is never installed.', 'Scan it yourself to see the finding. Do not install a file you do not trust.', 'kos scan file PATH'), 'owed': ('An earlier write still owes a security scan and a disk optimize, which blocks the next write.', 'See what is owed, then settle it.', 'kos settle'), 'admin': ('Writing needs the elevated administrator keyboard.', 'Check its status, then boot it.', 'kos admin status'), 'input': ('Devices stay off until booted with the password.', 'Answer y to Boot mouse? or Boot keyboard? at launch. Ctrl-Q always quits.', 'kos run NAME'), 'network': ('An app has no network unless its manifest asks and you allow it at launch. On the KOS kernel each address and port also needs a firewall rule (Firewall Management).', "Look at the app's permissions and folders.", 'kos dirs NAME'), 'grant': ('An app is let into a shared folder only after you grant it.', 'See owners and access, then grant it.', 'kos spaces'), 'boot': ('The boot gate refuses when a management processor (ME, PSP, BMC) is running.', 'Read the status and the advice. kos.firmware=warn on the kernel command line boots anyway.', 'kos firmware plan'), 'safe': ('You want to know whether the system is intact.', 'Run the read-only check, then verify the audit log.', 'kos security')}

def help_docs() -> dict:
    d = {f'g{i}': (t, b) for i, (t, b) in enumerate(GUIDE)}
    d.update({f't{i}': (t, '\n'.join((f'{n}. {s}' for n, s in enumerate(st, 1)))) for i, (t, st) in enumerate(TUTORIALS)})
    d.update({f'x{k}': (s, f'{s}\nCheck: {c}\nCommand: {m}') for k, (s, c, m) in LEAVES.items()})
    return d

def help_search(q: str, limit: int=15) -> list:
    docs = help_docs()
    idx = Index({k: t + ' ' + b for k, (t, b) in docs.items()})
    return [(k, docs[k][0]) for k, _, _ in idx.search(q[:80], limit)]

class Tree(Screen):
    title = 'Troubleshooting'
    help = 'up/down   Enter choose   Esc back'

    def __init__(self):
        self.path, self.nav = (['start'], ListNav(len(NODES['start'][1])))

    def render(self, w, h):
        n = self.path[-1]
        if n in LEAVES:
            s, c, m = LEAVES[n]
            return ['', *('  ' + x for x in wrap(s, w - 4)), '', '  Check:', *('    ' + x for x in wrap(c, w - 6)), '', f'  Command:  {m}']
        q, ans = NODES[n]
        return ['', '  ' + q, ''] + [('  > ' if i == self.nav.sel else '    ') + f'{i + 1}. {a}' for i, (a, _) in enumerate(ans)]

    def key(self, k):
        n = self.path[-1]
        if k == 'escape':
            if len(self.path) == 1:
                return ('pop', None)
            self.path.pop()
            self.nav = ListNav(len(NODES[self.path[-1]][1]))
            return None
        if n in LEAVES:
            return None
        ans = NODES[n][1]
        if self.nav.key(k):
            return None
        i = int(k) - 1 if len(k) == 1 and k.isdigit() else self.nav.sel if k == 'enter' else -1
        if 0 <= i < len(ans):
            self.path.append(ans[i][1])
            self.nav = ListNav(len(NODES[ans[i][1]][1]) if ans[i][1] in NODES else 0)
        return None

def kos_help(host, entry=None):

    def doc(k):
        t, b = help_docs()[k]
        return show(t, b)

    def listing(title, keys):
        docs = help_docs()
        return ('push', Pick(title, [(docs[k][0], k) for k in keys], doc))

    def search(q):
        return ('push', Pick(f'Search: {q[:30]}', [(t, k) for k, t in help_search(q)], doc))
    return Menu('KOS Help', [('Search help', lambda: ('push', Prompt('Search', 'Search words', on_done=search))), ('User guide', lambda: listing('User guide', [f'g{i}' for i in range(len(GUIDE))])), ('Tutorials', lambda: listing('Tutorials', [f't{i}' for i in range(len(TUTORIALS))])), ('Troubleshooting (symptom -> checks -> command)', lambda: ('push', Tree()))], ['  Help for KOS and the suite. Commands shown are the real `kos` commands.'])
