# kosdrive - a KOS computer as a remote drive

The **KOS computer** keeps the system and the files. The **computer in front of you** does the computing and the
graphics. It is not a remote desktop and not a shell: only files cross the wire, encrypted.

Put an HTML file in the shared folder and your screen's computer draws it, with its own processor and graphics chip.
The same folder opens in a file manager like any network drive.

Needs Python 3.9 or newer and `pip install cryptography` on the computer in front of you.

## Once: link the two computers

On the KOS computer. `devices.pair`, `sync.share` and `sync.serve` are KOS apps (`store/apps/devices` and
`store/apps/sync` say how to install them); each asks for your password in the OS's own prompt.

1. In the Firewall app, allow the app `sync`, `tcp`, `listen`, on this computer's own network address and a port, for
   example `192.168.1.20` and `7007`. Everything is blocked until you do.
2. `devices.pair`: give the computer a name, choose `listen`, and the same address and port.
3. `sync.share`: choose a folder and give it a name, for example `drive`.

On the other computer, from this folder, while `devices.pair` is waiting:

```
python -m kosdrive pair 192.168.1.20 7007
```

Both screens show a 6-digit code. Say yes only if they are the same.

## Every time

On the KOS computer run `sync.serve` (same address and port). Within two minutes, on the other computer:

```
python -m kosdrive open 192.168.1.20 7007 drive
```

The KOS computer asks for your password to let the folder be read, and once more at the first change. Then a browser
opens the drive. To use it in a file manager, give it the address that was printed:

* **macOS**: Finder, Go, Connect to Server.
* **Windows**: This PC, Map network drive, "Connect to a Web site".
* **Linux**: Files, Other Locations, with `dav://` in place of `http://`.

`--read-only` refuses every change. Ctrl-C closes the drive.

## Pages

Give each page a folder of its own: `spin/index.html` opens at `spin/`. `example/spin` is one to copy; it draws with
WebGL 2.

A page can use JavaScript, WebAssembly, workers, WebGL, and any file in its own folder or below. It cannot reach the
web, read a file outside its folder, or change the drive. A page at the top of the drive has the whole drive as its
folder, so keep pages you did not write in folders of their own. Two things follow from the browser treating each page
as a stranger: an image used as a WebGL texture needs `crossorigin` on it, and there is no `localStorage`.

## What keeps it safe

* Between the computers: the KOS link (`docs/SYNC.md`), with both keys pinned when you paired. A computer that is not
  linked is turned away before anything is asked.
* On the KOS computer: the password, an audit line for every request, a firewall rule, and the sync folder's own checks
  (no path out of the folder, no symlinks, nothing written until its hash matches, the old version kept in `.kos-trash`).
* On the other computer: the drive is only on `127.0.0.1`, behind a secret address that is new every time, and refuses
  any change asked for by a web page. The key file is sealed under a password. Nothing from the drive is written to its
  disk by this program, and browsers are told not to keep it; a file manager or an editor may keep copies of its own.

## What it does not do

* **Tried on Linux only**, with Chromium and the WebDAV client `cadaver`, both computers being one machine. Finder,
  Windows Explorer, Firefox, Safari and two real computers were not tried.
* **WebRTC is not blocked.** Browsers have no switch for it here, so a hostile page could leak files from its own folder.
* Any program running as you on the other computer that learns the address can use the drive while it is open.
* One connection at a time. When it ends, run `sync.serve` again.
* A file is saved whole, up to 256 MiB. Windows may complain that extra file properties are not kept.
* A page cannot save anything back to the drive.
* No discovery: you type the address.
