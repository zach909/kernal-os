"""The Store catalogue: every function in docs/REQUESTED_DEFAULT_APPS (the user's per-device list), merged
by what it *does* (rule 6: one app per function), with the devices that ship it and an honest scope.

scope  full     does the whole job as a single-user, offline app
       partial  does a real, useful part of it (the note says what is missing)
       shell    a screen that says what the app is for and why it cannot do it yet; no pretend behaviour

Whole numbers only (rule 1): this file holds text and small integers."""

DEVICES = {"AND": "Android phone", "IOS": "iPhone (iOS)", "MAC": "Mac (macOS)", "WIN": "Windows 11",
           "LIN": "Linux desktop", "VIS": "Apple Vision Pro", "GVR": "Google VR (historical)",
           "GLS": "Google Glass (historical)", "IGL": "iGlasses (proposed concept, not a real product)",
           "VAR": "VR / AR headset (your VR / AR list)", "DSK": "Desktop computer (your desktop list)",
           "GEN": "Phone or computer (your function list)", "OFC": "Office and business (your productivity lists)",
           "FIL": "File viewers and editors (your file list)", "NIF": "Neural interface (your neural list)"}

NEEDS = {
    "net": "network access. Every connection is blocked by default; this app would need a manifest permission and a firewall rule for one host, port and protocol, plus a service to talk to",
    "cam": "a camera. Apps never open devices; the OS would have to read one and hand frames over, and no command does that yet",
    "aud": "a microphone or speaker. Apps never open devices and KOS has no audio command yet",
    "sens": "motion, compass or location sensors. Apps never open devices and KOS has no sensor command yet",
    "radio": "radio hardware (Wi-Fi, Bluetooth, cellular). Only the OS may touch hardware and it exposes no such command to apps yet",
    "gfx": "3D, augmented or virtual-reality display. KOS draws a text screen and a 2D canvas only",
    "osread": "system state (processes, disks, logs, drivers, updates). No OS service reads these for an app yet",
    "acct": "an online account and the service behind it, which this repository does not provide",
    "file": "files outside the app's own storage. That needs a service with a password prompt, which is not built for this",
    "media": "decoding and playing audio or video. KOS has no media decoder and no audio command",
    "ai": "a model. The built-in agent is a separate app and an app cannot hand it a question",
    "hw": "a device the OS would have to open for the app (a printer, scanner, disc drive or instrument). Apps never open devices and KOS has no command for this yet",
    "render": "a web rendering engine. KOS has a text browser only, and an app cannot start one",
    "run": "running other programs or code for the user. Anything that runs code must pass the proof gate, and no service lets an app start a process",
    "neural": "a neural interface: electrodes or other sensors on a person, real-time decoding and a safe closed loop. Apps never open devices and KOS has no neural command",
}

# id, title, archetype, devices, needs-key (shell only), what it is for, pointer (optional), note for the catalogue
E = []


def add(i, title, arch, dev, needs="", does="", see="", note="", asks=()):
    E.append(dict(id=i, title=title, arch=arch, dev=dev.split(), needs=needs, does=does, see=see, note=note,
                  asks=list(asks)))


ALL = "AND IOS MAC WIN LIN VIS GVR GLS IGL"
# --- apps that do a real, offline job -------------------------------------------------------------------
add("calculator", "Calculator", "calc", "AND IOS MAC WIN LIN",
    does="Exact arithmetic: + - * / and brackets on whole numbers and fractions; answers are shown as 7/2, never 3.5.",
    note="Exact fractions only, no decimals (rule 6). No scientific functions, no memory.")
add("clock", "Clock", "clock", "AND IOS MAC WIN LIN IGL",
    does="UTC time and date, a world clock in whole and half-hour offsets, and a stopwatch.",
    note="Shows the time when you press a key: an app gets no clock ticks, so it does not count live. No alarms or timers.")
add("calendar", "Calendar", "calendar", "AND IOS MAC WIN LIN VIS GLS IGL",
    does="A month grid for any year, today marked, with left/right for months and up/down for years.",
    note="Dates only: no events, invitations or accounts. Uses UTC for 'today'.")
add("contacts", "Contacts", "contacts", "AND IOS MAC GLS IGL VIS",
    does="Name, phone and email records kept in the app's own storage.",
    note="Local only: no sync, groups, photos or merging. Not shared with other apps (no shared folder).")
add("notes", "Notes", "notes", "AND IOS MAC WIN VIS",
    does="Short text notes kept in the app's own storage: add, read, delete.",
    note="Plain text, 400 characters per note, 200 notes. No formatting, folders, search or sync.")
add("text-editor", "Text Editor", "notes", "MAC WIN LIN",
    does="Scratch text buffers (Text Editor, Notepad and TextEdit are one function).",
    note="Stored in the app's own storage, not as files: it cannot open or save a file on disk (needs a file service).")
add("journal", "Journal", "notes", "IOS",
    does="Dated diary entries: each is stamped with today's UTC date.",
    note="Plain text, no photos, places, prompts or reminders.")
add("reminders", "Reminders", "checklist", "IOS MAC VIS IGL",
    does="A checklist: add items, tick them off, delete them.",
    note="No due dates, alerts, lists or repeats: nothing here can wake an app at a time.")
add("passwords", "Passwords", "secrets", "IOS MAC LIN",
    does="Keeps name/secret pairs in the OS's own passwords store (the 'passwords' permission). Secrets are hidden until you press enter.",
    note="The OS keeps them in clear on the LUKS volume today (README gaps table, rule 8). No autofill, no generator, no breach checks.")
add("characters", "Characters", "chars", "WIN LIN MAC",
    does="Browse Unicode by code point with names (Character Map, Characters and the character viewer are one function).",
    note="Browse only: it cannot paste into another app. Names come from Python's Unicode database.")
add("unit-converter", "Unit Converter", "units", "IOS",
    does="Converts length, mass and temperature exactly, as fractions.",
    note="Three families only. Not the camera ruler that Measure is (see `measure`).")
add("app-store", "App Store", "catalog", "AND IOS WIN LIN GVR",
    does="Lists every app in the Store with what it does and how much of the job it really does.",
    note="A list only: it cannot install anything (`kos install` asks the password; no service lets an app do that).")

# --- screens that cannot do their job yet ---------------------------------------------------------------
S = add
S("phone", "Phone", "info", "AND IOS WIN GLS IGL", "radio", "Place and answer calls.", note="Needs a modem and audio.")
S("messages", "Messages", "info", ALL.replace("LIN ", "").replace("WIN ", ""), "net", "Send and read text messages and chats.")
S("video-calls", "Video Calls", "info", "AND IOS WIN GLS", "net", "Video calling (FaceTime, Meet, Teams, Video Calling are one function).")
S("mail", "Mail", "info", "AND IOS MAC WIN LIN VIS", "net", "Read and write email (Mail, Gmail, Outlook and Thunderbird are one function).", see="`email-client` in the productivity suite (`bin/suite list`) is a local mail app with no network")
S("browser", "Browser", "info", "AND IOS MAC WIN LIN VIS GVR", "net", "Browse websites (Chrome, Safari, Edge, Firefox and the VR browser are one function).", see="`examples/web` is KOS's own text browser: https only, certificates checked, firewall rule per host")
S("search", "Search", "info", "GLS IGL", "net", "Search the web by typing or speaking.", see="Ctrl-N in any suite app, or `/` in the App Library, searches installed apps, commands and files (never the web)")
add("camera", "Camera", "camera", "AND IOS MAC WIN LIN VIS GLS IGL",
    does="Lists the cameras the OS can see and takes one still picture, drawn as text (Camera, Photo Booth, Photo and Video Capture are one function).",
    note="One greyscale still, 128 x 96, drawn as text: no video, no colour, no saving (no write service). The camera opens only for the one capture and each capture asks your password. Written against the documented camera.capture answer and tested with a stand-in: not yet run against a real camera.")
S("photos", "Photos", "info", "AND IOS MAC WIN LIN VIS GVR", "media", "View and organise pictures (Photos, Preview, Image Viewer, Shotwell, VR Photos).", note="`Canvas.image` can draw pixels, but there is no image decoder app yet.")
S("video-player", "Video Player", "info", "MAC WIN LIN GVR IGL", "media", "Play video (QuickTime Player, Media Player, Videos, VR Cinema and Videos).")
S("tv", "TV", "info", "AND IOS MAC VIS", "net", "Watch shows and films from a streaming service (Apple TV, Google TV, TV).")
S("youtube", "YouTube", "info", "AND GVR", "net", "Watch video from YouTube (YouTube and YouTube VR).")
S("music", "Music", "info", "AND IOS MAC WIN LIN VIS IGL", "media", "Play a music library and streams (Music, YouTube Music, Rhythmbox).")
S("podcasts", "Podcasts", "info", "IOS MAC VIS IGL", "net", "Follow and play podcasts.")
S("books", "Books", "info", "IOS MAC VIS", "acct", "Read books and listen to audiobooks.")
S("news", "News", "info", "AND IOS MAC VIS", "net", "Read headlines.")
S("stocks", "Stocks", "info", "IOS MAC VIS", "net", "Watch share prices.")
S("weather", "Weather", "info", "IOS MAC IGL", "net", "Forecasts for your places.")
S("maps", "Maps", "info", "AND IOS MAC WIN GLS IGL VIS", "net", "Maps and directions (Maps, Google Maps, Directions).")
S("navigation", "Navigation", "info", "GLS IGL", "sens", "Turn-by-turn guidance while you move.", note="Needs location sensors and a map source.")
S("street-view", "Street View", "info", "GVR", "net", "Look around streets in 360 degrees.")
S("translate", "Translate", "info", "IOS GLS IGL", "net", "Translate text and speech (Translate, Translation).")
S("voice-assistant", "Voice Assistant", "info", "AND IOS MAC GLS IGL", "ai", "Answer spoken requests (Siri, Google Assistant, Gemini, Voice Commands).", see="The built-in agent (`kos agent`) is KOS's assistant; it works on this computer's model only")
S("voice-memos", "Voice Memos", "info", "AND IOS MAC WIN", "aud", "Record and play back short audio.")
S("live-captions", "Live Captions", "info", "IGL", "aud", "Show speech as text as it happens.")
S("visual-search", "Visual Search", "info", "IGL", "cam", "Recognise objects and read text the camera sees (Visual Search, Object and Text Recognition).")
add("magnifier", "Magnifier", "magnifier", "IOS",
    does="Takes one still picture with a camera and zooms into it from 1 to 4 times, panning with the arrow keys.",
    note="Magnifies one greyscale still (160 x 120), not live video: each new picture asks your password, and zoom shows the pixels the camera gave, not extra detail. Written against the documented camera.capture answer and tested with a stand-in: not yet run against a real camera.")
S("measure", "Measure", "info", "IOS", "cam", "Measure real objects with the camera and motion sensors.", see="`unit-converter` converts units exactly, but does not measure anything")
S("compass", "Compass", "info", "IOS", "sens", "Show which way you face.")
S("wallet", "Wallet", "info", "AND IOS", "acct", "Cards, passes and payments.", note="A wallet is a payment surface: not built, and not something to fake.")
S("health", "Health", "info", "IOS", "sens", "Health records and measurements.")
S("fitness", "Fitness", "info", "IOS", "sens", "Activity and workout tracking.")
S("find-my", "Find My", "info", "IOS MAC", "net", "Locate your devices.")
S("safety", "Safety", "info", "AND", "radio", "Emergency contacts, check-ins and SOS.")
S("device-health", "Device Health Services", "info", "AND", "osread", "Report battery, storage and device health.")
S("freeform", "Freeform", "info", "IOS MAC VIS", "gfx", "A free-form whiteboard of text, shapes and pictures.", note="Needs pointer drawing on a 2D canvas; the canvas exists but no whiteboard app does yet.")
S("paint", "Paint", "info", "WIN", "gfx", "Draw and edit pictures.")
S("shortcuts", "Shortcuts", "info", "IOS MAC VIS", "osread", "Chain actions of other apps into a shortcut (Shortcuts, Automator).", note="Apps never call each other (soft rule), so this would need a design of its own.")
S("script-editor", "Script Editor", "info", "MAC", "osread", "Write and run automation scripts.", note="Anything that runs code must pass the proof gate; a script runner would need its own design.")
S("files", "Files", "info", "AND IOS MAC WIN LIN VIS", "file", "Browse and manage files (Files, Finder, File Explorer).", see="`kos ls`, `kos cat` and `kos explore`")
S("cloud-drive", "Cloud Drive", "info", "AND WIN", "acct", "Files kept online (Google Drive, OneDrive).")
S("document-viewer", "Document Viewer", "info", "MAC LIN", "file", "Read PDFs and documents (Preview, Document Viewer).")
S("document-scanner", "Document Scanner", "info", "LIN", "cam", "Scan paper into a file.")
S("archive-manager", "Archive Manager", "info", "LIN", "file", "Open and make zip and tar archives.")
S("screenshot", "Screenshot", "info", "MAC WIN LIN", "osread", "Capture the screen (Screenshot, Snipping Tool).", note="The trusted password overlay must never be capturable by an app, so this is the OS's decision.")
S("fonts", "Fonts", "info", "MAC LIN", "osread", "Browse installed fonts (Font Book, Fonts).")
S("task-manager", "Task Manager", "info", "MAC WIN LIN", "osread", "Show running programs and their load (Activity Monitor, Task Manager, System Monitor, Resource Monitor).", see="`kos activity` and the System Information app (`apps/kernel`)")
S("disk-utility", "Disk Utility", "info", "MAC WIN LIN", "osread", "Inspect and repair disks (Disk Utility, Disks, Disk Management, Disk Usage Analyzer).")
S("logs", "Logs", "info", "MAC LIN", "osread", "Read system logs (Console, Logs).", see="`kos audit --verify` for the OS audit log")
S("startup-apps", "Startup Applications", "info", "WIN LIN", "osread", "Choose what starts at boot (System Configuration, Startup Applications).")
S("software-updater", "Software Updater", "info", "LIN", "net", "Install updates.")
S("firmware-updater", "Firmware Updater", "info", "LIN", "radio", "Update device firmware.", see="`kos firmware` and `kos fwflash`")
S("drivers", "Additional Drivers", "info", "LIN", "osread", "Choose drivers for hardware.")
S("language-support", "Language Support", "info", "LIN", "osread", "Choose display languages and input methods.")
S("power-stats", "Power Statistics", "info", "LIN", "osread", "Show battery and power use.")
S("battery", "Battery", "info", "IGL", "osread", "Battery level and charging.")
S("settings", "Settings", "info", "AND IOS MAC WIN LIN VIS GVR GLS IGL", "osread", "The device settings screen. Each setting with a screen of its own is its own app.", see="`mouse`, `keyboard`, `display` and `wallpaper` are KOS's setting apps today")
S("wifi", "Wi-Fi", "info", "GLS", "radio", "Join Wi-Fi networks (Wi-Fi Setup).")
S("bluetooth", "Bluetooth", "info", "GLS", "radio", "Pair Bluetooth devices (Bluetooth Setup).")
S("device-setup", "Device Setup", "info", "GLS", "osread", "First-run setup of a device.")
S("device-pairing", "Device Pairing", "info", "IGL", "radio", "Pair accessories.", see="`device-chooser` boots the mouse and keyboard with the password")
S("privacy-controls", "Privacy Controls", "info", "IGL", "osread", "Choose which apps may use which parts of the device.", see="`kos permit`, `kos grant` and `kos secure`")
S("security-center", "Security Center", "info", "WIN", "osread", "Virus and threat status (Windows Security).", see="`kos secure` and the install-time scanner")
S("notifications", "Notifications", "info", "GLS IGL", "osread", "Show alerts from apps.", note="Apps never call each other, so a notification centre needs its own design.")
S("game-bar", "Game Bar", "info", "WIN", "gfx", "Overlay for capture and game stats (Xbox Game Bar).")
S("remote-desktop", "Remote Desktop", "info", "WIN LIN", "net", "Control another computer (Quick Assist, Remote Desktop, Remmina).")
S("bittorrent", "BitTorrent", "info", "LIN", "net", "Download files over BitTorrent (Transmission).")
S("feedback", "Feedback", "info", "WIN", "net", "Send feedback to the maker (Feedback Hub).")
S("help", "Help", "info", "WIN LIN", "osread", "Help and tips (Get Help, Help, Tips).", see="`kos help` and `kos skills`")
add("tips", "Tips", "tips", "IOS MAC WIN VIS",
    does="Short lessons on how KOS works and how to stay safe in it, one at a time.",
    note="Twelve fixed lessons about KOS itself, kept in the app: nothing is fetched, nothing is tracked, no per-device tips. `kos help` lists the commands.")
S("mindfulness", "Mindfulness", "info", "VIS", "gfx", "Guided breathing and reflection.")
S("encounter-dinosaurs", "Encounter Dinosaurs", "info", "VIS", "gfx", "A 3D augmented-reality demo.")
S("vr-home", "VR Home", "info", "GVR", "gfx", "The headset's home space.")
S("vr-games", "VR Games", "info", "GVR", "gfx", "Games for a headset.")
S("vr-experiences", "VR Experiences", "info", "GVR", "gfx", "Guided 360-degree experiences.")
S("vr-controller-setup", "VR Controller Setup", "info", "GVR", "radio", "Pair and calibrate the hand controller.")
S("vr-tutorial", "VR Tutorial", "info", "GVR", "gfx", "A first-use walkthrough for a headset.")

# --- screens for the functions in your other lists ------------------------------------------------------
# Each is a screen only. A function that KOS or the productivity suite already does is NOT here: it is mapped to
# that app in suite/store_requests.py (rule 6: one app per function). `asks` are the lines of docs/REQUESTED_*.txt
# the app answers; tests/test_store_apps.py checks every line of every list is answered by exactly one place.
SAFE = ("Anything that moves a limb or a chair, or stimulates a person, is safety-critical and needs "
        "clinical-grade verification that this repository cannot provide.")


def N(i, title, dev, needs, does, asks, see="", note=""):
    add(i, title, "info", dev, needs, does, see, note, asks)


# VR / AR headset list
N("virtual-desktop", "Virtual Desktop", "VAR", "gfx", "Use your computer's desktop and windows inside a virtual space.", ["Virtual Desktop"], see="`desktop` is KOS's own 2D desktop")
N("media-library", "Media Library", "VAR", "media", "Browse all your music, videos and photos in one place.", ["Media Library"])
N("screen-recording", "Screen Recording", "VAR DSK OFC", "osread", "Record the screen as video.", ["Screen Recording", "Screen recording", "Capture screenshots and record screens"], note="Apps cannot read the screen by design: a recorder would break the security model, and the trusted password overlay must never be capturable.")
N("quick-settings", "Quick Settings", "VAR", "osread", "A fast panel for the settings you change most.", ["Quick Settings"], see="`mouse`, `keyboard`, `display` and `wallpaper` are KOS's setting apps today")
N("user-profile", "User Profile", "VAR NIF", "acct", "Your name, picture and personal details on the device.", ["User Profile", "Profile Manager"], note="KOS keeps no cached logins or profiles by design: every action needs the password.")
N("network-settings", "Network Settings", "VAR", "osread", "Choose and configure network connections.", ["Network Settings"], see="Firewall Management (`firewall`) decides which connections are allowed")
N("hand-tracking", "Hand Tracking", "VAR", "cam", "Use your bare hands as the controller.", ["Hand Tracking"])
N("eye-tracking", "Eye Tracking", "VAR", "sens", "Know where you are looking.", ["Eye Tracking"])
N("face-tracking", "Face Tracking", "VAR", "cam", "Follow your face and expressions.", ["Face Tracking"])
N("spatial-tracking", "Spatial Tracking", "VAR", "sens", "Track where the headset and controllers are in the room.", ["Spatial Tracking"])
N("boundary-setup", "Boundary Setup", "VAR", "sens", "Draw the safe play area and warn at its edge (Guardian, Boundary and Play Area Setup are one function).", ["Guardian / Boundary Setup", "Play Area Setup"])
N("room-calibration", "Room Calibration", "VAR", "sens", "Measure the room so virtual things line up with it.", ["Room Calibration"])
N("floor-calibration", "Floor Calibration", "VAR", "sens", "Set where the floor is.", ["Floor Calibration"])
N("movement-calibration", "Movement Calibration", "VAR", "sens", "Tune how your movements are read.", ["Movement Calibration"])
N("accessibility-settings", "Accessibility Settings", "VAR DSK NIF GEN", "osread", "Configure accessibility features: larger text, contrast, captions and other aids.", ["Accessibility Settings", "Accessibility settings", "Accessibility Center", "Configure accessibility features"])
N("audio-settings", "Audio Settings", "VAR DSK", "aud", "Choose and configure sound devices and levels.", ["Audio Settings", "Audio device configuration"])
N("microphone-settings", "Microphone Settings", "VAR", "aud", "Choose and test the microphone.", ["Microphone Settings"])
N("casting", "Casting", "VAR DSK", "net", "Show what you see on another screen (Casting and Screen Sharing are one function).", ["Casting / Screen Sharing", "Screen sharing"])
N("wireless-streaming", "Wireless Streaming", "VAR", "net", "Stream games and apps from a computer to a headset over Wi-Fi.", ["Wireless Streaming"])
N("social-spaces", "Social Spaces", "VAR", "net", "Meet people in shared virtual spaces.", ["Social Spaces"], note="Also needs 3D graphics.")
N("multiplayer-hub", "Multiplayer Hub", "VAR", "net", "Find and join games with other people.", ["Multiplayer Hub"])
N("education-environment", "Education Environment", "VAR", "gfx", "Learning spaces and lessons in virtual reality.", ["Education Environment"])
N("spatial-workspace", "Spatial Workspace", "VAR", "gfx", "Arrange work windows around you in space.", ["Spatial Workspace"])
N("immersive-environments", "Immersive Environments", "VAR", "gfx", "Places you can step into.", ["Immersive Environments"])
N("fitness-environment", "Fitness Environment", "VAR", "gfx", "Workouts in a virtual space.", ["Fitness Environment"])
N("video-360-viewer", "360-Degree Video Viewer", "VAR", "media", "Watch 360-degree video.", ["360-Degree Video Viewer"])
N("video-3d-viewer", "3D Video Viewer", "VAR", "media", "Watch stereoscopic 3D video.", ["3D Video Viewer"])
N("mixed-reality-viewer", "Mixed Reality Viewer", "VAR GEN", "gfx", "Access compatible mixed-reality environments.", ["Mixed Reality Viewer", "Access compatible mixed-reality environments"])
N("passthrough-view", "Passthrough View", "VAR", "cam", "See the real room through the headset cameras.", ["Passthrough View"])
N("environment-customization", "Environment Customization", "VAR", "gfx", "Choose how your virtual home looks and feels.", ["Environment Customization"])
N("sound-environment", "Sound Environment", "VAR", "aud", "Choose the sound of a virtual place.", ["Sound Environment"])
N("troubleshooting", "Troubleshooting", "VAR DSK", "osread", "Guided fixes for common problems.", ["Troubleshooting"])
N("cloud-sync", "Cloud Synchronization", "VAR", "net", "Keep settings and files in step with an online service.", ["Cloud Synchronization"], see="KOS's `sync` apps (`store/apps/sync`) keep folders in step between your own devices, with no online service")

# desktop list
N("wireless-file-transfer", "Wireless File Transfer", "DSK", "radio", "Send files to a nearby device over Wi-Fi or Bluetooth (wireless transfer and Bluetooth file exchange are one function).", ["Wireless file transfer", "Bluetooth file exchange"])
N("network-sharing", "Network Sharing", "DSK", "net", "Share files and printers with other computers on a network.", ["Network sharing"])
N("online-accounts", "Online Accounts", "DSK", "acct", "Add and manage the online accounts apps use.", ["Online account management"], note="KOS keeps no cached logins by design: every action needs the password.")
N("disc-player", "Disc Player", "DSK", "hw", "Play CDs, DVDs and Blu-ray discs.", ["Disc player"])
N("disc-utilities", "Disc Utilities", "DSK", "hw", "Burn, copy and read optical discs.", ["Optical disc utilities"])
N("disk-partitioning", "Disk Partitioning", "DSK", "osread", "Split a disk into partitions.", ["Disk partitioning"], see="`kos usb list` lists USB disks; Storage and Disk Management (`disk-care`) cannot see or partition disks")
N("network-monitor", "Network Monitor", "DSK", "osread", "See which programs use the network and how much.", ["Network monitor"])
N("printers", "Printer Management", "DSK GEN", "hw", "Add printers, see the print queue and manage print services (printers and the print queue are one function).", ["Printer management", "Print queue management", "Manage printers and print services"])
N("screen-magnifier", "Screen Magnifier", "DSK GEN", "gfx", "Enlarge what is on the screen.", ["Screen magnification", "Enlarge screen content"])
N("screen-reader", "Screen Reader", "DSK GEN", "aud", "Read screen content aloud.", ["Screen reader", "Read screen content aloud"])
N("voice-control", "Voice Control", "DSK GEN", "aud", "Control a computer using voice commands, and set up how it listens.", ["Voice control", "Voice accessibility configuration", "Control a computer using voice commands", "Convert spoken commands into computer actions"])
N("speech-recognition", "Speech Recognition", "DSK GEN", "aud", "Convert speech into text.", ["Speech recognition", "Convert speech into text and provide speech synthesis"])
N("text-to-speech", "Text to Speech", "DSK GEN", "aud", "Speak text aloud (speech synthesis).", ["Text-to-speech"])
N("color-identifier", "Color Identifier", "DSK", "cam", "Name the colour of what the camera sees.", ["Color identification"], see="`color-tools` works with colours you type")
N("display-calibration", "Display Calibration", "DSK", "hw", "Calibrate the screen's brightness, contrast and colour.", ["Display calibration"])
N("location-services", "Location Services", "DSK", "sens", "Tell apps where the device is, only with your say-so.", ["Location services"])
N("error-reporting", "Error Reporting", "DSK", "net", "Send a report when something breaks.", ["Error reporting"])
N("font-installer", "Font Installer", "DSK", "file", "Install and remove font files.", ["Font installer"])
N("midi-configuration", "MIDI Configuration", "DSK", "hw", "Set up MIDI instruments and controllers.", ["MIDI configuration"])
N("color-profiles", "Color Profiles", "DSK", "osread", "Choose the colour profile for each screen and printer.", ["Color profile management"])
N("color-measurement", "Color Measurement", "DSK", "hw", "Measure colour with a colorimeter.", ["Digital color measurement"])
N("window-management", "Window Management", "DSK", "osread", "Arrange windows and virtual desktops (window management and desktop workspaces are one function).", ["Window management", "Desktop workspace management"], see="`desktop` and the taskbar switch between running apps")

# function list
N("earth-explorer", "Earth Explorer", "GEN", "gfx", "Explore a 3D representation of Earth.", ["Explore a 3D representation of Earth"])
N("live-tv", "Live TV", "GEN", "net", "Stream live television.", ["Stream live television"], see="`live-tv-guide` is a programme guide you fill in; it streams nothing")
N("health-data-sharing", "Health Data Sharing", "GEN", "osread", "Share health and fitness data between applications.", ["Share health and fitness data between applications"], note="Apps never call each other. The only route is a shared folder you grant (`kos grant APP space:NAME`).")
N("virtual-phone-number", "Virtual Phone Number", "GEN", "net", "Make calls and send messages using a virtual phone number.", ["Make calls and send messages using a virtual phone number"])
N("earth-timelapse", "Earth Timelapse", "GEN", "net", "Create animations using geographic imagery.", ["Create animations using geographic imagery"])
N("handwriting-input", "Handwriting Input", "GEN FIL", "sens", "Enter text through handwriting; view and edit handwritten notes.", ["Enter text through handwriting", "Handwriting Viewer", "Handwriting Editor"])
N("python-notebooks", "Python Notebooks", "GEN", "run", "Write and execute Python notebooks.", ["Write and execute Python notebooks"], see="`script-editor` edits Python scripts")
N("satellite-imagery", "Satellite Imagery Analysis", "GEN", "net", "Analyze satellite imagery and geographic data.", ["Analyze satellite imagery and geographic data"], note="Needs large image archives and compute from a remote service.")
N("cloud-shell", "Cloud Shell", "GEN", "net", "Run cloud-based command-line tools.", ["Run cloud-based command-line tools"], see="`terminal` is the local command line")
N("flight-simulator", "Flight Simulator", "GEN", "gfx", "Simulate aircraft and aviation.", ["Simulate aircraft and aviation"])
N("block-world", "Block World", "GEN", "gfx", "Explore, build and interact in a block-based world.", ["Explore, build and interact in a block-based world"])
N("server-management", "Server Management", "GEN", "osread", "Manage Windows servers and computers.", ["Manage Windows servers and computers"])
N("registry-editor", "Registry Editor", "GEN", "osread", "View and modify system configuration databases.", ["View and modify system configuration databases"], see="`config-editor` edits JSON, TOML, INI and .env text you paste")
N("install-media", "Install Media Creator", "GEN", "file", "Create computer installation media.", ["Create computer installation media"])
N("os-upgrade", "OS Upgrade", "GEN", "osread", "Upgrade computer operating systems.", ["Upgrade computer operating systems"], note="Software Updates (`software-updates`) says plainly that an app cannot update the OS.")
add("hardware-info", "Hardware Inspector", "inspect", "GEN",
    does="Lists the compute hardware the OS knows: processor, graphics (GPU) and neural (NPU) accelerators, kernel cells and linked devices.",
    note="Compute devices only. Audio hardware, screens, printers and sensors are not listed: no service reads them. Read only; it starts nothing on any device. Kernel protections are in System Information (`kernel`).",
    asks=["Inspect graphics and audio hardware"])
N("fax", "Fax", "GEN", "hw", "Send faxes and scan documents.", ["Send faxes and scan documents"])
N("model-editor-3d", "3D Model Editor", "GEN FIL", "gfx", "Create and edit three-dimensional models.", ["Create and edit three-dimensional models", "3D Model Editor"], see="`model-viewer-3d` in the productivity suite views models")

# productivity lists
N("pdf-tools", "PDF Tools", "OFC FIL", "file", "Manage PDF files: read, merge, split and annotate.", ["PDF management", "PDF Editor"], see="`document-viewer` in this Store is the reading screen; neither can open a file outside the app's own storage")
N("digital-signatures", "Digital Signatures", "OFC FIL", "file", "Sign documents and check signatures and certificates.", ["Digital signature management", "Digital Signature Viewer", "Certificate Viewer"], note="KOS seals apps, but no service lets an app sign or verify a document for you.")
N("email-marketing", "Email Marketing", "OFC", "net", "Design and send email campaigns to lists of people.", ["Email marketing"])

# file list
N("file-viewer", "File Viewer", "FIL", "file", "Look at any file and preview it before opening (General File Viewer and File Preview Tool are one function).", ["General File Viewer", "File Preview Tool"], see="`kos cat` prints a file as text")
N("comic-reader", "Comic Book Reader", "FIL", "media", "Read comic books (CBZ, CBR and similar).", ["Comic Book Reader"])
N("hex-editor", "Hex Editor", "FIL", "file", "View and edit any file as raw bytes (binary viewer and hexadecimal editor are one function).", ["Binary File Viewer", "Hexadecimal Editor"])
N("web-file-viewer", "Web File Viewer", "FIL", "render", "Open saved web pages and archives, and HTML files, offline.", ["HTML Viewer", "Web Archive Viewer", "Offline Website Viewer"], see="`examples/web` is KOS's own text browser")
N("media-converter", "Media Converter", "FIL", "media", "Convert audio and video between formats.", ["Video Converter", "Media file converter"], see="`file-format-converter` converts text and small images only")
N("metadata-editor", "Metadata Editor", "FIL", "file", "Read and change the hidden details inside media and documents.", ["Media Metadata Viewer", "Metadata Editor"])
N("cad", "CAD", "FIL", "gfx", "View and edit CAD, architectural and technical drawings.", ["CAD File Viewer", "CAD Editor", "Architectural Drawing Viewer", "Technical Drawing Viewer"])
N("circuit-viewer", "Circuit and PCB Viewer", "FIL", "gfx", "View electronic circuit and printed-circuit-board designs.", ["Electronic Circuit Viewer", "PCB Design Viewer"])
N("game-asset-viewer", "Game Asset Viewer", "FIL", "gfx", "Look at models, textures and sounds from a game.", ["Game Asset Viewer"])
N("font-editor", "Font Editor", "FIL", "gfx", "Draw and edit the shapes of a font.", ["Font Editor"])
N("disk-images", "Disk Images", "FIL", "osread", "Open, mount and manage disk, ISO, virtual-machine and container images.", ["Disk Image Viewer", "Disk Image Mounter", "Virtual Disk Manager", "ISO File Viewer", "Virtual Machine File Viewer", "Container File Viewer"], see="Kernel Cells (`cells`) run KOS's own micro-VMs")
N("ocr", "OCR", "FIL", "media", "Read the text out of scanned pages and pictures (document reader and text extractor are one function).", ["OCR Document Reader", "OCR Text Extractor"])
N("executable-inspector", "Executable File Inspector", "FIL", "file", "Look inside a program file and say what it is and what it does.", ["Executable File Inspector"], see="the install-time scanner and proof gate refuse what they cannot check (`kos secure`)")
N("encrypted-file-viewer", "Encrypted File Viewer", "FIL", "file", "Open encrypted and password-protected files.", ["Encrypted File Viewer", "Password-Protected Document Viewer"], note="KOS's vault is not encrypted yet (rule 8), so an app cannot use it for this.")

# neural interface list. Control and stimulation screens carry the safety note.
NN = "NIF"
N("neural-signal-monitor", "Neural Signal Monitor", NN, "neural", "Watch brain and nerve signals live, and the health of the device that records them (acquisition and hardware monitoring are one function).", ["Neural Signal Monitor", "Signal Acquisition", "Hardware Monitoring"], see="Signal Lab (`signal-lab`) analyses a recorded signal you paste; it acquires nothing")
N("neural-signal-processor", "Neural Signal Processor", NN, "neural", "Clean, rebuild and process signals in real time, and catch errors in them.", ["Neural Signal Processor", "Real-Time Processing", "Signal Reconstruction", "Error Detection"], see="Signal Lab (`signal-lab`) filters and analyses a recorded signal")
N("intent-recognition", "Intent Recognition", NN, "neural", "Work out what the person means to do from their signals (decoding and intent classification are one function).", ["Intent Recognition", "Intent Classification", "Neural Decoding"])
N("thought-to-text", "Thought-to-Text", NN, "neural", "Turn intended words into text.", ["Thought-to-Text"])
N("speech-interface", "Speech Interface", NN, "neural", "Produce speech from intended words.", ["Speech Interface"])
N("neural-keyboard", "Neural Keyboard", NN, "neural", "Type by intent.", ["Neural Keyboard"])
N("neural-mouse", "Neural Mouse", NN, "neural", "Point and click by intent.", ["Neural Mouse"])
N("neural-navigation", "Neural Navigation", NN, "neural", "Move around screens and menus by intent.", ["Neural Navigation"])
N("motor-control", "Motor Control", NN, "neural", "Drive movement from intent.", ["Motor Control"], note=SAFE)
N("prosthetic-control", "Prosthetic Control", NN, "neural", "Drive an artificial limb from intent.", ["Prosthetic Control"], note=SAFE)
N("mobility-control", "Mobility Control", NN, "neural", "Drive a wheelchair or other mobility aid from intent.", ["Mobility Control"], note=SAFE)
N("sensory-feedback", "Sensory Feedback", NN, "neural", "Give back a sense of touch or position.", ["Sensory Feedback"], note=SAFE)
N("feedback-controller", "Feedback Controller", NN, "neural", "Decide what feedback to give, and generate it.", ["Feedback Controller", "Feedback Generation"], note=SAFE)
N("neurofeedback", "Neurofeedback", NN, "neural", "Show you your own brain activity so you can learn to change it.", ["Neurofeedback"])
N("memory-assistance", "Memory Assistance", NN, "neural", "Help with remembering.", ["Memory Assistance"], see="`reminders`, `notes` and `journal` are plain apps that need no neural link")
N("attention-monitor", "Attention Monitor", NN, "neural", "Notice how well you are focusing.", ["Attention Monitor"], see="Focus Manager (`focus-manager`) logs focus sessions you report yourself")
N("sleep-monitor", "Sleep Monitor", NN, "neural", "Track sleep from brain signals.", ["Sleep Monitor"])
N("environmental-control", "Environmental Control", NN, "neural", "Control lights, doors and devices by intent.", ["Environmental Control"], see="`home.devices`, `home.pair` and `home.control` handle smart-home devices")
N("rehabilitation-training", "Rehabilitation Training", NN, "neural", "Guided exercises that retrain movement.", ["Rehabilitation Training"], note=SAFE)
N("neural-learning", "Neural Learning", NN, "neural", "Learn a person's signal patterns over time.", ["Neural Learning"], see="Machine Learning Lab (`machine-learning-lab`) trains small models on tables you paste")
N("adaptive-calibration", "Adaptive Calibration", NN, "neural", "Keep the interface tuned to the person as their signals drift (adaptive and neural calibration are one function).", ["Adaptive Calibration", "Neural Calibration"])
N("neural-communication", "Neural Communication", NN, "neural", "Communicate with other people by intent.", ["Neural Communication"])
N("visual-interface", "Visual Interface", NN, "neural", "Show information straight to the visual system.", ["Visual Interface"], note=SAFE)
N("audio-interface", "Audio Interface", NN, "neural", "Deliver or read sound through the neural link.", ["Audio Interface"], note=SAFE)
N("haptic-interface", "Haptic Interface", NN, "neural", "Deliver touch feedback.", ["Haptic Interface"], note=SAFE)
N("neural-gaming", "Neural Gaming", NN, "neural", "Play games by intent.", ["Neural Gaming"])
N("creative-interface", "Creative Interface", NN, "neural", "Draw, compose and make things by intent.", ["Creative Interface"])
N("cognitive-training", "Cognitive Training", NN, "neural", "Exercises that train attention and thinking.", ["Cognitive Training"])
N("neural-security", "Neural Security", NN, "neural", "Protect the neural link and the signals that pass over it.", ["Neural Security"], see="`kos secure` and the firewall decide what an app may reach")
N("neural-operating-environment", "Neural Operating Environment", NN, "neural", "The whole system, run by intent.", ["Neural Operating Environment"], see="`desktop` and the taskbar are KOS's own operating screens")
N("device-communication", "Device Communication", NN, "neural", "Talk to the implant, headset or electrodes.", ["Device Communication"])
N("data-encryption", "Data Encryption", NN, "osread", "Encrypt and decrypt data for an app.", ["Data Encryption"], note="KOS encrypts its volume at boot, but the vault apps use is not encrypted yet (rule 8) and no service encrypts data for an app.")

# Functions in the list that already exist in KOS, so the Store does not make a second copy (rule 6).
COVERED = [
    ("Display Controls (Glass, iGlasses)", "`display`", "apps/display"),
    ("Smart Home (Google Home, Apple Home)", "`home.devices`, `home.pair`, `home.control`", "apps/home"),
    ("Terminal, Command Prompt, PowerShell, Windows Terminal", "`terminal`", "productivity suite (`kos/office/pack_system.py`)"),
    ("System Information", "System Information (`kernel`)", "apps/kernel"),
    ("Time Machine, Windows Backup, Backups", "`backup`", "apps/backup"),
    ("Migration Assistant", "`migrate`", "apps/migrate"),
    ("Phone Link", "the linked-device apps (`sync.*`)", "apps/sync"),
    ("Microsoft 365, LibreOffice Writer, Calc, Impress, Draw, Math, Keynote", "the productivity suite", "`bin/suite list`"),
]
