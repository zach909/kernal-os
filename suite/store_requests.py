"""Where every line of every request list went (rule 6: one app per function, so a function that KOS or the
productivity suite already does is mapped to that app, not copied into the Store).

A line is answered in exactly one of three ways:
  * a Store app made for it: the app's `asks` in suite/store_data.py;
  * a Store app that was already there: ``store:ID``;
  * an app that already exists in KOS: ``suite:ID`` (the productivity suite, docs/CATALOG.md) or ``os:NAME``.

`answers()` resolves every key to the lines of docs/REQUESTED_*.txt; tests/test_store_apps.py fails if a line is
answered by nothing or a key matches no line. Whole numbers and text only (rule 1)."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
LISTS = ["REQUESTED_VR_AR_SYSTEM_APPS", "REQUESTED_DESKTOP_APPS", "REQUESTED_NEURAL_APPS", "REQUESTED_FUNCTIONS",
         "REQUESTED_OFFICE_FUNCTIONS", "REQUESTED_OFFICE_CATEGORIES", "REQUESTED_FILE_APPS"]

# apps KOS ships itself, by the short name used below
OS = {"app-library": "store/apps/app-library", "wallpaper": "store/apps/wallpaper", "display": "store/apps/display",
      "kernel": "store/apps/kernel", "home": "store/apps/home", "backup": "store/apps/backup",
      "migrate": "store/apps/migrate", "sync": "store/apps/sync", "search": "apps/search",
      "desktop": "apps/desktop", "sdk": "kos/sdk.py"}

MAP: list[tuple[str, list[str]]] = []


def T(target, *keys):
    MAP.append((target, list(keys)))


# ---- Store apps that were already there ---------------------------------------------------------------
T("store:app-store", "App Store", "Application marketplace", "Find and install applications")
T("store:browser", "Web Browser", "Internet browser", "Browse the internet")
T("store:search", "Search the internet for information")
T("store:settings", "Settings", "System settings", "Configure computer system settings", "Settings and Configuration")
T("store:files", "File Manager", "File Explorer", "System File Viewer", "Browse, organize and share files",
  "Browse and manage files and folders")
T("store:photos", "Photo Gallery", "Photo viewer", "Image Viewer", "Photo Viewer", "Screenshot Viewer", "RAW Image Viewer",
  "GIF Viewer")
T("store:video-player", "Video Player", "Movie player")
T("store:music", "Music Player", "Audio player", "Audio Player", "Stream and discover music")
T("store:camera", "Camera", "Webcam application", "Photo booth", "Video recording", "Capture photographs and videos")
T("store:screenshot", "Screenshot Tool", "Screenshot capture", "Capture screenshots and record screens")
T("store:voice-assistant", "Voice Assistant", "Voice-controlled personal assistant")
T("store:voice-memos", "Voice Recorder", "Voice recorder", "Audio recorder", "Record, transcribe and search audio")
T("store:notifications", "Notifications")
T("store:wifi", "Wi-Fi Management", "Wireless network management", "Wireless device configuration")
T("store:bluetooth", "Bluetooth Management", "Bluetooth management")
T("store:vr-controller-setup", "Controller Configuration", "Controller Pairing")
T("store:language-support", "Language Settings")
T("store:privacy-controls", "Privacy Settings", "Permission Manager", "Permissions Manager")
T("store:security-center", "Security Settings", "Security center", "Scan applications for security threats",
  "Protect devices against security threats", "Monitor computer security status")
T("store:battery", "Battery Manager")
T("store:power-stats", "Power Management", "Power management")
T("store:software-updater", "Application Update Manager", "Download and install system updates", "Update Manager")
T("store:firmware-updater", "Device Update Manager")
T("store:device-health", "System Diagnostics", "System diagnostics", "Diagnostics Center")
T("store:help", "Device Help", "User Guide", "Help center")
T("store:vr-tutorial", "Tutorials")
T("store:vr-home", "Home Environment")
T("store:remote-desktop", "Remote Assistance", "Remote assistance", "Remote desktop access", "Remotely access computers",
  "Provide remote computer assistance")
T("store:video-calls", "Video Calling", "Video calling", "Make video and audio calls")
T("store:phone", "Voice calling", "Make and receive phone calls")
T("store:messages", "Messaging", "Communication", "Email and messaging", "Communicate through messages",
  "Send and receive text messages")
T("store:contacts", "Contacts")
T("store:calendar", "Calendar")
T("store:clock", "Clock", "Stopwatch")
T("store:weather", "Weather")
T("store:calculator", "Calculator")
T("store:notes", "Notes", "Notes and notepad")
T("store:reminders", "Tasks", "Reminders", "To-do lists", "Personal reminders", "Manage tasks and to-do lists")
T("store:mindfulness", "Meditation Environment")
T("store:fitness", "Exercise Tracking", "Track physical activity and fitness")
T("store:health", "Track fitness, activity, sleep and health measurements")
T("store:vr-experiences", "Travel Experiences", "Interactive Experiences")
T("store:device-pairing", "Device Pairing")
T("store:disk-utility", "Storage Manager")
T("store:text-editor", "Plain text editor", "Plain Text Editor", "Text File Viewer")
T("store:document-viewer", "Document viewer", "Document Viewer", "PDF viewer", "PDF Viewer", "Reference Document Viewer")
T("store:document-scanner", "Document scanner")
T("store:passwords", "Password manager", "Credential manager", "Store and manage passwords", "Password management")
T("store:wallet", "Store payment cards, tickets and digital identification", "Make digital payments")
T("suite:lost-and-found-registry", "Locate devices and personal belongings")
T("store:translate", "Translate languages and conversations", "Real-Time Translation")
T("store:news", "Discover and read news", "Discover news, information and personalized content")
T("store:books", "Read digital books and audiobooks", "EPUB Reader", "MOBI Reader")
T("store:tv", "Discover and watch television and movies", "Television and video streaming", "Streaming Media Player")
T("store:video-player", "Watch, upload and share videos")
T("store:podcasts", "Podcast player", "Podcast Player")
T("store:maps", "Maps", "Navigate and find locations")
T("store:navigation", "Navigation", "Navigate using traffic and road information")
T("store:maps", "Explore locations through panoramic street imagery")
T("store:visual-search", "Identify objects and extract information from images")
T("store:whiteboard", "Freeform drawing canvas", "Create collaborative digital whiteboards")
T("store:paint", "Digital drawing")
T("store:characters", "Browse and insert special characters")
T("store:fonts", "Font Viewer")
T("store:logs", "System logs", "Console")
T("store:feedback", "Feedback submission")
T("store:device-setup", "Device configuration")
T("store:startup-apps", "Configure system startup and services")
T("store:task-manager", "Monitor and manage running applications")
T("store:archive-manager", "Archive Viewer", "Archive Extractor", "Archive Creator", "Compressed File Manager")
T("store:game-overlay", "Access gaming tools and screen recording")
T("store:text-to-speech", "Convert speech into text and provide speech synthesis")

# ---- the productivity suite (docs/CATALOG.md): already built, so not copied ---------------------------------
T("suite:document-editor", "Word processing", "Word Processor", "Rich text editor", "Rich Text Editor", "Create and edit documents")
T("suite:spreadsheet-editor", "Spreadsheet editor", "Spreadsheet management", "Spreadsheet creation", "Spreadsheet Viewer",
  "Spreadsheet Editor", "Create and edit spreadsheets")
T("suite:presentation-editor", "Presentation creator", "Presentation creation", "Presentation design", "Presentation Viewer",
  "Presentation Editor", "Presentation Notes Viewer", "Create presentations")
T("suite:email-client", "Email client", "Email management", "Send, receive and organize emails", "Email Viewer",
  "Email Archive Viewer")
T("suite:calendar-manager", "Calendar management", "Manage schedules, appointments and events", "Calendar File Viewer")
T("suite:contact-manager", "Contact management", "Store and manage contacts", "Contact File Viewer", "vCard Viewer")
T("suite:cloud-storage", "Cloud storage", "Store and organize files online")
T("suite:file-synchronization-tool", "File synchronization", "Synchronize files between computers and cloud storage")
T("suite:note-taking-tool", "Note taking", "Create notes and lists", "Read and organize digital notebooks", "Digital Notebook")
T("suite:task-manager", "Task manager", "Task management")
T("suite:project-management-system", "Project management", "Plan and manage projects", "Organize projects and team tasks")
T("suite:project-planner", "Project File Viewer", "Project Planning File Editor")
T("suite:database-manager", "Database management", "Database application development", "Create and manage relational databases",
  "Manage and query databases", "Database Viewer", "Database Editor", "SQL Editor")
T("suite:online-form-builder", "Form creation", "Form building", "Data collection")
T("suite:survey-builder", "Survey creation", "Create surveys, questionnaires and quizzes")
T("suite:video-conferencing-tool", "Video conferencing")
T("suite:messaging-platform", "Team messaging", "Instant messaging", "Team communication")
T("suite:team-collaboration-tool", "Document collaboration", "Collaborative document editing", "Team collaboration",
  "Communicate through organizational communities")
T("suite:collaborative-whiteboard", "Whiteboarding")
T("suite:diagram-editor", "Diagram creation", "Create diagrams, flowcharts and technical drawings", "Diagram Viewer", "Diagram Editor",
  "Flowchart Viewer", "Mind Map Viewer", "Diagram Export Viewer")
T("suite:website-builder", "Website creation", "Build websites", "Build business websites")
T("suite:intranet-builder", "Intranet management", "Internal communications", "Access organizational information and resources")
T("suite:workflow-automation-tool", "Workflow automation", "Workflow management", "Task automation", "Automation Engine",
  "Automate workflows and repetitive tasks")
T("suite:business-intelligence-platform", "Business intelligence", "Business analytics")
T("suite:data-visualization-tool", "Data visualization", "Data Visualization")
T("suite:video-editor", "Video editing", "Video production", "Edit and produce videos", "Video Editor")
T("suite:graphic-design-tool", "Graphic design", "Digital illustration", "Vector Graphics Viewer", "Vector Graphics Editor",
  "Drawing Viewer", "SVG Viewer")
T("suite:desktop-publishing-tool", "Desktop publishing", "Digital publishing", "Create publications and page layouts",
  "Markdown Viewer", "Markdown Editor")
T("suite:content-publishing-tool", "Online publishing", "Document publishing")
T("suite:classroom-management-system", "Classroom management", "Manage classes, assignments and educational materials")
T("suite:learning-management-system", "Learning management", "Organize and access workplace learning")
T("suite:ai-assistant", "AI assistance", "AI assistant", "AI assistant for conversations, reasoning, research and content creation")
T("suite:transcription-tool", "Meeting transcription", "Subtitle Viewer", "Subtitle Editor", "Record, transcribe and search audio")
T("suite:meeting-recording-tool", "Meeting recording")
T("suite:shared-file-manager", "File sharing")
T("suite:knowledge-management-system", "Knowledge management")
T("suite:appointment-scheduler", "Appointment scheduling", "Business scheduling", "Meeting scheduling", "Manage appointments and reservations")
T("suite:document-management-system", "Document management")
T("suite:backup-system", "File backup", "Backup File Viewer", "Backup and Restore")
T("suite:data-archiving-system", "Archive management")
T("suite:content-management-system", "Content management", "Manage websites, documents and organizational content")
T("suite:team-management-tool", "Team planning")
T("suite:resource-planning-tool", "Resource scheduling")
T("suite:data-analysis-tool", "Data analysis", "Analyze data and create interactive reports", "Scientific Data Viewer",
  "Statistical Data Viewer")
T("suite:ai-powered-data-analysis-tool", "AI data analysis")
T("suite:dashboard-builder", "Reporting", "Business reporting")
T("suite:data-transformation-tool", "Data processing", "Import and transform data")
T("suite:data-import-tool", "Data File Viewer", "CSV Viewer", "TSV Viewer")
T("suite:application-builder", "Application development", "Build and manage applications and backend services",
  "Build business applications")
T("suite:low-code-development-platform", "Low-code development")
T("suite:no-code-development-platform", "No-code development")
T("suite:script-editor", "Script development", "Script editor", "Code Editor", "Source Code Viewer", "Programming IDE",
  "Write, edit and debug code", "Develop and debug software")
T("suite:api-integration-tool", "API integration")
T("suite:ai-research-assistant", "AI research assistant")
T("suite:ai-writing-assistant", "AI writing assistant", "Check spelling, grammar and writing clarity")
T("suite:ai-document-assistant", "AI document assistance")
T("suite:ai-meeting-assistant", "AI meeting assistance")
T("suite:ai-powered-content-creation-tool", "AI content generation")
T("suite:image-generator", "Image creation", "Generate and edit images", "Create graphics, images and designs using AI")
T("suite:org-admin-console", "User administration", "Manage organizational users and services")
T("suite:application-management-system", "Application manager")
T("suite:directory-service", "Directory services management")
T("suite:collaborative-workspace", "Create collaborative workspaces and documents")
T("suite:interactive-presentation-builder", "Create interactive presentations and web-based reports")
T("suite:device-management-system", "Device management", "Device manager", "Device Management", "Manage computers and software deployments",
  "Manage compatible mixed-reality devices")
T("suite:identity-management-system", "Identity management", "Identity Management", "Manage identities and access permissions")
T("suite:access-control-manager", "Access control")
T("suite:endpoint-protection-system", "Endpoint protection")
T("suite:threat-detection-system", "Threat detection")
T("suite:data-loss-prevention-system", "Data loss prevention")
T("suite:compliance-management-system", "Compliance management", "Manage data governance and compliance")
T("suite:security-monitoring-system", "Security monitoring", "Manage security alerts and protection")
T("suite:data-governance-platform", "Information governance")
T("suite:crm", "Customer relationship management", "Manage business operations and customer relationships")
T("suite:business-process-automation-tool", "Business process management")
T("suite:human-resources", "Employee management")
T("suite:sales-management", "Manage sales activities and customers")
T("suite:support-desk", "Manage customer support operations")
T("suite:accounting", "Manage business finances and operations")
T("suite:user-account-manager", "Account Management", "User account management")
T("suite:virtual-keyboard", "Virtual Keyboard", "Text Input", "Type using a virtual keyboard")
T("suite:model-viewer-3d", "3D Model Viewer", "View and inspect 3D models")
T("suite:avatar-maker", "Avatar Customization")
T("suite:virtual-meeting-room-system", "Virtual Meeting Rooms")
T("suite:data-management-platform", "Data Management", "Data Storage")
T("suite:parental-controls", "Parental Controls", "Manage children's devices and parental controls",
  "Manage family screen time and digital safety")
T("suite:children-s-gaming-log", "Manage children's gaming activities")
T("suite:screen-time-log", "Usage Statistics", "Digital Wellbeing", "Screen time management", "Monitor and manage device usage")
T("suite:focus-manager", "Focus management", "Analyze work habits and productivity")
T("suite:data-recovery-system", "System Recovery", "File recovery", "File Recovery Tool")
T("suite:activity", "Activity monitor", "Process monitor", "Resource monitor", "Monitor computer performance",
  "Inspect system resource usage")
T("suite:disk-care", "Storage management", "Disk management", "Maintain and optimize computers", "Remove unnecessary files",
  "Optimize storage drives")
T("suite:software-updates", "Software updates")
T("suite:firewall", "Firewall management", "Manage network access rules")
T("suite:terminal", "Command-line terminal", "Terminal Emulator")
T("suite:package-manager", "Package management", "Application installer", "Package File Viewer", "Installer Package Viewer")
T("suite:config-editor", "System configuration tools", "Configuration File Editor", "JSON Viewer")
T("suite:developer-utilities", "Developer utilities")
T("suite:equation-editor", "Mathematical equation editor", "Mathematical File Viewer")
T("suite:calculator", "Programming calculator")
T("suite:graphing-calculator", "Mathematical graphing")
T("suite:clock", "Alarm clock", "Countdown timer", "World clock", "Timer")
T("suite:reference-library", "Dictionary", "Reference library")
T("suite:personal-information-manager", "Personal information manager")
T("suite:sticky-notes", "Sticky notes")
T("suite:news-reader", "News reader", "RSS Feed Reader")
T("suite:market-watchlist", "Financial market tracker", "Follow financial markets and stock information")
T("suite:journal", "Journal")
T("suite:game-library", "Game library", "Discover and play games")
T("suite:chess", "Chess")
T("suite:casual-games", "Casual games")
T("suite:digital-card-games", "Play digital card games")
T("suite:mahjong-solitaire", "Play digital Mahjong")
T("suite:minesweeper-puzzles", "Play Minesweeper puzzles")
T("suite:sudoku-puzzles", "Solve Sudoku puzzles")
T("suite:image-editor", "Image editor", "Image Editor", "Photo Editor", "Image editing")
T("suite:photo-manager", "Photo library manager", "Store, organize and edit photographs and videos")
T("suite:audio-editor", "Audio production", "Sound File Editor", "Audio Waveform Viewer", "Audio Recording Editor")
T("suite:music-studio", "Music creation studio", "Music composition")
T("suite:music-library", "Music library manager")
T("suite:file-format-converter", "File Conversion Tool", "XML Viewer")
T("suite:color-tools", "Color management")
T("suite:font-catalogue", "Font management", "Font Manager", "Discover and use fonts")
T("suite:animation-maker", "Animation Viewer", "Animation Editor")
T("suite:scanner", "Document Scanner", "Scan documents and extract text from images")
T("suite:file-search-tool", "File indexing", "File Search Tool")
T("suite:version-control", "Host, manage and collaborate on software projects", "Manage Git repositories using a graphical interface",
  "File Comparison Viewer", "File Difference Editor")
T("suite:log-viewer", "Log File Viewer")
T("suite:macro-recorder", "Automate desktop computer operations")
T("suite:ai-agent-builder", "Build and manage AI agents")
T("suite:ai-experiment-log", "Experiment with and build AI applications")
T("suite:research-notebook", "Research and organize information using source-grounded AI")
T("suite:blog-manager", "Create and publish blogs")
T("suite:business-listings", "Manage business listings")
T("suite:advertising-campaign-manager", "Create and manage advertisements")
T("suite:website-analytics", "Analyze website and application activity")
T("suite:site-ad-revenue", "Monetize websites with advertisements")
T("suite:app-ad-revenue", "Monetize mobile applications")
T("suite:tag-manager", "Manage website tracking tags")
T("suite:search-performance", "Monitor website search performance")
T("suite:cloud-resource-inventory", "Manage cloud infrastructure and services", "Manage cloud computing resources",
  "Configure and manage cloud services")
T("suite:app-release-tracker", "Publish and manage mobile applications")
T("suite:kids-video-lists", "Provide children with age-appropriate videos")
T("suite:video-channel-manager", "Manage video channels and content")
T("suite:video-hosting-platform", "Manage and share business videos")
T("suite:art-and-culture-collection", "Explore art, museums and cultural collections")
T("suite:flight-planner", "Search and compare flights")
T("suite:trip-planner", "Organize and research trips")
T("suite:product-comparison", "Discover and compare products")
T("suite:trend-analyzer", "Analyze search trends and public interest")
T("suite:academic-reference-library", "Search academic research and scientific publications")
T("suite:book-catalogue", "Search and explore books", "Digital Book Manager")
T("suite:book-reader", "Ebook Reader")
T("suite:authenticator-codes", "Generate authentication codes")
T("suite:rewards-tracker", "Earn and redeem rewards through eligible activities")
T("suite:gaming-accessory-profiles", "Configure gaming accessories")
T("suite:workplace-planner", "Coordinate workplace locations and schedules")
T("suite:email-server", "Manage email and messaging infrastructure")
T("suite:data-modeling-tool", "Build data models and calculations")
T("suite:machine-learning-lab", "Model Training", "Model Evaluation", "Pattern Recognition")
T("suite:signal-lab", "Signal Filtering", "Feature Extraction", "Signal Diagnostics", "Neural Analytics", "Neural Research Laboratory")
T("suite:neural-data-manager", "Neural Data Manager")
T("suite:audit-log", "Event History")
T("suite:privacy-management-system", "Privacy Manager")
T("suite:integration-manager", "Device Integration")
T("suite:map-tools", "Map File Viewer", "GIS File Viewer", "GPS Track Viewer")
T("suite:cells", "Create and manage virtual machines")

# ---- OS apps and the OS itself ------------------------------------------------------------------------------
T("os:app-library", "Application Library", "Application Launcher")
T("os:wallpaper", "Background Customization")
T("os:display", "Display Settings")
T("os:kernel", "System Information")
T("os:backup", "Backup and recovery")
T("os:migrate", "System migration", "Migration assistant", "Migration Assistant", "Data transfer")
T("os:sync", "Contact synchronization", "Device synchronization", "Connect and synchronize phones with computers",
  "Companion Device Connection", "Data Synchronization")
T("os:home", "Control smart home devices", "Home device management")
T("os:search", "Search utility")
T("os:desktop", "Application shortcuts")
T("os:sdk", "Software Development Kit")


def normal(s):
    return s.strip().rstrip(".").strip().casefold()


def lines():
    """[(list name, requested line)] with the headings (all capitals) left out."""
    out = []
    for name in LISTS:
        for raw in (DOCS / f"{name}.txt").read_text().splitlines():
            t = raw.strip()
            if t and t != t.upper():
                out.append((name, t))
    return out


def answers(entries):
    """({normalised line: [who answers it]}, [keys that matched no line]). `entries` are store_data.E."""
    have = {}
    for _, t in lines():
        have.setdefault(normal(t), [])
    bad = []

    def give(key, who):
        k = normal(key)
        if k in have:
            have[k].append(who)
        else:
            bad.append((who, key))
    for e in entries:
        for key in e.get("asks", ()):
            give(key, "store:" + e["id"] + " (new)")
    for target, keys in MAP:
        for key in keys:
            give(key, target)
    return have, bad


def suite_ids():
    text = (DOCS / "CATALOG.md").read_text()
    return set(re.findall(r"`([a-z0-9-]+)`", text))
