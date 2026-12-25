from __future__ import annotations
import qnum
import json
import extras
from docs import Library, NoteBook, DocEditor, SLIDE_TEMPLATE, slide_editor, md_html
from sheet import Sheet, SheetEditor
from workbench import Chat, ModelSettings, TOOLS, Workbench
import tools

def _sheet_opener(host):

    def op(name, text, save):
        try:
            cells = qnum.jloads(text) if text.strip().startswith('{') else {}
        except ValueError:
            cells = {}
        return SheetEditor(name, Sheet(cells), lambda sh: save(qnum.jdumps(sh.cells)), board=getattr(host, 'app', None))
    return op
SYSTEMS = {'assistant': 'You are a concise, accurate assistant. If you are unsure, say so.', 'writing': "You are a careful writing assistant. Improve clarity and concision; keep the author's voice; explain significant changes briefly.", 'research': 'You are a research assistant. Separate what is established from what is uncertain, and say what you would check next.', 'coding': 'You are a senior software engineer. Prefer simple, correct code; point out bugs, edge cases and security issues.', 'meeting': 'You turn meeting notes into decisions, action items with owners, and open questions.', 'email': 'You draft clear, polite, appropriately short emails and replies. Offer a subject line.', 'document': 'You answer questions about documents using only what they say, and quote the relevant passage.', 'spreadsheet': 'You help with spreadsheet formulas and data analysis. Give the exact formula and one line on how it works.', 'presentation': 'You turn ideas into tight slide outlines: one idea per slide, at most five bullets.', 'data': 'You are a data analyst. State assumptions, give the method, and flag small samples and outliers.', 'content': 'You are a content creator. Match the requested tone and audience; give a draft, then two alternatives for the opening.'}

def _assistant(host, e):
    a = e.args
    parts = []
    sysmsg = SYSTEMS[a.get('system', 'assistant')]
    if a.get('docs'):
        parts.append(('Documents', lambda h: Library(h, 'Documents', 'document', lambda n, t, s: DocEditor(h, n, t, s, assist=tools.writing_check if a['docs'] == 'writing' else None), '# Untitled\n\n')))
    if a.get('notes'):
        parts.append(('Notes', lambda h: NoteBook(h)))
    if a.get('sheets'):
        parts.append(('Spreadsheets', lambda h: Library(h, 'Spreadsheets', 'spreadsheet', _sheet_opener(h), '{}', 'sheet-')))
    if a.get('slides'):
        parts.append(('Slide decks', lambda h: Library(h, 'Decks', 'deck', lambda n, t, s: slide_editor(h, n, t, s), SLIDE_TEMPLATE, 'deck-')))
    if a.get('search'):
        parts.append(('Search my documents', lambda h: extras.SearchLibrary(h, 'Search', 'document', ask=True)))
    if a.get('tools'):
        parts.append(('Tools (work without a model)', lambda h: Workbench(h, 'Tools', a['tools'])))
    parts.append(('Chat' + (' - connect a model for full answers' if True else ''), lambda h: Chat(h, e.title, sysmsg)))
    parts.append(('Model settings', lambda h: ModelSettings(h)))
    return extras.Hub(host, e.title, parts, 'Works offline with local tools; connect a language model in Model settings (needs network permission) for open-ended answers.', prefixed=False)
