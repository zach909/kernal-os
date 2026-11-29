from __future__ import annotations
import qnum
import json
import extras
from builder import AppBuilder
from calendar_ import CalendarView
from docs import Library, NoteBook, DocEditor, md_html
from flow import FlowApp
from quiz import QuizApp
from records import Data, RecordList
from security import RbacApp
from specs import S
from sqlapp import SqlConsole
from ui import Editor, Menu, Screen, SpaceHost
from workbench import TOOLS, Workbench

def _hub(host, e):
    parts = []
    for label, kind, arg in e.args['parts']:
        if kind == 'records':
            parts.append((label, lambda h, s=arg: RecordList(Data(h, S[s]))))
        elif kind == 'wb':
            parts.append((label, lambda h, t=arg: Workbench(h, label, t)))
        elif kind == 'sql':
            parts.append((label, lambda h: SqlConsole(h, label)))
        elif kind == 'notes':
            parts.append((label, lambda h: NoteBook(h)))
        elif kind == 'quiz':
            parts.append((label, lambda h: QuizApp(h, label, 'quiz')))
        elif kind == 'rbac':
            parts.append((label, lambda h: RbacApp(h, label)))
        elif kind == 'flow':
            parts.append((label, lambda h: FlowApp(h, label, 'builder')))
        elif kind == 'api':
            parts.append((label, lambda h: extras.ApiTool(h, label)))
        elif kind == 'builder':
            parts.append((label, lambda h: AppBuilder(h, label)))
        elif kind == 'tasks':
            parts.append((label, lambda h: RecordList(Data(SpaceHost(host, 'tasks') if 'tasks' in e.uses else h, S['tasks']))))
        elif kind == 'calendar':
            parts.append((label, lambda h: CalendarView(SpaceHost(host, 'calendar') if 'calendar' in e.uses else h, label)))
        elif kind == 'channels':
            parts.append((label, lambda h: extras.Channels(h, label)))
        elif kind == 'docs':
            parts.append((label, lambda h: Library(h, label, 'document', lambda n, t, s: DocEditor(h, n, t, s), '# Untitled\n\n')))
    return extras.Hub(host, e.title, parts, e.args.get('intro', ''))
