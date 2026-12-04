from __future__ import annotations
import qnum
from sheet import Sheet, SheetError, col_name, to_str

def num(v):
    try:
        return qnum.Q(str(v).replace(',', '').strip())
    except ValueError:
        return None

def _row_eval(expr: str, row: dict):
    s = Sheet()
    s.names = {k: num(v) if num(v) is not None else v for k, v in row.items()}
    s.cells['A1'] = '=' + expr
    v = s.value('A1')
    if isinstance(v, SheetError):
        raise v
    return v
