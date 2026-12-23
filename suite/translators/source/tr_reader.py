"""Which languages this copy can read. An app's own copy of this file has one line: its language."""

from tr_cfamily import CReader
from tr_go import GoReader
from tr_python import PythonReader

READERS = {"python": PythonReader, "go": GoReader}
READERS.update({code: CReader for code in ("javascript", "typescript", "java", "cpp", "csharp")})
