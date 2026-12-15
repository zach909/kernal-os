# agent

One app: a **local** AI agent runner. The group has no permissions; the app asks for `service:agent` only.

| program | folder | asks the OS for |
|---|---|---|
| `agent.run` | `run/` | `service:agent` (a model on this computer works on a task inside one folder) |

Get a model first: `kos model fetch` then `kos model start` (or the step `kos setup` offers at install) downloads a
checked Qwen3.5 model and runs it on 127.0.0.1; `kos ai set --url http://127.0.0.1:PORT/... --model NAME` works for
any other local server. A remote or https model is **refused**: local means the bytes do not leave the computer.

The agent works in **one folder** (no `..`, no symlinks) with a harness of tools (kos/agenttools.py): list, read,
find files, search, create a file, edit a file, run code in the sandbox, read a web page, search the web, keep a
plan, remember notes between runs (sealed), and ask the OS for system facts, the app list, the security check, the
audit log and the clock. Your password is asked at the moment of use: once to start, once per read tool, and
**every time** it writes, edits, saves a note or goes on the web (the prompt names the file or the address); code
and OS services ask in the OS's own prompt. A no, or three wrong passwords, ends the whole run. It has no shell
and cannot open or drive other apps. Steps (up to 40), characters and time are budgeted.

A model can be talked into things by a file or a web page it reads. That is why the wall is the folder and the
password, not the model's good behaviour. See `kos/agentrun.py` and `kos/agenttools.py`.
