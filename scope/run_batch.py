"""Pass arguments to a Windows batch file exactly as they were given.

Windows starts a batch file through cmd.exe, which gives characters such as &
and % a meaning of their own. An unquoted argument could then run as a command.
The rules follow those of Rust's standard library.
"""

import os

_PLAIN = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789#$*+-./:?@\\_")


def is_script(path):
    return path.lower().endswith((".cmd", ".bat"))


def _quote(argument):
    if argument and set(argument) <= _PLAIN and not argument.endswith("\\"):
        return argument
    quoted, slashes = [], 0
    for character in argument:
        if character == "\\":
            slashes += 1
        else:
            if character == '"':
                quoted.append("\\" * slashes + '"')  # Two quotes stand for one.
            elif character == "%":
                quoted.append("%%cd:~,")  # An empty substring keeps the sign literal.
            slashes = 0
        quoted.append(character)
    return '"' + "".join(quoted) + "\\" * slashes + '"'


def command_line(path, arguments):
    """Return the full command line, or refuse what cmd.exe cannot carry."""
    if any(character in text for text in (path, *arguments) for character in "\0\r\n"):
        raise ValueError("A Windows batch file cannot receive a line break in an argument.")
    if '"' in path or path.endswith("\\"):
        raise ValueError("Unsupported batch file name.")
    shell = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
    script = '"' + path.replace("%", "%%cd:~,%") + '"'
    return f'"{shell}" /e:ON /v:OFF /d /s /c "{" ".join((script, *map(_quote, arguments)))}"'
