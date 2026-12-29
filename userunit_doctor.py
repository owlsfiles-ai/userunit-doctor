#!/usr/bin/env python3
"""userunit-doctor — read-only audit of systemd *user* units.

Explains, from the filesystem alone, why a user service will not start:
missing/non-executable ExecStart programs, missing WorkingDirectory,
missing EnvironmentFile (honouring the optional ``-`` prefix), broken
``*.wants``/``*.requires`` symlinks, masked units shadowing real ones,
and unreadable/malformed unit files.

It never executes any Exec line, never talks to D-Bus, and never writes
anything.  Python 3 standard library only.

Exit codes: 0 = clean, 1 = problems found (error or warning),
2 = bad input (e.g. --home is not a directory).

Anything that cannot be decided statically (``$VAR`` or unknown ``%``
specifiers in a path) is reported as ``unverified``, never as an error.
"""

import argparse
import errno
import json
import os
import pwd
import stat
import sys

VERSION = "0.1.0"
MAX_UNIT_BYTES = 1024 * 1024  # refuse to slurp more than 1 MiB per unit
UNIT_SUFFIXES = (
    ".service", ".timer", ".socket", ".target", ".path", ".mount",
    ".automount", ".slice", ".scope", ".device", ".swap", ".nspawn",
)
EXEC_KEYS = (
    "ExecStart", "ExecStartPre", "ExecStartPost", "ExecCondition",
    "ExecReload", "ExecStop", "ExecStopPost",
)


class Finding:
    __slots__ = ("severity", "code", "unit", "path", "line", "message", "hint")

    def __init__(self, severity, code, unit, path, line, message, hint=""):
        self.severity = severity  # error | warning | info | unverified
        self.code = code
        self.unit = unit
        self.path = path
        self.line = line
        self.message = message
        self.hint = hint

    def as_dict(self):
        return {
            "severity": self.severity,
            "code": self.code,
            "unit": self.unit,
            "path": self.path,
            "line": self.line,
            "message": self.message,
            "hint": self.hint,
        }


# --------------------------------------------------------------------------
# Search paths
# --------------------------------------------------------------------------

def search_paths(home, fake_home, extra_dirs):
    """Unit search path, highest precedence first.

    With --home (fake/support-bundle mode) every path is mapped under the
    given home so audits and tests are hermetic; otherwise the real
    systemd user search path is used.
    """
    if extra_dirs:
        return list(extra_dirs)
    if fake_home:
        return [
            os.path.join(home, ".config", "systemd", "user"),
            os.path.join(home, ".local", "share", "systemd", "user"),
            os.path.join(home, "etc", "systemd", "user"),
            os.path.join(home, "usr", "local", "lib", "systemd", "user"),
            os.path.join(home, "usr", "lib", "systemd", "user"),
            os.path.join(home, "lib", "systemd", "user"),
        ]
    config = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
    data = os.environ.get("XDG_DATA_HOME") or os.path.join(
        home, ".local", "share")
    return [
        os.path.join(config, "systemd", "user"),
        os.path.join(data, "systemd", "user"),
        "/etc/systemd/user",
        "/run/systemd/user",
        "/usr/local/lib/systemd/user",
        "/usr/lib/systemd/user",
        "/lib/systemd/user",
    ]


# --------------------------------------------------------------------------
# Safe file reading (never blocks on FIFOs, never slurps unbounded data)
# --------------------------------------------------------------------------

def read_unit_file(path):
    """Return (text, problem) where problem is None or (code, message)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as exc:
        return None, ("unreadable", "cannot open: %s" % exc.strerror)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, ("not-regular",
                          "not a regular file (mode %s); skipped"
                          % stat.filemode(st.st_mode))
        chunks = []
        remaining = MAX_UNIT_BYTES + 1
        while remaining > 0:
            try:
                chunk = os.read(fd, min(65536, remaining))
            except OSError as exc:
                return None, ("unreadable", "cannot read: %s" % exc.strerror)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    truncated = len(raw) > MAX_UNIT_BYTES
    raw = raw[:MAX_UNIT_BYTES]
    if b"\x00" in raw:
        return None, ("binary", "contains NUL bytes; not a text unit file")
    text = raw.decode("utf-8", errors="replace")
    if truncated:
        return text, ("truncated",
                      "larger than %d bytes; only the head was audited"
                      % MAX_UNIT_BYTES)
    return text, None


# --------------------------------------------------------------------------
# Unit file parsing (systemd syntax, forgiving, never raises)
# --------------------------------------------------------------------------

def parse_unit(text):
    """Return (entries, problems).

    entries: list of (section, key, value, lineno)
    problems: list of (lineno, message)
    """
    entries = []
    problems = []
    section = None
    # Join backslash continuations, remembering the starting line.
    logical = []
    buf = None
    buf_line = 0
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.rstrip("\r")
        if buf is not None:
            line = buf + line.lstrip()
        else:
            buf_line = lineno
        if line.endswith("\\") and not line.endswith("\\\\"):
            buf = line[:-1]
            continue
        logical.append((buf_line, line))
        buf = None
    if buf is not None:
        logical.append((buf_line, buf))

    for lineno, line in logical:
        stripped = line.strip()
        if not stripped or stripped[0] in "#;":
            continue
        if stripped.startswith("["):
            if stripped.endswith("]") and len(stripped) > 2:
                section = stripped[1:-1].strip()
            else:
                problems.append((lineno, "malformed section header: %r"
                                 % stripped[:80]))
            continue
        if "=" not in stripped:
            problems.append((lineno, "line without '=' ignored by systemd: %r"
                             % stripped[:80]))
            continue
        if section is None:
            problems.append((lineno, "key outside any section: %r"
                             % stripped[:80]))
            continue
        key, _, value = stripped.partition("=")
        entries.append((section, key.strip(), value.strip(), lineno))
    return entries, problems


def first_token(value):
    """First whitespace-delimited token, honouring systemd-style quoting.

    Returns (token, rest_index) or (None, 0) if there is no token.
    Single/double quotes group; backslash escapes the next character
    (outside single quotes).  Unterminated quotes just run to end of line.
    """
    i, n = 0, len(value)
    while i < n and value[i] in " \t":
        i += 1
    if i >= n:
        return None, i
    out = []
    quote = None
    while i < n:
        ch = value[i]
        if quote == "'":
            if ch == "'":
                quote = None
            else:
                out.append(ch)
            i += 1
        elif quote == '"':
            if ch == '"':
                quote = None
                i += 1
            elif ch == "\\" and i + 1 < n:
                out.append(value[i + 1])
                i += 2
            else:
                out.append(ch)
                i += 1
        elif ch in "'\"":
            quote = ch
            i += 1
        elif ch == "\\" and i + 1 < n:
            out.append(value[i + 1])
            i += 2
        elif ch in " \t":
            break
        else:
            out.append(ch)
            i += 1
    return "".join(out), i


# --------------------------------------------------------------------------
# Path resolution helpers
# --------------------------------------------------------------------------

class Auditor:
    def __init__(self, home, paths, warn_all_no_exec=False):
        self.home = home
        self.paths = paths
        self.warn_all_no_exec = warn_all_no_exec
        self.findings = []
        try:
            self.username = pwd.getpwuid(os.getuid()).pw_name
        except (KeyError, OverflowError):
            self.username = None

    def add(self, severity, code, unit, path, line, message, hint=""):
        self.findings.append(
            Finding(severity, code, unit, path, line, message, hint))

    def expand(self, token):
        """Expand what is statically certain.

        Returns (expanded_path, None) or (None, reason) when the token
        contains $VAR or an unknown % specifier: unverified, not wrong.
        """
        if "$" in token.replace("$$", ""):
            return None, "contains a $ variable"
        out = []
        i = 0
        while i < len(token):
            ch = token[i]
            if ch == "%" and i + 1 < len(token):
                spec = token[i + 1]
                if spec == "%":
                    out.append("%")
                elif spec == "h":
                    out.append(self.home)
                elif spec == "u" and self.username:
                    out.append(self.username)
                elif spec == "U":
                    out.append(str(os.getuid()))
                else:
                    return None, "contains %%%s specifier" % spec
                i += 2
            else:
                out.append(ch)
                i += 1
        path = "".join(out)
        if path == "~":
            path = self.home
        elif path.startswith("~/"):
            path = os.path.join(self.home, path[2:])
        return path, None

    # -- individual checks -------------------------------------------------

    def check_executable(self, unit, path, line, key, value, env_path):
        token, _ = first_token(value)
        if token is None:
            return
        prefixes = ""
        while token and token[0] in "-+!:@":
            prefixes += token[0]
            token = token[1:]
        if not token:
            self.add("warning", "exec-empty", unit, path, line,
                     "%s has prefixes but no command" % key)
            return
        ignore_failure = "-" in prefixes
        expanded, reason = self.expand(token)
        if expanded is None:
            self.add("unverified", "exec-unverified", unit, path, line,
                     "%s program %r %s; cannot verify statically"
                     % (key, token, reason),
                     "check it by hand or with: systemctl --user cat %s"
                     % unit)
            return
        severity = "info" if ignore_failure else "error"
        note = (" (failure is ignored because of the '-' prefix)"
                if ignore_failure else "")
        if "/" not in expanded:
            # Bare name: systemd resolves it via PATH.
            search = env_path if env_path is not None else os.environ.get(
                "PATH", "")
            if "$" in search or "%" in search:
                self.add("unverified", "exec-unverified", unit, path, line,
                         "%s program %r is resolved via a PATH that %s; "
                         "cannot verify statically"
                         % (key, token, "is not static"),
                         "prefer an absolute path in user units")
                return
            for directory in search.split(":"):
                candidate = os.path.join(directory or ".", expanded)
                if self._is_executable_file(candidate):
                    return
            self.add(severity, "exec-not-on-path", unit, path, line,
                     "%s program %r not found on PATH%s" % (key, token, note),
                     "use an absolute path; the user manager's PATH is "
                     "often smaller than your shell's")
            return
        self._check_program_file(unit, path, line, key, expanded,
                                 severity, note)

    def _is_executable_file(self, path):
        try:
            st = os.stat(path)
        except OSError:
            return False
        return stat.S_ISREG(st.st_mode) and bool(st.st_mode & 0o111)

    def _check_program_file(self, unit, path, line, key, program,
                            severity, note):
        try:
            st = os.stat(program)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                msg = "%s program %s is a symlink loop" % (key, program)
            elif exc.errno == errno.EACCES:
                msg = ("%s program %s cannot be stat'ed (permission denied "
                       "on a parent directory)" % (key, program))
            else:
                msg = "%s program %s does not exist" % (key, program)
            self.add(severity, "exec-missing", unit, path, line,
                     msg + note,
                     "install it, fix the path, or remove the unit; "
                     "systemd reports this as status=203/EXEC")
            return
        if stat.S_ISDIR(st.st_mode):
            self.add(severity, "exec-is-directory", unit, path, line,
                     "%s program %s is a directory" % (key, program) + note)
            return
        if not stat.S_ISREG(st.st_mode):
            self.add(severity, "exec-not-regular", unit, path, line,
                     "%s program %s is not a regular file (%s)"
                     % (key, program, stat.filemode(st.st_mode)) + note)
            return
        if not (st.st_mode & 0o111):
            self.add(severity, "exec-not-executable", unit, path, line,
                     "%s program %s exists but has no execute bit (%s)"
                     % (key, program, stat.filemode(st.st_mode)) + note,
                     "chmod +x %s" % program)
            return
        # Exec bits exist; do any apply to us?
        uid, gids = os.getuid(), set(os.getgroups()) | {os.getgid()}
        applies = (
            (st.st_uid == uid and st.st_mode & 0o100)
            or (st.st_gid in gids and st.st_mode & 0o010)
            or (st.st_mode & 0o001)
            or uid == 0
        )
        if not applies:
            self.add("warning", "exec-not-executable-by-user", unit, path,
                     line,
                     "%s program %s is executable only by its owner/group, "
                     "not by you (%s)"
                     % (key, program, stat.filemode(st.st_mode)))

    def check_working_directory(self, unit, path, line, value):
        token, _ = first_token(value)
        if token is None:
            return
        optional = token.startswith("-")
        if optional:
            token = token[1:]
        expanded, reason = self.expand(token)
        if expanded is None:
            self.add("unverified", "workdir-unverified", unit, path, line,
                     "WorkingDirectory %r %s; cannot verify statically"
                     % (token, reason))
            return
        if not os.path.isabs(expanded):
            self.add("warning", "workdir-relative", unit, path, line,
                     "WorkingDirectory %r is not absolute; systemd expects "
                     "an absolute path (or ~)" % token)
            return
        severity = "info" if optional else "error"
        note = (" (tolerated because of the '-' prefix)" if optional else "")
        try:
            st = os.stat(expanded)
        except OSError:
            self.add(severity, "workdir-missing", unit, path, line,
                     "WorkingDirectory %s does not exist%s"
                     % (expanded, note),
                     "create it or fix the path; systemd fails the unit "
                     "with status=200/CHDIR")
            return
        if not stat.S_ISDIR(st.st_mode):
            self.add(severity, "workdir-not-directory", unit, path, line,
                     "WorkingDirectory %s is not a directory%s"
                     % (expanded, note))

    def check_environment_file(self, unit, path, line, value):
        token, _ = first_token(value)
        if token is None:
            return
        optional = token.startswith("-")
        if optional:
            token = token[1:]
        expanded, reason = self.expand(token)
        if expanded is None:
            self.add("unverified", "envfile-unverified", unit, path, line,
                     "EnvironmentFile %r %s; cannot verify statically"
                     % (token, reason))
            return
        try:
            st = os.stat(expanded)
        except OSError:
            if optional:
                self.add("info", "envfile-optional-missing", unit, path, line,
                         "EnvironmentFile %s does not exist, but the '-' "
                         "prefix makes it optional" % expanded)
            else:
                self.add("error", "envfile-missing", unit, path, line,
                         "EnvironmentFile %s does not exist" % expanded,
                         "create it, or prefix the path with '-' if it is "
                         "genuinely optional; systemd refuses to start "
                         "the unit without it")
            return
        if not stat.S_ISREG(st.st_mode):
            self.add("error", "envfile-not-regular", unit, path, line,
                     "EnvironmentFile %s is not a regular file (%s)"
                     % (expanded, stat.filemode(st.st_mode)))

    # -- unit file audit ----------------------------------------------------

    def audit_unit_entries(self, unit, path, entries, known_units,
                           is_dropin):
        """Audit parsed entries; return dict of facts for the caller."""
        facts = {"has_exec_start": False, "has_exec_stop": False,
                 "bus_name": None, "type": None, "env_path": None,
                 "success_action": False}
        # First pass: Environment=PATH= and resets affect later checks.
        env_path = None
        for section, key, value, _line in entries:
            if section == "Service" and key == "Environment":
                for token in _split_env(value):
                    if token.startswith("PATH="):
                        env_path = token[len("PATH="):]
        facts["env_path"] = env_path

        for section, key, value, line in entries:
            if section == "Service":
                if key in EXEC_KEYS:
                    if value == "":
                        if key == "ExecStart":
                            facts["has_exec_start"] = False
                        continue
                    if key == "ExecStart":
                        facts["has_exec_start"] = True
                    if key == "ExecStop":
                        facts["has_exec_stop"] = True
                    self.check_executable(unit, path, line, key, value,
                                          env_path)
                elif key == "WorkingDirectory" and value:
                    self.check_working_directory(unit, path, line, value)
                elif key == "EnvironmentFile" and value:
                    self.check_environment_file(unit, path, line, value)
                elif key == "BusName":
                    facts["bus_name"] = value
                elif key == "Type":
                    facts["type"] = value
                elif key in ("SuccessAction", "FailureAction"):
                    facts["success_action"] = True
            elif section == "Timer" and key == "Unit" and value:
                self._check_unit_reference(unit, path, line, "Timer Unit=",
                                           value, known_units)
            elif section == "Socket" and key == "Service" and value:
                self._check_unit_reference(unit, path, line,
                                           "Socket Service=", value,
                                           known_units)
        return facts

    def _check_unit_reference(self, unit, path, line, what, target,
                              known_units):
        target = target.split()[0] if target.split() else target
        if "%" in target or "$" in target:
            self.add("unverified", "unit-ref-unverified", unit, path, line,
                     "%s %r contains a specifier/variable; cannot verify"
                     % (what, target))
            return
        if target not in known_units:
            self.add("warning", "unit-ref-missing", unit, path, line,
                     "%s %s was not found in any searched unit path"
                     % (what, target),
                     "if it lives outside the searched paths this is a "
                     "false alarm; otherwise the timer/socket activates "
                     "nothing")

    # -- whole-tree audit ---------------------------------------------------

    def run(self):
        # Drop duplicate search paths (e.g. /lib -> usr/lib) so the same
        # vendor units are not reported as shadowing themselves.
        seen_real = set()
        deduped = []
        for path in self.paths:
            real = os.path.realpath(path)
            if os.path.isdir(path) and real in seen_real:
                continue
            seen_real.add(real)
            deduped.append(path)
        self.paths = deduped
        # Collect unit names per path (highest precedence first).
        per_path = []          # list of dict name -> full path
        wants_dirs = []        # (owner_dir_name, full path)
        dropin_dirs = []       # (unit name, full path)
        for base in self.paths:
            found = {}
            try:
                names = sorted(os.listdir(base))
            except OSError:
                per_path.append(found)
                continue
            for name in names:
                full = os.path.join(base, name)
                if name.endswith((".wants", ".requires")):
                    wants_dirs.append((name, full))
                elif name.endswith(".d") and any(
                        name[:-2].endswith(s) for s in UNIT_SUFFIXES):
                    dropin_dirs.append((name[:-2], full))
                elif any(name.endswith(s) for s in UNIT_SUFFIXES):
                    found[name] = full
            per_path.append(found)

        known_units = set()
        for found in per_path:
            known_units.update(found)

        # Effective unit = first occurrence in precedence order.
        effective = {}
        shadowed = {}
        for idx, found in enumerate(per_path):
            for name, full in found.items():
                if name not in effective:
                    effective[name] = (idx, full)
                else:
                    shadowed.setdefault(name, []).append(full)

        # Drop-ins first: one may provide the ExecStart a stub lacks.
        dropin_exec = set()
        for unit_name, dropin_dir in sorted(dropin_dirs):
            if self._audit_dropins(unit_name, dropin_dir, known_units,
                                   orphan=unit_name not in effective):
                dropin_exec.add(unit_name)

        for name in sorted(effective):
            _idx, full = effective[name]
            self._audit_effective_unit(name, full, shadowed.get(name, []),
                                       known_units,
                                       dropin_has_exec=name in dropin_exec)

        # Broken enablement symlinks.
        for owner, wants_dir in sorted(wants_dirs):
            self._audit_wants(owner, wants_dir)

        self.findings.sort(key=lambda f: (f.unit or "", f.path or "",
                                          f.line or 0, f.code))
        return {
            "paths_searched": self.paths,
            "units_found": len(effective),
            "findings": [f.as_dict() for f in self.findings],
        }

    def _audit_effective_unit(self, name, full, shadowed_paths,
                              known_units, dropin_has_exec=False):
        if os.path.islink(full):
            target = os.readlink(full)
            if os.path.realpath(full) == "/dev/null":
                if shadowed_paths:
                    self.add(
                        "warning", "masked-shadows-real", name, full, None,
                        "%s is masked (symlink to /dev/null) and shadows "
                        "the real unit at %s; it can never start"
                        % (name, shadowed_paths[0]),
                        "if that is not intended: systemctl --user unmask %s"
                        % name)
                else:
                    self.add(
                        "info", "masked", name, full, None,
                        "%s is masked (symlink to /dev/null); it can never "
                        "start" % name,
                        "systemctl --user unmask %s to undo" % name)
                return
            if not os.path.exists(full):
                self.add("error", "unit-symlink-broken", name, full, None,
                         "%s is a broken symlink to %s" % (name, target),
                         "remove it or point it at a real unit file")
                return
        for lower in shadowed_paths:
            self.add("info", "unit-shadowed", name, full, None,
                     "%s here shadows the lower-precedence unit at %s"
                     % (name, lower))
        facts = self._audit_one_file(name, full, known_units,
                                     is_dropin=False)
        user_owned = full.startswith(os.path.join(self.home, ".config")) \
            or full.startswith(os.path.join(self.home, ".local")) \
            or self.warn_all_no_exec
        if (name.endswith(".service") and facts is not None and user_owned
                and not facts["has_exec_start"] and not facts["has_exec_stop"]
                and not facts["bus_name"] and not facts["success_action"]
                and not dropin_has_exec):
            self.add("warning", "no-exec-start", name, full, None,
                     "%s has no ExecStart= or ExecStop= (and no BusName=); "
                     "systemd refuses to load such a service" % name,
                     "add ExecStart=, or delete the file if it is a stub")

    def _audit_one_file(self, unit, path, known_units, is_dropin):
        text, problem = read_unit_file(path)
        if problem is not None:
            code, message = problem
            severity = "warning" if code != "truncated" else "warning"
            self.add(severity, "unit-" + code, unit, path, None,
                     "%s: %s" % (os.path.basename(path), message))
            if text is None:
                return None
        entries, problems = parse_unit(text)
        for lineno, message in problems:
            self.add("warning", "unit-malformed", unit, path, lineno,
                     message)
        return self.audit_unit_entries(unit, path, entries, known_units,
                                       is_dropin)

    def _audit_dropins(self, unit_name, dropin_dir, known_units, orphan):
        try:
            names = sorted(os.listdir(dropin_dir))
        except OSError as exc:
            self.add("warning", "dropin-unreadable", unit_name, dropin_dir,
                     None, "cannot list drop-in directory: %s"
                     % exc.strerror)
            return False
        if orphan and names:
            self.add("info", "dropin-orphan", unit_name, dropin_dir, None,
                     "drop-ins exist for %s but no such unit was found in "
                     "the searched paths" % unit_name)
        provides_exec = False
        for name in names:
            if not name.endswith(".conf"):
                continue
            full = os.path.join(dropin_dir, name)
            if os.path.islink(full) and os.readlink(full) == "/dev/null":
                self.add("info", "dropin-masked", unit_name, full, None,
                         "drop-in %s is masked (/dev/null)" % name)
                continue
            if os.path.islink(full) and not os.path.exists(full):
                self.add("error", "dropin-symlink-broken", unit_name, full,
                         None, "drop-in %s is a broken symlink to %s"
                         % (name, os.readlink(full)))
                continue
            facts = self._audit_one_file(unit_name, full, known_units,
                                         is_dropin=True)
            if facts and facts["has_exec_start"]:
                provides_exec = True
        return provides_exec

    def _audit_wants(self, owner, wants_dir):
        try:
            names = sorted(os.listdir(wants_dir))
        except OSError as exc:
            self.add("warning", "wants-unreadable", owner, wants_dir, None,
                     "cannot list %s: %s" % (owner, exc.strerror))
            return
        for name in names:
            full = os.path.join(wants_dir, name)
            if not os.path.islink(full):
                self.add("info", "wants-not-symlink", owner, full, None,
                         "%s/%s is not a symlink; enablement entries "
                         "normally are" % (owner, name))
                continue
            target = os.readlink(full)
            if os.path.realpath(full) == "/dev/null":
                self.add("warning", "wants-masked", owner, full, None,
                         "%s wants %s but it is masked (/dev/null); it "
                         "will not start" % (owner, name))
                continue
            try:
                os.stat(full)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    msg = "is a symlink loop"
                else:
                    msg = "points at %s, which does not exist" % target
                self.add("error", "wants-broken", owner, full, None,
                         "%s wants %s but the symlink %s"
                         % (owner, name, msg),
                         "the unit was probably deleted or moved; remove "
                         "the symlink or restore the unit "
                         "(systemctl --user disable %s)" % name)


def _clean(text):
    return "".join(ch if ch >= " " or ch == "\t" else "?"
                   for ch in str(text))


def _split_env(value):
    """Split an Environment= value into tokens (quote-aware)."""
    tokens = []
    rest = value
    while rest.strip():
        token, idx = first_token(rest)
        if token is None:
            break
        tokens.append(token)
        rest = rest[idx:]
    return tokens


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="userunit-doctor",
        description="Read-only audit of systemd user units: explain why a "
                    "user service will not start. Never executes anything, "
                    "never writes anything.")
    parser.add_argument("--home", metavar="DIR",
                        help="audit this home directory instead of the real "
                             "one (support bundles, tests); all unit paths "
                             "are mapped under it")
    parser.add_argument("--unit-dir", metavar="DIR", action="append",
                        default=[],
                        help="search only this unit directory (repeatable, "
                             "highest precedence first); overrides the "
                             "default search path")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    parser.add_argument("--version", action="version",
                        version="userunit-doctor %s" % VERSION)
    args = parser.parse_args(argv)

    if args.home:
        home = os.path.abspath(args.home)
        if not os.path.isdir(home):
            print("userunit-doctor: --home %s is not a directory" % home,
                  file=sys.stderr)
            return 2
        fake_home = True
    else:
        home = os.path.expanduser("~")
        fake_home = False
    for directory in args.unit_dir:
        if not os.path.isdir(directory):
            print("userunit-doctor: --unit-dir %s is not a directory"
                  % directory, file=sys.stderr)
            return 2

    paths = search_paths(home, fake_home, args.unit_dir)
    auditor = Auditor(home, paths,
                      warn_all_no_exec=bool(args.unit_dir))
    report = auditor.run()

    counts = {"error": 0, "warning": 0, "info": 0, "unverified": 0}
    for finding in report["findings"]:
        counts[finding["severity"]] += 1
    report["summary"] = counts
    report["version"] = VERSION

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print("userunit-doctor %s (read-only audit)" % VERSION)
        print("unit paths searched (highest precedence first):")
        for path in report["paths_searched"]:
            mark = "exists" if os.path.isdir(path) else "missing"
            print("  %s [%s]" % (path, mark))
        print("units found: %d" % report["units_found"])
        print()
        if not report["findings"]:
            print("no problems found")
        for finding in report["findings"]:
            where = finding["path"] or ""
            if finding["line"]:
                where += ":%d" % finding["line"]
            print("[%s] %s" % (finding["severity"].upper(),
                                _clean(finding["message"])[:500]))
            if where:
                print("    at %s" % _clean(where))
            if finding["hint"]:
                print("    hint: %s" % _clean(finding["hint"])[:500])
        print()
        print("summary: %(error)d error(s), %(warning)d warning(s), "
              "%(info)d info, %(unverified)d unverified" % counts)

    return 1 if counts["error"] or counts["warning"] else 0


if __name__ == "__main__":
    sys.exit(main())
