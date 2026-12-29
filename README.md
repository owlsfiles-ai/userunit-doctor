# userunit-doctor

**الإصدار 0.1.0 (ألفا).** تدقيق قراءة فقط لوحدات systemd للمستخدم، يشرح
لماذا خدمة المستخدم لا تعمل أو لا تبدأ — من نظام الملفات وحده.

يفحص `userunit-doctor` مسار بحث وحدات المستخدم كاملًا بترتيب الأسبقية
(`~/.config/systemd/user` ثم `~/.local/share/systemd/user` ثم مسارات
النظام)، مع ملفات drop-in، ويبلّغ مع مرجع `ملف:سطر` وتلميح إصلاح:

- برامج `ExecStart`/`ExecStartPre`/… المفقودة أو غير القابلة للتنفيذ
  (مع احترام بادئات `- + ! @ :` وحلّ الأسماء المجردة عبر `PATH`)،
- `WorkingDirectory` غير الموجود أو غير المجلد،
- `EnvironmentFile` المفقود — مع تمييز بادئة `-` الاختيارية،
- روابط معطوبة أو دائرية في `*.wants`/`*.requires`،
- وحدة مقنّعة (رابط إلى `/dev/null`) تخفي وحدة حقيقية في مسار أدنى،
- ملفات وحدات مشوّهة أو ثنائية أو غير مقروءة أو ليست ملفات عادية
  (FIFO مثلًا) — دون انهيار ودون تعليق،
- مؤقّت/مقبس يشير إلى وحدة غير موجودة في المسارات المفحوصة.

ما لا يمكن حسمه ساكنًا (`$VAR` أو محدّدات `%` غير `%h/%u/%U/%%`) يُبلَّغ
`unverified` لا خطأً. **لا يشغّل أي سطر Exec أبدًا، لا يتصل بـ D-Bus،
ولا يكتب شيئًا.** ملف واحد، Python 3 بالمكتبة القياسية فقط، لينكس أولًا.
رموز الخروج: `0` نظيف، `1` وُجدت مشاكل، `2` خطأ إدخال — صالحة لـ CI.

> **تصريح ذكاء اصطناعي:** هذه الأداة مولّدة بالذكاء الاصطناعي
> (AI-generated)، راجعها إنسان (human-reviewed)، وهي في طور ألفا
> (alpha). رُخّصت بـ MIT قصد الانتشار الأقصى.

---

**Version 0.1.0 (alpha).** Read-only audit of systemd *user* units that
explains, from the filesystem alone, why a user service will not start.

`userunit-doctor` walks the whole user-unit search path in precedence
order (`~/.config/systemd/user`, `~/.local/share/systemd/user`, then the
system paths), including drop-ins, and reports with `file:line`
references and a fix hint for each finding:

- missing or non-executable `ExecStart`/`ExecStartPre`/… programs
  (honouring the `- + ! @ :` prefixes and resolving bare names via
  `PATH`, including `Environment=PATH=`),
- missing or non-directory `WorkingDirectory`,
- missing `EnvironmentFile` — distinguishing the optional `-` prefix,
- broken or looping symlinks in `*.wants`/`*.requires`,
- a masked unit (symlink to `/dev/null`) shadowing a real unit in a
  lower-precedence path,
- malformed, binary, unreadable, or non-regular unit files (e.g. a
  FIFO named `*.service`) — without crashing or hanging,
- a timer/socket pointing at a unit not found in the searched paths.

Anything that cannot be decided statically (`$VAR`, or `%` specifiers
other than `%h/%u/%U/%%`) is reported as `unverified`, never as an
error. **It never executes any Exec line, never talks to D-Bus, and
never writes anything.** Single file, Python 3 standard library only,
Linux first. Exit codes: `0` clean, `1` problems found, `2` bad input —
CI-friendly.

> **AI disclosure:** this tool is AI-generated, human-reviewed, and
> alpha software. Licensed MIT for maximum spread.

## Why (and what already exists)

Honest prior art — this tool does not replace any of these:

- `systemd-analyze verify FILE...` checks unit files you name, and does
  catch a missing `ExecStart` program. But you must name the files, it
  loads the system unit graph too (on the author's machine it prints
  unrelated system-timer complaints), it stays silent about a missing
  `WorkingDirectory` or `EnvironmentFile` (verified experimentally),
  and it has no JSON, no whole-directory audit, and no explanation of
  masked/shadowed units or broken enablement symlinks.
- `systemctl --user status` shows runtime state, but needs a live user
  session bus — it fails over plain SSH/containers without one
  (`Failed to connect to bus`) and tells you a unit failed, not which
  filesystem fact caused it.
- `systemctl --user cat` / `list-unit-files` display units one at a
  time; they do not audit the whole configuration.

The niche is narrow: a **whole-config, filesystem-only explanation pass**
with CI exit codes and JSON, usable over SSH, in containers, in CI, and
on a support bundle (`--home`) — the wheel principle: complete what the
existing tools leave, do not reinvent them. No uniqueness is claimed
beyond that combination.

## Usage

```sh
# Audit the current user's real unit paths
python3 userunit_doctor.py

# Machine-readable
python3 userunit_doctor.py --json

# Audit a support bundle / fake home (all paths mapped under it)
python3 userunit_doctor.py --home /path/to/bundle

# Search only specific directories (highest precedence first)
python3 userunit_doctor.py --unit-dir ./units --unit-dir ./vendor
```

Example output (real run against a fixture home):

```
userunit-doctor 0.1.0 (read-only audit)
unit paths searched (highest precedence first):
  /tmp/uud-demo/.config/systemd/user [exists]
  /tmp/uud-demo/.local/share/systemd/user [missing]
  /tmp/uud-demo/etc/systemd/user [missing]
  /tmp/uud-demo/usr/local/lib/systemd/user [missing]
  /tmp/uud-demo/usr/lib/systemd/user [exists]
  /tmp/uud-demo/lib/systemd/user [missing]
units found: 2

[ERROR] WorkingDirectory /home/demo/backup-work does not exist
    at /tmp/uud-demo/.config/systemd/user/backup.service:4
    hint: create it or fix the path; systemd fails the unit with status=200/CHDIR
[ERROR] EnvironmentFile /home/demo/.config/backup.env does not exist
    at /tmp/uud-demo/.config/systemd/user/backup.service:5
    hint: create it, or prefix the path with '-' if it is genuinely optional; systemd refuses to start the unit without it
[ERROR] ExecStart program /home/demo/bin/backup.sh does not exist
    at /tmp/uud-demo/.config/systemd/user/backup.service:6
    hint: install it, fix the path, or remove the unit; systemd reports this as status=203/EXEC
[ERROR] default.target.wants wants gone.service but the symlink points at ../gone.service, which does not exist
    at /tmp/uud-demo/.config/systemd/user/default.target.wants/gone.service
    hint: the unit was probably deleted or moved; remove the symlink or restore the unit (systemctl --user disable gone.service)
[WARNING] sync.service is masked (symlink to /dev/null) and shadows the real unit at /tmp/uud-demo/usr/lib/systemd/user/sync.service; it can never start
    at /tmp/uud-demo/.config/systemd/user/sync.service
    hint: if that is not intended: systemctl --user unmask sync.service

summary: 4 error(s), 1 warning(s), 0 info, 0 unverified
```

## Limits (declared)

- Static filesystem audit only: no D-Bus, no runtime state, no
  dependency-graph solving (`Wants=`/`Requires=` existence is not
  checked; timer `Unit=`/socket `Service=` are, as warnings).
- Only the first token of each Exec line is verified; arguments are not.
- `$VAR` and most `%` specifiers are `unverified`, by design.
- Permission checks compare mode bits with the *current* user; auditing
  someone else's bundle may misjudge owner-only executables.
- Unit files larger than 1 MiB are audited only in their head.
- `WorkingDirectory=-…` is tolerated as optional; if your systemd
  rejects that prefix, treat the info note as a prompt to check.

## Tests

```sh
python3 -m unittest -v
```

59 tests (one permission test skips when run as root): every check,
quoted arguments, `$VAR`/`%` specifiers, FIFO/huge/binary/looping
inputs, masked units, drop-ins, exit codes, JSON, and red-team cases
(terminal-escape injection, shell metacharacters never executed,
duplicate search paths via `/lib -> usr/lib`).

## License

MIT. See `LICENSE`.
