"""Readers: small read-only looks at the outside.

A reader takes nothing from the action. What it cannot see for certain is "unread", never "absent".
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple

from .values import BadValue, canonical, cut, decode, loads_strict, sha256_hex, show, told

MAX_TEXT_BYTES = 10 * 1024 * 1024
MAX_HASH_BYTES = 1024 * 1024 * 1024
MAX_FILES = 20000
LONG_VALUE = 2000
EMPTY_SHA256 = sha256_hex(b"")
PATH_KINDS = ("file", "empty file", "folder", "other")
JUNCTION_TAG = 0xA0000003           # a Windows folder link that lstat() reports as a plain folder


class _Absent(object):
    __slots__ = ()

    def __repr__(self) -> str:
        return "ABSENT"


ABSENT = _Absent()


class Reading(object):
    """What a reader found: a value, "absent", or "unread" with the reason."""

    __slots__ = ("state", "value", "note", "key", "detail")

    def __init__(self, state: str, value: Any = None, note: str = "", key: Optional[str] = None,
                 detail: Optional[Dict[str, str]] = None):
        self.state = state
        self.value = value
        self.note = note
        self.key = key                # what is compared; None for unread
        self.detail = detail          # what each part of a folder was, to name the ones that moved

    @classmethod
    def of(cls, value: Any, detail: Optional[Dict[str, str]] = None) -> "Reading":
        text = canonical(value)
        if len(text) > LONG_VALUE:
            key = _long_key(len(text), sha256_hex(text.encode("ascii")))
        else:
            key = "v:" + text
        return cls("value", json.loads(text), "", key, detail)     # a copy, which later changes cannot reach

    @classmethod
    def absent(cls, note: str = "") -> "Reading":
        return cls("absent", None, note, "a:" + note)

    @classmethod
    def unread(cls, reason: str) -> "Reading":
        return cls("unread", None, cut(reason, 300))

    @property
    def long_form(self) -> Optional[Tuple[int, str]]:
        """Length and SHA-256 of a value that is too long to be written out, else None."""
        if self.key is None or not self.key.startswith("s:"):
            return None
        size, digest = self.key[2:].split(":")
        return int(size), digest

    def same(self, other: "Reading") -> bool:
        """An unread reading is the same as nothing, not even another unread one."""
        return self.key is not None and self.key == other.key

    def to_json(self) -> Dict[str, Any]:
        if self.state != "value":
            return {self.state: self.note}
        if self.long_form:
            size, digest = self.long_form
            return {"long": {"characters": size, "sha256": digest}}
        return {"value": self.value}

    @classmethod
    def from_json(cls, obj: Any) -> "Reading":
        if not isinstance(obj, dict) or len(obj) != 1:
            raise BadValue("a reading must be an object with one member")
        (name, body), = obj.items()
        if name == "value":
            return cls.of(body)
        if name == "absent" and isinstance(body, str):
            return cls.absent(body)
        if name == "unread" and isinstance(body, str):
            return cls("unread", None, body)
        if name == "long" and isinstance(body, dict) and set(body) == {"characters", "sha256"} \
                and type(body["characters"]) is int and body["characters"] > LONG_VALUE and _is_digest(body["sha256"]):
            return cls("value", key=_long_key(body["characters"], body["sha256"]))
        raise BadValue("unknown reading %s" % cut(name, 40))


def _long_key(size: int, digest: str) -> str:
    return "s:%d:%s" % (size, digest)


def _is_digest(value: Any) -> bool:
    return isinstance(value, str) and re.match(r"[0-9a-f]{64}\Z", value) is not None


class Reader(object):
    """A named way of looking at one place outside. Subclasses say how to look and what can be seen there."""

    missing = ""                      # what ABSENT means for this reader
    absences: Tuple[str, ...] = ("",)    # everything it can report as absent
    can_stay_absent = False
    reads_folder = False
    any_value = False                 # True if it can return any JSON value, also a long one

    def __init__(self, about: str, spec: Dict[str, Any]):
        self.about = about
        self.spec = spec              # what the record keeps
        self.path: str = spec.get("path", "")

    def look(self, base: str) -> Reading:
        raise NotImplementedError

    def valid(self, value: Any) -> bool:
        """Could look() return this value?"""
        return True

    def want(self, value: Any) -> Any:
        """The expected value in the form look() returns it; ValueError if it never could."""
        return value

    def hollow(self, value: Any) -> bool:
        """True for a value that is what is left when the content is gone; changes() does not accept it."""
        return False

    def say(self, value: Any) -> str:
        return cut(canonical(value), 60)

    def read(self, base: str) -> Reading:
        try:
            return self.look(base)
        except BadValue as e:
            return Reading.unread(str(e))
        except Exception as e:  # noqa: BLE001 - a failed look is an answer: "unread"
            return Reading.unread(told(e))

    def fits(self, reading: Reading) -> bool:
        """Could this reader have returned this reading? Asked of everything that comes out of a record."""
        if reading.state == "unread":
            return True
        if reading.state == "absent":
            return reading.note in self.absences
        return self.any_value if reading.long_form else self.valid(reading.value)

    def words(self, reading: Reading) -> str:
        """A reading in a few words, for messages."""
        if reading.state == "absent":
            return "absent (no such %s)" % reading.note if reading.note else "absent"
        if reading.state == "unread":
            return "could not be read"
        if reading.long_form:
            return "a long value (sha256 %s...)" % reading.long_form[1][:12]
        return self.say(reading.value)

    def wanted(self, value: Any) -> Reading:
        """Turn the value the caller expects into a reading, or raise ValueError if it could never be read."""
        return Reading.absent(self.missing) if value is ABSENT else Reading.of(self.want(value))


# ---- a reader of the caller's own ----


class _Own(Reader):
    any_value = True

    def __init__(self, name: str, function: Callable[[], Any]):
        super().__init__("your reader %s" % show(cut(name, 60)), {"type": "own", "name": name})
        self._function = function

    def look(self, base: str) -> Reading:
        value = self._function()
        if value is ABSENT:
            return Reading.absent()
        if value is None:
            raise BadValue("the reader returned nothing (None); return what it saw, or ABSENT")
        return Reading.of(value)

    def valid(self, value: Any) -> bool:
        return value is not None

    def want(self, value: Any) -> Any:
        if value is None:
            raise ValueError("None counts as unread, so it can never be what a reader of your own confirms")
        return value


def own(name: str, function: Callable[[], Any]) -> Reader:
    """Wrap a function without arguments that goes and looks."""
    if not callable(function):
        raise TypeError("a reader must be a function that goes and looks, not %s" % type(function).__name__)
    return _Own(name, function)


def not_given(name: str) -> Reader:
    """Stands in for a reader of the caller's own that a record names and nobody handed over."""
    def look() -> Any:
        raise BadValue("this reader is the caller's own and was not given")
    return _Own(name, look)


# ---- looking at the file system ----


def _path_text(path: Any) -> str:
    text = os.fspath(path)
    if not isinstance(text, str) or not text or "\x00" in text:
        raise ValueError("the path must be non-empty text")
    return text


def _stat(full: str) -> Optional[os.stat_result]:
    """The stat result, or None if there is certainly nothing there. Any other problem is raised."""
    try:
        return os.stat(full)
    except (FileNotFoundError, NotADirectoryError):
        if _nothing_at(full):
            return None
    raise BadValue("a link on the way leads nowhere, or the path is too long for this system")


def _nothing_at(full: str) -> bool:
    if os.name == "nt":
        full = os.path.abspath(full)
        os.stat(os.path.splitdrive(full)[0] + os.sep)     # raises if the drive is not there: then nobody can tell
        if not full.startswith("\\\\"):
            full = "\\\\?\\" + full                       # without this a path over 260 characters can look absent
    here = full
    while True:                       # up to the first part of the path that is there
        try:
            os.lstat(here)
            break
        except (FileNotFoundError, NotADirectoryError):
            here, below = os.path.dirname(here), here
            if here == below:
                return False
    if here == full:
        return False
    try:
        os.stat(here)
    except (FileNotFoundError, NotADirectoryError):    # a link that leads nowhere: what is behind it, nobody can tell
        return False
    return True


def _chunks(full: str, limit: int) -> Iterator[bytes]:
    info = os.stat(full)              # before opening, so that a named pipe cannot block
    if stat.S_ISDIR(info.st_mode):
        raise BadValue("it is a folder, not a file")
    if not stat.S_ISREG(info.st_mode):
        raise BadValue("it is not a regular file")
    with open(full, "rb") as f:
        before = os.fstat(f.fileno())
        if before.st_size > limit:
            raise BadValue("the file has %d bytes, more than the limit of %d" % (before.st_size, limit))
        total = 0
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise BadValue("the file grew past the limit of %d bytes while it was being read" % limit)
            yield chunk
        after = os.fstat(f.fileno())
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns) or total != after.st_size:
            raise BadValue("the file changed while it was being read")


def _digest_of(full: str) -> str:
    digest = hashlib.sha256()
    for chunk in _chunks(full, MAX_HASH_BYTES):
        digest.update(chunk)
    return digest.hexdigest()


def _text_of(full: str) -> str:
    return decode(b"".join(_chunks(full, MAX_TEXT_BYTES)))


# ---- the ready-made readers ----


class _PathKind(Reader):
    missing = "path"
    absences = ("path",)
    can_stay_absent = True

    def look(self, base: str) -> Reading:
        info = _stat(os.path.join(base, self.path))
        if info is None:
            return Reading.absent("path")
        if stat.S_ISREG(info.st_mode):
            return Reading.of("file" if info.st_size else "empty file")
        return Reading.of("folder" if stat.S_ISDIR(info.st_mode) else "other")

    def valid(self, value: Any) -> bool:
        return value in PATH_KINDS

    def hollow(self, value: Any) -> bool:
        return value == "empty file"

    def want(self, value: Any) -> Any:
        if not self.valid(value):
            raise ValueError('path_kind can only become "file", "empty file", "folder", "other" or ABSENT')
        return value


def path_kind(path: Any) -> Reader:
    """"file", "empty file", "folder" or "other", or absent. An empty file is often what a crash leaves behind."""
    text = _path_text(path)
    return _PathKind("what is at %s" % show(text), {"type": "path_kind", "path": text})


class _InFile(Reader):
    """Shared by the readers that open one file."""

    missing = "file"
    absences = ("file",)

    def look(self, base: str) -> Reading:
        full = os.path.join(base, self.path)
        return Reading.absent("file") if _stat(full) is None else self.look_inside(full)

    def look_inside(self, full: str) -> Reading:
        raise NotImplementedError


class _FileSha256(_InFile):
    def look_inside(self, full: str) -> Reading:
        return Reading.of(_digest_of(full))

    def valid(self, value: Any) -> bool:
        return _is_digest(value)

    def want(self, value: Any) -> Any:
        if not isinstance(value, str) or not _is_digest(value.lower()):
            raise ValueError("a file's SHA-256 is written as 64 hexadecimal digits")
        return value.lower()

    def hollow(self, value: Any) -> bool:
        return value == EMPTY_SHA256

    def say(self, value: Any) -> str:
        return "an empty file" if self.hollow(value) else "sha256 %s..." % value[:12]


def file_sha256(path: Any) -> Reader:
    """The SHA-256 of a file's bytes, or absent."""
    text = _path_text(path)
    return _FileSha256("the content of %s" % show(text), {"type": "file_sha256", "path": text})


_POINTER = re.compile(r"(?:/(?:[^~/]|~[01])*)*\Z")
_INDEX = re.compile(r"(?:0|[1-9][0-9]{0,9})\Z")


class _JsonValue(_InFile):
    missing = "field"
    absences = ("file", "field")
    any_value = True

    def look_inside(self, full: str) -> Reading:
        value = loads_strict(_text_of(full))
        for part in self.spec["pointer"].split("/")[1:]:
            name = part.replace("~1", "/").replace("~0", "~")
            if isinstance(value, dict) and name in value:
                value = value[name]
            elif isinstance(value, list) and _INDEX.match(name) and int(name) < len(value):
                value = value[int(name)]
            else:
                return Reading.absent("field")
        return Reading.of(value)


def json_value(path: Any, pointer: str) -> Reader:
    """The value at a JSON Pointer in a file. A missing file and a missing field are kept apart.

    The first slash may be left out, because some shells rewrite a word that begins with one.
    """
    text = _path_text(path)
    if not isinstance(pointer, str):
        raise TypeError("a JSON pointer is text")
    if re.match(r"[A-Za-z]:[/\\]", pointer):
        raise ValueError("%s looks like a path your shell made out of /...; leave out the first slash" % show(pointer))
    if pointer and not pointer.startswith("/"):
        pointer = "/" + pointer
    if not _POINTER.match(pointer):
        raise ValueError("a JSON pointer writes ~ as ~0 and / inside a name as ~1")
    return _JsonValue("field %s in %s" % (show(pointer) or "(the whole document)", show(text)),
                      {"type": "json_value", "path": text, "pointer": pointer})


def _lf(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


class _TextCount(_InFile):
    def look_inside(self, full: str) -> Reading:
        return Reading.of(_lf(_text_of(full)).count(_lf(self.spec["text"])))

    def valid(self, value: Any) -> bool:
        return type(value) is int and value >= 0

    def want(self, value: Any) -> Any:
        if not self.valid(value):
            raise ValueError("a count is a whole number, 0 or more")
        return value


def text_count(path: Any, text: str) -> Reader:
    """How many times a literal text occurs in a file. Zero is a count; a missing file is absent."""
    where = _path_text(path)
    if not isinstance(text, str) or not text:
        raise ValueError("the text to count must not be empty")
    return _TextCount("how often %s occurs in %s" % (cut(json.dumps(text), 60), show(where)),
                      {"type": "text_count", "path": where, "text": text})


def _is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) == JUNCTION_TAG


def _link(root: str, full: str, skip: Iterable[str]) -> str:
    """Links are not followed. That hides nothing if what they lead to is in the folder and read anyway."""
    top, target = (os.path.join(os.path.normcase(os.path.realpath(p)), "") for p in (root, full))
    parts = target[len(top):].split(os.sep)
    if not target.startswith(top) or any(os.path.normcase(name) in parts for name in skip):
        raise BadValue("it is a link to something that is not read here; skip it by name, and watch its target itself")
    return "link " + sha256_hex(os.fsencode(os.readlink(full)))


def _survey(root: str, skip: Iterable[str]) -> Dict[str, str]:
    """What every part of a folder is, by its path below the folder.

    Written out instead of os.walk(), which skips a folder it cannot classify without saying so and
    treats junctions differently from one Python version to the next.
    """
    found: Dict[str, str] = {}
    files = size = 0
    pending = [""]
    while pending:
        rel = pending.pop()
        try:
            full = os.path.join(root, rel)
            info = os.lstat(full) if rel else os.stat(full)
            if rel and _is_link(info):
                found[rel] = _link(root, full, skip)
            elif stat.S_ISDIR(info.st_mode):
                found[rel] = "folder"
                pending += [rel + "/" + name if rel else name for name in os.listdir(full) if name not in skip]
            elif stat.S_ISREG(info.st_mode):
                files += 1
                size += info.st_size
                if files > MAX_FILES or size > MAX_HASH_BYTES:
                    raise BadValue("with this file the folder is over the limit of %d files or %d bytes"
                                   % (MAX_FILES, MAX_HASH_BYTES))
                found[rel] = "file " + _digest_of(full)
            else:                     # nobody can say whether a pipe, a socket or a device is still the same
                raise BadValue("it is neither a file, a folder nor a link")
        except (OSError, ValueError) as e:
            why = str(e) if isinstance(e, BadValue) else told(e)
            raise BadValue("%s: %s" % (cut(rel, 100), why) if rel else why)
    del found[""]
    return found


class _FolderSha256(Reader):
    missing = "folder"
    absences = ("folder",)
    reads_folder = True

    def look(self, base: str) -> Reading:
        root = os.path.join(base, self.path)
        info = _stat(root)
        if info is None:
            return Reading.absent("folder")
        if not stat.S_ISDIR(info.st_mode):
            raise BadValue("it is not a folder")
        found = _survey(root, self.spec["skip"])
        whole = hashlib.sha256()
        for rel in sorted(found):
            name = os.fsencode(rel)
            whole.update(b"%d:%s=%s\n" % (len(name), name, found[rel].encode("ascii")))
        files = sum(1 for part in found.values() if part.startswith("file "))
        return Reading.of({"files": files, "sha256": whole.hexdigest()}, detail=found)

    def valid(self, value: Any) -> bool:
        return isinstance(value, dict) and set(value) == {"files", "sha256"} \
            and type(value["files"]) is int and value["files"] >= 0 and _is_digest(value["sha256"])

    def want(self, value: Any) -> Any:
        raise ValueError("a folder can change, stay or become ABSENT; it cannot become a given value")

    def hollow(self, value: Any) -> bool:
        return value["files"] == 0

    def say(self, value: Any) -> str:
        plural = "" if value["files"] == 1 else "s"
        return "%d file%s, sha256 %s..." % (value["files"], plural, value["sha256"][:12])


def folder_sha256(path: Any, skip: Iterable[str] = ()) -> Reader:
    """A folder with all that is below it: the number of files and one SHA-256 over all names and contents."""
    text = _path_text(path)
    if isinstance(skip, str):
        raise TypeError("skip must be a list of names, not one text")
    names: List[str] = list(skip)
    for name in names:
        if not isinstance(name, str) or name in ("", ".", "..") or "/" in name or "\\" in name:
            raise ValueError('skip takes plain names such as ".git", without slashes')
        if "*" in name or "?" in name:
            raise ValueError("skip takes exact names, not patterns: %s" % show(name))
    names = sorted(set(names))
    about = "names and contents in folder %s" % show(text)
    if names:
        about += " except %s" % ", ".join(show(n) for n in names)
    return _FolderSha256(about, {"type": "folder_sha256", "path": text, "skip": names})


_BUILD: Dict[str, Tuple[Callable[..., Reader], Tuple[str, ...]]] = {
    "path_kind": (path_kind, ("path",)),
    "file_sha256": (file_sha256, ("path",)),
    "json_value": (json_value, ("path", "pointer")),
    "text_count": (text_count, ("path", "text")),
    "folder_sha256": (folder_sha256, ("path", "skip")),
}


def from_spec(spec: Any, name: str, given: Dict[str, Reader]) -> Reader:
    """The reader that a record names for one expectation. given holds the caller's own ones, by expectation name."""
    if not isinstance(spec, dict) or not isinstance(spec.get("type"), str):
        raise BadValue("the reader is not described")
    if spec == {"type": "own", "name": name}:
        return given.get(name) or not_given(name)
    build, words = _BUILD.get(spec["type"], (None, ()))
    if build is None or set(spec) != {"type", *words}:
        raise BadValue("unknown reader %s" % cut(canonical(spec), 80))
    try:
        reader = build(**{word: spec[word] for word in words})
    except (TypeError, ValueError) as e:
        raise BadValue("the reader is not described correctly: %s" % e)
    if reader.spec != spec:
        raise BadValue("the reader is not described in the form this tool writes")
    return reader
