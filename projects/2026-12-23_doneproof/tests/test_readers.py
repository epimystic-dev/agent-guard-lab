"""The five readers: what they return, what counts as absent, and what cannot be read."""

from __future__ import annotations

import builtins
import codecs
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests import support
from tests.support import look

import doneproof as dp


def nested(levels: int) -> str:
    return "[" * levels + "]" * levels


class ReaderCase(support.TempCase):
    def state(self, reader: dp.Reader, expected: str) -> dp.Reading:
        reading = look(reader)
        self.assertIsInstance(reading, dp.Reading)
        self.assertEqual(reading.state, expected, reading.note)
        if expected == "unread":
            self.assertTrue(reading.note, "an unread reading must say why")
            self.assertEqual(list(reading.to_json()), ["unread"])
        return reading

    def value(self, reader: dp.Reader) -> object:
        return self.state(reader, "value").value


class PathKindTests(ReaderCase):
    def test_file_empty_file_and_folder_are_told_apart(self) -> None:
        self.write("a.txt", "a")
        self.write("empty.txt", "")
        self.assertEqual(self.value(dp.path_kind(self.path("a.txt"))), "file")
        self.assertEqual(self.value(dp.path_kind(self.path("empty.txt"))), "empty file")
        self.assertEqual(self.value(dp.path_kind(self.dir)), "folder")

    def test_nothing_there_is_absent(self) -> None:
        self.write("a.txt", "a")
        self.state(dp.path_kind(self.path("missing")), "absent")
        self.state(dp.path_kind(self.path("missing", "deeper")), "absent")
        # a file where a folder was expected on the way
        self.state(dp.path_kind(self.path("a.txt", "deeper")), "absent")

    def test_dangling_link_is_not_absent(self) -> None:
        link = self.link("leads-nowhere", "link")
        for reader in (dp.path_kind(link), dp.file_sha256(link), dp.json_value(link, "/a"),
                       dp.text_count(link, "a"), dp.folder_sha256(link)):
            self.state(reader, "unread")

    def test_a_dead_link_on_the_way_is_not_absent(self) -> None:
        # the file is still there, only the link to its folder leads nowhere
        self.write("release/a.json", "{}")
        self.folder_link("release", "current")
        inside = self.path("current", "a.json")
        self.assertEqual(self.value(dp.path_kind(inside)), "file")
        self.state(dp.path_kind(self.path("current", "missing", "deeper")), "absent")
        os.rename(self.path("release"), self.path("elsewhere"))
        for path in (inside, self.path("current", "sub", "a.json"), self.path("current")):
            for reader in (dp.path_kind(path), dp.file_sha256(path), dp.json_value(path, "/a"), dp.folder_sha256(path)):
                self.state(reader, "unread")

    def test_a_link_to_itself_is_unread(self) -> None:
        self.state(dp.path_kind(self.link("loop", "loop")), "unread")


class FileSha256Tests(ReaderCase):
    def test_digest(self) -> None:
        data = b"\x00\xff" * 700000 + b"end"
        self.write("a.bin", data)
        self.assertEqual(self.value(dp.file_sha256(self.path("a.bin"))), hashlib.sha256(data).hexdigest())

    def test_missing_is_absent_and_a_folder_is_unread(self) -> None:
        self.assertEqual(self.state(dp.file_sha256(self.path("missing")), "absent").to_json(), {"absent": "file"})
        self.state(dp.file_sha256(self.dir), "unread")

    def test_a_file_that_changes_while_it_is_read_is_unread(self) -> None:
        full = self.write("a.bin", b"x" * 1000)
        real_open = builtins.open
        touched = []

        class Growing:
            """Passes everything on, and appends to the file after the first read."""

            def __init__(self, inner):
                self._inner = inner

            def read(self, *args):
                data = self._inner.read(*args)
                if not touched:
                    touched.append(True)
                    with real_open(full, "ab") as f:
                        f.write(b"more")
                return data

            def __getattr__(self, name):
                return getattr(self._inner, name)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self._inner.close()

        def fake_open(file, *args, **kwargs):
            inner = real_open(file, *args, **kwargs)
            return Growing(inner) if str(file) == full else inner

        with mock.patch("builtins.open", fake_open):
            self.state(dp.file_sha256(full), "unread")
        self.assertTrue(touched)
        self.state(dp.file_sha256(full), "value")


class JsonValueTests(ReaderCase):
    def at(self, text: object, pointer: str) -> dp.Reader:
        return dp.json_value(self.write("a.json", text), pointer)

    def test_pointers(self) -> None:
        text = json.dumps({"server": {"port": 80}, "list": [10, 20], "a/b": 1, "m~n": 2, "": 3, "~1": 4, "none": None})
        for pointer, expected in (("/server/port", 80), ("/server", {"port": 80}), ("/list/0", 10), ("/list/1", 20),
                                  ("/a~1b", 1), ("/m~0n", 2), ("/", 3), ("/~01", 4), ("/none", None),
                                  ("", json.loads(text))):
            with self.subTest(pointer=pointer):
                self.assertEqual(self.value(self.at(text, pointer)), expected)

    def test_no_such_file_and_no_such_field_are_kept_apart(self) -> None:
        file_gone = self.state(dp.json_value(self.path("missing.json"), "/a"), "absent")
        field_gone = self.state(self.at('{"b": 1}', "/a"), "absent")
        self.assertEqual(file_gone.to_json(), {"absent": "file"})
        self.assertEqual(field_gone.to_json(), {"absent": "field"})
        self.assertFalse(file_gone.same(field_gone))

    def test_what_is_not_in_the_document_never_has_a_value(self) -> None:
        text = '{"list": [10, 20], "n": 5, "t": "text"}'
        for pointer in ("/list/2", "/list/-1", "/list/-", "/list/01", "/list/x", "/n/0", "/t/0", "/List", "/n/"):
            with self.subTest(pointer=pointer):
                self.assertNotEqual(look(self.at(text, pointer)).state, "value")

    def test_encodings(self) -> None:
        text = '{"a": "x' + chr(0xE9) + '"}'
        expected = "x" + chr(0xE9)
        for name, data in (("plain", text.encode("utf-8")), ("mark", codecs.BOM_UTF8 + text.encode("utf-8")),
                           ("utf-16 le", codecs.BOM_UTF16_LE + text.encode("utf-16-le")),
                           ("utf-16 be", codecs.BOM_UTF16_BE + text.encode("utf-16-be"))):
            with self.subTest(name):
                self.assertEqual(self.value(self.at(data, "/a")), expected)
        for name, data in (("utf-16 without mark", text.encode("utf-16-le")), ("latin-1", text.encode("latin-1")),
                           ("utf-32", codecs.BOM_UTF32_LE + text.encode("utf-32-le")),
                           ("half utf-16", codecs.BOM_UTF16_LE + text.encode("utf-16-le")[:-1])):
            with self.subTest(name):
                self.state(self.at(data, "/a"), "unread")

    def test_json_that_must_not_be_trusted(self) -> None:
        for name, text in (
            ("empty", ""), ("blank", " \n"), ("no json", "a = 1"), ("cut off", '{"a": 1'),
            ("comment", '{"a": 1} // one'), ("two documents", '{"a": 1}{"a": 1}'), ("single quotes", "{'a': 1}"),
            ("same key twice", '{"a": 1, "a": 1}'), ("same key twice elsewhere", '{"a": 1, "b": [{"c": 1, "c": 2}]}'),
            ("same key by escape", '{"a": 1, "\\u0061": 2}'),
            ("NaN", '{"a": 1, "b": NaN}'), ("Infinity", '{"a": 1, "b": Infinity}'),
            ("-Infinity", '{"a": 1, "b": -Infinity}'), ("overflow", '{"a": 1, "b": 1e999}'),
            ("long number", '{"a": 1, "b": %s}' % ("9" * 401)), ("very long number", '{"a": 1, "b": %s}' % ("9" * 6000)),
            ("rounded to 0", '{"a": 1, "b": 1e-400}'), ("rounded", '{"a": 1, "b": 1.00000000000000001}'),
            ("huge exponent", '{"a": 1, "b": 1e-%s}' % ("9" * 30)),
            ("deep", '{"a": 1, "b": %s}' % nested(102)), ("very deep", '{"a": 1, "b": %s}' % nested(200000)),
        ):
            with self.subTest(name):
                self.state(self.at(text, "/a"), "unread")

    def test_near_misses_that_are_fine(self) -> None:
        for name, text in (("same key in two objects", '{"a": 1, "b": {"a": 2}}'),
                           ("NaN as text", '{"a": 1, "b": "NaN"}'), ("long number", '{"a": 1, "b": %s}' % ("9" * 400)),
                           ("nested", '{"a": 1, "b": %s}' % nested(98)), ("large float", '{"a": 1, "b": 1e300}')):
            with self.subTest(name):
                self.assertEqual(self.value(self.at(text, "/a")), 1)

    def test_size_limit(self) -> None:
        limit = 10 * 1024 * 1024
        document = '{"a": 1}'
        self.assertEqual(self.value(self.at(document + " " * (limit - len(document)), "/a")), 1)
        self.state(self.at(document + " " * (limit - len(document) + 1), "/a"), "unread")

    def test_a_folder_is_unread(self) -> None:
        self.state(dp.json_value(self.dir, "/a"), "unread")


class TextCountTests(ReaderCase):
    def count(self, data: object, text: str) -> object:
        return self.value(dp.text_count(self.write("a.txt", data), text))

    def test_counting(self) -> None:
        self.assertEqual(self.count("one two one", "one"), 2)
        self.assertEqual(self.count("one two one", "One"), 0)
        self.assertEqual(self.count("aaa", "aa"), 1)
        self.assertEqual(self.count("", "a"), 0)

    def test_marks_and_line_ends(self) -> None:
        for name, data in (("lf", b"a\nb"), ("crlf", b"a\r\nb"), ("cr", b"a\rb"), ("mark", codecs.BOM_UTF8 + b"a\r\nb"),
                           ("utf-16", codecs.BOM_UTF16_LE + "a\r\nb".encode("utf-16-le"))):
            with self.subTest(name):
                self.assertEqual(self.count(data, "a\nb"), 1)
                self.assertEqual(self.count(data, "a"), 1)

    def test_a_search_text_with_crlf_is_never_silently_missed(self) -> None:
        # line ends in the file are read as LF, so a CRLF in the search text could otherwise never be found,
        # and "this text occurs 0 times" would pass although it is there
        try:
            count = self.count(b"a\r\nb", "a\r\nb")
        except ValueError:
            return
        self.assertEqual(count, 1)

    def test_what_is_not_text_is_unread(self) -> None:
        for name, data in (("binary", b"\xff\x00\x81"), ("latin-1", b"caf\xe9"), ("nul", b"a\x00b"),
                           ("utf-16 without mark", "a b".encode("utf-16-le"))):
            with self.subTest(name):
                self.state(dp.text_count(self.write("a.txt", data), "a"), "unread")
        self.state(dp.text_count(self.dir, "a"), "unread")

    def test_missing_file_is_absent_not_zero(self) -> None:
        self.assertEqual(self.state(dp.text_count(self.path("missing"), "a"), "absent").to_json(), {"absent": "file"})


class FolderSha256Tests(ReaderCase):
    def fill(self, name: str, files: dict) -> str:
        os.makedirs(self.path(name), exist_ok=True)
        for file, text in files.items():
            self.write(name + "/" + file, text)
        return self.path(name)

    def test_same_content_same_value(self) -> None:
        files = {"a.txt": "1", "sub/b.txt": "2"}
        one = look(dp.folder_sha256(self.fill("one", files)))
        two = look(dp.folder_sha256(self.fill("two", dict(reversed(list(files.items()))))))
        self.assertEqual(one.state, "value", one.note)
        self.assertTrue(one.same(two))

    def test_every_kind_of_change_shows(self) -> None:
        base = {"a.txt": "1", "sub/b.txt": "2"}
        first = look(dp.folder_sha256(self.fill("base", base)))
        for number, (name, files) in enumerate((
            ("content", {"a.txt": "9", "sub/b.txt": "2"}), ("renamed", {"c.txt": "1", "sub/b.txt": "2"}),
            ("added", {"a.txt": "1", "sub/b.txt": "2", "new.txt": ""}), ("removed", {"a.txt": "1"}),
            ("moved", {"a.txt": "1", "b.txt": "2"}), ("swapped", {"a.txt": "2", "sub/b.txt": "1"}),
        )):
            with self.subTest(name):
                other = look(dp.folder_sha256(self.fill("other%d" % number, files)))
                self.assertEqual(other.state, "value", other.note)
                self.assertFalse(first.same(other))

    def test_name_and_content_cannot_be_mixed_up(self) -> None:
        one = look(dp.folder_sha256(self.fill("one", {"ab": "c"})))
        two = look(dp.folder_sha256(self.fill("two", {"a": "bc"})))
        self.assertFalse(one.same(two))

    def test_an_empty_folder_inside_counts_and_times_do_not(self) -> None:
        full = self.fill("one", {"a.txt": "1"})
        first = look(dp.folder_sha256(full))
        os.utime(self.path("one", "a.txt"), (1, 1))
        self.assertTrue(first.same(look(dp.folder_sha256(full))))
        os.mkdir(self.path("one", "empty"))
        self.assertFalse(first.same(look(dp.folder_sha256(full))))

    def test_skip(self) -> None:
        full = self.fill("one", {"a.txt": "1", "sub/b.txt": "2"})
        plain = look(dp.folder_sha256(full))
        skipping = look(dp.folder_sha256(full, skip=("cache",)))
        self.write("one/cache/x", "1")
        self.write("one/sub/cache", "a file of that name")
        self.assertTrue(skipping.same(look(dp.folder_sha256(full, skip=("cache",)))))
        self.assertFalse(plain.same(look(dp.folder_sha256(full))))
        self.write("one/cached.txt", "only a similar name")
        self.assertFalse(skipping.same(look(dp.folder_sha256(full, skip=("cache",)))))

    def test_missing_is_absent_and_a_file_has_no_value(self) -> None:
        self.assertEqual(self.state(dp.folder_sha256(self.path("missing")), "absent").to_json(), {"absent": "folder"})
        self.assertNotEqual(look(dp.folder_sha256(self.write("a.txt", "a"))).state, "value")

    def test_a_link_to_something_that_is_not_read_is_unread(self) -> None:
        self.fill("outside", {"x": "1"})
        self.fill("one", {"a.txt": "1"})
        self.fill("one-more", {"x": "1"})               # a similar name is not inside
        for target in ("outside", "one-more", "."):
            with self.subTest(target):
                link = self.folder_link(target, os.path.join("one", "link"))
                note = self.state(dp.folder_sha256(self.path("one")), "unread").note
                self.assertTrue(note.startswith("link: "), note)
                self.state(dp.folder_sha256(self.path("one"), skip=["link"]), "value")
                os.rmdir(link) if os.name == "nt" else os.remove(link)

    def test_a_link_inside_the_folder_counts_by_its_target(self) -> None:
        self.fill("one", {"real/x": "1", "other/x": "1"})
        self.folder_link("one", "alias")
        link = self.folder_link(os.path.join("one", "real"), os.path.join("one", "link"))
        reader = dp.folder_sha256(self.path("one"))
        first = self.state(reader, "value")
        self.assertEqual(first.value["files"], 2)
        self.assertTrue(first.same(look(dp.folder_sha256(self.path("alias")))))      # the folder itself may be a link
        self.write("one/link/x", "2")                                               # changed through the link
        self.assertFalse(first.same(self.state(reader, "value")))
        self.write("one/real/x", "1")
        self.assertTrue(first.same(look(reader)))
        self.state(dp.folder_sha256(self.path("one"), skip=["real"]), "unread")      # now nobody reads the target
        os.rmdir(link) if os.name == "nt" else os.remove(link)
        self.folder_link(os.path.join("one", "other"), os.path.join("one", "link"))
        self.assertFalse(first.same(self.state(reader, "value")))

    def test_the_part_that_cannot_be_read_is_named(self) -> None:
        full = self.fill("one", {"a.txt": "1", "sub/locked": "2"})
        real_open = builtins.open

        def fake_open(file: object, *args: object, **kwargs: object) -> object:
            if str(file).endswith("locked"):
                raise PermissionError(13, "Permission denied", str(file))
            return real_open(file, *args, **kwargs)

        with mock.patch("builtins.open", fake_open):
            note = self.state(dp.folder_sha256(full), "unread").note
        self.assertEqual(note, "sub/locked: PermissionError: Permission denied")

    def test_a_part_that_is_no_file_folder_or_link_is_unread(self) -> None:
        # the same as with a real pipe below, for systems that cannot make one
        full = self.fill("one", {"a.txt": "1", "odd": "2"})
        real_lstat = os.lstat

        def lstat(path: object, *args: object, **kwargs: object) -> os.stat_result:
            info = real_lstat(path, *args, **kwargs)
            if os.path.basename(os.fspath(path)) != "odd":
                return info
            return os.stat_result((stat.S_IFIFO | 0o600,) + tuple(info)[1:])

        self.state(dp.folder_sha256(full), "value")
        with mock.patch("os.lstat", lstat):
            self.assertIn("odd", self.state(dp.folder_sha256(full), "unread").note)
            self.state(dp.folder_sha256(full, skip=["odd"]), "value")

    @unittest.skipUnless(os.name == "posix", "making 20,001 files takes minutes on some systems")
    def test_too_many_files_are_unread(self) -> None:
        os.mkdir(self.path("many"))
        for number in range(20001):
            os.close(os.open(self.path("many", str(number)), os.O_CREAT | os.O_WRONLY))
        self.state(dp.folder_sha256(self.path("many")), "unread")


class PermissionTests(ReaderCase):
    """'Cannot see it' must never turn into 'gone'."""

    def readers(self, path: str) -> tuple:
        return (dp.path_kind(path), dp.file_sha256(path), dp.json_value(path, "/a"), dp.text_count(path, "a"),
                dp.folder_sha256(path))

    def test_no_permission_is_not_gone(self) -> None:
        path = self.path("locked", "a.json")
        denied = mock.Mock(side_effect=PermissionError(13, "Permission denied"))
        with mock.patch("os.stat", denied), mock.patch("os.lstat", denied), mock.patch("builtins.open", denied), \
                mock.patch("os.open", denied), mock.patch("os.scandir", denied), mock.patch("os.listdir", denied):
            readings = [look(reader) for reader in self.readers(path)]
        self.assertEqual([r.state for r in readings], ["unread"] * 5)

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() != 0, "needs POSIX permissions and a normal user")
    def test_no_permission_for_real(self) -> None:
        self.write("locked/a.json", '{"a": 1}')
        self.write("tree/ok.txt", "1")
        self.write("tree/inner/secret.txt", "1")
        for folder in (self.path("locked"), self.path("tree", "inner")):
            self.addCleanup(os.chmod, folder, 0o700)
            os.chmod(folder, 0)
        for reader in self.readers(self.path("locked", "a.json")) + self.readers(self.path("locked", "missing")):
            self.state(reader, "unread")
        self.state(dp.folder_sha256(self.path("tree")), "unread")

    @unittest.skipUnless(os.name == "nt", "such names are only invalid on Windows")
    def test_an_invalid_name_is_unread(self) -> None:
        self.state(dp.path_kind(self.path("a?b")), "unread")


@unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
class PipeTests(ReaderCase):
    def test_a_pipe_does_not_block(self) -> None:
        os.mkdir(self.path("folder"))
        os.mkfifo(self.path("folder", "pipe"))
        code = ("import os, doneproof as dp\n"
                "p = 'folder/pipe'\n"
                "for r in (dp.file_sha256(p), dp.json_value(p, '/a'), dp.text_count(p, 'a'), dp.folder_sha256('folder')):\n"
                "    print(r.read(os.getcwd()).state)\n"
                "print(dp.path_kind(p).read(os.getcwd()).value)\n")
        try:
            result = support.python("-c", code, cwd=self.dir)
        except subprocess.TimeoutExpired:
            self.fail("a reader waited for the other end of a pipe")
        self.assertEqual(result.code, 0, result)
        self.assertEqual(result.out.split(), ["unread"] * 4 + ["other"])


class ArgumentTests(ReaderCase):
    def test_unusable_arguments(self) -> None:
        for name, make in (
            ("empty path", lambda: dp.path_kind("")), ("empty path 2", lambda: dp.file_sha256("")),
            ("number as path", lambda: dp.file_sha256(5)), ("no path", lambda: dp.path_kind(None)),
            ("number as pointer", lambda: dp.json_value("a.json", 5)),
            ("unfinished escape", lambda: dp.json_value("a.json", "/a~")),
            ("unknown escape", lambda: dp.json_value("a.json", "/a~2b")),
            ("empty text", lambda: dp.text_count("a.txt", "")), ("number as text", lambda: dp.text_count("a.txt", 5)),
            ("number in skip", lambda: dp.folder_sha256("a", skip=(5,))),
            ("one text as skip", lambda: dp.folder_sha256("a", skip="cache")),
            ("pattern as skip", lambda: dp.folder_sha256("a", skip=["*.log"])),
            ("pattern as skip 2", lambda: dp.folder_sha256("a", skip=["a?"])),
        ):
            with self.subTest(name):
                with self.assertRaises((ValueError, TypeError)):
                    make()

    def test_a_nul_in_a_path_never_reads_as_absent(self) -> None:
        try:
            reading = look(dp.path_kind("a" + chr(0) + "b"))
        except ValueError:
            return
        self.assertEqual(reading.state, "unread")


class ReadingTests(ReaderCase):
    def test_unread_is_the_same_as_nothing_not_even_itself(self) -> None:
        unread = self.state(dp.file_sha256(self.dir), "unread")
        self.assertFalse(unread.same(unread))
        self.assertFalse(unread.same(look(dp.file_sha256(self.path("missing")))))

    def test_same_compares_by_type_and_content(self) -> None:
        def reading(text: str) -> dp.Reading:
            return look(dp.json_value(self.write("a.json", '{"a": %s}' % text), "/a"))

        for one, two, expected in (
            ("80", "80", True), ("80", "80.0", True), ("80", '"80"', False), ("1", "true", False), ("0", "false", False),
            ("0", "null", False), ('""', "null", False), ("[]", "{}", False), ('{"x": 1, "y": 2}', '{"y": 2, "x": 1}', True),
            ("[1, 2]", "[2, 1]", False), ('"a"', '"A"', False), ("0.1", "0.10", True), ("[1]", "[true]", False),
            ('"\\u00e9"', '"e\\u0301"', False), ("9007199254740993", "9007199254740992", False),
            ("1e16", "10000000000000000", True), ("1e23", "1" + "0" * 23, True), ("9007199254740993.0", "9007199254740992", False),
            ("9007199254740993.0", "9007199254740993", True), ("-0.0", "0", True), ("1.5", "15e-1", True),
            ('"%s"' % ("x" * 3000), '"%s"' % ("x" * 3000), True), ('"%sa"' % ("x" * 3000), '"%sb"' % ("x" * 3000), False),
        ):
            with self.subTest(one=one[:40], two=two[:40]):
                self.assertIs(reading(one).same(reading(two)), expected)

    def test_to_json(self) -> None:
        self.write("a.json", '{"a": [1, "x"]}')
        self.assertEqual(look(dp.json_value(self.path("a.json"), "/a")).to_json(), {"value": [1, "x"]})

    def test_notes_are_ascii(self) -> None:
        full = self.write("a.json", '{"' + chr(0x202E) + '": 1, "' + chr(0x202E) + '": 2}')
        note = self.state(dp.json_value(full, "/a"), "unread").note
        self.assertTrue(note.isascii(), ascii(note))


class HouseTests(unittest.TestCase):
    def test_temporary_folders_are_outside_the_checkout(self) -> None:
        temp = os.path.normcase(os.path.realpath(tempfile.gettempdir()))
        project = os.path.normcase(os.path.realpath(support.PROJECT))
        self.assertFalse((temp + os.sep).startswith(project + os.sep))

    def test_python_is_new_enough(self) -> None:
        self.assertGreaterEqual(sys.version_info, (3, 9))


if __name__ == "__main__":
    unittest.main()
