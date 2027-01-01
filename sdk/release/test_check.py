"""python3 -m unittest discover -s sdk/release"""

import contextlib
import io
import json
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

import check

PKG = {
    "name": "@0gfoundation/0g-gateway-verify", "version": "1.2.3", "license": "Apache-2.0",
    "repository": {"type": "git", "url": check.REPOSITORY, "directory": "sdk/node"},
}
META = """Metadata-Version: 2.4
Name: 0g-gateway-verify
Version: 1.2.3
License-Expression: Apache-2.0
License-File: LICENSE

"""


def tar(path, top, files):
    with tarfile.open(path, "w:gz") as t:
        for name, body in files.items():
            info = tarfile.TarInfo(f"{top}/{name}")
            info.size = len(body.encode())
            t.addfile(info, io.BytesIO(body.encode()))


class Check(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dist = Path(tmp.name)

    def node(self, pkg=None, readme="# x\n", license=True):
        files = {"package.json": json.dumps(PKG | (pkg or {})), "README.md": readme}
        tar(self.dist / "p.tgz", "package", files | ({"LICENSE": "x"} if license else {}))

    def python(self, meta=META, readme="# x\n", sdist=None):
        with zipfile.ZipFile(self.dist / "p.whl", "w") as z:
            z.writestr("p-1.2.3.dist-info/METADATA", meta + readme)
        tar(self.dist / "p.tar.gz", "p-1.2.3", {"PKG-INFO": sdist or meta + readme})

    def run_check(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = check.main([args[0], str(self.dist), *args[1:]])
        return code, out.getvalue()

    def refused(self, package, why):
        """--publish refuses it for exactly this; a dry run lists it and passes."""
        code, out = self.run_check(package, "--publish")
        self.assertEqual((code, out.count("\n- ")), (1, 1), out)
        self.assertIn(why, out)
        self.assertEqual(self.run_check(package), (0, out))

    def test_ready(self):
        self.node(readme="[a](https://x.example/y) [b](#part)\nnpx @0gfoundation/0g-gateway-verify x\n")
        self.python(readme="[a](https://x.example/y) [b](#part)\n")
        for package in ("node", "python"):
            code, out = self.run_check(package, "--publish", "--version", "1.2.3")
            self.assertEqual((code, out.strip().endswith("1.2.3: ready to publish")), (0, True), out)

    def test_another_version_is_refused_even_in_a_dry_run(self):
        self.node()
        self.python()
        for package in ("node", "python"):
            for args in ((), ("--publish",)):
                code, out = self.run_check(package, "--version", "1.2.4", *args)
                self.assertEqual(code, 1)
                self.assertIn("asked for 1.2.4", out)

    def test_node(self):
        for kw, why in (
            ({"pkg": {"private": True}}, "private"),
            ({"pkg": {"license": None}}, "names no license"),
            ({"license": False}, "no LICENSE file"),
            ({"pkg": {"name": "@0gfoundation/other"}}, "is named"),
            ({"pkg": {"repository": {"url": "git+https://github.com/someone/fork.git"}}}, "repository.url"),
            ({"pkg": {"repository": None}}, "repository.url"),
            ({"readme": "see [a](../../contracts/README.md)\n"}, "../../contracts/README.md"),
            ({"readme": "```sh\nnpx 0g-gateway-verify router-api.0g.ai\n```\n"}, "npx 0g-gateway-verify"),
            ({"readme": "see [a][1]\n\n[1]: examples/openai.mjs\n"}, "examples/openai.mjs"),
        ):
            with self.subTest(why=why, **kw):
                self.node(**kw)
                self.refused("node", why)

    def test_python(self):
        for kw, why in (
            ({"meta": META.replace("License-File", "Classifier: Private :: Do Not Upload\nLicense-File")}, "Private ::"),
            ({"meta": META.replace("License-Expression: Apache-2.0\n", "")}, "names no license"),
            ({"meta": META.replace("License-File: LICENSE\n", "")}, "no LICENSE file"),
            ({"meta": META.replace("0g-gateway-verify", "other")}, "is named"),
            ({"readme": "see [a](examples/openai_chat.py)\n"}, "examples/openai_chat.py"),
            ({"sdist": META.replace("1.2.3", "1.2.4") + "# x\n"}, "same metadata"),
        ):
            with self.subTest(why=why, **kw):
                self.python(**kw)
                self.refused("python", why)

    def test_one_build_only(self):
        self.node()
        tar(self.dist / "older.tgz", "package", {"package.json": "{}"})
        with self.assertRaises(SystemExit):
            check.main(["node", str(self.dist)])


if __name__ == "__main__":
    unittest.main()
