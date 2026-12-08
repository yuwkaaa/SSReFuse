"""TypeScript files must reach the JavaScript scanner.

The real-world CVE set includes a Playwright service written in TypeScript. The
slicer is a character scanner, not a parser, so it can still find the enclosing
function and the flagged line; the test pins that a .ts file is dispatched to
the JavaScript slicer rather than raising "no slicer for .ts".
"""
from ssrefuse.slicing import slice_source


def test_a_typescript_file_uses_the_javascript_slicer(tmp_path):
    source = tmp_path / "app.ts"
    source.write_text(
        "function preview(req: any) {\n"
        "  const url: string = req.query.url;\n"
        "  return page.goto(url);\n"
        "}\n",
        encoding="utf-8",
    )
    sliced = slice_source(source, 3)
    assert "page.goto" in sliced.render()
    assert "function preview" in sliced.render()
