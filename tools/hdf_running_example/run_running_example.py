"""End-to-end check of the HDF running example in the real GView UI (thesis chapter 4, Table "The running example as an
abstract execution").

It generates the crafted capture (make_running_example.py), then drives `GView.exe test <file> <script>` (AppCUI's
headless test terminal) the way the chapter's analyst does: open the capture, open the HDF window (Alt+F11), execute the
selected action of every row of the table, select the XML fragment in the Word document and the base64 block in the
fragment (ReanalyzeSelection, Buffer viewer: F5 GoTo + Shift+Right + Enter). The script is built step by step: after each
step GView is run again and the HDF window's subject tree is read from the printed screen to find the row of the next
action, so the script does not depend on the exact tree layout.

usage: python run_running_example.py <path to GView.exe> [<work dir>]
Exit code 0 when every row of the table, the verdict assertion HasMaliciousness(s5) @ 0.75 and the conclusive stop are
seen; the screens of the last run are written to <work dir>/screen.txt.
"""
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True  # no __pycache__ next to the tool
sys.path.insert(0, HERE)
import make_running_example  # noqa: E402

WIDTH, HEIGHT = 200, 160  # tall enough to show the whole subject tree of the example


class Driver:
    def __init__(self, gview: str, work: str):
        self.gview = gview
        self.work = work
        self.script = [f"Terminal.Resize({WIDTH},{HEIGHT})"]

    def run(self, extra) -> str:
        path = os.path.join(self.work, "script.txt")
        with open(path, "w", newline="\n") as f:
            f.write("\n".join(self.script + extra) + "\n")
        try:
            result = subprocess.run([self.gview, "test", os.path.join(self.work, "networkTraffic.pcap"), path],
                                    cwd=os.path.dirname(self.gview), capture_output=True, text=True, errors="replace", timeout=300)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"GView did not finish the script in 300 s (script: {path})")
        if result.returncode != 0 or not result.stdout.strip():
            raise RuntimeError(f"GView failed (exit code {result.returncode}, script: {path})\n{result.stderr[-2000:]}\n{result.stdout[-4000:]}")
        return result.stdout

    def tree(self):
        """The rows of the HDF window's Subject tab: (text, symbol, source, subject). The text column is truncated, so the
        subject of a row is taken from the tree: the closest subject row above it with a smaller indentation."""
        screen = self.run(["Key.Press(Alt+F11)", "Key.Press(Home)", "Print()"])
        rows, subjects = [], []  # subjects: (indent, name) of the open subject rows
        for line in screen.splitlines():
            # a tree row: "???<indent><marker> <text> ?<symbol> ?<source> ???"; the header row names the columns
            m = re.match(r"^\?\?\?( *)\S ?(.*?)\s*\?(\S[^?]*?)\s*\?(.*?)\s*\?\?\?$", line)
            if not m or m.group(3).strip() == "Symbol":
                continue
            indent, text, symbol, source = len(m.group(1)), m.group(2).strip(), m.group(3).strip(), m.group(4).strip()
            if not text or not symbol.strip("?"):
                continue  # a border line of the tree control
            while subjects and subjects[-1][0] >= indent:
                subjects.pop()
            owner = subjects[-1][1] if subjects else ""
            if symbol == "Subject":
                subjects.append((indent, text))
                owner = text
            rows.append((text, symbol, source, owner))
        status = next((l for l in screen.splitlines() if "Interpretation:" in l), "")
        return rows, status, screen

    def execute(self, action: str, subject: str):
        """Executes <action>(subject) from the HDF window (Enter on its row)."""
        rows, _, screen = self.tree()
        for index, (_, symbol, _, owner) in enumerate(rows):
            if symbol == f"<{action}>" and owner == subject:
                keys = ["Key.Press(Alt+F11)", "Key.Press(Home)"]
                if index:
                    keys.append(f"Key.PressMultipleTimes(Down,{index})")
                # the details line under the tree names the focused action: make sure Enter executes the intended one
                focused = self.run(keys + ["Print()"])
                if f"<{action}>({subject})" not in focused:
                    raise RuntimeError(f"row {index} is not <{action}>({subject}): the tree was not parsed as shown\n" + focused)
                self.script += keys + ["Key.Press(Enter)"]
                return
        raise RuntimeError(f"<{action}>({subject}) is not selectable\n" + screen)

    def close_hdf_window(self):
        self.script.append("Key.Press(Escape)")

    def select_and_reanalyze(self, offset: int, size: int, buffer_view_switches: int):
        """In the focused file window: switch to the Buffer viewer, select [offset, offset + size) and open it."""
        self.script += ["Key.Press(F4)"] * buffer_view_switches
        self.script += ["Key.Press(F5)", "Key.PressMultipleTimes(Backspace,24)", f"Key.Type({offset:#x})", "Key.Press(Enter)"]
        if size > 1:
            self.script.append(f"Key.PressMultipleTimes(Shift+Right,{size - 1})")  # the selection includes the cursor
        # Enter opens the selection (ReanalyzeSelection); the second Enter accepts the type GView proposes in its
        # "Select type" dialog (the implicit CheckType)
        self.script += ["Key.Press(Enter)", "Key.Press(Enter)"]


def main():
    if len(sys.argv) < 2 or not os.path.isfile(sys.argv[1]):
        print("usage: python run_running_example.py <path to GView.exe> [<work dir>]")
        return 2
    gview = os.path.abspath(sys.argv[1])
    work = os.path.abspath(sys.argv[2]) if len(sys.argv) > 2 else tempfile.mkdtemp(prefix="hdf_running_example_")
    os.makedirs(work, exist_ok=True)
    generated = subprocess.run([sys.executable, "-I", os.path.join(HERE, "make_running_example.py"), work], capture_output=True, text=True)
    if generated.returncode != 0:
        print("make_running_example.py failed:\n" + generated.stderr)
        return 1
    with open(os.path.join(work, "running_example.json")) as f:
        ranges = json.load(f)

    d = Driver(gview, work)
    # the chapter's table: step -> action on subject (subject names as GView shows them)
    d.execute("CheckConnections", "networkTraffic.pcap")       # 1
    d.execute("ExtractConnectionData", "Connection 0")         # 2: picture.bmp
    d.execute("ExtractConnectionData", "Connection 1")         # 3: invoice.docm (its window is now focused)
    d.execute("CheckMacros", "invoice.docm")                   # 4
    d.execute("CheckScripts", "invoice.docm")                  # 5
    d.close_hdf_window()                                       # 6: the XML-looking fragment, selected in invoice.docm
    d.select_and_reanalyze(ranges["fragment"]["offset"], ranges["fragment"]["size"], buffer_view_switches=1)
    # 7: the base64 block, selected in the fragment (its window opens on the lexical viewer: F4 twice reaches the buffer)
    d.select_and_reanalyze(ranges["base64"]["offset"], ranges["base64"]["size"], buffer_view_switches=2)
    fragment_name = f"Buffer_{ranges['fragment']['offset']:x}_{ranges['fragment']['offset'] + ranges['fragment']['size'] - 1:x}"
    base64_name = f"Buffer_{ranges['base64']['offset']:x}_{ranges['base64']['offset'] + ranges['base64']['size'] - 1:x}"
    d.execute("CheckBase64", base64_name)                      # 8
    d.execute("DecodeBase64", base64_name)                     # 9: the decoded PE (its window is now focused)
    d.execute("CheckSuspicDetails", f"{base64_name} (base64 decoded)")  # 10

    rows, status, screen = d.tree()
    with open(os.path.join(work, "screen.txt"), "w", encoding="utf-8") as f:
        f.write(screen)
    expected = [
        ("networkTraffic.pcap", "IsPCAP"),
        ("Connection 0", "IsConnection"), ("Connection 1", "IsConnection"),
        ("picture.bmp", "IsPicture"), ("picture.bmp", "IsBMP"),
        ("invoice.docm", "IsArchive"), ("invoice.docm", "IsWord"), ("invoice.docm", "HasMacros"),
        (fragment_name, "IsXML"),
        (base64_name, "IsBase64"),
        (f"{base64_name} (base64 decoded)", "IsPE"),
        (f"{base64_name} (base64 decoded)", "ContainsDomain"),
        (f"{base64_name} (base64 decoded)", "UsesCryptoWallets"),
        (f"{base64_name} (base64 decoded)", "UsesNetworkAPIs"),
        (f"{base64_name} (base64 decoded)", "HasMaliciousness"),
        # the completion of every non-repeatable action of the table (Done_a only on success)
        ("networkTraffic.pcap", "Done_CheckConnections"),
        ("invoice.docm", "Done_CheckMacros"), ("invoice.docm", "Done_CheckScripts"),
        (base64_name, "Done_CheckBase64"), (base64_name, "Done_DecodeBase64"),
        (f"{base64_name} (base64 decoded)", "Done_CheckSuspicDetails"),
    ]
    missing = [e for e in expected if not any(e[0] == owner and e[1] == symbol for _, symbol, _, owner in rows)]
    unexpected = [r for r in rows if r[1] == "HasScript"]  # CheckScripts finds nothing (no negative assertion)
    verdict = [r for r in rows if r[1] == "HasMaliciousness"]
    # the Actions tab (one row per transition: the chapter's table) and the Report tab (the explanation)
    actions = d.run(["Key.Press(Alt+F11)", "Key.Press(Alt+A)", "Print()"])
    report = d.run(["Key.Press(Alt+F11)", "Key.Press(Alt+R)", "Print()"])
    for name, text in (("actions.txt", actions), ("report.txt", report)):
        with open(os.path.join(work, name), "w", encoding="utf-8") as f:
            f.write(text)
    report_lines = [
        f"HasMaliciousness({base64_name} (base64 decoded)) @ 0.75 >= 0.70 [holds]",
        "certainty: 0.75 (x) 1.00 (x) 1.00 (x) 1.00 = min(0.75, 1.00, 1.00, 1.00) = 0.75",
    ]
    report_missing = [line for line in report_lines if line not in report]
    # the Actions tab: the initial extraction and the ten steps, every one a success
    succeeded = actions.count("?success ")
    failed = actions.count("?failed ") + actions.count("?cancelled ")
    if succeeded != 11 or failed:
        print(f"actions tab: {succeeded} successful transition(s), {failed} failed or cancelled (expected 11 and 0)")
    ok = not missing and not unexpected and not report_missing and verdict and "rule CryptoStealer" in verdict[0][2] \
        and succeeded == 11 and not failed \
        and "Malicious (conclusive" in status and "finished: conclusive" in status and "steps = 10" in status
    for e in missing:
        print("missing:", e)
    for r in unexpected:
        print("unexpected:", r)
    for line in report_missing:
        print("not in the report:", line)
    print(status.strip("? "))
    print("running example:", "OK" if ok else "FAILED", f"(screens: {work})")
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RuntimeError as error:
        print("running example: FAILED:", error)
        sys.exit(1)
