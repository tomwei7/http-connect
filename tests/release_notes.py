import runpy
import unittest
from pathlib import Path

script = Path(__file__).resolve().parents[1] / "scripts/update-release-notes.py"
merge = runpy.run_path(str(script))["merge"]
start = "<!-- hc-container-images -->"
end = "<!-- /hc-container-images -->"
section = f"{start}\nnew digest\n{end}\n"


class ReleaseNotes(unittest.TestCase):
    def test_append_and_retry(self):
        self.assertEqual(merge("", section), section)
        for body in ("Maintainer notes", "Maintainer notes\n"):
            result = merge(body, section)
            self.assertEqual(result, "Maintainer notes\n\n" + section)
            self.assertEqual(merge(result, section), result)

    def test_replace_only_generated_text(self):
        for newline in ("\n", "\r\n"):
            original = f"Intro\n{start}\nold digest\n{end}\n\nTail".replace("\n", newline)
            result = merge(original, section)
            self.assertEqual(result, original.replace("old digest", "new digest"))
            self.assertEqual(merge(result, section), result)

    def test_reject_ambiguous_markers(self):
        for markers in ([start], [end], [end, start], [start, start, end], [start, end, start, end]):
            with self.subTest(markers=markers), self.assertRaises(ValueError):
                merge("\n".join([*markers, "Handwritten notes"]), section)


if __name__ == "__main__":
    unittest.main()
