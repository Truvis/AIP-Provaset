"""A lab on paper, for tests of what is done with its words: nothing is started, and every machine says what a real one would.

The output of the program and the facts of the scanner are written by code, and everything behind
them is the real thing: records, truth, judge, gate, and the second look at all of it.
"""

from __future__ import annotations

from provaforge.forge.back import container, packages
from provaforge.forge.back.machine import Maker, base_of_form, slots_of
from provaforge.util import read_json


SHUT = ("not-set", "set-to-safe", "vulnerable-then-safe", "no-rule-of-this-kind")  # states in which the program shows no open setting


class PaperLab(container.Lab):
    def __init__(self, scanner, work, cve, *, shown=None, twist=None):
        """shown: what the program says for a case, when it is not what the case wants. twist: changes the facts of one machine."""
        super().__init__(scanner, image_prefix="paper", name_prefix="paper", jobs=1)
        folder = work / cve / "forge"
        self.form, self.rows = read_json(folder / "form.json"), read_json(folder / "rows.json")["rows"]
        self.shown, self.twist, self.made, self.known = shown, twist, [], {}

    records_only = property(lambda self: True)

    def wait(self): ...

    def number(self, image):
        self.ids.setdefault(image, f"sha256:{image}")
        return self.ids[image]

    def _look_into(self, kit, image):
        base = self.base_for(kit)
        return f"{base.carriers[0]}\t{base.affected}\t{base.row['package']}\n", "1.18.0"

    def base_for(self, kit):
        base = base_of_form(self.form, [r for r in packages.rows_of(kit, self.rows)] or self.rows)
        base.__dict__.setdefault("carriers", packages.names_of(kit, self.rows, [c["package"] for c in slots_of(self.form)["carriers"] if c["manager"] == kit.manager]))
        return base

    def run(self, kit, base, cases, detections):
        rows = [self._kept(kit, base, case, detections) or self._case("paper", kit, base, case, detections, 0.0) for case in cases]
        self._note_images()
        return {path.stem: [row[path.stem] for row in rows] for path in detections}

    def _observe(self, name, kit, make, case):
        """What the steps of the lab would have brought back."""
        self.case, self.kit = case, kit
        self.made.append(case.id)
        raw = {"case": case.id, "kit": kit.name, "image": self.image(kit), "image_id": self.number(self.image(kit)), "failed": "", "up": 0, "version": "1.18.0", "default": "\n", "says": "", "status": None, "missing": 0, "facts": {}, "marker": {}, "seconds": 1.0}
        if case.holds is not None:
            base = self.base_for(kit)
            version = {"fixed-package": base.fixed, "package-removed": None}.get(case.step, base.fixed)
            return raw | {"shown": f"{base.carriers[0]}\t{version}\t{base.row['package']}\n" if version else "\n"}
        said = self.shown(kit, case) if self.shown else None
        if said is None:
            lines = kit.material.safe_lines() if case.wants == "safe" or case.step in SHUT else kit.material.open_lines()
            said = "".join(f"{key.rsplit('/', 1)[-1]}\t{value}\n" for key, value, _ in lines if value is not None) or "\n"
        return raw | {"shown": said}

    def _facts(self, name, detection, view, account, shared=None):
        from provaforge.forge import library

        base = self.base_for(self.kit)
        maker = Maker(self.form, slots_of(self.form), self.rows, base)
        state = next((s for s in library.state_templates(self.form["shape"]["id"]) if s["id"] == self.case.step), None)
        make = dict(state["make"]) if state else {"setting": "safe"} if self.case.wants == "safe" else {}
        if self.case.klass == "old-process":
            make = {"package": "fixed", "process": "older_than_program"}
        built = maker.build(make, view, state=state["id"] if state else "")
        facts = built.facts
        return self.twist(self.case, view, facts) or facts if self.twist else facts

    def _asked(self, path, documents):
        """Most machines on paper are the same one, so the scanner is asked about each only once."""
        keys = [container._about(path, document) for document in documents]
        new = {key: document for key, document in zip(keys, documents) if key not in self.known}
        self.known |= dict(zip(new, super()._asked(path, list(new.values()))))
        return [self.known[key] for key in keys]

    def _verdicts(self, detection, documents):
        return [(answer, "") for answer in self._asked(detection, documents)]
