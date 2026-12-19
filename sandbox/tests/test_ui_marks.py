"""Intent: SCR-40 chose the ops style with a banner on every screen plus each item's own marking such as CUI//SP-EXPT."""
import json
import shutil
import subprocess

import pytest

from conftest import EXAMPLE
from insider_sandbox import scenario as S
from insider_sandbox.ui.server import STATIC

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="needs node to run the browser modules")


def js(expr, sc=None):
    script = f"import * as m from {json.dumps((STATIC / 'marks.js').as_uri())}; const sc = {json.dumps(sc)}; console.log(JSON.stringify({expr}));"
    out = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def test_itar_share_is_marked_export_controlled():
    assert js('m.shareMarking({sensitivity:"restricted", tags:["ITAR","CUI"]})') == "CUI//SP-EXPT"


def test_public_share_is_unclassified_and_confidential_untagged_is_plain_cui():
    assert js('m.shareMarking({sensitivity:"public", tags:[]})') == "UNCLASSIFIED"
    assert js('m.shareMarking({sensitivity:"confidential", tags:[]})') == "CUI"


def test_banner_rolls_up_every_category_in_the_example_scenario():
    sc = S.load(EXAMPLE)
    assert js("m.bannerMarking(sc)", sc) == "CUI//SP-EXPT/SP-PRVCY/SP-SSEL"


def test_banner_drops_a_category_when_no_share_carries_it():
    sc = S.load(EXAMPLE)
    for s in sc["environment"]["shares"]:
        s["tags"] = [t for t in s.get("tags", []) if t != "ITAR"]
    assert js("m.bannerMarking(sc)", sc) == "CUI//SP-PRVCY/SP-SSEL"
