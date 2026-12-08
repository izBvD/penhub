"""UI-блок EXCLUSIONS в Toolbox: разметка, порядок блоков, JS-методы."""

from pathlib import Path

from modules.toolbox.ui import get_ui_fragment

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_MODULE_JS = _PROJECT_ROOT / "static" / "modules" / "toolbox" / "module.js"


def test_fragment_has_exclusions_markup():
    html = get_ui_fragment()
    assert 'id="tbExclusionsText"' in html
    assert 'id="tbExclusionsResult"' in html
    assert "checkExclusions()" in html
    assert "saveExclusions()" in html

    # Разметка и hint блока EXCLUSIONS (F5): hdr-purple + иконка + actions-row,
    # без hdr-dim; hint отражает реальную семантику (ux-toolbox.md).
    start = html.index("<!-- Block 2: EXCLUSIONS -->")
    block = html[start:html.index("<!--", start + 10)]
    assert "tb-block-hdr hdr-purple" in block
    assert "&#128683;" in block
    assert 'class="actions-row"' in block
    assert "hdr-dim" not in block
    assert "HIDDEN HOSTS" in block
    assert "credentials and DPAPI are hidden only when found solely on excluded hosts" in block


def test_fragment_block_order():
    html = get_ui_fragment()
    # Заголовки карточек (слово NXCEXTRACTOR встречается раньше в комментарии DAL)
    i_custom = html.index("CUSTOM IMPORT</div>")
    i_excl = html.index("EXCLUSIONS</div>")
    i_nxc = html.index("NXCEXTRACTOR LISTS</div>")
    assert i_custom < i_excl < i_nxc


def test_module_js_has_exclusions_methods():
    js = _MODULE_JS.read_text(encoding="utf-8")
    assert "_loadExclusions" in js
    assert "checkExclusions" in js
    assert "saveExclusions" in js
