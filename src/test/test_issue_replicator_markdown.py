import odg.model
import issue_replicator.github as gh


def test_sanitise_md_table_cell_escapes_pipe_and_backtick():
    assert gh._sanitise_md_table_cell('a|b`c') == 'a\\|b\\`c'


def test_sanitise_md_table_cell_normal_text_is_unchanged():
    assert gh._sanitise_md_table_cell('github.com/org/repo') == 'github.com/org/repo'
    assert gh._sanitise_md_table_cell('CVE-2024-1234') == 'CVE-2024-1234'
    assert gh._sanitise_md_table_cell('') == ''


def test_sanitise_md_table_cell_malicious_table_breakout():
    # a scanner-derived value crafted to break out of the table cell and inject markdown
    malicious = 'x | y\n\n[malicious](https://evil.example) `code`'
    sanitised = gh._sanitise_md_table_cell(malicious)

    assert '|' not in sanitised.replace('\\|', '')
    assert '`' not in sanitised.replace('\\`', '')
    assert sanitised == 'x \\| y [malicious](https://evil.example) \\`code\\`'


def test_sanitise_md_table_cell_accepts_non_string_values():
    # JSON-derived values may be dicts, lists, ints, ... and must not crash the helper
    assert gh._sanitise_md_table_cell({'dev': 'a|b'}) == "{'dev': 'a\\|b'}"
    assert gh._sanitise_md_table_cell(['x', 1]) == "['x', 1]"
    assert gh._sanitise_md_table_cell(42) == '42'
    assert gh._sanitise_md_table_cell(None) == 'None'


def test_redact_secret_masks_middle():
    assert gh._redact_secret('abcdefghijk') == 'abcd***hijk'


def test_redact_secret_escapes_pipe_in_visible_edges():
    assert gh._redact_secret('ab|dxxxxef|g') == 'ab\\|d***ef\\|g'


def test_redact_secret_short_secret_is_fully_masked():
    assert gh._redact_secret('shortone') == '***'
    assert gh._redact_secret('a|b') == '***'


def test_redact_secret_strips_newlines_in_visible_edges():
    secret = 'ab\nxxxxef\ng'
    assert '\n' not in gh._redact_secret(secret)


def test_code_span_handles_embedded_backticks():
    assert gh._code_span('a`b') == '``a`b``'
    assert gh._code_span('a``b') == '```a``b```'
    assert gh._code_span('normal') == '`normal`'


def test_code_span_encodes_pipes():
    assert gh._code_span('linux|arm64') == '`linux&#124;arm64`'


def test_artefact_to_str_html_escapes_values():
    artefact = odg.model.ComponentArtefactId(
        component_name='comp',
        component_version='1.0',
        artefact_kind=odg.model.ArtefactKind.RESOURCE,
        artefact=odg.model.LocalArtefactId(
            artefact_name='a<b>',
            artefact_version='1&2',
            artefact_type='ociImage',
            artefact_extra_id={'platform': 'linux/amd64'},
        ),
    )

    id_str = gh._artefact_to_str(artefact)

    assert 'a&lt;b&gt;' in id_str
    assert '1&amp;2' in id_str
    assert 'a<b>' not in id_str


def test_artefact_to_str_encodes_pipe_in_extra_id():
    artefact = odg.model.ComponentArtefactId(
        component_name='comp',
        component_version='1.0',
        artefact_kind=odg.model.ArtefactKind.RESOURCE,
        artefact=odg.model.LocalArtefactId(
            artefact_name='img',
            artefact_version='1.0',
            artefact_type='ociImage',
            artefact_extra_id={'platform': 'linux|arm64'},
        ),
    )

    id_str = gh._artefact_to_str(artefact)

    # raw pipe must not appear; must be encoded as HTML entity
    assert '&#124;' in id_str
    assert 'linux|arm64' not in id_str
