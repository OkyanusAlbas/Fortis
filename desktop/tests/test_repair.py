from core.triage import parse_draft

ACTIONS = '{"severity": "High", "actions": [{"text": "a", "cites": ["A1"]}, {"text": "b", "cites": ["A1"]}'


def test_valid_json_is_not_marked_repaired():
    assert parse_draft(ACTIONS + ']}')[1] is False


def test_missing_bracket_is_repaired():
    for ending in ("", "}", ', "escalate_to": "L2"}', "\n```"):
        draft, repaired = parse_draft(ACTIONS + ending)
        assert repaired and len(draft["actions"]) == 2


def test_nonsense_is_rejected():
    assert parse_draft("not json") == (None, False)

def test_missing_final_brace_is_repaired():
    draft, repaired = parse_draft(ACTIONS + '], "escalate_to": "security"')
    assert repaired and draft["escalate_to"] == "security"
