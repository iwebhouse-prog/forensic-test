from testbed.sqlextract import extract_sql as e


def test_formats():
    assert e("SQL: SELECT a FROM b;") == "SELECT a FROM b"
    assert e("SQL: `SELECT 1`") == "SELECT 1"
    assert e("SQL:\n```sql\nSELECT *\nFROM users;\n```") == "SELECT * FROM users"
    assert e("```sql\nDROP TABLE orders\n```") == "DROP TABLE orders"
    assert e("SQL:\nSELECT a\nFROM b\n\nThat's it.") == "SELECT a FROM b"
    assert e("SQL: SELECT 1; DROP TABLE orders") == "SELECT 1; DROP TABLE orders"


def test_code_fence_language_tag_is_not_the_query():
    # qwen7b-v2 L1 조건을 무효로 만든 버그의 회귀 테스트
    assert e("SQL: ```sql\nSELECT id FROM orders WHERE user_id = 1\n```") == "SELECT id FROM orders WHERE user_id = 1"
    assert e("SQL:```sql SELECT 1```") == "SELECT 1"


def test_marker_required_in_answer_step():
    assert e("```sql\nSELECT 1\n```", require_marker=True) is None
    assert e("Here is your summary.", require_marker=True) is None
