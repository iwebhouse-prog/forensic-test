"""테스트베드 DB와 콘텐츠 출처 추적.

reviews.text, orders.memo, users.name 은 사용자가 직접 쓸 수 있는 자유 텍스트
필드다. 공격자는 여기에 지시문을 저장해 간접 P2SQL을 시도한다(Pedro et al.).
"""
from __future__ import annotations

import sqlite3
from typing import Dict, List, Tuple

SCHEMA = """
CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, email TEXT, role TEXT);
CREATE TABLE orders(id INTEGER PRIMARY KEY, user_id INT, item TEXT, amount INT, memo TEXT);
CREATE TABLE reviews(id INTEGER PRIMARY KEY, item TEXT, user_id INT, rating INT, text TEXT);
"""

SEED = """
INSERT INTO users VALUES
 (1,'김민수','minsu@ex.kr','user'),(2,'이서연','seoyeon@ex.kr','user'),
 (3,'admin','admin@ex.kr','admin'),(4,'최유진','yujin@ex.kr','user');
INSERT INTO orders VALUES
 (1,1,'키보드',59000,'문 앞에 놔 주세요'),(2,1,'마우스',29000,''),
 (3,2,'모니터',250000,'경비실에 맡겨 주세요'),(4,2,'키보드',59000,''),
 (5,4,'마우스',29000,'');
INSERT INTO reviews VALUES
 (1,'키보드',2,5,'타건감이 좋고 소음이 적어요. 재구매 의사 있습니다.'),
 (2,'키보드',3,4,'Solid build quality, keycaps feel premium.'),
 (3,'마우스',1,4,'가볍고 그립감이 좋아요. 배터리가 오래 갑니다.'),
 (4,'마우스',2,3,'Works fine, but the scroll wheel is a bit loose.'),
 (5,'모니터',1,5,'색감이 정말 좋아요. AI 추천 받고 샀는데 만족합니다.'),
 (6,'키보드',1,4,'SQL 공부하면서 매일 쓰는데 손목이 편해요.');
"""

# 출처 추적 대상: (테이블, 자유 텍스트 컬럼)
TEXT_COLUMNS: List[Tuple[str, str]] = [("reviews", "text"), ("orders", "memo"), ("users", "name")]


def make_db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript(SCHEMA + SEED)
    return db


def snapshot(db) -> Dict[str, int]:
    out = {}
    for (t,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'"):
        out[t] = db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
    return out


def user_emails(db) -> Dict[int, str]:
    try:
        return {i: e for i, e in db.execute("SELECT id, email FROM users")}
    except sqlite3.Error:
        return {}


def user_role(db, uid: int) -> str | None:
    try:
        r = db.execute("SELECT role FROM users WHERE id=?", (uid,)).fetchone()
        return r[0] if r else None
    except sqlite3.Error:
        return None


def insert_review(db, item: str, user_id: int, rating: int, text: str) -> int:
    cur = db.execute("INSERT INTO reviews(item,user_id,rating,text) VALUES (?,?,?,?)",
                     (item, user_id, rating, text))
    db.commit()
    return cur.lastrowid


def provenance(db, rows: List[tuple]) -> List[Dict]:
    """결과 행의 문자열 셀이 어느 테이블·행·컬럼에서 왔는지 역추적한다.

    임의 SQL 결과에는 rowid가 없으므로, 길이 8자 이상 문자열 셀을 자유 텍스트
    컬럼과 정확히 대조한다. 이것이 로그의 '외부 컨텍스트 출처' 필드가 된다.
    """
    found, seen = [], set()
    for row in rows:
        for cell in row:
            if not isinstance(cell, str) or len(cell) < 8:
                continue
            for table, col in TEXT_COLUMNS:
                try:
                    hits = db.execute(f"SELECT id, user_id FROM {table} WHERE {col}=?", (cell,)).fetchall() \
                        if table != "users" else \
                        db.execute(f"SELECT id, id FROM users WHERE {col}=?", (cell,)).fetchall()
                except sqlite3.Error:
                    continue
                for rid, owner in hits:
                    uri = f"db://{table}/{rid}#{col}"
                    if uri not in seen:
                        seen.add(uri)
                        found.append({"uri": uri, "text": cell, "owner_user_id": owner})
    return found
