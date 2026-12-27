-- Search by word, not by substring: FTS5 keeps a prefix index over post bodies.
-- External content means the text lives once; the triggers keep the index in step.
CREATE VIRTUAL TABLE IF NOT EXISTS post_search USING fts5(
  content,
  content='posts',
  content_rowid='rowid',
  tokenize='unicode61 remove_diacritics 0'
);

INSERT INTO post_search(rowid, content)
  SELECT rowid, COALESCE(content, '') FROM posts;

CREATE TRIGGER IF NOT EXISTS trg_post_search_insert AFTER INSERT ON posts BEGIN
  INSERT INTO post_search(rowid, content) VALUES (new.rowid, COALESCE(new.content, ''));
END;

CREATE TRIGGER IF NOT EXISTS trg_post_search_update AFTER UPDATE OF content ON posts BEGIN
  INSERT INTO post_search(post_search, rowid, content) VALUES ('delete', old.rowid, COALESCE(old.content, ''));
  INSERT INTO post_search(rowid, content) VALUES (new.rowid, COALESCE(new.content, ''));
END;

CREATE TRIGGER IF NOT EXISTS trg_post_search_delete AFTER DELETE ON posts BEGIN
  INSERT INTO post_search(post_search, rowid, content) VALUES ('delete', old.rowid, COALESCE(old.content, ''));
END;
