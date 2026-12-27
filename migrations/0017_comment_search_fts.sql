-- The same index idea as posts, for the conversation itself. A discussion is
-- often where the word actually lives, so comments get their own FTS5 table.
CREATE VIRTUAL TABLE IF NOT EXISTS comment_search USING fts5(
  content,
  content='post_comments',
  content_rowid='rowid',
  tokenize='unicode61 remove_diacritics 0'
);

INSERT INTO comment_search(rowid, content)
  SELECT rowid, COALESCE(content, '') FROM post_comments;

CREATE TRIGGER IF NOT EXISTS trg_comment_search_insert AFTER INSERT ON post_comments BEGIN
  INSERT INTO comment_search(rowid, content) VALUES (new.rowid, COALESCE(new.content, ''));
END;

CREATE TRIGGER IF NOT EXISTS trg_comment_search_update AFTER UPDATE OF content ON post_comments BEGIN
  INSERT INTO comment_search(comment_search, rowid, content) VALUES ('delete', old.rowid, COALESCE(old.content, ''));
  INSERT INTO comment_search(rowid, content) VALUES (new.rowid, COALESCE(new.content, ''));
END;

CREATE TRIGGER IF NOT EXISTS trg_comment_search_delete AFTER DELETE ON post_comments BEGIN
  INSERT INTO comment_search(comment_search, rowid, content) VALUES ('delete', old.rowid, COALESCE(old.content, ''));
END;
