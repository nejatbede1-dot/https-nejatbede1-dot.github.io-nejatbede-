-- Editing a post has to be distinguishable from publishing it, so the page can
-- say «ویرایششده» instead of pretending the words were always there.
ALTER TABLE posts ADD COLUMN edited_at TEXT;
