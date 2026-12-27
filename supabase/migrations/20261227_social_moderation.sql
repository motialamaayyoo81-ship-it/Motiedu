-- Applied to project imhjvsvhngxzwcmrlsmw (recorded here for version control).

-- 1) Remove open anonymous DELETE policies. Deletes now go through the
--    social-admin edge function (owner check for students, token check for admins)
--    or through the existing SECURITY DEFINER RPCs (gtb_remove_like, etc.).
DROP POLICY IF EXISTS book_comments_delete ON public.book_comments;
DROP POLICY IF EXISTS media_comments_delete ON public.media_comments;
DROP POLICY IF EXISTS announcement_comments_delete ON public.announcement_comments;
DROP POLICY IF EXISTS gtb_likes_delete ON public.gtb_likes;
DROP POLICY IF EXISTS gtb_favorites_delete ON public.gtb_favorites;
DROP POLICY IF EXISTS gtb_comment_likes_delete ON public.gtb_comment_likes;

-- 2) Tombstones: comments removed by an admin or the author. Anyone may read
--    the ids (no personal data); only the edge function (service role) writes.
CREATE TABLE IF NOT EXISTS public.gtb_removed_comments (
  id text PRIMARY KEY,
  content_type text NOT NULL,
  removed_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.gtb_removed_comments ENABLE ROW LEVEL SECURITY;
CREATE POLICY gtb_removed_comments_select ON public.gtb_removed_comments
  FOR SELECT TO anon, authenticated USING (true);
