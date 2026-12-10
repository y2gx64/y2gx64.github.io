"use client";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import PixelIcon, { type Glyph } from "./PixelIcon";

export type HomePost = {
  slug: string; title: string; description: string; category: string;
  author: string; date: string; min: number; glyph: Glyph;
};

const PAGE = 9;

function Minutes({ n }: { n: number }) {
  return <>{n} <span className="u-long">{n === 1 ? "minute" : "minutes"}</span><span className="u-short">min</span></>;
}

export default function HomeList({ posts }: { posts: HomePost[] }) {
  const [cat, setCat] = useState("All");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(false);
  const [shown, setShown] = useState(PAGE);
  const input = useRef<HTMLInputElement>(null);

  const categories = ["All", ...Array.from(new Set(posts.map((p) => p.category))).sort()];
  const needle = q.trim().toLowerCase();
  const matches = posts.filter((p) =>
    (cat === "All" || p.category === cat) &&
    (!needle || `${p.title} ${p.description} ${p.category}`.toLowerCase().includes(needle)));
  // the newest post is featured only on the unfiltered view
  const featured = cat === "All" && !needle ? matches[0] : undefined;
  const rest = featured ? matches.slice(1) : matches;
  const hasMore = rest.length > shown;

  const closeSearch = () => { setOpen(false); setQ(""); input.current?.blur(); };

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const t = e.target as HTMLElement;
      if (/INPUT|TEXTAREA/.test(t.tagName) || t.isContentEditable) return;
      const k = e.key.toUpperCase();
      if (k === "S") { e.preventDefault(); setOpen(true); input.current?.focus(); }
      if (k === "R") setShown((n) => n + PAGE);
    };
    addEventListener("keydown", onKey);
    return () => removeEventListener("keydown", onKey);
  }, []);

  return (
    <div className="h-list">
      <div className={open ? "h-top open" : "h-top"}>
        <div className="h-tabs" role="group" aria-label="Filter by category">
          {categories.map((c) => (
            <button key={c} className={c === cat ? "on" : ""} aria-pressed={c === cat} onClick={() => { setCat(c); setShown(PAGE); }}>{c}</button>
          ))}
        </div>
        <div className="h-search">
          <button className="h-s-toggle" aria-expanded={open} onClick={() => { if (open) closeSearch(); else { setOpen(true); input.current?.focus(); } }}>
            <span className="sk">[S]</span> SEARCH
          </button>
          <input ref={input} value={q} tabIndex={open ? 0 : -1} aria-label="Search posts" placeholder="type to filter"
            onChange={(e) => { setQ(e.target.value); setShown(PAGE); }}
            onKeyDown={(e) => { if (e.key === "Escape") closeSearch(); }} />
        </div>
      </div>

      <div className="h-posts">
        {featured && (
          <Link className="h-post h-feat" href={`/blog/${featured.slug}/`}>
            <div className="h-tile"><PixelIcon name={featured.glyph} className="h-feat-pxg" /></div>
            <div className="h-body">
              <div className="h-meta">
                <span className="h-tags"><span className="h-chip">Featured</span><span className="h-cat">{featured.category}</span></span>
                <span className="h-feat-time"><Minutes n={featured.min} /></span>
              </div>
              <div className="h-title">{featured.title}</div>
              <div className="h-by">{featured.author}</div>
            </div>
          </Link>
        )}
        {rest.slice(0, shown).map((p, i) => (
          <Link key={p.slug} className="h-post" href={`/blog/${p.slug}/`} style={{ "--i": i % PAGE } as React.CSSProperties}>
            <div className="h-when"><PixelIcon name={p.glyph} className="h-pxg" /><div className="h-date">{p.date}</div></div>
            <div className="h-body"><div className="h-title">{p.title}</div></div>
            <div className="h-time"><Minutes n={p.min} /></div>
          </Link>
        ))}
        {matches.length === 0 && <p className="h-empty">No posts match.</p>}
      </div>

      {hasMore && (
        <button className="h-more" onClick={() => setShown(shown + PAGE)}>
          <span>LOAD MORE</span><span className="h-hint">Press R to load more</span>
        </button>
      )}
    </div>
  );
}
