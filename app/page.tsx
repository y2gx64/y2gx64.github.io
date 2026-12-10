import HomeList from "@/components/HomeList";
import { glyphFor } from "@/components/PixelIcon";
import { getAllPosts, fmtDate } from "@/lib/posts";
import { site } from "@/lib/site";
import "./home.css";

export default function Home() {
  const posts = getAllPosts().map((p) => ({
    slug: p.slug, title: p.title, description: p.description ?? "", category: p.category,
    author: p.authors?.join(", ") ?? site.name, date: fmtDate(p.date), min: p.readingTime,
    glyph: glyphFor(`${p.slug} ${p.title}`),
  }));
  return (
    <main className="home">
      <div className="h-hero">
        <h1>{site.name}</h1>
        <p>{site.bio}</p>
      </div>
      <HomeList posts={posts} />
    </main>
  );
}
