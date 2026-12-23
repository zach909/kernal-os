interface Unused { a: number }
function add(a: number, b: number = 2): number {
  return a + b;
}
class Counter {
  private count: number = 0;
  items: string[] = [];
  bump(by: number): void { this.count += by; }
  value(): number { return this.count; }
}
const c: Counter = new Counter();
c.bump(3);
c.items.push("q");
console.log(c.value(), c.items.length, add(1), add(1, 5));
const m: Map<string, number> = new Map();
m.set("a", 1);
m.set("b", 2);
for (const [k, v] of m) { console.log(`${k}->${v}`); }
let words: string[] = ["x", "yy"];
let longest: string = "";
for (const w of words) { if (w.length > longest.length) { longest = w; } }
console.log(longest);
const total: number = [1, 2, 3].reduce((p, q) => p + q, 0);
console.log(m.has("a"));
