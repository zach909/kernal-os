abstract class Emp {
  constructor(protected name: string, protected pay: number) {}
  abstract bonus(): number;
  total(): number { return this.pay + this.bonus(); }
  toString(): string { return `${this.name}: ${this.total()}`; }
}
class Boss extends Emp { bonus(): number { return this.pay * 0.5; } }
class Dev extends Emp { bonus(): number { return 100; } }
const team: Emp[] = [new Boss("Ann", 2001), new Dev("Bob", 1500)];
for (const e of team) { console.log(e.toString()); }
console.log(team.map(e => e.total()).reduce((a, b) => a + b, 0));
let n: number = 10;
let out: string = "";
while (n > 0) { out = String(n % 2) + out; n = Math.floor(n / 2); }
console.log(out, 7 / 2, 6 / 2, -7 % 3, 2 ** 10, 0.1 + 0.2, 1e21, 5 > 3 && 2 > 1, 1 << 31);
const nums: number[] = [5, 1, 4];
nums.sort((a, b) => a - b);
console.log(nums, nums.indexOf(4), nums.includes(9), nums.slice(1), nums.join("-"), `${nums}`);
const m = new Map<string, number>();
m.set("a", 1);
m.set("b", 2.5);
m.forEach((v, k) => console.log(k, v));
console.log(m.get("a"), m.has("z"), m.size, m.get("z") === undefined, m);
try { throw new Error("bad"); } catch (e: any) { console.log(e.message); } finally { console.log("fin"); }
console.log((3.14159).toFixed(2), (1.005).toFixed(2), parseInt("12px"), [1.5, 2].length, [[1, 2], [3]], ["it's"], true);
