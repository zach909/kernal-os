// A small bank
class Account {
  constructor(owner, balance = 0) {
    this.owner = owner;
    this.balance = balance;
    this.history = [];
  }
  deposit(amount) {
    if (amount <= 0) {
      throw new Error("Invalid amount");
    }
    this.balance += amount;
    this.history.push("deposit");
    return this;
  }
  get total() { return this.balance; }
}

class Savings extends Account {
  constructor(owner, rate) {
    super(owner, 100);
    this.rate = rate;
  }
  addInterest() {
    const interest = this.balance * this.rate;
    this.balance += interest;
  }
}

const a = new Account("Ann");
a.deposit(50).deposit(25);
console.log(a.balance, a.owner, a.history.length);
const s = new Savings("Bob", 0.5);
s.addInterest();
console.log(s.balance);
try {
  a.deposit(-1);
} catch (err) {
  console.log("Error: " + err.message);
}
const nums = [5, 3, 8, 1];
const doubled = nums.map(n => n * 2).filter(n => n > 5);
console.log(doubled.join(","));
const total = nums.reduce((sum, n) => sum + n, 0);
console.log(`Total: ${total}`);
nums.sort((x, y) => x - y);
nums.forEach((n, i) => {
  console.log(i, n);
});
function factorial(n) {
  return n <= 1 ? 1 : n * factorial(n - 1);
}
console.log(factorial(10));
const isEven = (n) => n % 2 === 0;
console.log(isEven(4), nums.some(n => n > 7), nums.includes(3), nums.indexOf(8));
let str = "";
for (let i = 0; i < 3; i++) {
  for (let j = 0; j <= i; j++) str += "*";
  str += "\n";
}
console.log(str);
const m = new Map();
m.set("a", 1);
m.set("b", 2);
for (const [k, v] of m) console.log(k, v);
let i = 10;
do { i -= 3; } while (i > 0);
console.log(i);
switch (i) {
  case -2:
    console.log("minus two");
    break;
  default:
    console.log("other");
}
console.log(true, [1, 2, 3].slice(1), "abc".split("").reverse().join(""));
var parts = "x-y-z".split("-");
console.log(parts.length, parts[parts.length - 1], Math.max(...nums), Math.floor(7 / 2));
let [p, q] = [1, 2];
[p, q] = [q, p];
console.log(p, q);
