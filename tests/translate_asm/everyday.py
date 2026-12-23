class Node:
    def __init__(self, value, left=None, right=None):
        self.value = value
        self.left = left
        self.right = right

    def total(self):
        t = self.value
        if self.left is not None:
            t += self.left.total()
        if self.right:
            t += self.right.total()
        return t

def build(depth):
    if depth == 0:
        return None
    return Node(depth, build(depth - 1), build(depth - 1))

def risky(n):
    try:
        if n == 0:
            raise ValueError("zero")
        if n == 1:
            return "one"
        for i in range(5):
            try:
                if i == 2:
                    continue
                if i == 4:
                    break
                print("in", i)
            finally:
                print("fin", i)
        xs = [1, 2, 3]
        print(xs[n])
        return "end"
    except ValueError as e:
        print("caught", e)
        return "value"
    finally:
        print("finally", n)

def deep(n):
    return 0 if n == 0 else 1 + deep(n - 1)

def collatz(n):
    steps = 0
    while n != 1:
        n = n // 2 if n % 2 == 0 else 3 * n + 1
        steps += 1
    return steps

print(build(4).total())
for k in range(5):
    if k < 3:
        print(risky(k))
print(deep(900))
best = max([collatz(i) for i in range(1, 3000)])
print(best)
s = ""
for i in range(20000):
    s += str(i % 10)
print(len(s), s[:10], s[-5:])
words = "the quick brown fox jumps over the lazy dog the end".split()
counts = {}
for w in words:
    counts[w] = counts.get(w, 0) + 1
for w, c in counts.items():
    if c > 1:
        print(w, c)
print(sorted(words, key=lambda w: (len(w))), sorted(words, reverse=True))
grid = [[0] * 4 for _ in range(3)]
grid[1][2] = 7
for row in grid:
    print(" ".join(str(v) for v in row))
print(grid)
print({"a": 1.5, "b": 2.0}, {1, 2, 3}, [True, False], ["it's", 'say "hi"', "tab\t", "back\\"])
print(sum(0.1 for _ in range(10)), sum([0.1] * 10))
x = 2 ** 62
try:
    x = x // 0
    print("no error")
except ZeroDivisionError as e:
    print("over")
def f(a, b=10, c="z"):
    return str(a) + str(b) + c
print(f(1), f(1, 2), f(1, c="q"))
print(-7 // 2, -7 % 3, 7 % -3, -7.5 // 2, -7.5 % 2, 2 ** -1, 7 / 2, 1 << 10, -1 >> 3, 5 & 3, 5 | 3, 5 ^ 3, ~5)
a, b = 1, 2
a, b = b, a + b
print(a, b)
print("abc" < "abd", "a" in "cat", 3 in [1, 2, 3], "x" not in {"x": 1}, not a, a and b, 0 or 5)
print("%d items" % 3, "x" * 3, "-" * 0 + "|")
for i, ch in enumerate("héy"):
    print(i, ch)
i = 10
while True:
    i -= 1
    if i % 2:
        continue
    if i < 4:
        break
print(i, abs(-3), abs(-2.5), min(3, 1, 2), max(2.5, 1.5), round(2.5), round(3.5), int("42") + 1, float("2.5"))
seen = set()
for n in [3, 1, 3, 2, 1]:
    if n in seen:
        print("again", n)
    seen.add(n)
print(len(seen), sorted(seen))
xs = [5, 3, 8]
xs.sort()
xs.insert(1, 4)
xs.extend([9, 9])
xs.remove(9)
del xs[0]
print(xs, xs.pop(), xs.pop(0), xs, xs.index(5), xs.count(5), xs[-1])
d = {"k": [1]}
d["k"].append(2)
d["j"] = []
del d["j"]
print(d, len(d), list(d.keys()), list(d.values()))
try:
    print(d["none"])
except KeyError:
    print("no key")
try:
    print(1 // (a - a))
except ZeroDivisionError as e:
    print("zero")
