from typing import List, Dict, Optional
# inventory
TAX = 0.2
items: Dict[str, float] = {"pen": 1.5, "book": 12.0}

class Stack:
    def __init__(self):
        self.data = []

    def push(self, x):
        self.data.append(x)

    def pop(self):
        if not self.data:
            raise IndexError("empty")
        return self.data.pop()

    def size(self):
        return len(self.data)

class Tree:
    def __init__(self, value):
        self.value = value
        self.left = None
        self.right = None

    def insert(self, v):
        if v < self.value:
            if self.left is None:
                self.left = Tree(v)
            else:
                self.left.insert(v)
        elif self.right is None:
            self.right = Tree(v)
        else:
            self.right.insert(v)

    def total(self):
        t = self.value
        if self.left is not None:
            t += self.left.total()
        if self.right:
            t += self.right.total()
        return t

def price(name: str, qty: int = 1) -> float:
    return items[name] * qty * (1 + TAX)

def matmul(a: List[List[int]], b: List[List[int]]) -> List[List[int]]:
    out = []
    for i in range(len(a)):
        row = []
        for j in range(len(b[0])):
            s = 0
            for k in range(len(b)):
                s += a[i][k] * b[k][j]
            row.append(s)
        out.append(row)
    return out

def fizz(n):
    for i in range(1, n + 1):
        if i % 15 == 0:
            print("FizzBuzz")
        elif i % 5 == 0:
            print("Buzz")
        elif i % 3 == 0:
            print("Fizz")
        else:
            print(i)

def find(xs, want):
    for i, x in enumerate(xs):
        if x == want:
            return i
    return -1

def collatz(n):
    steps = 0
    while n != 1:
        n = n // 2 if n % 2 == 0 else 3 * n + 1
        steps += 1
    return steps

def vowels(s):
    return sum(1 for c in s if c in "aeiou")

def binary(n):
    if n == 0:
        return "0"
    out = ""
    while n > 0:
        out = str(n % 2) + out
        n //= 2
    return out

s = Stack()
for x in [1, 2, 3]:
    s.push(x * 10)
print(s.pop() + s.pop(), s.size())
t = Tree(5)
for v in (3, 8, 1, 9):
    t.insert(v)
print(t.total())
print("%.2f" % price("pen", 4), f"{price('book'):.1f}")
m = matmul([[1, 2], [3, 4]], [[5, 6], [7, 8]])
print(m[0][0], m[1][1])
fizz(6)
print(find(["a", "b"], "b"), find(["a"], "z"))
print(collatz(27), vowels("education"), binary(10))
seen = set()
dups = []
for n in [3, 1, 3, 2, 1]:
    if n in seen:
        dups.append(n)
    seen.add(n)
print(dups[0], dups[1], len(seen))
text = "to be or not to be"
freq = {}
for w in text.split(" "):
    if w not in freq:
        freq[w] = 0
    freq[w] += 1
best = max(freq.values())
print(best, freq["to"], sorted(freq.keys())[0])
last = 0
for i in range(5):
    last = i
print(i, last)
print("a" * 3 + "-" * 2, "x,y,z".split(",")[1], " pad ".strip() + "!")
print(10 / 4, 10 // 4, -10 // 4, -10 % 3, 2 ** 10, 7 % 3)
if 1 < len(text) < 100 and not text.startswith("x"):
    print("ok")
nums = [5, 2, 8]
nums.insert(1, 7)
nums.remove(8)
nums.extend([1, 1])
print(nums.count(1), min(nums), sum(nums) / len(nums), nums.index(7))
word = "level"
print("yes" if word == word[::-1] else "no", word[1:-1], word.upper().lower().replace("l", "L"))
print(ord("a"), chr(98), abs(-4), round(2.5), int("7") + int(3.9), float("1.5") + 1)
for i in range(10, 0, -4):
    print(i, end=" ")
print()
