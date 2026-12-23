def noisy(x):
    print("noisy", x)
    return x + 1
print("a", noisy(1), noisy(2))
xs = [1, 2]
print(xs, len(xs), f"{noisy(5)} and {xs}")
print()
print("x" == "x", None, xs == [1, 2], [1, 2] < [1, 3], xs != [2])
class A:
    count = 0
    def __init__(self, n):
        self.n = n
        A.count += 1
    def __str__(self):
        return "A" + str(self.n)
class B(A):
    def __init__(self, n):
        super().__init__(n * 2)
        self.extra = [n]
    def __str__(self):
        return "B" + super().__str__() + str(self.extra)
items = [A(1), B(2)]
for it in items:
    print(it, str(it) + "!", it.n)
print(A.count)
best = None
for it in items:
    if best is None or it.n > best.n:
        best = it
print(best)
items.sort(key=lambda a: -a.n)
print([str(i) for i in items], max(i.n for i in items), any(i.n > 3 for i in items), all(i.n > 3 for i in items))
def grow():
    total = 0.0
    for k in range(10, 0, -3):
        total += k / 4
    return total
print(grow(), "%.3f" % grow(), f"{grow():.1f}")
t = 10
while t:
    t -= 1
    if t == 5:
        break
print(t)
data = {1: "one", 2: "two"}
for k in data:
    print(k, data[k])
if 2 in data and data[2] == "two":
    print("ok")
nested = {"a": {"b": [1, 2, 3]}}
print(nested["a"]["b"][1], nested)
text = "Hello, World"
print(text[7:], text[:5], text[-3:], text.find("World"), text.replace("l", "L"), text.split(", "), text.lower().count("l"))
print("  pad ".strip() + "|", ",".join(["a", "b"]), "a-b".split("-"), "abc".startswith("ab"), "abc".endswith("bc"))
print(ord("a"), chr(98), 10 ** 3, 17 % 5, -17 % 5, 1e3, 1.0, 100 / 10)
