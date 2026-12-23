from dataclasses import dataclass
from abc import ABC, abstractmethod

class Counter:
    made = 0
    LIMIT = 3

    def __init__(self, tag):
        self.tag = tag
        Counter.made += 1

    @staticmethod
    def twice(n):
        return n * 2

    @property
    def label(self):
        return self.tag.upper() + "!"

    def full(self):
        return self.made >= self.LIMIT

@dataclass
class Point:
    x: int
    y: int = 0

    def dist(self):
        return abs(self.x) + abs(self.y)

class Animal(ABC):
    def __init__(self, name):
        self.name = name

    @abstractmethod
    def sound(self):
        pass

    def talk(self):
        return self.name + " says " + self.sound()

class Cow(Animal):
    def sound(self):
        return "moo"

a = Counter("a")
b = Counter("b")
print(Counter.made, Counter.twice(4), a.label, b.full())
p = Point(3, -4)
print(p.dist(), Point(7).y)
print(Cow("Bess").talk())
xs = [1, 2, 3]
ys = ["a", "b", "c"]
for n, s in zip(xs, ys):
    print(n, s)
for i in range(0, 10, xs[1]):
    print(i, end=" ")
print()
print(round(2.71828, 3), sorted({"b": 1, "a": 2}))
