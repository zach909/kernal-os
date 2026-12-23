using System;
using System.Collections.Generic;

interface IShape { double Area(); }
class Sq : IShape { double s; public Sq(double s) { this.s = s; } public double Area() => s * s; }
class Circle : IShape { double r; public Circle(double r) { this.r = r; } public double Area() => Math.PI * r * r; }

class Program {
    static long Fact(int n) => n <= 1 ? 1 : n * Fact(n - 1);
    static void Main() {
        var shapes = new List<IShape> { new Sq(2), new Circle(1.5) };
        double total = 0;
        foreach (var s in shapes) total += s.Area();
        Console.WriteLine(total + " " + shapes.Count);
        var d = new Dictionary<string, int>();
        foreach (var w in "b a b".Split(' ')) d[w] = d.GetValueOrDefault(w, 0) + 1;
        foreach (var p in d) Console.WriteLine($"{p.Key}={p.Value}");
        try { Console.WriteLine(d["zz"]); } catch (KeyNotFoundException e) { Console.WriteLine(e.Message); }
        int big = int.MaxValue; big++;
        Console.WriteLine($"{big} {Fact(20)} {1e15} {1.5e-7} {7 / 2} {-7 % 3} {total:F2} {0.125:F2} {2.5:F0} {big > 0}");
        try { int z = 0; Console.WriteLine(5 / z); } catch (DivideByZeroException e) { Console.WriteLine(e.Message); } finally { Console.WriteLine("fin"); }
    }
}
