import java.util.*;
interface Shape { double area(); String name(); }
abstract class Base implements Shape {
    protected String label; static int made = 0;
    Base(String label) { this.label = label; made++; }
    public String name() { return label; }
    public String toString() { return name() + "(" + String.format("%.1f", area()) + ")"; }
}
class Sq extends Base { double s; Sq(double s) { super("sq"); this.s = s; } public double area() { return s * s; } }
class Ci extends Base { double r; Ci(double r) { super("ci"); this.r = r; } public double area() { return Math.PI * r * r; }
  public String name() { return "circle:" + super.name(); } }
public class Main {
    static int hash(String s) { int h = 7; for (int i = 0; i < s.length(); i++) { h = h * 31 + s.charAt(i); } return h; }
    static long fact(int n) { return n <= 1 ? 1 : n * fact(n - 1); }
    static int gcd(int a, int b) { while (b != 0) { int t = a % b; a = b; b = t; } return a; }
    static boolean prime(int n) { if (n < 2) return false; for (int i = 2; i * i <= n; i++) { if (n % i == 0) return false; } return true; }
    public static void main(String[] args) {
        List<Shape> shapes = new ArrayList<>();
        shapes.add(new Sq(2)); shapes.add(new Ci(1.5)); shapes.add(new Sq(0.5));
        double total = 0;
        for (Shape s : shapes) { System.out.println(s); total += s.area(); }
        System.out.println(total + " " + Base.made + " " + shapes);
        System.out.println(hash("hello world, this overflows") + " " + fact(20) + " " + gcd(84, 36));
        int big = Integer.MAX_VALUE; big++; System.out.println(big + " " + (big - 1) + " " + Math.abs(-5) + " " + (-7 / 2) + " " + (-7 % 2) + " " + Math.floorMod(-7, 3));
        System.out.println((1 << 33) + " " + (1L << 33) + " " + (-17 >> 2) + " " + (5 & 6 | 8 ^ 3));
        Map<String, Integer> m = new LinkedHashMap<>();
        for (String w : "b a c a b a".split(" ")) m.put(w, m.getOrDefault(w, 0) + 1);
        System.out.println(m + " " + m.containsKey("z") + " " + m.size());
        for (Map.Entry<String, Integer> e : m.entrySet()) System.out.println(e.getKey() + "=" + e.getValue());
        int[] xs = {5, 3, 9, 1};
        Arrays.sort(xs); int sum = 0; for (int x : xs) sum += x;
        System.out.println(sum + " " + xs[0] + " " + xs.length);
        int[][] g = new int[3][4]; g[1][2] = 5; System.out.println(g[1][2] + g[0][0]);
        try { System.out.println(xs[7]); } catch (ArrayIndexOutOfBoundsException e) { System.out.println(e.getMessage()); }
        try { Integer.parseInt("12x"); } catch (NumberFormatException e) { System.out.println(e.getMessage()); } finally { System.out.println("fin"); }
        try { System.out.println(5 / (sum - sum)); } catch (ArithmeticException e) { System.out.println(e.getMessage()); }
        StringBuilder sb = new StringBuilder(); for (char c = 'a'; c < 'g'; c++) { sb.append(c); if (c == 'c') sb.append(1.0); } System.out.println(sb.reverse().toString());
        int count = 0; for (int i = 0; i < 100; i++) if (prime(i)) count++; System.out.println(count);
        String s = "Hello"; System.out.println(s.substring(1, 3) + s.indexOf("l") + s.toUpperCase() + s.charAt(4) + (char) (s.charAt(0) + 1) + (s.charAt(0) + 1) + s.equals("Hello") + s.replace("l", "L"));
        long big2 = 3000000000L; System.out.println(big2 * 3 + " " + (int) big2 + " " + (int) 3.99 + " " + (double) 7 / 2 + " " + 7 / 2 + " " + 1.0f);
        do { count -= 7; if (count < 10) break; } while (true); System.out.println(count);
        switch (count) { case 4: System.out.println("four"); break; case 5: System.out.println("five"); break; default: System.out.println("other"); }
    }
}
