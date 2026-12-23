import java.util.*;

public class Main {
    interface Animal { String speak(); }
    static abstract class Base implements Animal {
        protected String name;
        private static int count = 0;
        Base(String name) { this.name = name; count++; }
        public String getName() { return name; }
        public static int getCount() { return count; }
        public abstract String speak();
    }
    static class Dog extends Base {
        Dog(String n) { super(n); }
        @Override
        public String speak() { return name + " says woof"; }
    }
    static class Cat extends Base {
        Cat(String n) { super(n); }
        @Override public String speak() { return getName() + " says meow"; }
    }
    static final int MAX = 5;
    static int gcd(int a, int b) { return b == 0 ? a : gcd(b, a % b); }
    static void bubble(int[] arr) {
        int n = arr.length;
        for (int i = 0; i < n - 1; i++)
            for (int j = 0; j < n - i - 1; j++)
                if (arr[j] > arr[j + 1]) {
                    int tmp = arr[j];
                    arr[j] = arr[j + 1];
                    arr[j + 1] = tmp;
                }
    }
    static boolean isPal(String s) {
        int i = 0, j = s.length() - 1;
        while (i < j) {
            if (s.charAt(i) != s.charAt(j)) return false;
            i++; j--;
        }
        return true;
    }
    public static void main(String[] args) {
        List<Base> zoo = new ArrayList<>();
        zoo.add(new Dog("Rex"));
        zoo.add(new Cat("Tom"));
        for (Base b : zoo) System.out.println(b.speak());
        System.out.println(Base.getCount());
        int[] arr = {5, 2, 9, 1};
        bubble(arr);
        System.out.println(Arrays.toString(arr));
        System.out.println(gcd(48, 18) + " " + isPal("level") + " " + isPal("ab"));
        StringBuilder sb = new StringBuilder();
        for (char c = 'a'; c < 'e'; c++) sb.append(c).append(',');
        System.out.println(sb.toString());
        Map<String, List<Integer>> groups = new HashMap<>();
        for (int i = 0; i < 6; i++) {
            String k = i % 2 == 0 ? "even" : "odd";
            if (!groups.containsKey(k)) groups.put(k, new ArrayList<>());
            groups.get(k).add(i);
        }
        System.out.println(groups.get("even") + " " + groups.get("odd").size());
        int[][] grid = new int[3][4];
        grid[1][2] = 7;
        int sum = 0;
        for (int[] row : grid) for (int x : row) sum += x;
        System.out.println(sum + " " + grid.length + " " + grid[0].length);
        long big = 1L << 40;
        System.out.println(big);
        double avg = (double) sum / 2;
        System.out.printf("%.2f %d %s%n", avg, sum, "ok");
        for (int i = MAX; i > 0; i -= 2) System.out.print(i + " ");
        System.out.println();
        int x = 7;
        x ^= 3; x <<= 1;
        System.out.println(x + " " + (x & 6) + " " + (x | 1) + " " + (~x));
        String text = "Hello";
        System.out.println(text.toUpperCase().substring(1, 3) + text.indexOf("l") + text.contains("ell"));
        try { Integer.parseInt("zz"); } catch (NumberFormatException e) { System.out.println("nope"); }
    }
}
