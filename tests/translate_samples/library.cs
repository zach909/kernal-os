using System;
using System.Collections.Generic;

namespace Demo
{
    class Node
    {
        public int Value;
        public Node Next;
        public Node(int value) { Value = value; Next = null; }
    }

    class LinkedNumbers
    {
        private Node head;
        public int Count { get; set; }

        public void Add(int v)
        {
            Node n = new Node(v);
            if (head == null) { head = n; }
            else
            {
                Node cur = head;
                while (cur.Next != null) cur = cur.Next;
                cur.Next = n;
            }
            Count++;
        }

        public int Sum()
        {
            int total = 0;
            for (Node cur = head; cur != null; cur = cur.Next) total += cur.Value;
            return total;
        }
    }

    class Program
    {
        static bool IsLeap(int y) => y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);

        static string Repeat(string s, int times = 2)
        {
            string r = "";
            for (int i = 0; i < times; i++) r += s;
            return r;
        }

        static void Main(string[] args)
        {
            var list = new LinkedNumbers();
            list.Add(4);
            list.Add(6);
            Console.WriteLine($"{list.Count} {list.Sum()}");
            Console.WriteLine("{0} and {1}", IsLeap(2000) ? "leap" : "not", IsLeap(1900) ? "leap" : "not");
            var d = new Dictionary<string, int> { { "x", 1 }, { "y", 2 } };
            d["z"] = 3;
            foreach (var kv in d) Console.WriteLine(kv.Key + ":" + kv.Value);
            if (d.ContainsKey("y")) Console.WriteLine("has y");
            int[] nums = { 3, 1, 2 };
            Array.Sort(nums);
            var names = new List<string> { "bo", "al" };
            names.Add("cy");
            foreach (string n in names) Console.Write(n.ToUpper() + " ");
            Console.WriteLine();
            Console.WriteLine(Repeat("ab") + Repeat("c", 3));
            double avg = (double)10 / 4;
            Console.WriteLine(avg.ToString("F2") + " " + Math.Max(2, 9) + " " + "hello".Substring(1, 3));
            Console.WriteLine(string.Join("-", names) + names.Count);
            int k = int.Parse("12") + 1;
            Console.WriteLine(k);
        }
    }
}
