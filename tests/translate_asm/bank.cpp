#include <iostream>
#include <vector>
#include <map>
#include <set>
#include <string>
#include <algorithm>
#include <stdexcept>
#include <cmath>
using namespace std;
class Acc {
    double bal;
    string who;
public:
    Acc(string w, double b) : bal(b), who(w) {}
    void add(double d) { if (d < 0) throw invalid_argument("neg"); bal += d; }
    double get() const { return bal; }
    string name() const { return who; }
    virtual string kind() { return "acc"; }
    virtual ~Acc() {}
};
class Sav : public Acc { public: Sav(string w, double b) : Acc(w, b) {} string kind() override { return "sav"; } };
int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
int hashOf(string s) { int h = 7; for (char c : s) h = h * 31 + c; return h; }
int main() {
    Acc* a = new Acc("ann", 10.5);
    Acc* s = new Sav("bob", 3);
    a->add(2.25);
    try { s->add(-1); } catch (const exception& e) { cout << "err " << e.what() << endl; }
    cout << a->get() << " " << s->get() << " " << a->kind() << s->kind() << " " << a->name() << endl;
    map<string, int> m;
    vector<string> words = {"x", "b", "x", "a"};
    for (string w : words) m[w]++;
    for (auto& p : m) cout << p.first << ":" << p.second << " ";
    cout << endl;
    set<int> st; st.insert(5); st.insert(2); st.insert(5);
    for (int x : st) cout << x << " ";
    cout << st.count(2) << endl;
    cout << sqrt(2.0) << " " << pow(2, 10) << " " << 1.0 / 3 << " " << 1e10 << " " << 100000.0 << " " << 1234567.0 << endl;
    long total = 0;
    for (long i = 0; i < 100000; i++) total += i * i;
    cout << total << " " << fib(20) << " " << hashOf("a long text that overflows") << " " << (true ? 'y' : 'n') << endl;
    vector<vector<int>> g(3, vector<int>(3, 1));
    g[1][1] = 5;
    int sum = 0;
    for (auto& r : g) for (int x : r) sum += x;
    cout << sum << " " << 7 / 2 * 2.0 << " " << -7 / 2 << " " << -7 % 3 << " " << true << endl;
    return 0;
}
