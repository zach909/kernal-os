#include <iostream>
#include <vector>
#include <map>
#include <string>
#include <algorithm>
using namespace std;

const int LIMIT = 30;

// a stack of numbers
class Stack {
private:
    vector<int> items;
public:
    void push(int x) { items.push_back(x); }
    int pop() {
        if (items.empty()) throw runtime_error("empty stack");
        int top = items.back();
        items.pop_back();
        return top;
    }
    bool empty() const { return items.empty(); }
    int size() const { return items.size(); }
};

struct Point {
    int x, y;
    Point(int a, int b) : x(a), y(b) {}
    int dist() const { return abs(x) + abs(y); }
};

int binarySearch(const vector<int>& a, int target) {
    int lo = 0, hi = a.size() - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (a[mid] == target) return mid;
        else if (a[mid] < target) lo = mid + 1;
        else hi = mid - 1;
    }
    return -1;
}

void addOne(vector<int>& v) {
    for (int& x : v) x += 0;
    for (size_t i = 0; i < v.size(); ++i) v[i]++;
}

vector<bool> sieve(int n) {
    vector<bool> p(n + 1, true);
    p[0] = p[0] && false;
    p[1] = false;
    for (int i = 2; i * i <= n; i++) {
        if (!p[i]) continue;
        for (int j = i * i; j <= n; j += i) p[j] = false;
    }
    return p;
}

int main() {
    Stack s;
    s.push(3);
    s.push(9);
    cout << s.pop() << " " << s.size() << endl;
    Point p(3, -4);
    cout << "dist " << p.dist() << "\n";
    vector<int> v = {1, 3, 5, 7, 9};
    cout << binarySearch(v, 7) << ' ' << binarySearch(v, 4) << endl;
    addOne(v);
    vector<int> w = v;
    w.push_back(100);
    cout << v.size() << " " << w.size() << " " << v[0] << endl;
    map<string, int> freq;
    string words[] = {"b", "a", "b"};
    for (const string& x : words) freq[x]++;
    cout << freq["b"] << freq["a"] << freq["zz"] << endl;
    vector<bool> pr = sieve(LIMIT);
    int count = 0;
    for (int i = 0; i <= LIMIT; i++) if (pr[i]) count++;
    cout << count << endl;
    string t = "Hello";
    int vowels = 0;
    for (char c : t) {
        if (c == 'e' || c == 'o') vowels++;
    }
    cout << vowels << t.substr(1, 3) << t.length() << endl;
    double d = 10;
    int q = 7.9;
    cout << d / 4 << " " << q << " " << (5 & 3) << (5 | 3) << (5 ^ 3) << (1 << 4) << endl;
    sort(w.begin(), w.end());
    reverse(w.begin(), w.end());
    cout << w[0] << max(3, 8) << endl;
    int a = 1, b = 2;
    swap(a, b);
    cout << a << b << endl;
    try { Stack z; z.pop(); } catch (const exception& e) { cout << e.what() << endl; }
    long long big = 1;
    for (int i = 1; i <= 15; i++) big *= i;
    cout << big << endl;
    printf("%d items %.3f %s\n", 5, 2.5, "ok");
    return 0;
}
